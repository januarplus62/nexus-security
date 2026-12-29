#!/usr/bin/env bash
# Health check: OpenSSH, Tailscale (NEXUS), Fail2ban, UFW, SSH config integrity, auto updates.
# Prints PASS/WARNING/FAIL lines; exit 1 on any FAIL. With --alert, FAILs are sent to Telegram.
. "$(dirname "$(readlink -f "$0")")/lib.sh"
need_root
fails=0; out=()
r() { out+=("$1  $2"); [[ $1 == FAIL ]] && fails=$((fails+1)); return 0; }

{ systemctl is-active --quiet ssh.socket || systemctl is-active --quiet ssh.service; } && r PASS "OpenSSH active" || r FAIL "OpenSSH not active"
sshd -t 2>/dev/null && r PASS "sshd -t valid" || r FAIL "sshd -t reports errors"
if [[ -f "$SSHD_DROPIN" ]]; then
  eff=$(sshd -T -C "user=$SSH_USER,host=localhost,addr=127.0.0.1" 2>/dev/null) || eff=""   # must not abort: the alert below has to go out
  if [[ -z $eff ]]; then r FAIL "sshd -T failed: effective SSH settings cannot be verified"; else
  for kv in "permitrootlogin no" "pubkeyauthentication yes" "kbdinteractiveauthentication no" "maxauthtries 3" \
            "x11forwarding no" "allowtcpforwarding no" "permittunnel no" "allowagentforwarding no" "permitemptypasswords no"; do
    grep -qx "$kv" <<<"$eff" || r FAIL "sshd effective setting drifted: expected '$kv'"
  done
  prof=$(cat "$NS_ROOT/config/active_ssh_profile" 2>/dev/null || echo none)
  if [[ $prof == final ]]; then grep -qx "passwordauthentication no" <<<"$eff" && r PASS "password auth disabled" || r FAIL "password auth enabled in final profile"
  else r WARNING "SSH profile '$prof': password authentication still allowed (run final phase)"; fi
  fi
else r FAIL "NEXUS SSH hardening drop-in missing"; fi

ufw status | grep -q '^Status: active' && r PASS "UFW active" || r FAIL "UFW inactive"
ufw status | grep -E '^(22|22/tcp|OpenSSH)\b' | grep -v "$UFW_TAG" | grep -q ALLOW && r WARNING "a non-NEXUS UFW rule allows SSH" || true
systemctl is-active --quiet fail2ban && fail2ban-client status sshd >/dev/null 2>&1 && r PASS "Fail2ban sshd jail running" || r FAIL "Fail2ban/sshd jail not running"

if systemctl is-active --quiet nexus-tailscaled; then
  st=$(ts_nexus status --json 2>/dev/null || true)
  python3 -c 'import json,sys; d=json.loads(sys.stdin.read() or "{}"); sys.exit(0 if d.get("BackendState")=="Running" and d.get("Self",{}).get("Online") else 1)' <<<"$st" \
    && r PASS "NEXUS Tailscale online" || r FAIL "NEXUS Tailscale not online"
else r FAIL "nexus-tailscaled service not active"; fi

systemctl is-active --quiet nexus-ssh-monitor.timer && r PASS "security monitor timer active" || r FAIL "security monitor timer inactive"
[[ -n $(find "$NS_ROOT/reports/status.json" -mmin -5 2>/dev/null) ]] && r PASS "monitor status fresh" || r WARNING "monitor status older than 5 min"
UU=0; eval "$(apt-config shell UU APT::Periodic::Unattended-Upgrade 2>/dev/null)"
[[ $UU == 1 ]] && systemctl is-enabled --quiet unattended-upgrades \
  && r PASS "automatic security updates enabled" || r FAIL "automatic security updates not enabled (APT::Periodic::Unattended-Upgrade=$UU)"
[[ -f /var/run/reboot-required ]] && r WARNING "reboot required to finish updates" || true

printf '%s\n' "${out[@]}"
if [[ ${1:-} == --alert && $fails -gt 0 ]]; then
  alert --event health_check --severity critical --key "health:$(printf '%s\n' "${out[@]}" | grep '^FAIL' | md5sum | cut -c1-8)" \
        --text "$(printf '%s\n' "${out[@]}" | grep -E '^(FAIL|WARNING)')"
fi
exit $(( fails > 0 ))

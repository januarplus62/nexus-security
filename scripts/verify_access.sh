#!/usr/bin/env bash
# Verify that admin access and existing services still work after an SSH/UFW change.
# Exit 0 only if every check passes. Used as a gate before confirm.sh:
#   apply_... && verify_access.sh && confirm.sh     (on failure: no confirm -> automatic rollback)
. "$(dirname "$(readlink -f "$0")")/lib.sh"
need_root
fail=0
ok()  { echo "PASS  $*"; }
bad() { echo "FAIL  $*"; fail=1; }

out=$(timeout 20 ssh -v -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 \
      "$SSH_USER@127.0.0.1" true 2>&1 || true)
grep -q 'Authentications that can continue' <<<"$out" && ok "sshd answers new connections on 127.0.0.1 (tailnet path)" \
  || bad "sshd does not answer on 127.0.0.1: $(tail -1 <<<"$out")"
grep -q 'kex: algorithm: \(mlkem768x25519\|sntrup761\|curve25519\)' <<<"$out" && ok "modern key exchange negotiated" || bad "unexpected key exchange"

if [[ $(cat "$NS_ROOT/config/active_ssh_profile" 2>/dev/null) == transition ]]; then
  lan=$(ip -4 -o addr show | awk -v c="${LAN_CIDR%%.0/*}" '$4 ~ "^"c {split($4,a,"/"); print a[1]; exit}')
  out=$(timeout 20 ssh -v -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 \
        "$SSH_USER@$lan" true 2>&1 || true)
  grep -q 'Authentications that can continue' <<<"$out" && ok "sshd answers on LAN address $lan (transition fallback)" || bad "LAN SSH fallback broken"
fi

if [[ $(cat "$NS_ROOT/config/active_ssh_profile" 2>/dev/null) == final ]]; then
  m=$(grep -o 'Authentications that can continue: .*' <<<"$out" | tail -1)
  [[ -n $m && $m != *password* && $m != *keyboard* ]] && ok "password auth no longer offered ($m)" || bad "password still offered: $m"
fi

for u in ssh.socket nexus-tailscaled fail2ban ${VERIFY_EXTRA_SERVICES:-}; do
  systemctl is-active --quiet "$u" && ok "$u active" || bad "$u NOT active"
done
ts_nexus status --json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("Self",{}).get("Online") else 1)' \
  && ok "NEXUS Tailscale online" || bad "NEXUS Tailscale offline"

# --await-tailnet-login N : wait up to N seconds for a NEW Ed25519 key login through the NEXUS tailnet
# (sshd sees 127.0.0.1) that happens after this script started - the real end-to-end proof from Windows.
if [[ ${1:-} == --await-tailnet-login && $fail == 0 ]]; then
  since=$(date '+%Y-%m-%d %H:%M:%S'); wait=${2:-480}; found=""
  echo ">>> Now run on Windows:  ssh nexus-server   (waiting up to ${wait}s for the login...)"
  for ((t=0; t<wait; t+=5)); do
    found=$(journalctl -u ssh.service --since "$since" --no-pager -o cat 2>/dev/null \
            | grep -E "Accepted publickey for $SSH_USER from (127\.0\.0\.1|::1) .*ED25519" | tail -1 || true)
    [[ -n $found ]] && break; sleep 5
  done
  [[ -n $found ]] && ok "new tailnet key login observed: $found" || bad "no new tailnet key login within ${wait}s"
fi

[[ $fail == 0 ]] && echo "ALL CHECKS PASSED" || echo "CHECKS FAILED - NOT confirming; automatic rollback will restore the previous configuration"
exit $fail

#!/usr/bin/env bash
# UFW policy for SSH, applied safely (backup, only ADDS rules tagged "nexus-security", auto-rollback).
#   transition : SSH 22/tcp allowed only from LAN_CIDR; denied on everything else (incl. tailscale0)
#   final      : SSH 22/tcp denied on every interface (the NEXUS tailnet reaches sshd via loopback, always allowed)
# Existing non-SSH rules are never removed. If default incoming is not already "deny", the script stops and
# lists the services that would become unreachable, unless --allow-default-deny is given.
# Usage: sudo apply_firewall.sh transition|final [--yes] [--allow-default-deny]
. "$(dirname "$(readlink -f "$0")")/lib.sh"
need_root
profile=${1:-}; [[ $profile == transition || $profile == final ]] || die "usage: $0 transition|final [--yes] [--allow-default-deny]"
yes=0; dd=0; for a in "$@"; do [[ $a == --yes ]] && yes=1; [[ $a == --allow-default-deny ]] && dd=1; done
command -v ufw >/dev/null || die "ufw not installed"

status=$(ufw status verbose)
echo "==== current UFW ===="; echo "$status"; echo "====================="
grep -q '^Status: active' <<<"$status" || die "UFW is not active. Enabling it is a separate decision; not done automatically."

if ! grep -qE 'Default: deny \(incoming\)' <<<"$status"; then
  echo "WARNING: default incoming policy is NOT deny. Switching it would block these listeners unless allowed:"
  ss -Htlnu | awk '{print "   " $1, $5}' | grep -vE '127\.|\[::1\]|%lo' | sort -u
  [[ $dd == 1 ]] || die "stopping. Add explicit allow rules for the services above first, then re-run with --allow-default-deny"
fi

echo "Planned changes ($profile):"
for e in ${UFW_SERVICE_ALLOW:-}; do echo "  service allow (kept reachable): $e"; done
echo "  ufw default deny incoming ; ufw default allow outgoing ; ufw default deny routed   (LAST, after all allows)"
if [[ $profile == transition ]]; then
  echo "  ufw allow in from $LAN_CIDR to any port 22 proto tcp comment '$UFW_TAG'"
fi
echo "  ufw deny in to any port 22 proto tcp comment '$UFW_TAG'   (after the LAN allow, so the allow wins in transition)"
[[ $profile == final ]] && echo "  delete the transition LAN allow rule for 22 (only the one tagged '$UFW_TAG')"
echo "  NOTE: any pre-existing generic 'allow 22' / 'OpenSSH' rule is reported, NOT deleted automatically."
if [[ $yes == 0 ]]; then read -r -p "Apply? [y/N] " a; [[ $a == [yY] ]] || die "aborted by administrator"; fi

bdir=$(backup_config); log "backup: $bdir"
# safety net armed BEFORE the first change: if anything below fails, the previous state comes back
arm_rollback "$bdir" ufw

# 1) service allows first, so switching the default policy never leaves a gap
#    format: PORT/PROTO@SOURCE:LABEL   (SOURCE = CIDR or "any")
for e in ${UFW_SERVICE_ALLOW:-}; do
  pp=${e%%@*}; rest=${e#*@}; src=${rest%%:*}; label=${rest#*:}
  [[ $pp =~ ^[0-9]+/(tcp|udp)$ ]] || die "bad UFW_SERVICE_ALLOW entry: $e"
  port=${pp%/*}; proto=${pp#*/}; tag="$UFW_TAG $label"
  if [[ $src == any ]]; then disp=Anywhere; args=(to any port "$port" proto "$proto")
  else disp=${src//./\\.}; args=(from "$src" to any port "$port" proto "$proto"); fi
  ufw status | grep -qE "^$port/$proto +ALLOW( IN)? +$disp +# $tag\$" || ufw allow in "${args[@]}" comment "$tag"
done
lan_rule=(from "$LAN_CIDR" to any port 22 proto tcp)
if [[ $profile == transition ]]; then
  if ! ufw status | grep -qE "^22/tcp +ALLOW( IN)? +${LAN_CIDR//./\\.} +# $UFW_TAG"; then
    if ufw status numbered | grep -q '^\[ *1\]'; then ufw insert 1 allow in "${lan_rule[@]}" comment "$UFW_TAG"
    else ufw allow in "${lan_rule[@]}" comment "$UFW_TAG"; fi
  fi
else
  # delete by rule NUMBER (robust with comments); bounded so it can never loop forever
  for _ in 1 2 3 4; do
    n=$(ufw status numbered | grep -E "^\[ *[0-9]+\] +22/tcp +ALLOW( IN)? +${LAN_CIDR//./\\.} +# $UFW_TAG *\$" | head -1 | sed -E 's/^\[ *([0-9]+)\].*/\1/')
    [[ -n $n ]] || break
    ufw --force delete "$n" >/dev/null
  done
  ufw status | grep -qE "^22/tcp +ALLOW( IN)? +${LAN_CIDR//./\\.}" && die "could not remove the LAN SSH allow rule"
fi
ufw status | grep -qE "^22/tcp +DENY( IN)? +Anywhere +# $UFW_TAG" || ufw deny in to any port 22 proto tcp comment "$UFW_TAG"

# 2) default policy last
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw default deny routed  >/dev/null

# Report (do not delete) other rules that still allow SSH
others=$(ufw status | grep -E '^(22|22/tcp|OpenSSH)\b.*ALLOW' | grep -v "# $UFW_TAG" || true)
[[ -n "$others" ]] && { echo "ATTENTION: pre-existing rules still ALLOW SSH (review and remove manually):"; echo "$others"; }
ufw status verbose
alert --event firewall_applied --severity info --text "UFW profile '$profile' applied (auto-rollback armed)"
echo; echo "Verify your admin access, then: sudo $NS_ROOT/scripts/confirm.sh  (within ${ROLLBACK_SECONDS}s)"

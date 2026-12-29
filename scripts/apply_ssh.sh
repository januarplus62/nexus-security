#!/usr/bin/env bash
# Apply the SSH hardening drop-in for a profile, safely.
#   transition : full hardening, password login still allowed, sources = loopback (tailnet) + LAN
#   final      : public key ONLY, sources = loopback only (= NEXUS tailnet)
# Steps: backup -> render -> arm auto-rollback -> install -> sshd -t -> verify effective values -> reload.
# Usage: sudo apply_ssh.sh transition|final [--yes]
. "$(dirname "$(readlink -f "$0")")/lib.sh"
need_root
profile=${1:-}; [[ $profile == transition || $profile == final ]] || die "usage: $0 transition|final [--yes]"
[[ -n "${SSH_USER:-}" ]] || die "SSH_USER not set in $NS_CONF"
getent passwd "$SSH_USER" >/dev/null || die "user $SSH_USER does not exist"

home=$(getent passwd "$SSH_USER" | cut -d: -f6)
ak="$home/.ssh/authorized_keys"
if [[ $profile == final ]]; then
  # Safety rule: never disable passwords before a key login has been proven.
  grep -qE '^(sk-)?ssh-ed25519' "$ak" 2>/dev/null || die "no Ed25519 key in $ak - refusing to disable password login"
  jl=$(journalctl -u ssh.service --since "-30 days" --no-pager -o cat 2>/dev/null || true)
  if ! grep -qE "Accepted publickey for $SSH_USER from (127\.0\.0\.1|::1) .*ED25519" <<<"$jl"; then
    die "no successful Ed25519 login via the NEXUS tailnet (from 127.0.0.1) found in the journal. Test 'ssh nexus-server' from Windows first."
  fi
  pw=no; am="AuthenticationMethods publickey"; allow="$SSH_USER@127.0.0.1 $SSH_USER@::1"
else
  pw=yes; am="# AuthenticationMethods: not enforced in transition profile"
  allow="$SSH_USER@127.0.0.1 $SSH_USER@::1 $SSH_USER@${LAN_CIDR:?LAN_CIDR not set}"
fi

tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
sed -e "s|@PROFILE@|$profile|" -e "s|@PASSWORD@|$pw|" -e "s|@AUTHMETHODS@|$am|" -e "s|@ALLOWUSERS@|$allow|" \
  "$NS_ROOT/config/sshd/00-nexus-hardening.conf.template" >"$tmp"

echo "---- $SSHD_DROPIN ($profile) ----"; grep -vE '^\s*(#|$)' "$tmp"; echo "----"
if [[ ${2:-} != --yes ]]; then read -r -p "Apply this SSH configuration? [y/N] " a; [[ $a == [yY] ]] || die "aborted by administrator"; fi

bdir=$(backup_config); log "backup: $bdir"
# safety net armed BEFORE the first change, like apply_firewall.sh
arm_rollback "$bdir" ssh
install -m 0644 -o root -g root "$tmp" "$SSHD_DROPIN"

restore() {
  log "restoring SSH config from $bdir"; rm -f "$SSHD_DROPIN"; tar -C / -xpf "$bdir/etc-ssh.tar"
  # nothing left to undo - unless an earlier, still unconfirmed change shares this rollback
  [[ $ROLLBACK_MERGED == 1 ]] || disarm_rollback
}
if ! out=$(sshd -t 2>&1); then restore; die "sshd -t failed, nothing applied: $out"; fi

# Verify the values sshd will really use for a tailnet (loopback) connection
eff=$(sshd -T -C "user=$SSH_USER,host=localhost,addr=127.0.0.1") || { restore; die "sshd -T failed, nothing applied"; }
chk() { grep -qx "$1" <<<"$eff" || { restore; die "effective setting mismatch: expected '$1'"; }; }
chk "permitrootlogin no"; chk "passwordauthentication $pw"; chk "pubkeyauthentication yes"
chk "kbdinteractiveauthentication no"; chk "maxauthtries 3"; chk "x11forwarding no"; chk "allowtcpforwarding no"
chk "permittunnel no"; chk "allowagentforwarding no"; chk "permitemptypasswords no"

systemctl reload ssh.service || systemctl restart ssh.service
systemctl is-active --quiet ssh.service || systemctl is-active --quiet ssh.socket || { restore; systemctl restart ssh.service; die "ssh not active after reload - restored"; }
echo "$profile" >"$NS_ROOT/config/active_ssh_profile"
alert --event ssh_config_applied --severity info --text "SSH profile '$profile' applied (auto-rollback armed)"
cat <<EOF

SSH profile '$profile' is active. Existing sessions are unaffected.
NOW test a NEW login (keep this terminal open). If it works, confirm within ${ROLLBACK_SECONDS}s:
    sudo $NS_ROOT/scripts/confirm.sh
Otherwise the previous configuration is restored automatically.
EOF

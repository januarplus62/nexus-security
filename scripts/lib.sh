#!/usr/bin/env bash
# Shared helpers for NEXUS Security scripts. Sourced, never executed directly.
# No pipefail: "cmd | grep -q" would randomly fail with SIGPIPE when grep exits early.
set -o errexit -o nounset

NS_ROOT=/opt/nexus-security
NS_CONF="$NS_ROOT/config/nexus-security.conf"
NS_LOG="$NS_ROOT/logs/actions.log"
SSHD_DROPIN=/etc/ssh/sshd_config.d/00-nexus-hardening.conf
F2B_JAIL=/etc/fail2ban/jail.d/nexus-sshd.local
ROLLBACK_UNIT=nexus-security-rollback
UFW_TAG=nexus-security

# shellcheck disable=SC1090
[[ -r "$NS_CONF" ]] && . "$NS_CONF"

log()  { local m="$(date -Is) [$(basename "$0")] $*"; echo "$m"; [[ -w "$(dirname "$NS_LOG")" ]] && echo "$m" >>"$NS_LOG" || true; }
die()  { log "ERROR: $*"; exit 1; }
need_root() { [[ $EUID -eq 0 ]] || die "run as root (sudo)"; }

ts_nexus() { tailscale --socket="$NEXUS_TS_SOCKET" "$@"; }

# Backup everything this system may change. Prints the backup directory.
backup_config() {
  # Unique per call: two backups in the same second must never share (and overwrite) a directory.
  local dir="$NS_ROOT/backups/$(date +%Y%m%d-%H%M%S-%N)"
  mkdir -m 700 "$dir" || die "cannot create unique backup dir $dir"
  tar -C / -cpf "$dir/etc-ssh.tar" etc/ssh/sshd_config etc/ssh/sshd_config.d 2>/dev/null
  tar -C / -cpf "$dir/etc-ufw.tar" etc/ufw etc/default/ufw 2>/dev/null || true
  [[ -d /etc/fail2ban ]] && tar -C / -cpf "$dir/etc-fail2ban.tar" etc/fail2ban 2>/dev/null || true
  ufw status verbose >"$dir/ufw-status.txt" 2>&1 || true
  ufw status numbered >"$dir/ufw-numbered.txt" 2>&1 || true
  sshd -T >"$dir/sshd-T.txt" 2>&1 || true
  ss -tlnp >"$dir/listening.txt" 2>&1 || true
  local u="${SSH_USER:-}"
  if [[ -n "$u" ]]; then
    local h; h=$(getent passwd "$u" | cut -d: -f6)
    [[ -f "$h/.ssh/authorized_keys" ]] && cp -p "$h/.ssh/authorized_keys" "$dir/authorized_keys"
  fi
  echo "$dir"
}

# Arm the dead-man switch: roll back to $1 unless confirm.sh runs within ROLLBACK_SECONDS.
arm_rollback() {
  local dir=$1 what=$2 pend="$NS_ROOT/config/pending_rollback"
  ROLLBACK_MERGED=0
  # A rollback is already pending (change not confirmed yet): keep the EARLIEST backup and restore everything,
  # so a second change can never silently "confirm" the first one.
  if systemctl is-active --quiet "$ROLLBACK_UNIT.timer" && [[ -s $pend ]]; then
    read -r dir _ <"$pend"; what=all; ROLLBACK_MERGED=1
  fi
  systemctl stop "$ROLLBACK_UNIT.timer" "$ROLLBACK_UNIT.service" 2>/dev/null || true
  systemctl reset-failed "$ROLLBACK_UNIT.service" 2>/dev/null || true
  # Written first: the transient timer is lost on reboot, then nexus-security-rollback-boot.service uses this file.
  echo "$dir $what" >"$pend"
  systemd-run --quiet --unit="$ROLLBACK_UNIT" --on-active="${ROLLBACK_SECONDS:-600}" \
    "$NS_ROOT/scripts/rollback.sh" "$dir" "$what" \
    || { [[ $ROLLBACK_MERGED == 1 ]] || rm -f "$pend"; die "cannot arm the automatic rollback"; }
  rm -f "$NS_ROOT/config/last_rollback"   # a new change: automatic rollback choice starts from the newest backup again
  log "rollback armed: $what -> $dir in ${ROLLBACK_SECONDS:-600}s (cancel with: sudo $NS_ROOT/scripts/confirm.sh)"
}

# Cancel the armed rollback (change confirmed, or already undone by the caller).
disarm_rollback() {
  systemctl stop "$ROLLBACK_UNIT.timer" "$ROLLBACK_UNIT.service" 2>/dev/null || true
  systemctl reset-failed "$ROLLBACK_UNIT.service" 2>/dev/null || true
  rm -f "$NS_ROOT/config/pending_rollback"
}

alert() { "$NS_ROOT/alerts/telegram_alert.py" "$@" >/dev/null 2>&1 || true; }

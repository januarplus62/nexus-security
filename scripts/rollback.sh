#!/usr/bin/env bash
# Restore SSH and/or UFW configuration from a backup directory.
# Usage: sudo rollback.sh                              automatic choice (see below), all
#        sudo rollback.sh BACKUP_DIR [ssh|ufw|all]     a specific backup
#        sudo rollback.sh --list                       show backups and what differs from the live configuration
#        sudo rollback.sh --pending                    only if a change is still unconfirmed (used at boot)
# Automatic choice: the backup of a still unconfirmed change; otherwise the newest backup that DIFFERS from the
# live configuration (daily backups of the current state are skipped). Each further run
# within 24 hours goes one step further back.
. "$(dirname "$(readlink -f "$0")")/lib.sh"
need_root
pend="$NS_ROOT/config/pending_rollback"
last="$NS_ROOT/config/last_rollback"

# Print which parts ("ssh", "ufw") of backup $1 differ from the live configuration; empty = identical.
changed_parts() {
  local t res=""; t=$(mktemp -d)
  if tar -C "$t" -xf "$1/etc-ssh.tar" 2>/dev/null; then
    diff -rq "$t/etc/ssh/sshd_config" /etc/ssh/sshd_config >/dev/null 2>&1 \
      && diff -rq "$t/etc/ssh/sshd_config.d" /etc/ssh/sshd_config.d >/dev/null 2>&1 || res="ssh"
  fi
  if [[ -f "$1/etc-ufw.tar" ]] && tar -C "$t" -xf "$1/etc-ufw.tar" 2>/dev/null; then
    diff -rq "$t/etc/ufw" /etc/ufw >/dev/null 2>&1 \
      && diff -q "$t/etc/default/ufw" /etc/default/ufw >/dev/null 2>&1 || res="${res:+$res }ufw"
  fi
  rm -rf -- "$t"; echo "$res"
}
backups_newest_first() { ls -1d "$NS_ROOT"/backups/2* 2>/dev/null | sort -r || true; }

what=${2:-all}
case ${1:-} in
  --list)
    while read -r d; do
      [[ -f "$d/etc-ssh.tar" ]] || continue
      c=$(changed_parts "$d")
      if [[ -n $c ]]; then echo "$d  differs from live: $c"; else echo "$d  identical to live"; fi
    done < <(backups_newest_first)
    exit 0 ;;
  --pending)
    [[ -s $pend ]] || { log "no pending rollback"; exit 0; }
    read -r dir what <"$pend"; log "unconfirmed change found - rolling back" ;;
  "")
    dir=""
    if [[ -s $pend ]]; then read -r dir what <"$pend"
    else
      prev=""; [[ -n $(find "$last" -mmin -1440 2>/dev/null) ]] && prev=$(cat "$last")   # only within 24 h
      while read -r d; do
        [[ -f "$d/etc-ssh.tar" ]] || continue
        [[ -n $prev && ! "$d" < "$prev" ]] && continue
        [[ -n $(changed_parts "$d") ]] && { dir=$d; break; }
      done < <(backups_newest_first)
      [[ -n $dir ]] || die "no older backup differs from the live configuration (see: $0 --list)"
    fi ;;
  *) dir=${1%/} ;;
esac

[[ $what == ssh || $what == ufw || $what == all ]] || die "invalid scope '$what' (ssh|ufw|all)"
[[ -d "$dir" && -f "$dir/etc-ssh.tar" ]] || die "invalid backup dir: $dir"
# never remove the live configuration for an archive that cannot be read
if [[ $what != ufw ]]; then tar -tf "$dir/etc-ssh.tar" >/dev/null 2>&1 || die "unreadable archive: $dir/etc-ssh.tar"; fi
log "ROLLBACK ($what) from $dir"
# Timer only: when the timer started this script, stopping the .service would kill the rollback itself.
systemctl stop "$ROLLBACK_UNIT.timer" 2>/dev/null || true

if [[ $what == ssh || $what == all ]]; then
  rm -f "$SSHD_DROPIN"
  tar -C / -xpf "$dir/etc-ssh.tar"
  if sshd -t; then systemctl reload ssh.service || systemctl restart ssh.service; log "SSH configuration restored"
  else log "restored SSH config fails sshd -t; removing NEXUS drop-in only"; rm -f "$SSHD_DROPIN"; systemctl restart ssh.service; fi
  [[ -f "$NS_ROOT/config/active_ssh_profile" ]] && echo "rolled-back" >"$NS_ROOT/config/active_ssh_profile"
fi
if [[ $what == ufw || $what == all ]]; then
  if [[ -f "$dir/etc-ufw.tar" ]]; then
    tar -C / -xpf "$dir/etc-ufw.tar"
    if ufw reload >/dev/null; then log "UFW configuration restored"; else log "WARNING: UFW files restored but 'ufw reload' failed"; fi
  else log "WARNING: no UFW archive in $dir, firewall not restored"; fi
fi
rm -f "$pend"
echo "$dir" >"$last"
alert --event rollback --severity warning --text "Configuration rolled back ($what) from $(basename "$dir")"

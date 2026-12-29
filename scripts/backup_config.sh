#!/usr/bin/env bash
# Manual / scheduled backup of SSH, UFW and Fail2ban configuration. Keeps the newest 30 backups.
. "$(dirname "$(readlink -f "$0")")/lib.sh"
need_root
d=$(backup_config); log "backup created: $d"
ls -1dt "$NS_ROOT"/backups/2* 2>/dev/null | tail -n +31 | xargs -r rm -rf --

#!/usr/bin/env bash
# Cancel the pending automatic rollback (the last SSH/firewall change is kept) and accept the current
# configuration as the monitor baseline. Without a pending rollback only the baseline is refreshed.
. "$(dirname "$(readlink -f "$0")")/lib.sh"
need_root
if systemctl is-active --quiet "$ROLLBACK_UNIT.timer"; then
  disarm_rollback
  log "change confirmed: automatic rollback cancelled"
else
  log "no pending rollback (if you expected one, the change has already been rolled back)"
fi
if "$NS_ROOT/monitoring/ssh_monitor.py" --rebaseline >/dev/null 2>&1; then log "monitor baseline refreshed"
else log "WARNING: monitor baseline NOT refreshed - run: sudo $NS_ROOT/monitoring/ssh_monitor.py --rebaseline"; fi

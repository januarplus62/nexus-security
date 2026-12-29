#!/usr/bin/env bash
# Record the result of a test that can only be performed from the Windows laptop / another network.
# Usage: sudo record_test.sh T10 PASS "Login via phone hotspot (Telkomsel) succeeded, 2026-12-18"
. "$(dirname "$(readlink -f "$0")")/lib.sh"
need_root
id=${1:?test id e.g. T5}; res=${2:?PASS|FAILED|WARNING}; note=${3:?evidence / note}
[[ $id =~ ^T([1-9]|1[0-2])$ && $res =~ ^(PASS|FAILED|WARNING)$ ]] || die "usage: $0 T1..T12 PASS|FAILED|WARNING 'evidence'"
f="$NS_ROOT/reports/manual_results.json"
python3 - "$f" "$id" "$res" "$note" "${SUDO_USER:-root}" <<'EOF'
import json, sys, time
f, i, r, n, who = sys.argv[1:]
try: d = json.load(open(f))
except (FileNotFoundError, ValueError): d = {}
d[i] = {"result": r, "note": n, "by": who, "time": time.strftime("%Y-%m-%d %H:%M:%S")}
json.dump(d, open(f, "w"), indent=2)
EOF
log "manual test $id recorded: $res - $note"

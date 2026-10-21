#!/usr/bin/env bash
# Boots Linux, runs tests/smoke.txt in the guest shell, and checks the transcript.
# usage: scripts/boot_test.sh <rivet executable> [extra options, e.g. --jit]
set -euo pipefail
exe=$1
shift
root=$(cd "$(dirname "$0")/.." && pwd)
log=$(mktemp)
"$exe" boot --images "$root/images" --stats --script "$root/tests/smoke.txt" "$@" </dev/null >"$log" 2>&1 || true
tail -n 12 "$log"
fail=0
grep -q "Welcome to Rivet" "$log" || { echo "FAIL: no shell banner"; fail=1; }
grep -q "^Linux rivet 6\.12" "$log" || { echo "FAIL: uname"; fail=1; }
grep -q "^42" "$log" || { echo "FAIL: arithmetic in the shell"; fail=1; }
grep -q "reboot: Power down" "$log" || { echo "FAIL: no power-off"; fail=1; }
rm -f "$log"
[ $fail -eq 0 ] && echo "boot test passed ($*)"
exit $fail

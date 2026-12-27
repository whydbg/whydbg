#!/bin/sh
# why fix: suggest a source change for the named crash. No network, no file edits.
set -e
cd "$(dirname "$0")/../.."
mkdir -p build
gcc -g -O0 -w -o build/fix-smoke examples/null_deref.c
cd build
OUT=$(gdb -q -nx -batch -ex "set debuginfod enabled off" -ex "set confirm off" \
  -x ../src/whydbg/gdbinit.py -ex "why hints off" \
  -ex run -ex "why fix" fix-smoke </dev/null 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
echo "$OUT"
fail=0
check() { echo "$OUT" | grep -qF -- "$1" || { echo "MISSING: $1"; fail=1; }; }
check "CANDIDATE FIX"
check "guard \`e\`"
check "if (e == NULL)"
[ "$fail" = 0 ] && echo "fix_smoke: OK" || { echo "fix_smoke: FAIL"; exit 1; }

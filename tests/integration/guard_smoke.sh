#!/bin/sh
# why guard: catch a use-after-free live, at the access, before any crash.
# No ASan, no rebuild. No network.
set -e
cd "$(dirname "$0")/../.."
mkdir -p build
gcc -g -O0 -w -o build/guard-smoke tests/integration/guard_demo.c
cd build
OUT=$(gdb -q -nx -batch -ex "set debuginfod enabled off" -ex "set confirm off" \
  -x ../src/whydbg/gdbinit.py -ex "why hints off" \
  -ex "break main" -ex run -ex "why guard on" -ex continue \
  guard-smoke </dev/null 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
echo "$OUT"
fail=0
check() { echo "$OUT" | grep -qF -- "$1" || { echo "MISSING: $1"; fail=1; }; }
check "guard: on"
check "USE AFTER FREE"
check "already freed"
check "the access: main"
# the guard must stop BEFORE the program crashes or exits
if echo "$OUT" | grep -qE "SIGSEGV|exited normally|exited with code"; then
  echo "FAIL: program was not stopped at the access by the guard"; fail=1
fi
# A use-after-free at offset 16 that never crashes (freed block still mapped):
# the guard must catch it anyway, armed before `run`, proving whole-block
# coverage and that a non-crashing bug is not invisible.
gcc -g -O0 -w -o guard-deep ../tests/integration/guard_deep.c
DOUT=$(gdb -q -nx -batch -ex "set debuginfod enabled off" -ex "set confirm off" \
  -x ../src/whydbg/gdbinit.py -ex "why hints off" \
  -ex "why guard on" -ex run \
  guard-deep </dev/null 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
echo "$DOUT"
echo "$DOUT" | grep -qF "USE AFTER FREE" || { echo "MISSING(deep): USE AFTER FREE at offset 16"; fail=1; }
if echo "$DOUT" | grep -qE "welcome|exited normally"; then
  echo "FAIL(deep): non-crashing UAF slipped past the guard"; fail=1
fi

[ "$fail" = 0 ] && echo "guard_smoke: OK" || { echo "guard_smoke: FAIL"; exit 1; }

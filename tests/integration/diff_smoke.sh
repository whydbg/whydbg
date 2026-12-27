#!/bin/sh
# why diff and why taint: a crashing input vs a surviving one (source mode). No network.
set -e
cd "$(dirname "$0")/../.."
mkdir -p build
gcc -g -O0 -w -o build/dd-smoke tests/integration/diff_demo.c
printf '5\n' > build/good.in
printf '1\n' > build/crash.in
cd build
OUT=$(gdb -q -nx -batch -ex "set debuginfod enabled off" -x ../src/whydbg/gdbinit.py \
  -ex "run < crash.in" \
  -ex "why diff < good.in" \
  -ex "why taint head" \
  -ex "why taint --input" \
  dd-smoke </dev/null 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
echo "$OUT"
fail=0
check() { echo "$OUT" | grep -qF -- "$1" || { echo "MISSING: $1"; fail=1; }; }
check "why diff  main"
check "crashed (SIGSEGV)"
check "returned"
check "first diverged at"
check "B only"
echo "$OUT" | grep -q "A×[0-9]* B×[0-9]*" || { echo "MISSING: per-line hit counts"; fail=1; }
check "why taint  head"
check "why taint --input"
[ $fail = 0 ] && echo "diff/taint smoke: all checks passed"
exit $fail

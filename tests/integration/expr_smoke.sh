#!/bin/sh
# why is <expr>: reverse-execute the recording to the writes that set a value.
# No network.
set -e
cd "$(dirname "$0")/../.."
mkdir -p build
gcc -g -O0 -w -o build/expr-smoke tests/integration/expr_demo.c
cd build
OUT=$(gdb -q -nx -batch -ex "set debuginfod enabled off" -ex "set confirm off" \
  -x ../src/whydbg/gdbinit.py -ex "why hints off" \
  -ex "break main" -ex run -ex "why record on" -ex continue -ex "why is p" \
  expr-smoke </dev/null 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
echo "$OUT"
fail=0
check() { echo "$OUT" | grep -qF -- "$1" || { echo "MISSING: $1"; fail=1; }; }
check "Why is \`p\` = 0x0?"
check "wrote"
# The reverse walk must find where p became NULL: the advance() operation,
# which one ABI attributes to the `return n->next` inside advance (line 7) and
# another to the `p = advance(p)` call site (line 12). Accept either.
echo "$OUT" | grep -qE "expr_demo\.c:(7|12)" || { echo "MISSING: the write that set p to NULL (advance, line 7 or 12)"; fail=1; }
[ "$fail" = 0 ] && echo "expr_smoke: OK" || { echo "expr_smoke: FAIL"; exit 1; }

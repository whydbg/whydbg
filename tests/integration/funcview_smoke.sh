#!/bin/sh
# why func / struct / export / exploit on the struct demo, stripped. No network.
set -e
cd "$(dirname "$0")/../.."
mkdir -p build
gcc -O0 -w -o build/sd-smoke tests/integration/struct_demo.c
strip build/sd-smoke
cd build
# the crash is a call through a NULL callback, so the object pointer is still
# in the first-argument register: x0 on aarch64, rdi on x86-64.
case "$(uname -m)" in
  aarch64|arm64) ARG='$x0' ;;
  *)             ARG='$rdi' ;;
esac
OUT=$(gdb -q -nx -batch -ex "set debuginfod enabled off" -x ../src/whydbg/gdbinit.py \
  -ex "run >/dev/null" \
  -ex "why func --trace" \
  -ex "why struct $ARG" \
  -ex "why export ida /tmp/fv_ida.py" \
  -ex "why export ghidra /tmp/fv_ghidra.py" \
  -ex "why export json /tmp/fv.json" \
  -ex "why exploit /tmp/fv_exp.py --force" \
  sd-smoke </dev/null 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
echo "$OUT"
fail=0
check() { echo "$OUT" | grep -qF -- "$1" || { echo "MISSING: $1"; fail=1; }; }
check "why func  sub_"
check "crashed (SIGSEGV)"
check "struct obj_"
check "void (*"
check "(*fn_"
check "whydbg: wrote /tmp/fv_ida.py"
check "whydbg: wrote /tmp/fv.json"
check "whydbg: wrote /tmp/fv_exp.py"
# generated scripts parse
for f in /tmp/fv_ida.py /tmp/fv_ghidra.py /tmp/fv_exp.py; do
  python3 -m py_compile "$f" || { echo "SYNTAX: $f"; fail=1; }
done
python3 -c "import json; d=json.load(open('/tmp/fv.json')); assert d['coverage'] and d['decls'], d" \
  || { echo "JSON export empty"; fail=1; }
[ $fail = 0 ] && echo "funcview smoke: all checks passed"
exit $fail

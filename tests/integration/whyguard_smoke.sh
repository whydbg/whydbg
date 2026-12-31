#!/bin/sh
# why guard preload: an LD_PRELOAD guard-page allocator catches a heap overflow
# and a use-after-free at the access, on the unmodified binary, with no rebuild;
# whydbg then names the bug. No network.
set -e
cd "$(dirname "$0")/../.."
mkdir -p build
gcc -g -O0 -w -o build/whyguard-demo tests/integration/whyguard_demo.c
cd build
fail=0
run_case() {
    arg=$1; shift
    OUT=$(gdb -q -nx -batch -ex "set debuginfod enabled off" -ex "set confirm off" \
      -x ../src/whydbg/gdbinit.py -ex "why hints off" \
      -ex "set args $arg" -ex "why guard preload" -ex run -ex "why explain" \
      whyguard-demo </dev/null 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
    echo "$OUT"
    for c in "$@"; do
        echo "$OUT" | grep -qF -- "$c" || { echo "MISSING($arg): $c"; fail=1; }
    done
}
run_case ovf "HEAP BUFFER OVERFLOW" "guard page" "past the end"
run_case uaf "USE AFTER FREE" "quarantine" "already freed"
[ "$fail" = 0 ] && echo "whyguard_smoke: OK" || { echo "whyguard_smoke: FAIL"; exit 1; }

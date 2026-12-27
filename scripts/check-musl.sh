#!/bin/sh
# Smoke-test whydbg on musl libc (Alpine). The glibc heap parser does not apply
# there, so this checks the parts that do: whydbg loads, stops the crash, names
# an allocator-independent bug, and degrades heap introspection with a clear
# message instead of a wrong verdict.
#
# Needs docker. Usage: scripts/check-musl.sh [alpine tag]
set -eu
cd "$(dirname "$0")/.."
tag=${1:-3.20}

img="whydbg-musl-check"
docker build -q -t "$img" - >/dev/null <<EOF
FROM alpine:$tag
RUN apk add --no-cache gdb python3 gcc musl-dev
EOF

out=$(docker run --rm --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
  -v "$PWD":/work -w /work "$img" sh -c '
  cd /tmp
  G="gdb -q -nx -ex \"set debuginfod enabled off\" -ex \"set pagination off\" -ex \"set confirm off\" -x /work/src/whydbg/gdbinit.py"
  gcc -g -O0 -w -o prog /work/examples/null_deref.c
  echo "== null_deref =="
  eval $G -ex run -ex quit prog 2>&1 | sed -E "s/\x1b\[[0-9;]*m//g"
  echo "== why heap =="
  eval $G -ex run -ex "\"why heap\"" -ex quit prog 2>&1 | sed -E "s/\x1b\[[0-9;]*m//g"
')

fail=0
echo "$out" | grep -q "NULL POINTER DEREFERENCE" || { echo "FAIL: no null-deref verdict on musl"; fail=1; }
echo "$out" | grep -q "musl" || { echo "FAIL: musl not reported"; fail=1; }
echo "$out" | grep -q "heap introspection is glibc-only" || { echo "FAIL: why heap did not degrade gracefully"; fail=1; }

if [ "$fail" = 0 ]; then
  echo "musl (alpine:$tag): OK -- loads, stops, names the crash, degrades heap cleanly"
else
  echo "---- output ----"; echo "$out"
  exit 1
fi

#!/bin/sh
# Smoke-test whydbg on Rust panics. A Rust panic aborts via SIGABRT (built with
# panic=abort); whydbg should recognise it, name it (index out of bounds vs a
# general panic) instead of showing the bare pthread_kill/abort frames, and not
# slap an exploitability rating on a controlled abort. Rust's own
# `thread '...' panicked at FILE:LINE` line still names the exact spot.
#
# Needs docker. Usage: scripts/check-rust.sh
set -eu
cd "$(dirname "$0")/.."

img="whydbg-rust-check"
docker build -q -t "$img" - >/dev/null <<'EOF'
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    gdb python3 gcc rustc && rm -rf /var/lib/apt/lists/*
EOF

out=$(docker run --rm --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
  -v "$PWD":/work -w /work "$img" sh -c '
  cd /tmp
  for f in unwrap oob boom; do
    rustc -g -C panic=abort -o $f /work/tests/integration/rust/$f.rs 2>/dev/null
    echo "## $f ##"
    gdb -q -nx -batch -ex "set debuginfod enabled off" -ex "set pagination off" \
      -ex "set confirm off" -x /work/src/whydbg/gdbinit.py -ex "why hints off" \
      -ex run -ex why $f </dev/null 2>&1 | sed -E "s/\x1b\[[0-9;]*m//g"
  done
')

fail=0
chk() { echo "$out" | grep -qF -- "$1" || { echo "MISSING: $1"; fail=1; }; }
chk "INDEX OUT OF BOUNDS"
chk "RUST PANIC"
# a Rust panic is a controlled abort: no exploitability rating
echo "$out" | grep -q "Exploitability" && { echo "FAIL: exploitability rating on a Rust panic"; fail=1; }

if [ "$fail" = 0 ]; then
  echo "rust panics: OK -- recognised, named, no exploitability noise"
else
  echo "---- output ----"; echo "$out"
  exit 1
fi

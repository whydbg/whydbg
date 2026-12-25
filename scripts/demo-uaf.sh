#!/usr/bin/env bash
# Build examples/uaf.c and run it under GDB with whydbg, inside Docker.
#   scripts/demo-uaf.sh              native arch
#   PLATFORM=linux/amd64 scripts/demo-uaf.sh
set -euo pipefail
cd "$(dirname "$0")/.."

PLATFORM="${PLATFORM:-}"
TAG="whydbg-dev${PLATFORM:+-${PLATFORM//\//-}}"
docker build -q ${PLATFORM:+--platform "$PLATFORM"} -t "$TAG" docker >/dev/null

docker run --rm ${PLATFORM:+--platform "$PLATFORM"} \
  --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
  -v "$PWD":/work "$TAG" bash -c '
set -e
mkdir -p build
gcc -g -O0 -fno-omit-frame-pointer -o build/uaf examples/uaf.c
gdb -q -nx -batch \
  -ex "set debuginfod enabled off" \
  -x src/whydbg/gdbinit.py \
  -ex "why track on" \
  -ex run \
  -ex "frame function main" \
  -ex "why explain" \
  -ex "why graph u" \
  -ex "why summary" \
  -ex "why chunk u" \
  build/uaf
'

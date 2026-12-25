#!/usr/bin/env bash
# Run scripts/check-examples.py in the Linux dev container.
set -euo pipefail
cd "$(dirname "$0")/.."
docker build -q -t whydbg-dev docker >/dev/null
docker run --rm --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
  -e WHYDBG_X86="${WHYDBG_X86:-}" -v "$PWD":/work whydbg-dev python3 scripts/check-examples.py "$@"

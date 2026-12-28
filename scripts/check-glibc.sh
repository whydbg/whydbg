#!/bin/sh
# Check the instant verdicts against older glibc releases, the way CTF
# challenges ship them: the examples are built on Ubuntu 16.04 (glibc 2.23),
# 18.04 (2.27), 20.04 (2.31) and 22.04 (2.35), and run here against that
# release's own libc, without its debug symbols (patchelf sets the loader).
#
# Needs docker, gdb, gcc and patchelf. Usage: scripts/check-glibc.sh [ubuntu tags...]
set -eu
cd "$(dirname "$0")/.."
# Create build/ now, as this user: the docker steps below run as root and would
# otherwise leave build/ root-owned, so check-examples.py could not create
# build/glibc-run (nor check-ctf.py build/heapnote-run) inside it.
mkdir -p build
tags=${*:-"16.04 18.04 20.04 22.04"}
fail=0
for t in $tags; do
  v=$(docker run --rm -v "$PWD":/work -w /work "ubuntu:$t" sh -c '
    set -e
    apt-get update -qq >/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gcc g++ >/dev/null 2>&1
    v=$(ldd --version | head -1 | grep -o "[0-9.]*$")
    lib=$(dirname "$(ldd /bin/true | awk "/libc.so/ {print \$3}")")
    ld=$(ldd /bin/true | awk "/ld-linux/ {print \$1}")
    mkdir -p "build/glibc/$v" "build/old/$v"
    cp -L "$ld" "build/glibc/$v/ld.so"
    for l in libc.so.6 libpthread.so.0 libm.so.6 libdl.so.2 libgcc_s.so.1; do
      cp -L "$lib/$l" "build/glibc/$v/" 2>/dev/null || true
    done
    cp -L "$(g++ -print-file-name=libstdc++.so.6)" "build/glibc/$v/" 2>/dev/null || true
    for f in examples/*.c examples/*.cpp; do
      b=$(basename "${f%.*}")
      fl=$(grep -m1 "^// cflags:" "$f" | sed "s,// cflags:,,")
      case $f in *.cpp) cc=g++;; *) cc=gcc;; esac
      $cc -g -O0 -w $fl -o "build/old/$v/$b" "$f" -lpthread
    done
    gcc -O0 -o "build/old/$v/heapnote" examples/ctf/heapnote.c && strip "build/old/$v/heapnote"
    chmod -R a+rwX build/glibc build/old
    echo "$v"' | tail -1)
  echo "== glibc $v (Ubuntu $t)"
  WHYDBG_GLIBC="build/glibc/$v" WHYDBG_BINDIR="build/old/$v" python3 scripts/check-examples.py || fail=1
  echo "-- stripped CTF challenge (examples/ctf/heapnote.c)"
  python3 scripts/check-ctf.py "build/old/$v/heapnote" "build/glibc/$v" || fail=1
done
exit $fail

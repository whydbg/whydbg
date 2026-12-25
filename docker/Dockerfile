# Linux dev/test environment for whydbg (GDB + glibc with debug symbols).
# Native arch only: glibc chunk layout is the same on x86-64 and aarch64, and
# whydbg needs ptrace and hardware watchpoints (no emulation).
FROM ubuntu:24.04

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      gdb gcc g++ libc6-dev libc6-dbg python3 python3-pytest python3-venv make ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# MCP server deps live in a venv; GDB's embedded Python does not need them.
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir -q "mcp>=1.2" pyte
ENV PYTHONPATH=/work/src

WORKDIR /work

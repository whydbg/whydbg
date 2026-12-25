# Linux dev/test environment for whydbg (GDB + glibc with debug symbols).
# Native arch is fine for development: glibc chunk layout is the same on
# x86-64 and aarch64.
#
# On arm64 hosts (Apple Silicon) the image also carries an x86-64 userland:
# qemu-user runs x86-64 binaries and GDB attaches to qemu's gdbstub, because
# emulated x86-64 containers cannot ptrace.
FROM ubuntu:24.04

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      gdb gcc g++ libc6-dev libc6-dbg python3 python3-pytest python3-venv make ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN if [ "$(dpkg --print-architecture)" = arm64 ]; then \
      sed -i '/^URIs:/a Architectures: arm64' /etc/apt/sources.list.d/ubuntu.sources \
   && printf 'Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: noble noble-updates\nComponents: main universe\nArchitectures: amd64\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n\nTypes: deb\nURIs: http://security.ubuntu.com/ubuntu/\nSuites: noble-security\nComponents: main universe\nArchitectures: amd64\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n' \
        > /etc/apt/sources.list.d/amd64.sources \
   && dpkg --add-architecture amd64 \
   && apt-get update \
   && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        qemu-user gdb-multiarch libc6:amd64 libc6-dbg:amd64 libstdc++6:amd64 gcc-x86-64-linux-gnu g++-x86-64-linux-gnu \
   && rm -rf /var/lib/apt/lists/*; \
    fi

# MCP server deps live in a venv; GDB's embedded Python does not need them.
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir -q "mcp>=1.2" pyte
ENV PYTHONPATH=/work/src

WORKDIR /work

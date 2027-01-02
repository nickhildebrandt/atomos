#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Probe the VM for the encoding lab: who, where, tools for a throwaway rootfs.
set -uo pipefail
echo "host=$(hostname) user=$(id -un) uid=$(id -u)"
uptime; nproc; free -g | head -2
df -h "${TMPDIR:-/tmp}" | tail -1
ls -ld "${TMPDIR:-/tmp}" 2>&1
command -v mmdebstrap bwrap unshare newuidmap; mmdebstrap --version 2>&1 | head -1; bwrap --version
grep "^$(id -un):" /etc/subuid /etc/subgid
cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null; sysctl kernel.apparmor_restrict_unprivileged_userns 2>/dev/null
for u in https://media.xiph.org/video/derf/y4m/ https://r0k.us/graphics/kodak/kodak/ https://download.blender.org/demo/movies/ToS/; do
  echo "== $u"; curl -fsSL --max-time 30 "$u" | grep -oE 'href="[^"?/]+"' | grep -E '1080p50|kodim0[1-3]|tears' | head -30 | tr '\n' ' '; echo
done
curl -sSI --max-time 30 https://media.xiph.org/video/derf/y4m/crowd_run_1080p50.y4m | grep -iE 'content-length|HTTP/'

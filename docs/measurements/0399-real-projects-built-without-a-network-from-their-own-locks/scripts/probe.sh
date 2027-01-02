#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -u
hostname; nproc; free -g | head -2; df -h /var/tmp | tail -1
python3 --version; git --version; command -v curl wget unshare rustup cargo go node uv gcc g++ make python3
rustup toolchain list 2>&1 | head; cargo --version 2>&1
timeout 20 unshare --user --map-root-user --net sh -c 'ip addr 2>/dev/null || cat /proc/net/dev; id' ; echo unshare=$?
mkdir -p /var/tmp/ecosystemrecipes-lab && ls -la /var/tmp/ecosystemrecipes-lab

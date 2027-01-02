#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Build SSIMULACRA2 (cloudinary/ssimulacra2 tag v2.1) from source inside the rootfs, unless the rootfs has one.
set -euo pipefail
L=${TMPDIR:-/tmp}/encoding-lab; R="bash $L/bin/run.sh"
if ls $L/rootfs/usr/bin | grep -qi ssimulacra2; then echo "rootfs has ssimulacra2"; exit 0; fi
mkdir -p $L/ssim-src
[ -s $L/ssim-src/v2.1.tar.gz ] || curl -fsSL -o $L/ssim-src/v2.1.tar.gz https://github.com/cloudinary/ssimulacra2/archive/refs/tags/v2.1.tar.gz
sha256sum $L/ssim-src/v2.1.tar.gz
rm -rf $L/ssim-build; mkdir -p $L/ssim-build; tar -xzf $L/ssim-src/v2.1.tar.gz -C $L/ssim-build
$R bash -c 'cd /mnt/ssim-build/ssimulacra2-2.1 && cmake -S src -B build -DCMAKE_BUILD_TYPE=Release >/dev/null && make -C build -j16 2>&1 | tail -3 && ls -l build/ssimulacra2'

# SPDX-License-Identifier: Apache-2.0
# Lab: a lossless codestream of 4-bit indices, (x + y) % 16 on 16 by 8, by
# OpenJPEG's opj_compress unpacked from Debian's package (never installed).
set -e
cd "${TMPDIR:-/tmp}/scratch-pdfcodecs"
mkdir -p target/openjpeg/debs target/openjpeg/root target/fixtures
( cd target/openjpeg/debs && [ -e libopenjp2-tools_*.deb ] || apt-get download libopenjp2-7 libopenjp2-tools >/dev/null )
for deb in target/openjpeg/debs/*.deb; do dpkg-deb -x "$deb" target/openjpeg/root; done
opj=$(find target/openjpeg/root -name opj_compress -type f | head -1)
export LD_LIBRARY_PATH=$PWD/$(dirname "$(find target/openjpeg/root -name 'libopenjp2.so.7' | head -1)")
python3 -I -c "import sys; sys.stdout.buffer.write(bytes((x + y) % 16 for y in range(8) for x in range(16)))" > target/fixtures/indices-4.raw
$opj -i target/fixtures/indices-4.raw -F 16,8,1,4,u -n 3 -o target/fixtures/indices-4.j2k
$opj -h 2>&1 | grep -i 'version\|opj_compress' | head -2
sha256sum target/fixtures/indices-4.j2k
base64 -w0 target/fixtures/indices-4.j2k; echo

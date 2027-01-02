#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -x
hostname; nproc; free -g; df -h /srv/work / /var/tmp /tmp
id -un
ls -la /srv/work/slots/ | head; ls /srv/work/slots/$(id -un) 2>&1 | head
for t in clang gcc ld ld.bfd ld.lld cmake meson ninja python3 cargo rustc zstd xz gpgv gpg curl wget pkg-config pkgconf perl make bison flex m4 readelf objdump git patch; do printf '%s: ' $t; command -v $t || echo MISSING; done
gcc --version | head -1; clang --version | head -1; ld --version | head -1; cmake --version | head -1; meson --version; rustc --version; cargo --version
for p in zlib libpcre2-8 libffi gmp mpfr mpc; do printf '%s: ' $p; pkg-config --modversion $p 2>&1; done
ls /usr/include/gmp.h /usr/include/mpfr.h /usr/include/mpc.h /usr/include/zlib.h /usr/include/ffi.h /usr/include/pcre2.h 2>&1
timeout 20 curl -sSI https://github.com | head -3
timeout 20 curl -sSI https://ftp.gnu.org/gnu/gcc/ | head -3
timeout 20 curl -sSI https://index.crates.io/config.json | head -3
ls /srv/work | head -30

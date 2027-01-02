# 0457 -- the method: programs and scripts as they ran

The runs went on the shared build VMs, from a checkout of the block's
tree, in a scratch directory of their own, never on the workstation:
- The sources were fetched there and held to the recipes' SHA-256 and
  signatures (`fetch2.sh`, not shown: it fetches and checks).
- `build.sh` lays a Debian 13 build root by mmdebstrap (unshare mode,
  nothing installed on the VM) and runs `inner.sh` in it: every recipe's
  plan, then the tuning arms and the drm-shim.
- `measure-root.sh` lays a second root, with Debian's Mesa beside the
  builds, and runs `measure.sh` in it.
- The judge, a lab program on `atomos-statistics`' `compared`, reads the
  rows that `measure.sh` wrote.

Run 1 (atomos-build13) ran these scripts before their last change:
- with NVK and zink in Mesa's switches;
- with radv's ACO probe asking for the removed `RADV_FORCE_FAMILY`, which
  found no device;
- without the A/A twins.

Run 2 (atomos-build19) ran them as shown.

Run 3 (atomos-build14) ran them as shown but for `inner.sh`'s elfutils part,
which builds elfutils as its recipe now plans it (measurement 0468) and,
for that record, with `--gc-sections` beside it for its sizes:

```bash
# elfutils 0.197 (signed 2026-10-19T23:57:22Z): the profile unchanged (-fstrict-flex-arrays=3, evidence that
# it does not build), then its recipe's plan -- GCC, its release's -O2 before the common part, its departure
# -fstrict-flex-arrays=2 in level 3's place (D-20261227-1936, measurement 0468; installed, what Mesa links) --
# and the same at -O3 (the tuning row)
EARGS='--prefix=/usr --libdir=/usr/lib --sysconfdir=/etc --localstatedir=/var --runstatedir=/run --enable-option-checking=fatal --with-zlib --with-zstd --without-bzlib --without-lzma --disable-libdebuginfod --disable-debuginfod'
EPLAN="-march=x86-64-v3 -O2 ${FLAGS#-march=x86-64-v3 }"
elf_build() { # dir flags destdir check(yes/no) [ldflags]
  local dir=$1 flags=$2 dest=$3 check=$4 ldflags=${5:-$LDF}
  rm -rf "$dir"; cp -a /src/elfutils "$dir"
  ( cd "$dir" && env -i PATH="$PATH" HOME=/nonexistent LC_ALL=C SOURCE_DATE_EPOCH=1792454242 CC=gcc CXX=g++ CFLAGS="$flags" CXXFLAGS="$flags" LDFLAGS="$ldflags" PKG_CONFIG_LIBDIR=/usr/lib/pkgconfig:/usr/share/pkgconfig:/usr/lib/x86_64-linux-gnu/pkgconfig \
      bash -c "./configure $EARGS && make -j $JOBS && { [ $check = no ] || { timeout 3600 make -j $JOBS check; echo make check exit \$?; }; } && make install DESTDIR=$dest" )
}
if want elfutils; then
  mkdir -p /logs/elfutils /out/elfutils /out/elfutils-o3
  echo "plan CFLAGS: $EPLAN" > /logs/elfutils/attempts.txt
  elf_build /src/elfutils-plan "$EPLAN" /out/elfutils-plan no > /logs/elfutils/plan.txt 2>&1; echo "elfutils under the profile unchanged: exit $?" | tee -a /logs/elfutils/attempts.txt
  grep -o 'error: .*' /logs/elfutils/plan.txt | sed 's/[0-9]\+//g' | sort | uniq -c | sort -rn | head -n 8 | tee -a /logs/elfutils/attempts.txt
  echo "plan errors: $(grep -c 'error:' /logs/elfutils/plan.txt)" | tee -a /logs/elfutils/attempts.txt
  cp /src/elfutils-plan/config.log /logs/elfutils/config-plan.log
  EFL="${EPLAN/ -fstrict-flex-arrays=3/} -fstrict-flex-arrays=2"
  ELDF="${LDF/ -Wl,--gc-sections/}"
  echo "planned CFLAGS: $EFL; LDFLAGS: $ELDF" | tee -a /logs/elfutils/attempts.txt
  elf_build /src/elfutils-o2 "$EFL" /out/elfutils yes "$ELDF" > /logs/elfutils/evidence.txt 2>&1; echo "elfutils as planned (-O2, -fstrict-flex-arrays=2, no --gc-sections): exit $?" | tee -a /logs/elfutils/attempts.txt
  # The same with the profile's --gc-sections, built only for what section collection takes off the files
  elf_build /src/elfutils-gc "$EFL" /out/elfutils-gc no "$LDF" > /logs/elfutils/gc.txt 2>&1; echo "elfutils -fstrict-flex-arrays=2 with --gc-sections: exit $?" | tee -a /logs/elfutils/attempts.txt
  for f in libelf/libelf.so libdw/libdw.so libasm/libasm.so src/readelf; do echo "size $f: no-gc $(stat -c %s /src/elfutils-o2/$f) gc $(stat -c %s /src/elfutils-gc/$f); text no-gc $(size -A /src/elfutils-o2/$f | awk '$1==".text"{print $2}') gc $(size -A /src/elfutils-gc/$f | awk '$1==".text"{print $2}')"; done | tee -a /logs/elfutils/attempts.txt
  grep -E '^# (TOTAL|PASS|SKIP|XFAIL|FAIL|XPASS|ERROR)|make check exit' /logs/elfutils/evidence.txt | tail -n 30
  find /src/elfutils-o2 -name 'test-suite.log' -path '*tests*' -exec cp {} /logs/elfutils/ \;
  elf_build /src/elfutils-o3 "${EFL/ -O2 / -O3 }" /out/elfutils-o3 no "$ELDF" > /logs/elfutils/o3.txt 2>&1; echo "elfutils -O3, -fstrict-flex-arrays=2: exit $?" | tee -a /logs/elfutils/attempts.txt
  [ -d /out/elfutils/usr ] && installed elfutils
fi
```

Run 4 (atomos-build3, build 20, 2026-12-28) ran them as shown but for
`inner.sh`'s elfutils part, which builds elfutils as its recipe now plans
it, by Clang with `--gc-sections` (measurement 0468 shows that part as it
ran, in its run 4), and with `TESTS=off`: no project's suite built or run
(D-20261225-0414-8). The switch and its uses in `inner.sh` were:

```bash
# TESTS=on: the recipes as they were (the projects' test switches on, their suites run: the
# departure from D-20261225-0414-8 named in the report); TESTS=off: as the recipes now plan them.
T=${TESTS:-on}; [ "$T" = on ] && CHK=yes || CHK=no
off() { [ "$T" = off ] && echo "$@"; }
echo "TESTS=$T"
meson_step libdrm 1780044610 $CHK -Damdgpu=enabled $(off -Dtests=false)
meson_step wayland 1784215525 $CHK -Ddocumentation=false -Ddtd_validation=false $(off -Dtests=false)
meson_step wayland-protocols 1793289692 $CHK $(off -Dtests=false)
cmake_step spirv-headers 1795209277 $CHK $(off -DSPIRV_HEADERS_ENABLE_TESTS=OFF)
cmake_step vulkan-headers 1797565990 $CHK $(off -DVULKAN_HEADERS_ENABLE_TESTS=OFF)
# Mesa: -Dbuild-tests=true only with TESTS=on
```

`build.sh` passes `TESTS` into the root's environment
(`env STEPS='$STEPS' TESTS='${TESTS:-on}' ...`).

### `build.sh`

```bash
#!/bin/bash
# mesarecipe evidence build (lab only, never landed): Mesa 26.3.3 and the
# chain it is built from -- libdrm, wayland, wayland-protocols, libglvnd,
# libva, elfutils, SPIRV-Headers, SPIRV-LLVM-Translator, mesa-clc -- each
# configured as its recipe's plan prints it, in a throwaway Debian 13 build
# root (mmdebstrap, unshare mode; nothing installed on the VM), with the
# official LLVM 23.1.8 (the line's compiler) at /opt/llvm and the official
# Rust 1.101.0 at /opt/rust. Debian's -dev packages stand in for the line's
# own expat, libffi, zlib-rs and zstd recipes. Results: $W/out/build.
set -uo pipefail
W=/srv/work/slots/$(id -un)/mesarecipe
L=$(cd "$(dirname "$0")" && pwd)
OUT=$W/out/${OUTNAME:-build}
STEPS=${STEPS:-all}
cd "$W/dl"
echo "== $(date -u +%FT%TZ) on $(hostname) as $(id -un), steps: $STEPS"
fetch() { [ -s "$2" ] || curl -fsSL --retry 3 -o "$2" "$1" || { echo "FETCH FAILED $1"; rm -f "$2"; return 1; }; }

# SPIRV-Headers at the commit SPIRV-LLVM-Translator v23.1.4 names
# (spirv-headers-tag.conf), which its CMakeLists.txt:29-45 would fetch.
SH=vulkan-sdk-1.4.370.0
for r in SPIRV-Headers SPIRV-Tools; do
  fetch https://github.com/KhronosGroup/$r/archive/refs/tags/$SH.tar.gz $r-$SH.tar.gz
  sha256sum $r-$SH.tar.gz; stat -c %s $r-$SH.tar.gz
  [ -d $r-$SH ] || tar -xzf $r-$SH.tar.gz
done
for r in Vulkan-Headers Vulkan-Loader; do
  fetch https://github.com/KhronosGroup/$r/archive/refs/tags/v1.4.372.tar.gz $r-1.4.372.tar.gz && { sha256sum $r-1.4.372.tar.gz; stat -c %s $r-1.4.372.tar.gz; [ -d $r-1.4.372 ] || tar -xzf $r-1.4.372.tar.gz; }
done
# No wraps: NVK, the one part that compiled Rust, is not built; an earlier
# run's packagecache is removed so that nothing of it can be taken.
M=mesa-26.3.3
rm -rf $M/subprojects/packagecache
# The official LLVM.
if [ ! -x llvm/bin/clang ]; then rm -rf llvm; mkdir llvm; tar -I 'zstd -d --long=31' -xf LLVM-23.1.8-Linux-X64.tar.zst -C llvm --strip-components=1; fi
du -sh llvm; ls llvm/lib | grep -c '\.a$'

rm -rf "$OUT"; mkdir -p "$OUT" "$W/tmp"
export TMPDIR=$W/tmp
mmdebstrap --mode=unshare --variant=buildd \
  --include=meson,ninja-build,pkgconf,python3-mako,python3-yaml,python3-packaging,glslang-tools,libelf-dev,libxml2-dev,cmake,bison,flex,gawk,m4,zstd,xz-utils,file,libffi-dev,libexpat1-dev,zlib1g-dev,libzstd-dev,binutils \
  --customize-hook='mkdir -p "$1/logs" "$1/out" "$1/opt/tools/bin" "$1/opt/llvm" "$1/src/libdrm" "$1/src/wayland" "$1/src/wayland-protocols" "$1/src/libglvnd" "$1/src/libva" "$1/src/elfutils" "$1/src/spirv-headers" "$1/src/spirv-llvm-translator" "$1/src/mesa" "$1/src/mesa-clc" "$1/src/vulkan-headers" "$1/src/vulkan-loader" "$1/src/spirv-tools"' \
  --customize-hook="sync-in $W/dl/llvm /opt/llvm" \
  --customize-hook="sync-in $W/dl/libdrm-2.4.134 /src/libdrm" \
  --customize-hook="sync-in $W/dl/wayland-1.26.0 /src/wayland" \
  --customize-hook="sync-in $W/dl/wayland-protocols-1.50 /src/wayland-protocols" \
  --customize-hook="sync-in $W/dl/libglvnd-v1.7.1 /src/libglvnd" \
  --customize-hook="sync-in $W/dl/libva-2.24.1 /src/libva" \
  --customize-hook="sync-in $W/dl/elfutils-0.197 /src/elfutils" \
  --customize-hook="sync-in $W/dl/SPIRV-Headers-$SH /src/spirv-headers" \
  --customize-hook="sync-in $W/dl/SPIRV-Tools-$SH /src/spirv-tools" \
  --customize-hook="sync-in $W/dl/SPIRV-LLVM-Translator-23.1.4 /src/spirv-llvm-translator" \
  --customize-hook="sync-in $W/dl/$M /src/mesa" \
  --customize-hook="sync-in $W/dl/$M /src/mesa-clc" \
  --customize-hook="sync-in $W/dl/Vulkan-Headers-1.4.372 /src/vulkan-headers" \
  --customize-hook="sync-in $W/dl/Vulkan-Loader-1.4.372 /src/vulkan-loader" \
  --customize-hook="upload $L/inner.sh /inner.sh" \
  --customize-hook="chroot \"\$1\" env STEPS='$STEPS' ECC='${ECC:-clang}' ECXX='${ECXX:-clang++}' bash -c 'bash /inner.sh > /logs/inner.log 2>&1; echo inner exit \$? >> /logs/inner.log'; true" \
  --customize-hook="sync-out /logs $OUT/logs" \
  --customize-hook="sync-out /out $OUT/installed" \
  trixie /dev/null > "$OUT/mmdebstrap.log" 2>&1
echo "mmdebstrap exit $?"
tail -n 5 "$OUT/mmdebstrap.log"
tail -n 80 "$OUT/logs/inner.log"
du -sh "$OUT"
```

### `inner.sh`

```bash
#!/bin/bash
# Inside the build root: each recipe's plan, as plans.txt prints it, then its
# install made available to the next (copied over /, the root being thrown away).
set -uo pipefail
export PATH=/opt/llvm/bin:/usr/sbin:/usr/bin:/sbin:/bin
FLAGS='-march=x86-64-v3 -g -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections'
LDF='-Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections'
JOBS=$(nproc)
STEPS=${STEPS:-all}
want() { [ "$STEPS" = all ] || [[ ",$STEPS," == *",$1,"* ]]; }
{ echo "clang: $(clang --version | head -n1)"; echo "rustc: $(command -v rustc || echo none)"; echo "meson: $(meson --version)"; echo "ninja: $(ninja --version)";
  echo "glslang: $(glslangValidator --version | head -n1)";
  echo "spirv-tools: $(dpkg-query -W -f '${Version}' spirv-tools)"; echo "cmake: $(cmake --version | head -n1)"; echo "gcc: $(gcc --version | head -n1)"; } > /logs/tools.txt
cat /logs/tools.txt

envrun() { # epoch compiler cmd...
  local epoch=$1 cc=$2 cxx=$3; shift 3
  env -i PATH="$PATH" HOME=/nonexistent LC_ALL=C SOURCE_DATE_EPOCH="$epoch" CC="$cc" CXX="$cxx" \
    CFLAGS="$FLAGS" CXXFLAGS="$FLAGS" LDFLAGS="$LDF" PKG_CONFIG_LIBDIR=/usr/lib/pkgconfig:/usr/share/pkgconfig:/usr/lib/x86_64-linux-gnu/pkgconfig "$@"
}
installed() { # name
  (cd /out/$1 && find . -mindepth 1 -printf '%y %m %p -> %l\n' | sort -k3) > /logs/$1/installed.txt
  du -sb /out/$1 > /logs/$1/installed-size.txt
  cp -a /out/$1/. /
  echo "== $1 installed: $(wc -l < /logs/$1/installed.txt) entries"
}
meson_step() { # name epoch check(yes/no) switches...
  local name=$1 epoch=$2 check=$3; shift 3
  want "$name" || { echo "== $name skipped"; [ -d /out/$name ] && cp -a /out/$name/. /; return 0; }
  mkdir -p /logs/$name /out/$name; rm -rf /build-$name
  echo "== $name: meson setup $*"
  ( cd /src/$name && envrun "$epoch" clang clang++ meson setup /build-$name --prefix=/usr --libdir=/usr/lib --sysconfdir=/etc --localstatedir=/var --buildtype=release --wrap-mode=nodownload -Dauto_features=disabled "$@" ) > /logs/$name/setup.txt 2>&1
  local rc=$?
  cp /build-$name/meson-info/intro-buildoptions.json /build-$name/meson-logs/meson-log.txt /logs/$name/ 2>/dev/null
  if [ $rc -ne 0 ]; then echo "SETUP FAILED $name"; tail -n 40 /logs/$name/setup.txt; return 1; fi
  tail -n 120 /logs/$name/setup.txt | sed -n '/Message\|Summary\|^  /p' | tail -n 80
  ( cd /src/$name && envrun "$epoch" clang clang++ meson compile -C /build-$name -j "$JOBS" ) > /logs/$name/compile.txt 2>&1 || { echo "COMPILE FAILED $name"; grep -m 20 -B2 -A8 'error' /logs/$name/compile.txt | head -n 80; return 1; }
  if [ "$check" = yes ]; then
    ( cd /build-$name && envrun "$epoch" clang clang++ timeout 3600 meson test --print-errorlogs --num-processes "$JOBS" ) > /logs/$name/test.txt 2>&1; echo "meson test exit $?" >> /logs/$name/test.txt
    tail -n 12 /logs/$name/test.txt; cp /build-$name/meson-logs/testlog.txt /logs/$name/ 2>/dev/null
  fi
  ( cd /src/$name && envrun "$epoch" clang clang++ meson install -C /build-$name --no-rebuild --destdir /out/$name ) > /logs/$name/install.txt 2>&1 || { echo "INSTALL FAILED $name"; tail -n 20 /logs/$name/install.txt; return 1; }
  installed $name
}
cmake_step() { # name epoch check(yes/no) switches...
  local name=$1 epoch=$2 check=$3; shift 3
  want "$name" || { echo "== $name skipped"; [ -d /out/$name ] && cp -a /out/$name/. /; return 0; }
  mkdir -p /logs/$name /out/$name; rm -rf /build-$name
  echo "== $name: cmake $*"
  ( cd /src/$name && envrun "$epoch" clang clang++ cmake -S /src/$name -B /build-$name --warn-uninitialized -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_INSTALL_LIBDIR=/usr/lib -DCMAKE_INSTALL_SYSCONFDIR=/etc -DCMAKE_INSTALL_LOCALSTATEDIR=/var -DCMAKE_BUILD_TYPE=Release -DCMAKE_FIND_USE_CMAKE_SYSTEM_PATH=OFF -DCMAKE_PREFIX_PATH=/usr "$@" ) > /logs/$name/setup.txt 2>&1 \
    || { echo "SETUP FAILED $name"; tail -n 40 /logs/$name/setup.txt; cp /build-$name/CMakeCache.txt /logs/$name/ 2>/dev/null; return 1; }
  cp /build-$name/CMakeCache.txt /logs/$name/
  grep -A12 'Manually-specified variables were not used' /logs/$name/setup.txt
  ( cd /src/$name && envrun "$epoch" clang clang++ cmake --build /build-$name -j "$JOBS" ) > /logs/$name/compile.txt 2>&1 || { echo "COMPILE FAILED $name"; grep -m 20 -A8 'error' /logs/$name/compile.txt | head -n 80; return 1; }
  if [ "$check" = yes ]; then
    ( cd /build-$name && envrun "$epoch" clang clang++ timeout 3600 ctest --output-on-failure -j "$JOBS" ) > /logs/$name/test.txt 2>&1; echo "ctest exit $?" >> /logs/$name/test.txt; tail -n 6 /logs/$name/test.txt
  fi
  ( cd /src/$name && envrun "$epoch" clang clang++ env DESTDIR=/out/$name cmake --install /build-$name ) > /logs/$name/install.txt 2>&1 || { echo "INSTALL FAILED $name"; tail -n 20 /logs/$name/install.txt; return 1; }
  installed $name
}

# libdrm 2.4.134 (signed 2026-05-29T08:50:10Z)
meson_step libdrm 1780044610 yes -Damdgpu=enabled
# wayland 1.26.0 (signed 2026-07-16T15:25:25Z)
meson_step wayland 1784215525 yes -Ddocumentation=false -Ddtd_validation=false
# wayland-protocols 1.50 (signed 2026-10-29T16:01:32Z)
meson_step wayland-protocols 1793289692 yes
# libglvnd 1.7.1 (tag commit 2026-12-11T13:17:29-05:00 = 1797027449)
meson_step libglvnd 1797013151 yes -Dasm=enabled -Dentrypoint-patching=enabled -Dx11=disabled -Dglx=disabled -Dgles1=false
# libva 2.24.1 (signed 2026-07-08T08:15:58Z)
meson_step libva 1783498558 no -Dwith_x11=no -Dwith_glx=no -Dwith_wayland=no -Dwith_win32=no
# elfutils 0.197 (signed 2026-10-19T23:57:22Z): its recipe's plan -- GCC, its release's -O2 before the
# common part -- then, evidence only for the owner's question flex-1, the same without
# -fstrict-flex-arrays=3 at its release's -O2 (installed, what Mesa links) and at -O3 (the tuning row)
EARGS='--prefix=/usr --libdir=/usr/lib --sysconfdir=/etc --localstatedir=/var --runstatedir=/run --enable-option-checking=fatal --with-zlib --with-zstd --without-bzlib --without-lzma --disable-libdebuginfod --disable-debuginfod'
EPLAN="-march=x86-64-v3 -O2 ${FLAGS#-march=x86-64-v3 }"
elf_build() { # dir flags destdir check(yes/no)
  local dir=$1 flags=$2 dest=$3 check=$4
  rm -rf "$dir"; cp -a /src/elfutils "$dir"
  ( cd "$dir" && env -i PATH="$PATH" HOME=/nonexistent LC_ALL=C SOURCE_DATE_EPOCH=1792454242 CC=gcc CXX=g++ CFLAGS="$flags" CXXFLAGS="$flags" LDFLAGS="$LDF" PKG_CONFIG_LIBDIR=/usr/lib/pkgconfig:/usr/share/pkgconfig:/usr/lib/x86_64-linux-gnu/pkgconfig \
      bash -c "./configure $EARGS && make -j $JOBS && { [ $check = no ] || { timeout 3600 make -j $JOBS check; echo make check exit \$?; }; } && make install DESTDIR=$dest" )
}
if want elfutils; then
  mkdir -p /logs/elfutils /out/elfutils /out/elfutils-o3
  echo "plan CFLAGS: $EPLAN" > /logs/elfutils/attempts.txt
  elf_build /src/elfutils-plan "$EPLAN" /out/elfutils-plan no > /logs/elfutils/plan.txt 2>&1; echo "elfutils as planned: exit $?" | tee -a /logs/elfutils/attempts.txt
  grep -o 'error: .*' /logs/elfutils/plan.txt | sed 's/[0-9]\+//g' | sort | uniq -c | sort -rn | head -n 8 | tee -a /logs/elfutils/attempts.txt
  echo "plan errors: $(grep -c 'error:' /logs/elfutils/plan.txt)" | tee -a /logs/elfutils/attempts.txt
  cp /src/elfutils-plan/config.log /logs/elfutils/config-plan.log
  EFL=${EPLAN/ -fstrict-flex-arrays=3/}
  elf_build /src/elfutils-o2 "$EFL" /out/elfutils yes > /logs/elfutils/evidence.txt 2>&1; echo "elfutils -O2 without -fstrict-flex-arrays=3: exit $?" | tee -a /logs/elfutils/attempts.txt
  grep -E '^# (TOTAL|PASS|SKIP|XFAIL|FAIL|XPASS|ERROR)|make check exit' /logs/elfutils/evidence.txt | tail -n 30
  find /src/elfutils-o2 -name 'test-suite.log' -path '*tests*' -exec cp {} /logs/elfutils/ \;
  elf_build /src/elfutils-o3 "${EFL/ -O2 / -O3 }" /out/elfutils-o3 no > /logs/elfutils/o3.txt 2>&1; echo "elfutils -O3 without -fstrict-flex-arrays=3: exit $?" | tee -a /logs/elfutils/attempts.txt
  [ -d /out/elfutils/usr ] && installed elfutils
fi
# SPIRV-Headers and SPIRV-Tools of the Vulkan SDK release 1.4.370.0
cmake_step spirv-headers 1795209277 yes
cmake_step spirv-tools 1795533365 no -DSPIRV-Headers_SOURCE_DIR=/usr -DSPIRV_SKIP_EXECUTABLES=ON
# SPIRV-LLVM-Translator 23.1.4, static, against the official LLVM
cmake_step spirv-llvm-translator 1795700379 no -DLLVM_DIR=/opt/llvm/lib/cmake/llvm -DLLVM_EXTERNAL_SPIRV_HEADERS_SOURCE_DIR=/usr
# Vulkan-Headers and the Vulkan loader (GTK and the compositor load it)
cmake_step vulkan-headers 1797565990 yes
cmake_step vulkan-loader 1797573575 no -DBUILD_WSI_XCB_SUPPORT=OFF -DBUILD_WSI_XLIB_SUPPORT=OFF -DBUILD_WSI_XLIB_XRANDR_SUPPORT=OFF
# mesa-clc: Mesa's own build of its OpenCL C compiler and vtn_bindgen2 alone
meson_step mesa-clc 1797891068 no -Dplatforms= -Dgallium-drivers= -Dvulkan-drivers= -Dglx=disabled -Dopengl=false -Dmesa-clc=enabled \
  -Dinstall-mesa-clc=true -Dllvm=enabled -Dshared-llvm=disabled -Dcpp_rtti=false -Dspirv-tools=enabled -Dzlib=disabled
# Mesa: the drivers that ship, no LLVM
meson_step mesa 1797891068 yes -Dplatforms=wayland -Dgallium-drivers=iris,radeonsi,virgl -Dvulkan-drivers=intel,amd \
  -Dvulkan-layers=device-select -Degl=enabled -Dgbm=enabled -Dgles2=enabled -Dglx=disabled -Dglvnd=enabled -Dgallium-va=enabled \
  -Dvideo-codecs=av1dec,av1enc,vp9dec,jpegdec -Dllvm=disabled -Damd-use-llvm=false -Dmesa-clc=system -Dshader-cache=enabled -Dzstd=enabled -Dexpat=enabled \
  -Dallow-kcmp=enabled -Dintel-rt=enabled -Dbuild-tests=true
# The tuning row's other arm: the same Mesa at -O2 (NDEBUG kept), not installed over the first
if want mesa-o2; then
  mkdir -p /logs/mesa-o2 /out/mesa-o2; rm -rf /build-mesa-o2
  ( cd /src/mesa && envrun 1797891068 clang clang++ meson setup /build-mesa-o2 --prefix=/usr --libdir=/usr/lib --sysconfdir=/etc --localstatedir=/var -Doptimization=2 -Ddebug=false -Db_ndebug=true --wrap-mode=nodownload -Dauto_features=disabled \
      -Dplatforms=wayland -Dgallium-drivers=iris,radeonsi,virgl -Dvulkan-drivers=intel,amd -Dvulkan-layers=device-select -Degl=enabled -Dgbm=enabled -Dgles2=enabled -Dglx=disabled -Dglvnd=enabled -Dgallium-va=enabled \
      -Dvideo-codecs=av1dec,av1enc,vp9dec,jpegdec -Dllvm=disabled -Damd-use-llvm=false -Dmesa-clc=system -Dshader-cache=enabled -Dzstd=enabled -Dexpat=enabled -Dallow-kcmp=enabled -Dintel-rt=enabled \
    && envrun 1797891068 clang clang++ meson compile -C /build-mesa-o2 -j "$JOBS" && envrun 1797891068 clang clang++ meson install -C /build-mesa-o2 --no-rebuild --destdir /out/mesa-o2 ) > /logs/mesa-o2/build.txt 2>&1
  echo "mesa -O2: exit $?"; cp /build-mesa-o2/meson-info/intro-buildoptions.json /logs/mesa-o2/ 2>/dev/null
fi
# Lab only, not shipped: Mesa's AMDGPU drm-shim, on which radv compiles without
# a GPU for the ACO measurement (src/amd/drm-shim), from a build of radv alone.
if want mesa-shim; then
  mkdir -p /logs/mesa-shim /out/mesa-shim; rm -rf /build-mesa-shim
  ( cd /src/mesa && envrun 1797891068 clang clang++ meson setup /build-mesa-shim --prefix=/usr --libdir=/usr/lib --buildtype=release --wrap-mode=nodownload -Dauto_features=disabled \
      -Dplatforms= -Dgallium-drivers= -Dvulkan-drivers=amd -Dtools=drm-shim -Dglx=disabled -Degl=disabled -Dgbm=disabled -Dopengl=false -Dgles1=disabled -Dgles2=disabled \
      -Dllvm=disabled -Damd-use-llvm=false -Dmesa-clc=system -Dvideo-codecs= -Dzstd=enabled -Dexpat=enabled \
    && envrun 1797891068 clang clang++ meson compile -C /build-mesa-shim -j "$JOBS" && envrun 1797891068 clang clang++ meson install -C /build-mesa-shim --no-rebuild --destdir /out/mesa-shim ) > /logs/mesa-shim/build.txt 2>&1
  echo "mesa-shim: exit $?"; ls -la /out/mesa-shim/usr/lib/libamdgpu_noop_drm_shim.so || tail -n 30 /logs/mesa-shim/build.txt
fi
if [ -d /out/mesa/usr ]; then
  find /out/mesa -name '*.so*' -type f | sort | while read -r f; do echo "== $f $(stat -c %s "$f")"; readelf -d "$f" | grep -E 'NEEDED|SONAME'; done > /logs/mesa/needed.txt
  find /out/mesa -name '*.so*' -type f | sort | while read -r f; do echo "== $f"; readelf -S -W "$f" | grep -E '\.data\.rel\.ro|\.init_array|\.rela\.dyn|\.text '; readelf -r -W "$f" | grep -c R_X86_64; done > /logs/mesa/sections.txt
  grep -l -i llvm /logs/mesa/needed.txt && echo "LLVM NEEDED somewhere" || echo "no LLVM in any NEEDED"
fi
echo "== done $(date -u +%FT%TZ)"
```

### `measure-root.sh`

```bash
#!/bin/bash
# Lab only: the probe's throwaway Debian 13 root -- Debian's Mesa beside the
# line's build (/ours, the release), its -O2 arm (/ours-o2), and elfutils at
# its release's -O2 (/elf-o2) and at -O3 (/elf-o3) -- and measure.sh in it.
set -uo pipefail
W=/srv/work/slots/$(id -un)/mesarecipe
L=$(cd "$(dirname "$0")" && pwd)
I=${INSTALLED:?the build to measure}
OUT=$W/out/measure; rm -rf "$OUT"; mkdir -p "$OUT" "$W/tmp"; export TMPDIR=$W/tmp
hooks=()
for arm in ours ours-o2; do
  m=mesa; [ $arm = ours-o2 ] && m=mesa-o2
  hooks+=(--customize-hook="sync-in $I/$m /$arm" --customize-hook="sync-in $I/libdrm/usr/lib /$arm/usr/lib"
          --customize-hook="sync-in $I/wayland/usr/lib /$arm/usr/lib" --customize-hook="sync-in $I/elfutils/usr/lib /$arm/usr/lib")
done
mmdebstrap --mode=unshare --variant=apt \
  --include=gcc,libc6-dev,libegl-mesa0,libgbm1,libgl1-mesa-dri,mesa-vulkan-drivers,libglvnd0,libdrm2,libdrm-amdgpu1,libwayland-client0,libelf1t64,libzstd1,libexpat1,zlib1g,libstdc++6,binutils,libvulkan1,libvulkan-dev,glslang-tools,valgrind \
  --customize-hook='mkdir -p "$1/ours" "$1/ours-o2" "$1/elf-o2" "$1/elf-o3" "$1/shim" "$1/probe/shaders" "$1/logs"' \
  "${hooks[@]}" \
  --customize-hook="sync-in $I/elfutils /elf-o2" \
  --customize-hook="sync-in $I/elfutils-o3 /elf-o3" \
  --customize-hook="upload $I/mesa-shim/usr/lib/libamdgpu_noop_drm_shim.so /shim/libamdgpu_noop_drm_shim.so" \
  --customize-hook="sync-in $L/shaders /probe/shaders" \
  --customize-hook="upload $L/loadprobe.c /probe/loadprobe.c" \
  --customize-hook="upload $L/acocompile.c /probe/acocompile.c" \
  --customize-hook="upload $L/measure.sh /probe/measure.sh" \
  --customize-hook='chroot "$1" bash -c "bash /probe/measure.sh > /logs/measure.txt 2>&1"; true' \
  --customize-hook="sync-out /logs $OUT" \
  trixie /dev/null > "$OUT/mmdebstrap.log" 2>&1
echo "mmdebstrap exit $?"; cat "$OUT/measure.txt"
```

### `measure.sh`

```bash
#!/bin/bash
# Inside a throwaway Debian 13 root: what loading Mesa costs a GLES client
# (its EGL vendor library, which needs the Gallium library) and a Vulkan
# client (anv), Debian's Mesa against the line's build (/ours). Lab only.
set -u
gcc -O2 -o /tmp/loadprobe /probe/loadprobe.c -ldl || exit 1
# Every file written back first: a page of a file written moments ago and
# not yet written back counts as dirty in smaps without any relocation.
sync; echo "dirty before: $(grep -E "^(Dirty|Writeback):" /proc/meminfo | tr -s " " | tr "\n" " ")"
D=/usr/lib/x86_64-linux-gnu
echo "debian mesa: $(dpkg-query -W -f '${Version}' libegl-mesa0)"
run() { # label libpath libs...
  local label=$1 path=$2; shift 2
  for i in 1 2 3 4 5; do
    LD_LIBRARY_PATH=$path LD_DEBUG=statistics LD_DEBUG_OUTPUT=/tmp/st-$label-$i /tmp/loadprobe "$@" > /tmp/out-$label-$i.txt 2>&1
  done
  echo "== $label"
  grep -h "load_us" /tmp/out-$label-*.txt | awk '{print $2}' | sort -n | tr '\n' ' '; echo "(load us, 5 runs)"
  grep -h "private_dirty_total_kb\|rss_total_kb" /tmp/out-$label-1.txt
  grep -h "private_dirty_kb" /tmp/out-$label-1.txt | sort -k2 -n -r | head -12
  cat /tmp/st-$label-1.* | grep -E "number of relocations|relative relocations|final number" | sed 's/^ *[0-9]*: *//'
}
run debian-egl "" $D/libEGL_mesa.so.0
run ours-egl /ours/usr/lib /ours/usr/lib/libEGL_mesa.so.0
run debian-anv "" $D/libvulkan_intel.so
run ours-anv /ours/usr/lib /ours/usr/lib/libvulkan_intel.so
run debian-radv "" $D/libvulkan_radeon.so
run ours-radv /ours/usr/lib /ours/usr/lib/libvulkan_radeon.so
for f in $D/libgallium-*.so /ours/usr/lib/libgallium-26.3.3.so; do echo "== $f $(stat -L -c %s $f)"; readelf -d $f | grep NEEDED; readelf -S -W $f | grep -E ' \.text | \.data\.rel\.ro | \.rela\.dyn '; readelf -r -W $f | grep -c R_X86_64; done
for f in $(readlink -f $D/libLLVM*.so* | sort -u); do echo "== $f $(stat -c %s $f)"; done

# ---- Tuning rows (lab only). Each arm's processor times go to /logs/times.tsv
# as "<case>\t<arm>\t<seconds>", a the kept configuration, b the departure;
# the judge on the VM reads them with atomos-statistics' compared.
: > /logs/times.tsv
ROUNDS=${ROUNDS:-30}
TIMEFORMAT='%3U %3S'
# Mesa, row 22: ACO's compile time on radv over Mesa's AMDGPU drm-shim (no GPU:
# Mesa 26.3 dropped radv's null winsys, ac_gpu_info.c:224-231), the release
# (-O3, NDEBUG; /ours) against -O2 with NDEBUG (/ours-o2); each round also
# runs the release a second time, the A/A twin (case *-aa).
mkdir -p /tmp/spv
for f in /probe/shaders/*.comp; do glslangValidator -V --target-env vulkan1.3 -o /tmp/spv/$(basename $f .comp).spv $f > /tmp/spv/$(basename $f).log 2>&1 || { echo "GLSL FAILED $f"; cat /tmp/spv/$(basename $f).log; }; done
ls /tmp/spv/*.spv | wc -l
gcc -O2 -o /tmp/acocompile /probe/acocompile.c -lvulkan || exit 1
for arm in ours ours-o2; do
  printf '{"file_format_version": "1.0.1", "ICD": {"library_path": "/%s/usr/lib/libvulkan_radeon.so", "api_version": "1.4.0"}}\n' $arm > /tmp/$arm-radeon.json
done
aco() { # arm rounds [valgrind...]
  local arm=$1 rounds=$2; shift 2
  env VK_DRIVER_FILES=/tmp/$arm-radeon.json VK_LOADER_LAYERS_DISABLE='~implicit~' LD_LIBRARY_PATH=/$arm/usr/lib \
    LD_PRELOAD=/shim/libamdgpu_noop_drm_shim.so AMDGPU_GPU_ID=$FAMILY RADV_DEBUG=nocache MESA_SHADER_CACHE_DISABLE=true \
    "$@" /tmp/acocompile $rounds /tmp/spv/*.spv
}
FAMILY=
for name in navi31 navi21; do
  if FAMILY=$name aco ours 1 > /tmp/try.txt 2> /tmp/try.err; then FAMILY=$name; break; fi
done
echo "radv on the drm-shim as: ${FAMILY:-none}"; head -c 3000 /tmp/try.err; head -c 600 /tmp/try.txt; echo
if [ -n "$FAMILY" ]; then
  aco ours 2 > /dev/null 2>&1; aco ours-o2 2 > /dev/null 2>&1
  for i in $(seq $ROUNDS); do
    a=$(aco ours 5 2>/dev/null); b=$(aco ours-o2 5 2>/dev/null); a2=$(aco ours 5 2>/dev/null)
    [ $((i % 2)) = 0 ] && { t=$a; a=$a2; a2=$t; }
    printf 'aco-compile\ta\t%s\naco-compile\tb\t%s\naco-compile-aa\ta\t%s\naco-compile-aa\tb\t%s\n' "$a" "$b" "$a" "$a2" >> /logs/times.tsv
  done
  for arm in ours ours-o2; do
    aco $arm 1 valgrind --tool=callgrind --callgrind-out-file=/dev/null --toggle-collect=vkCreateComputePipelines > /dev/null 2> /tmp/vg-$arm.txt
    echo "aco instructions $arm: $(grep -o 'Collected : [0-9]*' /tmp/vg-$arm.txt)"
  done
  for arm in ours ours-o2; do echo "== $arm $(stat -c %s /$arm/usr/lib/libvulkan_radeon.so) libvulkan_radeon.so"; readelf -S -W /$arm/usr/lib/libvulkan_radeon.so | grep -E ' \.text '; done
fi
# elfutils: libdw reading DWARF (eu-readelf -w, what the kernel's tools and
# Mesa's ELF readers rest on), its release's -O2 (/elf-o2) against -O3 (/elf-o3).
IN=/ours/usr/lib/libEGL_mesa.so.0.0.0
echo "elfutils input: $IN $(stat -c %s $IN) bytes"; readelf -S -W $IN | grep -E 'debug_(info|line|str) '
elf() { LD_LIBRARY_PATH=/$1/usr/lib /$1/usr/bin/eu-readelf -w $IN; }
elf elf-o2 | md5sum; elf elf-o3 | md5sum
timed() { { time env LD_LIBRARY_PATH=/$1/usr/lib /$1/usr/bin/eu-readelf -w $IN > /dev/null 2>&1 ; } 2> /tmp/t.txt; awk '{print $1 + $2}' /tmp/t.txt; }
for i in $(seq $ROUNDS); do
  if [ $((i % 2)) = 1 ]; then a=$(timed elf-o2); b=$(timed elf-o3); a2=$(timed elf-o2)
  else a2=$(timed elf-o2); b=$(timed elf-o3); a=$(timed elf-o2); fi
  printf 'eu-readelf\ta\t%s\neu-readelf\tb\t%s\neu-readelf-aa\ta\t%s\neu-readelf-aa\tb\t%s\n' "$a" "$b" "$a" "$a2" >> /logs/times.tsv
done
for dir in elf-o2 elf-o3; do
  env LD_LIBRARY_PATH=/$dir/usr/lib valgrind --tool=callgrind --callgrind-out-file=/dev/null /$dir/usr/bin/eu-readelf -w $IN > /dev/null 2> /tmp/vg-$dir.txt
  echo "elfutils instructions $dir: $(grep -o 'Collected : [0-9]*' /tmp/vg-$dir.txt)"
  echo "== $dir $(stat -L -c %s /$dir/usr/lib/libdw.so.1) libdw.so.1"
done
wc -l /logs/times.tsv
```

### `acocompile.c`

```c
/* Lab only (never lands): what radv's compiler, ACO, costs to compile a
 * set of compute shaders. A Vulkan device on radv's null winsys
 * (RADV_FORCE_FAMILY, no GPU), one layout covering every shader's
 * resources, each SPIR-V file given made into a compute pipeline ROUNDS
 * times with no pipeline cache; prints the processor time spent inside
 * vkCreateComputePipelines alone, in seconds. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <vulkan/vulkan.h>

static double cpu_now(void) {
	struct timespec t;
	clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t);
	return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static void *slurp(const char *path, size_t *size) {
	FILE *f = fopen(path, "rb");
	if (!f) { perror(path); exit(2); }
	fseek(f, 0, SEEK_END);
	long n = ftell(f);
	fseek(f, 0, SEEK_SET);
	void *bytes = malloc((size_t)n);
	if (fread(bytes, 1, (size_t)n, f) != (size_t)n) { perror(path); exit(2); }
	fclose(f);
	*size = (size_t)n;
	return bytes;
}

#define CHECK(call) do { VkResult r_ = (call); if (r_ != VK_SUCCESS) { fprintf(stderr, "%s: %d\n", #call, r_); exit(3); } } while (0)

int main(int argc, char **argv) {
	if (argc < 3) { fprintf(stderr, "usage: acocompile ROUNDS shader.spv...\n"); return 1; }
	int rounds = atoi(argv[1]);
	VkApplicationInfo app = { .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .apiVersion = VK_API_VERSION_1_3 };
	VkInstanceCreateInfo ici = { .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &app };
	VkInstance instance;
	CHECK(vkCreateInstance(&ici, NULL, &instance));
	uint32_t count = 1;
	VkPhysicalDevice physical;
	VkResult listed = vkEnumeratePhysicalDevices(instance, &count, &physical);
	if ((listed != VK_SUCCESS && listed != VK_INCOMPLETE) || count == 0) { fprintf(stderr, "no device\n"); return 3; }
	VkPhysicalDeviceProperties props;
	vkGetPhysicalDeviceProperties(physical, &props);
	fprintf(stderr, "device: %s\n", props.deviceName);
	uint32_t families = 0;
	vkGetPhysicalDeviceQueueFamilyProperties(physical, &families, NULL);
	VkQueueFamilyProperties family[16];
	if (families > 16) families = 16;
	vkGetPhysicalDeviceQueueFamilyProperties(physical, &families, family);
	uint32_t compute = 0;
	for (uint32_t i = 0; i < families; i++) if (family[i].queueFlags & VK_QUEUE_COMPUTE_BIT) { compute = i; break; }
	float priority = 1.0f;
	VkDeviceQueueCreateInfo qci = { .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, .queueFamilyIndex = compute, .queueCount = 1, .pQueuePriorities = &priority };
	VkDeviceCreateInfo dci = { .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, .queueCreateInfoCount = 1, .pQueueCreateInfos = &qci };
	VkDevice device;
	CHECK(vkCreateDevice(physical, &dci, NULL, &device));
	VkDescriptorSetLayoutBinding bindings[5];
	for (uint32_t i = 0; i < 5; i++) {
		bindings[i] = (VkDescriptorSetLayoutBinding){ .binding = i, .descriptorCount = 1, .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
			.descriptorType = i < 4 ? VK_DESCRIPTOR_TYPE_STORAGE_BUFFER : VK_DESCRIPTOR_TYPE_STORAGE_IMAGE };
	}
	VkDescriptorSetLayoutCreateInfo dsl = { .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, .bindingCount = 5, .pBindings = bindings };
	VkDescriptorSetLayout set;
	CHECK(vkCreateDescriptorSetLayout(device, &dsl, NULL, &set));
	VkPushConstantRange push = { .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT, .offset = 0, .size = 128 };
	VkPipelineLayoutCreateInfo plci = { .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO, .setLayoutCount = 1, .pSetLayouts = &set, .pushConstantRangeCount = 1, .pPushConstantRanges = &push };
	VkPipelineLayout layout;
	CHECK(vkCreatePipelineLayout(device, &plci, NULL, &layout));
	int shaders = argc - 2;
	VkShaderModule *modules = calloc((size_t)shaders, sizeof *modules);
	for (int s = 0; s < shaders; s++) {
		size_t size;
		void *code = slurp(argv[2 + s], &size);
		VkShaderModuleCreateInfo smci = { .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, .codeSize = size, .pCode = code };
		CHECK(vkCreateShaderModule(device, &smci, NULL, &modules[s]));
		free(code);
	}
	double spent = 0;
	for (int round = 0; round < rounds; round++) {
		for (int s = 0; s < shaders; s++) {
			VkComputePipelineCreateInfo cpci = { .sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO, .layout = layout,
				.stage = { .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, .stage = VK_SHADER_STAGE_COMPUTE_BIT, .module = modules[s], .pName = "main" } };
			VkPipeline pipeline;
			double start = cpu_now();
			CHECK(vkCreateComputePipelines(device, VK_NULL_HANDLE, 1, &cpci, NULL, &pipeline));
			spent += cpu_now() - start;
			vkDestroyPipeline(device, pipeline, NULL);
		}
	}
	printf("%.6f\n", spent);
	return 0;
}
```

### `loadprobe.c`

```c
/* Lab only, never landed: what loading Mesa's libraries costs a client --
 * the dynamic linker's relocations (LD_DEBUG=statistics, run by the
 * caller) and each mapped file's private dirty memory after the loads
 * (/proc/self/smaps). Each argument is dlopen()ed with RTLD_NOW, as a
 * library linked -z now is bound. */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

int main(int argc, char **argv) {
  struct timespec start, end;
  clock_gettime(CLOCK_MONOTONIC, &start);
  for (int i = 1; i < argc; i++) {
    if (!dlopen(argv[i], RTLD_NOW | RTLD_LOCAL)) {
      fprintf(stderr, "dlopen %s: %s\n", argv[i], dlerror());
      return 1;
    }
  }
  clock_gettime(CLOCK_MONOTONIC, &end);
  printf("load_us %ld\n", (end.tv_sec - start.tv_sec) * 1000000L + (end.tv_nsec - start.tv_nsec) / 1000L);
  FILE *smaps = fopen("/proc/self/smaps", "r");
  if (!smaps) return 2;
  char line[1024], name[768] = "[anon]";
  long dirty_all = 0, rss_all = 0;
  while (fgets(line, sizeof line, smaps)) {
    unsigned long a, b;
    char perms[8];
    long kb;
    if (sscanf(line, "%lx-%lx %7s", &a, &b, perms) == 3) {
      char *path = strchr(line, '/');
      if (path) { path[strcspn(path, "\n")] = 0; snprintf(name, sizeof name, "%s", path); }
      else snprintf(name, sizeof name, "[anon]");
    } else if (sscanf(line, "Private_Dirty: %ld kB", &kb) == 1) {
      if (kb) printf("private_dirty_kb %ld %s\n", kb, name);
      dirty_all += kb;
    } else if (sscanf(line, "Rss: %ld kB", &kb) == 1) {
      rss_all += kb;
    }
  }
  printf("private_dirty_total_kb %ld\nrss_total_kb %ld\n", dirty_all, rss_all);
  return 0;
}
```

### `Cargo.toml`

```toml
[package]
name = "mesarecipe-judge"
version = "0.0.0"
edition = "2024"
publish = false

# Lab only (never lands): the bench's one statistic, atomos-statistics'
# `compared`, over a run's processor times. Path set by the run.
[dependencies]
atomos-statistics = { path = "STATISTICS" }

[workspace]
```

### `main.rs`

```rust
//! Lab only: reads `<case>\t<arm>\t<seconds>` lines, arm `a` the kept
//! configuration and `b` the departure, and says for each case
//! atomos-statistics' `compared(a, b, 0.99)`: b's factor over a and its
//! interval -- the bench's own statistic, no second one.
use std::collections::BTreeMap;
use std::io::Read as _;

fn main() {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).expect("stdin");
    let mut cases: BTreeMap<String, (Vec<f64>, Vec<f64>)> = BTreeMap::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        let [case, arm, seconds] = fields.as_slice() else { continue };
        let Ok(seconds) = seconds.parse::<f64>() else { continue };
        let entry = cases.entry((*case).to_owned()).or_default();
        match *arm {
            "a" => entry.0.push(seconds),
            "b" => entry.1.push(seconds),
            _ => {}
        }
    }
    let level = atomos_statistics::Level::new(0.99).expect("a level");
    for (case, (a, b)) in &cases {
        match atomos_statistics::compared(a, b, level) {
            Ok(shift) => println!(
                "{case}\truns a {} b {}\tb/a x{:.4} [{:.4}, {:.4}] at {:.3}",
                a.len(), b.len(), shift.factor, shift.low, shift.high, shift.confidence
            ),
            Err(error) => println!("{case}\trefused: {error}"),
        }
    }
}
```

## The shaders

GLSL 4.50 compute shaders, compiled to SPIR-V by `glslangValidator -V --target-env vulkan1.3`.

### `bitonic.comp`

```glsl
#version 450
layout(local_size_x = 512) in;
layout(std430, binding = 0) buffer Keys { uvec2 keys[]; };
shared uvec2 local_keys[1024];
void exchange(uint i, uint j, bool up) {
  uvec2 x = local_keys[i], y = local_keys[j];
  if ((x.x > y.x) == up) { local_keys[i] = y; local_keys[j] = x; }
}
void main() {
  uint t = gl_LocalInvocationID.x, base = gl_WorkGroupID.x * 1024u;
  local_keys[t] = keys[base + t];
  local_keys[t + 512u] = keys[base + t + 512u];
  for (uint size = 2u; size <= 1024u; size <<= 1u) {
    for (uint stride = size >> 1u; stride > 0u; stride >>= 1u) {
      barrier();
      uint pos = 2u * t - (t & (stride - 1u));
      bool up = ((pos & size) == 0u) || size == 1024u;
      exchange(pos, pos + stride, up);
    }
  }
  barrier();
  keys[base + t] = local_keys[t];
  keys[base + t + 512u] = local_keys[t + 512u];
}
```

### `blur.comp`

```glsl
#version 450
layout(local_size_x = 16, local_size_y = 16) in;
layout(binding = 4, rgba8) uniform image2D picture;
layout(push_constant) uniform P { ivec2 size; float sigma; int radius; } p;
shared vec4 tile[16 + 16][16 + 16];
void main() {
  ivec2 g = ivec2(gl_GlobalInvocationID.xy), l = ivec2(gl_LocalInvocationID.xy);
  for (int dy = 0; dy < 2; dy++) for (int dx = 0; dx < 2; dx++) {
    ivec2 at = clamp(g - ivec2(8) + ivec2(dx, dy) * 16, ivec2(0), p.size - 1);
    tile[l.y + dy * 16][l.x + dx * 16] = imageLoad(picture, at);
  }
  barrier();
  vec4 sum = vec4(0.0); float weight = 0.0;
  for (int y = -8; y <= 8; y++) for (int x = -8; x <= 8; x++) {
    if (abs(x) > p.radius || abs(y) > p.radius) continue;
    float w = exp(-float(x * x + y * y) / (2.0 * p.sigma * p.sigma));
    sum += w * tile[l.y + 8 + y][l.x + 8 + x];
    weight += w;
  }
  barrier();
  if (all(lessThan(g, p.size))) imageStore(picture, g, sum / weight);
}
```

### `fft.comp`

```glsl
#version 450
layout(local_size_x = 256) in;
layout(std430, binding = 0) buffer Signal { vec2 signal[]; };
shared vec2 s[512];
vec2 cmul(vec2 a, vec2 b) { return vec2(a.x * b.x - a.y * b.y, a.x * b.y + a.y * b.x); }
uint reverse9(uint x) { return bitfieldReverse(x) >> 23u; }
void main() {
  uint t = gl_LocalInvocationID.x, base = gl_WorkGroupID.x * 512u;
  s[reverse9(t)] = signal[base + t];
  s[reverse9(t + 256u)] = signal[base + t + 256u];
  for (uint half_size = 1u; half_size < 512u; half_size <<= 1u) {
    barrier();
    uint group = t / half_size, k = t % half_size;
    uint i = group * half_size * 2u + k, j = i + half_size;
    float angle = -3.14159265358979 * float(k) / float(half_size);
    vec2 w = vec2(cos(angle), sin(angle));
    vec2 odd = cmul(w, s[j]);
    vec2 even = s[i];
    barrier();
    s[i] = even + odd;
    s[j] = even - odd;
  }
  barrier();
  signal[base + t] = s[t] / sqrt(512.0);
  signal[base + t + 256u] = s[t + 256u] / sqrt(512.0);
}
```

### `histogram.comp`

```glsl
#version 450
layout(local_size_x = 256) in;
layout(std430, binding = 0) readonly buffer Pixels { uint pixels[]; };
layout(std430, binding = 1) buffer Bins { uint bins[]; };
layout(push_constant) uniform P { uint count; } p;
shared uint local_bins[4][256];
void main() {
  uint t = gl_LocalInvocationID.x;
  for (uint c = 0u; c < 4u; c++) local_bins[c][t] = 0u;
  barrier();
  for (uint i = gl_GlobalInvocationID.x; i < p.count; i += gl_NumWorkGroups.x * 256u) {
    uint px = pixels[i];
    atomicAdd(local_bins[0][px & 255u], 1u);
    atomicAdd(local_bins[1][(px >> 8u) & 255u], 1u);
    atomicAdd(local_bins[2][(px >> 16u) & 255u], 1u);
    uint luma = (((px & 255u) * 54u) + (((px >> 8u) & 255u) * 183u) + (((px >> 16u) & 255u) * 19u)) >> 8u;
    atomicAdd(local_bins[3][luma], 1u);
  }
  barrier();
  for (uint c = 0u; c < 4u; c++) if (local_bins[c][t] != 0u) atomicAdd(bins[c * 256u + t], local_bins[c][t]);
}
```

### `matmul.comp`

```glsl
#version 450
layout(local_size_x = 16, local_size_y = 16) in;
layout(std430, binding = 0) readonly buffer A { float a[]; };
layout(std430, binding = 1) readonly buffer B { float b[]; };
layout(std430, binding = 2) writeonly buffer C { float c[]; };
layout(push_constant) uniform P { uint n; float alpha; float beta; } p;
shared float ta[16][17];
shared float tb[16][17];
void main() {
  uint row = gl_GlobalInvocationID.y, col = gl_GlobalInvocationID.x;
  uint lr = gl_LocalInvocationID.y, lc = gl_LocalInvocationID.x;
  float acc[4] = float[4](0.0, 0.0, 0.0, 0.0);
  for (uint k = 0u; k < p.n; k += 16u) {
    ta[lr][lc] = (row < p.n && k + lc < p.n) ? a[row * p.n + k + lc] : 0.0;
    tb[lr][lc] = (col < p.n && k + lr < p.n) ? b[(k + lr) * p.n + col] : 0.0;
    barrier();
    for (uint j = 0u; j < 16u; j += 4u) {
      acc[0] = fma(ta[lr][j], tb[j][lc], acc[0]);
      acc[1] = fma(ta[lr][j + 1u], tb[j + 1u][lc], acc[1]);
      acc[2] = fma(ta[lr][j + 2u], tb[j + 2u][lc], acc[2]);
      acc[3] = fma(ta[lr][j + 3u], tb[j + 3u][lc], acc[3]);
    }
    barrier();
  }
  if (row < p.n && col < p.n) c[row * p.n + col] = p.alpha * (acc[0] + acc[1] + acc[2] + acc[3]) + p.beta;
}
```

### `nbody.comp`

```glsl
#version 450
layout(local_size_x = 256) in;
layout(std430, binding = 0) readonly buffer Pos { vec4 pos[]; };
layout(std430, binding = 1) buffer Vel { vec4 vel[]; };
layout(std430, binding = 2) writeonly buffer NewPos { vec4 new_pos[]; };
layout(push_constant) uniform P { uint count; float dt; float softening; float damping; } p;
shared vec4 tile[256];
void main() {
  uint i = gl_GlobalInvocationID.x;
  vec4 me = i < p.count ? pos[i] : vec4(0.0);
  vec3 accel = vec3(0.0);
  for (uint start = 0u; start < p.count; start += 256u) {
    uint j = start + gl_LocalInvocationID.x;
    tile[gl_LocalInvocationID.x] = j < p.count ? pos[j] : vec4(0.0);
    barrier();
    for (uint k = 0u; k < 256u; k++) {
      vec3 d = tile[k].xyz - me.xyz;
      float r2 = dot(d, d) + p.softening;
      float inv = inversesqrt(r2);
      accel += d * (tile[k].w * inv * inv * inv);
    }
    barrier();
  }
  if (i < p.count) {
    vec3 v = (vel[i].xyz + accel * p.dt) * p.damping;
    vel[i].xyz = v;
    new_pos[i] = vec4(me.xyz + v * p.dt, me.w);
  }
}
```

### `particles.comp`

```glsl
#version 450
layout(local_size_x = 128) in;
struct Particle { vec4 position; vec4 velocity; vec4 colour; float age; float life; uint seed; uint flags; };
layout(std430, binding = 0) buffer Particles { Particle particles[]; };
layout(std430, binding = 1) buffer Alive { uint alive_count; uint alive[]; };
layout(std430, binding = 2) readonly buffer Fields { vec4 attractors[16]; };
layout(push_constant) uniform P { uint count; float dt; vec3 gravity; uint frame; } p;
uint hash(uint x) { x ^= x >> 16u; x *= 0x7feb352du; x ^= x >> 15u; x *= 0x846ca68bu; x ^= x >> 16u; return x; }
float random(inout uint seed) { seed = hash(seed); return float(seed) / 4294967295.0; }
void main() {
  uint i = gl_GlobalInvocationID.x;
  if (i >= p.count) return;
  Particle q = particles[i];
  if ((q.flags & 1u) == 0u) {
    if (random(q.seed) < 0.01) {
      q.position = vec4(random(q.seed) - 0.5, 0.0, random(q.seed) - 0.5, 1.0);
      q.velocity = vec4(random(q.seed) - 0.5, 2.0 + random(q.seed), random(q.seed) - 0.5, 0.0);
      q.age = 0.0; q.life = 2.0 + 3.0 * random(q.seed); q.flags |= 1u;
    }
  } else {
    vec3 force = p.gravity;
    for (int a = 0; a < 16; a++) { vec3 d = attractors[a].xyz - q.position.xyz; force += d * attractors[a].w / (dot(d, d) + 0.1); }
    q.velocity.xyz += force * p.dt;
    q.position.xyz += q.velocity.xyz * p.dt;
    if (q.position.y < 0.0) { q.position.y = -q.position.y; q.velocity.y = -0.6 * q.velocity.y; }
    q.age += p.dt;
    q.colour = mix(vec4(1.0, 0.9, 0.3, 1.0), vec4(0.6, 0.1, 0.1, 0.0), q.age / q.life);
    if (q.age >= q.life) q.flags &= ~1u; else alive[atomicAdd(alive_count, 1u)] = i;
  }
  particles[i] = q;
}
```

### `raymarch.comp`

```glsl
#version 450
layout(local_size_x = 8, local_size_y = 8) in;
layout(binding = 4, rgba8) uniform writeonly image2D picture;
layout(push_constant) uniform P { ivec2 size; float time; int steps; } p;
float sd_box(vec3 q, vec3 b) { vec3 d = abs(q) - b; return length(max(d, 0.0)) + min(max(d.x, max(d.y, d.z)), 0.0); }
float sd_torus(vec3 q, vec2 t) { vec2 r = vec2(length(q.xz) - t.x, q.y); return length(r) - t.y; }
float scene(vec3 q) {
  vec3 r = q; r.xz = mat2(cos(p.time), -sin(p.time), sin(p.time), cos(p.time)) * r.xz;
  float d = min(sd_box(r - vec3(0.0, 0.0, 0.0), vec3(0.6)), sd_torus(r - vec3(0.0, 0.8, 0.0), vec2(1.0, 0.2)));
  float k = 0.3, h = clamp(0.5 + 0.5 * (q.y + 1.0 - d) / k, 0.0, 1.0);
  return mix(q.y + 1.0, d, h) - k * h * (1.0 - h);
}
vec3 normal_at(vec3 q) { vec2 e = vec2(0.001, 0.0); return normalize(vec3(scene(q + e.xyy) - scene(q - e.xyy), scene(q + e.yxy) - scene(q - e.yxy), scene(q + e.yyx) - scene(q - e.yyx))); }
void main() {
  ivec2 g = ivec2(gl_GlobalInvocationID.xy);
  if (any(greaterThanEqual(g, p.size))) return;
  vec2 uv = (vec2(g) - 0.5 * vec2(p.size)) / float(p.size.y);
  vec3 ro = vec3(0.0, 0.5, -3.5), rd = normalize(vec3(uv, 1.5));
  float t = 0.0; vec3 colour = vec3(0.1, 0.12, 0.15);
  for (int i = 0; i < p.steps; i++) {
    vec3 q = ro + rd * t; float d = scene(q);
    if (d < 0.0005) {
      vec3 n = normal_at(q), l = normalize(vec3(0.5, 1.0, -0.4));
      float shadow = 1.0, s = 0.02;
      for (int j = 0; j < 32; j++) { float h = scene(q + l * s); shadow = min(shadow, 8.0 * h / s); s += clamp(h, 0.01, 0.2); if (h < 0.0001) break; }
      colour = vec3(0.8, 0.6, 0.4) * max(dot(n, l), 0.0) * clamp(shadow, 0.0, 1.0) + vec3(0.05);
      break;
    }
    t += d; if (t > 20.0) break;
  }
  imageStore(picture, g, vec4(pow(colour, vec3(1.0 / 2.2)), 1.0));
}
```

### `reduce.comp`

```glsl
#version 450
#extension GL_KHR_shader_subgroup_arithmetic : require
layout(local_size_x = 256) in;
layout(std430, binding = 0) readonly buffer In { float values[]; };
layout(std430, binding = 1) buffer Out { float sums[]; };
layout(push_constant) uniform P { uint count; } p;
shared float partial[32];
void main() {
  uint i = gl_GlobalInvocationID.x;
  float v = i < p.count ? values[i] : 0.0;
  v = subgroupAdd(v);
  if (subgroupElect()) partial[gl_SubgroupID] = v;
  barrier();
  if (gl_SubgroupID == 0) {
    float w = gl_SubgroupInvocationID < gl_NumSubgroups ? partial[gl_SubgroupInvocationID] : 0.0;
    w = subgroupAdd(w);
    if (subgroupElect()) sums[gl_WorkGroupID.x] = w;
  }
}
```

### `scan.comp`

```glsl
#version 450
layout(local_size_x = 512) in;
layout(std430, binding = 0) buffer Data { uint data[]; };
layout(std430, binding = 1) buffer Blocks { uint blocks[]; };
shared uint temp[1024];
void main() {
  uint t = gl_LocalInvocationID.x, base = gl_WorkGroupID.x * 1024u;
  temp[2u * t] = data[base + 2u * t];
  temp[2u * t + 1u] = data[base + 2u * t + 1u];
  uint offset = 1u;
  for (uint d = 512u; d > 0u; d >>= 1u) {
    barrier();
    if (t < d) { uint ai = offset * (2u * t + 1u) - 1u, bi = offset * (2u * t + 2u) - 1u; temp[bi] += temp[ai]; }
    offset <<= 1u;
  }
  if (t == 0u) { blocks[gl_WorkGroupID.x] = temp[1023]; temp[1023] = 0u; }
  for (uint d = 1u; d < 1024u; d <<= 1u) {
    offset >>= 1u;
    barrier();
    if (t < d) { uint ai = offset * (2u * t + 1u) - 1u, bi = offset * (2u * t + 2u) - 1u; uint x = temp[ai]; temp[ai] = temp[bi]; temp[bi] += x; }
  }
  barrier();
  data[base + 2u * t] = temp[2u * t];
  data[base + 2u * t + 1u] = temp[2u * t + 1u];
}
```

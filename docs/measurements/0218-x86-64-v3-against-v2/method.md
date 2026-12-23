# 0218's method, verbatim

The scripts and programs that produced [the record](../0218-x86-64-v3-against-v2.md)'s rows, as they ran on the build VMs. They lived in a scratch directory (`$H` below) beside the workspace; `/var/tmp/isav3` was the scratch tree on the VM. `batch1.tsv` comes from `run1.sh` with `cases1.tsv`; `batch2.tsv` from `run2.sh`, whose cases are written inline. The `{L}` in a case is the level, `v2` or `v3`.

The files are given as last revised. Batch 1 ran `libs.sh` before three changes: the links that name libjpeg-turbo's `cjpeg-static` and `djpeg-static` as `cjpeg` and `djpeg` (so batch 1's jpeg cases failed with status 127), the refusal to build a library whose source is not verified, and FreeType's key (first a wrong one: see the record). Batch 1 also ran `ab.py` before its `note` column and its paired and fastest-run readings were added; the readings were computed afterwards from the same rows.

## `libs.sh`

```sh
#!/bin/bash
# isav3measure scratch: fetch (signatures checked), build for x86-64-v2 and -v3 with
# the same compiler and flags otherwise, and A/B-time C and Rust libraries.
# Usage: libs.sh fetch <lib>... | build <lib>... | inputs | cases <file> | run <cases> <out> [<case>...]
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
W=/var/tmp/isav3
SRC=$W/src DL=$W/dl B=$W/build IN=$W/in
mkdir -p "$SRC" "$DL" "$B" "$IN" "$W/gnupg"
chmod 700 "$W/gnupg"
export GNUPGHOME=$W/gnupg
J=${J:-32}
log() { echo "$(date -u +%H:%M:%S) $*"; }

# name url signature-url expected-fingerprint (primary or signing subkey) | "sha512:<url>" | "sha256:pin"
declare -A URL SIG FPR
add() { URL[$1]=$2; SIG[$1]=$3; FPR[$1]=$4; }
add zstd https://github.com/facebook/zstd/releases/download/v1.6.0/zstd-1.6.0.tar.gz .sig 4EF4AC63455FC9F4545D9B7DEF8FE99528B52FFD
add xz https://github.com/tukaani-project/xz/releases/download/v5.8.5/xz-5.8.5.tar.xz .sig 3690C240CE51B4670D30AD1C38EE757D69184620
add openssl https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz .asc B146647E45A7B33947AB226B2A2C87D161692D40
add jpeg https://github.com/libjpeg-turbo/libjpeg-turbo/releases/download/3.2.2/libjpeg-turbo-3.2.2.tar.gz .sig 0338C8D8D9FDA62CF9C421BD7EC2DBB6F4DBF434
add pixman https://cairographics.org/releases/pixman-0.46.4.tar.xz sha512 -
add freetype https://download.savannah.gnu.org/releases/freetype/freetype-2.15.0.tar.xz .sig E30674707856409FF1948010BE6C3AAC63AD8E3F
add harfbuzz https://github.com/harfbuzz/harfbuzz/releases/download/15.2.0/harfbuzz-15.2.0.tar.xz none -
add png https://download.sourceforge.net/libpng/libpng-1.6.59.tar.xz none -
add glibc https://ftp.gnu.org/gnu/glibc/glibc-2.44.tar.xz .sig 35B17DF5752577CA0C541CEB94BFDF4484AD142F
add dav1d https://download.videolan.org/pub/videolan/dav1d/1.5.5/dav1d-1.5.5.tar.xz .asc 65F7C6B4206BD057A7EB73787180713BE58D1ADC
add ffmpeg https://ffmpeg.org/releases/ffmpeg-9.1.tar.xz .asc FCF986EA15E6E293A5644F10B4322F04D67658D8
add pcre2 https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.50/pcre2-10.50.tar.bz2 .sig A95536204A3BB489715231282A98E77EB6F24CA8
add x264 https://code.videolan.org/videolan/x264/-/archive/b35605ace3ddf7c1a5d67a2eb553f034aef41d55/x264-b35605ace3ddf7c1a5d67a2eb553f034aef41d55.tar.bz2 none -

fetch() {
    local n=$1 u=${URL[$1]} f=$DL/$(basename "${URL[$1]}")
    [ -s "$f.verified" ] && { log "$n: verified before: $(cat "$f.verified")"; return 0; }
    [ -s "$f" ] || curl -fsSL --retry 3 -o "$f" "$u" || { log "$n: download failed $u"; return 1; }
    local how
    case ${SIG[$n]} in
        sha512)
            curl -fsSL -o "$f.sha512" "$u.sha512" || { log "$n: no sha512"; return 1; }
            (cd "$DL" && sha512sum -c "$f.sha512") || { log "$n: sha512 mismatch"; return 1; }
            how="sha512 file beside the tarball (no signature published)" ;;
        none) how="unsigned; sha256 $(sha256sum "$f" | cut -c1-64) recorded" ;;
        *)
            curl -fsSL -o "$f${SIG[$n]}" "$u${SIG[$n]}" || { log "$n: no signature at $u${SIG[$n]}"; return 1; }
            gpg -q --batch --keyserver hkps://keyserver.ubuntu.com --recv-keys "${FPR[$n]}" 2>/dev/null \
                || gpg -q --batch --keyserver hkps://keys.openpgp.org --recv-keys "${FPR[$n]}" 2>/dev/null \
                || { log "$n: key ${FPR[$n]} not fetched"; return 1; }
            local st; st=$(gpg --batch --status-fd 1 --verify "$f${SIG[$n]}" "$f" 2>/dev/null | grep VALIDSIG)
            echo "$st" | grep -q -E "VALIDSIG.*${FPR[$n]}" || { log "$n: signature NOT valid for ${FPR[$n]}: $st"; return 1; }
            how="signature valid: $(echo "$st" | awk '{print "signer " $3 ", primary " $NF}')" ;;
    esac
    echo "$how; sha256 $(sha256sum "$f" | cut -c1-64)" > "$f.verified"
    log "$n: $how"
}

unpack() { # lib level -> prints the build dir
    local n=$1 L=$2 f=$DL/$(basename "${URL[$1]}") d=$B/$1-$2
    if [ ! -d "$d" ]; then mkdir -p "$d.tmp" && tar -xf "$f" -C "$d.tmp" --strip-components=1 && mv "$d.tmp" "$d"; fi
    echo "$d"
}

build() {
    local n=$1 L=$2 d; d=$(unpack "$n" "$L") || return 1
    [ -e "$d/.built" ] && return 0
    [ -s "$DL/$(basename "${URL[$n]}").verified" ] || { log "$n: not verified, not built"; return 1; }
    local M="-march=x86-64-$L" t0=$SECONDS
    log "$n $L: build"
    (
    cd "$d" || exit 1
    case $n in
        zstd) make -j"$J" -C programs zstd MOREFLAGS="$M" >build.log 2>&1 ;;
        xz) ./configure --disable-shared --disable-nls --disable-doc CFLAGS="-O2 $M" >build.log 2>&1 && make -j"$J" >>build.log 2>&1 ;;
        openssl) ./Configure linux-x86_64 no-shared no-tests no-docs "$M" >build.log 2>&1 && make -j"$J" build_programs >>build.log 2>&1 ;;
        jpeg) cmake -S . -B out -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS="$M" -DENABLE_SHARED=0 >build.log 2>&1 && cmake --build out -j"$J" >>build.log 2>&1 \
                && for t in cjpeg djpeg tjbench; do [ -x out/$t ] || { f=$(ls out/$t-static out/$t* 2>/dev/null | head -1); [ -n "$f" ] && ln -sf "$(basename "$f")" out/$t; }; done; ls out | grep -E 'jpeg|tjbench' >>build.log ;;
        pixman) meson setup out -Dbuildtype=release -Ddefault_library=static -Dc_args="$M" -Dtests=disabled -Ddemos=disabled -Dgtk=disabled -Dlibpng=disabled -Dopenmp=disabled >build.log 2>&1 && ninja -C out >>build.log 2>&1 \
                && gcc -O2 "$M" -I pixman -I out/pixman "$HERE/c/pixb.c" out/pixman/libpixman-1.a -lm -lpthread -o pixb >>build.log 2>&1 ;;
        freetype) meson setup out -Dbuildtype=release -Ddefault_library=static -Dc_args="$M" -Dbrotli=disabled -Dbzip2=disabled -Dharfbuzz=disabled -Dpng=disabled -Dzlib=internal -Dtests=disabled >build.log 2>&1 && ninja -C out >>build.log 2>&1 \
                && gcc -O2 "$M" -I include "$HERE/c/ftb.c" out/libfreetype.a -lm -o ftb >>build.log 2>&1 ;;
        harfbuzz) meson setup out -Dbuildtype=release -Ddefault_library=static -Dc_args="$M" -Dcpp_args="$M" -Dglib=disabled -Dgobject=disabled -Dcairo=disabled -Dicu=disabled -Dfreetype=disabled -Dtests=disabled -Dutilities=disabled -Dbenchmark=disabled -Dintrospection=disabled -Ddocs=disabled >build.log 2>&1 && ninja -C out >>build.log 2>&1 \
                && g++ -O2 "$M" -I src -I out/src -x c "$HERE/c/hbb.c" -x none out/src/libharfbuzz.a -lm -lpthread -o hbb >>build.log 2>&1 ;;
        png) cmake -S . -B out -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS="$M" -DPNG_SHARED=OFF -DPNG_TESTS=OFF -DPNG_TOOLS=OFF >build.log 2>&1 && cmake --build out -j"$J" >>build.log 2>&1 \
                && gcc -O2 "$M" -I . -I out "$HERE/c/pngb.c" out/libpng16.a -lz -lm -o pngb >>build.log 2>&1 ;;
        pcre2) ./configure --disable-shared --enable-pcre2grep-libz=no CFLAGS="-O2 $M" >build.log 2>&1 && make -j"$J" pcre2grep >>build.log 2>&1 ;;
        dav1d) meson setup out -Dbuildtype=release -Ddefault_library=static -Dc_args="$M" -Denable_tests=false -Denable_tools=true >build.log 2>&1 && ninja -C out >>build.log 2>&1 ;;
        x264) ./configure --enable-static --disable-opencl --disable-lavf --disable-swscale --disable-ffms --disable-gpac --disable-lsmash --extra-cflags="$M" >build.log 2>&1 && make -j"$J" >>build.log 2>&1 ;;
        ffmpeg) ./configure --disable-everything --disable-doc --disable-network --disable-autodetect --disable-debug \
                --enable-decoder=h264,hevc,ffv1,mpeg4,aac,flac,mjpeg,png --enable-encoder=ffv1,mpeg4,aac,flac,mjpeg,png,rawvideo,pcm_s16le,wrapped_avframe \
                --enable-parser=h264,hevc,aac,flac,mpeg4video --enable-demuxer=mov,matroska,h264,hevc,rawvideo,yuv4mpegpipe,wav,flac,image2 --enable-muxer=matroska,null,rawvideo,yuv4mpegpipe,wav,mov \
                --enable-protocol=file,pipe --enable-filter=scale,format,null,anull,testsrc2,aresample,sine,anoisesrc --enable-indev=lavfi \
                --extra-cflags="$M" >build.log 2>&1 && make -j"$J" ffmpeg >>build.log 2>&1 ;;
        glibc) mkdir -p out && cd out && ../configure --prefix=/usr --disable-werror --disable-nscd --disable-build-nscd --disable-timezone-tools CFLAGS="-O2 -g $M" >../build.log 2>&1 && make -j"$J" >>../build.log 2>&1 ;;
        *) echo "unknown $n"; exit 1 ;;
    esac
    ) || { log "$n $L: BUILD FAILED"; tail -30 "$d/build.log"; return 1; }
    touch "$d/.built"
    log "$n $L: built in $((SECONDS - t0)) s"
}

rust_build() { # zlib-rs and libbz2-rs through flate2 / bzip2, as their crates ship them
    local L=$1; local d=$B/rsz-$L
    [ -x "$d/release/rsz" ] && return 0
    mkdir -p "$W/rsz" && cp -r "$HERE/rsz/." "$W/rsz/"
    log "rsz $L: build"
    (cd "$W/rsz" && RUSTFLAGS="-C target-cpu=x86-64-$L" CARGO_TARGET_DIR="$d" cargo +1.100.1 build --release -q) >"$W/rsz-$L.log" 2>&1 \
        || { log "rsz $L: BUILD FAILED"; tail -20 "$W/rsz-$L.log"; return 1; }
    log "rsz $L: built"
}

inputs() {
    cd "$IN" || return 1
    if [ ! -s corpus256 ]; then # Debian's programs and libraries (binary) and its documentation (text): what images carry
        { tar -cf - --sort=name -C /usr/lib/x86_64-linux-gnu . 2>/dev/null | head -c 201326592
          tar -cf - --sort=name -C /usr/share/doc . 2>/dev/null | head -c 67108864; } > corpus256
        head -c 67108864 corpus256 > corpus64
        head -c 16777216 corpus256 > corpus16
        log "corpus: $(du -h corpus256 | cut -f1)"
    fi
    if [ ! -s photo.ppm ]; then
        python3 -I - <<'PY'
import random, math
W, H = 6000, 4000  # 24 megapixels, as measurement 0175's
random.seed(7)
rows = []
with open("photo.ppm", "wb") as f:
    f.write(b"P6\n%d %d\n255\n" % (W, H))
    noise = bytes(random.getrandbits(8) for _ in range(W * 3 + 997))
    for y in range(H):
        base = bytearray(W * 3)
        for x in range(0, W * 3, 3):
            xx = x // 3
            r = 128 + 100 * math.sin(xx / 300.0 + y / 900.0)
            g = 128 + 90 * math.cos(y / 250.0 - xx / 1300.0)
            b = 128 + 80 * math.sin((xx + y) / 500.0)
            base[x] = int(r); base[x + 1] = int(g); base[x + 2] = int(b)
        off = (y * 131) % 997
        f.write(bytes((base[i] + (noise[i + off] & 31) - 16) & 255 for i in range(W * 3)))
PY
        log "photo.ppm made"
    fi
    [ -s corpus256.zst ] || zstd -q -3 -T0 corpus256 -o corpus256.zst
    [ -s corpus64.xz ] || xz -6 -T0 -k -c corpus64 > corpus64.xz
    [ -s corpus64.zz ] || python3 -I -c 'import zlib,sys; open("corpus64.zz","wb").write(zlib.compress(open("corpus64","rb").read(),6))'
    [ -s corpus16.bz2 ] || python3 -I -c 'import bz2; open("corpus16.bz2","wb").write(bz2.compress(open("corpus16","rb").read(),9))'
    [ -s photo.png ] || python3 -I -c '
import zlib, struct
f = open("photo.ppm", "rb"); f.readline(); w, h = map(int, f.readline().split()); f.readline(); px = f.read()
raw = b"".join(b"\x04" + px[y*w*3:(y+1)*w*3] for y in range(h))  # Paeth filter type on every row
def chunk(t, d): return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
open("photo.png", "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))'
    log "inputs ready: $(ls -la "$IN" | tr '\n' ' ')"
}

case ${1:-} in
    fetch) shift; for n in "$@"; do fetch "$n"; done ;;
    build) shift; for n in "$@"; do
               if [ "$n" = rsz ]; then rust_build v2 && rust_build v3; else build "$n" v2 && build "$n" v3; fi; done ;;
    inputs) inputs ;;
    run) shift; python3 -I "$HERE/ab.py" run "$@" ;;
    judge) shift; python3 -I "$HERE/ab.py" judge "$@" ;;
    *) echo "usage"; exit 2 ;;
esac
```

## `run1.sh`

```sh
#!/bin/bash
# batch 1: fetch, build, inputs, then the A/B runs
H=$(cd "$(dirname "$0")" && pwd)
W=/var/tmp/isav3; mkdir -p $W/out
nproc; cat /proc/loadavg; grep -m1 'model name' /proc/cpuinfo; gcc --version | head -1
bash $H/libs.sh fetch zstd xz openssl jpeg pixman
bash $H/libs.sh build rsz &
bash $H/libs.sh build zstd xz openssl jpeg pixman
wait
bash $H/libs.sh inputs
[ -s $W/in/photo.jpg ] || $W/build/jpeg-v3/out/cjpeg -quality 90 -outfile $W/in/photo.jpg $W/in/photo.ppm
# proof of the levels: 256-bit (ymm) instructions and BMI2 shifts in each binary
for b in zstd-v2/programs/zstd zstd-v3/programs/zstd xz-v2/src/xz/xz xz-v3/src/xz/xz openssl-v2/apps/openssl openssl-v3/apps/openssl jpeg-v2/out/djpeg jpeg-v3/out/djpeg pixman-v2/pixb pixman-v3/pixb rsz-v2/release/rsz rsz-v3/release/rsz; do
  f=$W/build/$b; [ -x $f ] || continue
  objdump -d --no-show-raw-insn $f > /tmp/isav3-dis.$$ 2>/dev/null
  echo "$b size=$(stat -c %s $f) ymm=$(grep -c ymm /tmp/isav3-dis.$$) shlx/sarx/shrx=$(grep -c -E '\s(shlx|sarx|shrx|rorx)\s' /tmp/isav3-dis.$$) andn/blsr=$(grep -c -E '\s(andn|blsr|blsi|tzcnt|lzcnt)\s' /tmp/isav3-dis.$$) vfmadd=$(grep -c vfmadd /tmp/isav3-dis.$$) insns=$(wc -l < /tmp/isav3-dis.$$)"
done; rm -f /tmp/isav3-dis.$$
python3 -I $H/ab.py run $H/cases1.tsv $W/out/batch1.tsv
python3 -I $H/ab.py judge $W/out/batch1.tsv
cp $W/out/batch1.tsv $H/../scratch-isa-out-batch1.tsv 2>/dev/null; cat /proc/loadavg
```

## `cases1.tsv`

```text
# name	rounds	command ({L} = v2 or v3)
aa:zstd-3	8	/var/tmp/isav3/build/zstd-{L}/programs/zstd -q -T1 -3 -c /var/tmp/isav3/in/corpus256 >/dev/null
zstd-3	10	/var/tmp/isav3/build/zstd-{L}/programs/zstd -q -T1 -3 -c /var/tmp/isav3/in/corpus256 >/dev/null
zstd-19	8	/var/tmp/isav3/build/zstd-{L}/programs/zstd -q -T1 -19 -c /var/tmp/isav3/in/corpus16 >/dev/null
zstd-d	10	for i in 1 2 3; do /var/tmp/isav3/build/zstd-{L}/programs/zstd -q -d -c /var/tmp/isav3/in/corpus256.zst >/dev/null; done
xz-6	8	/var/tmp/isav3/build/xz-{L}/src/xz/xz -q -T1 -6 -c /var/tmp/isav3/in/corpus16 >/dev/null
xz-d	10	/var/tmp/isav3/build/xz-{L}/src/xz/xz -q -d -c /var/tmp/isav3/in/corpus64.xz >/dev/null
openssl-sha256	10	/var/tmp/isav3/build/openssl-{L}/apps/openssl dgst -sha256 /var/tmp/isav3/in/corpus256 >/dev/null
openssl-sha512	10	/var/tmp/isav3/build/openssl-{L}/apps/openssl dgst -sha512 /var/tmp/isav3/in/corpus256 >/dev/null
openssl-sha3-256	10	/var/tmp/isav3/build/openssl-{L}/apps/openssl dgst -sha3-256 /var/tmp/isav3/in/corpus256 >/dev/null
openssl-aes256ctr	10	/var/tmp/isav3/build/openssl-{L}/apps/openssl enc -aes-256-ctr -K 0000000000000000000000000000000000000000000000000000000000000007 -iv 00000000000000000000000000000003 -in /var/tmp/isav3/in/corpus256 -out /dev/null
openssl-chacha20	10	/var/tmp/isav3/build/openssl-{L}/apps/openssl enc -chacha20 -K 0000000000000000000000000000000000000000000000000000000000000007 -iv 00000000000000000000000000000003 -in /var/tmp/isav3/in/corpus256 -out /dev/null
jpeg-decode	10	for i in 1 2 3; do /var/tmp/isav3/build/jpeg-{L}/out/djpeg -outfile /dev/null /var/tmp/isav3/in/photo.jpg; done
jpeg-encode	10	/var/tmp/isav3/build/jpeg-{L}/out/cjpeg -quality 90 -outfile /dev/null /var/tmp/isav3/in/photo.ppm
aa:pixman-over	8	/var/tmp/isav3/build/pixman-{L}/pixb over 400 >/dev/null
pixman-over	10	/var/tmp/isav3/build/pixman-{L}/pixb over 400 >/dev/null
pixman-over-mask	10	/var/tmp/isav3/build/pixman-{L}/pixb over_mask 300 >/dev/null
pixman-src	10	/var/tmp/isav3/build/pixman-{L}/pixb src 1000 >/dev/null
pixman-bilinear	10	/var/tmp/isav3/build/pixman-{L}/pixb bilinear 60 >/dev/null
pixman-fill-mask	10	/var/tmp/isav3/build/pixman-{L}/pixb fill 400 >/dev/null
pixman-gradient	10	/var/tmp/isav3/build/pixman-{L}/pixb gradient 60 >/dev/null
zlibrs-deflate6	10	/var/tmp/isav3/build/rsz-{L}/release/rsz deflate6 /var/tmp/isav3/in/corpus16 2 >/dev/null
zlibrs-deflate1	10	/var/tmp/isav3/build/rsz-{L}/release/rsz deflate1 /var/tmp/isav3/in/corpus64 1 >/dev/null
zlibrs-inflate	10	/var/tmp/isav3/build/rsz-{L}/release/rsz inflate /var/tmp/isav3/in/corpus64.zz 3 >/dev/null
bzip2rs-compress	8	/var/tmp/isav3/build/rsz-{L}/release/rsz bzip2 /var/tmp/isav3/in/corpus16 1 >/dev/null
bzip2rs-decompress	10	/var/tmp/isav3/build/rsz-{L}/release/rsz bunzip2 /var/tmp/isav3/in/corpus16.bz2 2 >/dev/null
```

## `run2.sh`

```sh
#!/bin/bash
# batch 2: glibc, FreeType, HarfBuzz, libpng, PCRE2, x264, FFmpeg, dav1d; the jpeg tools; longer reruns
H=$(cd "$(dirname "$0")" && pwd)
W=/var/tmp/isav3; B=$W/build; IN=$W/in; mkdir -p $W/out
cat /proc/loadavg
bash $H/libs.sh fetch freetype harfbuzz png pcre2 x264 ffmpeg dav1d glibc
rm -f $B/jpeg-v2/.built $B/jpeg-v3/.built
bash $H/libs.sh build rsz jpeg freetype harfbuzz png pcre2 x264 ffmpeg dav1d
bash $H/libs.sh build glibc &
GPID=$!
ls $B/jpeg-v3/out | head -40
[ -s $IN/photo.jpg ] || $B/jpeg-v3/out/cjpeg -quality 90 -outfile $IN/photo.jpg $IN/photo.ppm
ls -la $IN/photo.jpg
# fonts and texts: HarfBuzz's own perf set where the tarball has it, else Debian's DejaVu
ls $B/harfbuzz-v3/perf/fonts $B/harfbuzz-v3/perf/texts 2>&1 | head -20
FONT=$(ls /usr/share/fonts/truetype/dejavu/DejaVuSans.ttf 2>/dev/null || find /usr/share/fonts -name '*.ttf' | sort | head -1); echo "font $FONT"
ARFONT=$(ls $B/harfbuzz-v3/perf/fonts/Amiri-Regular.ttf 2>/dev/null); ARTEXT=$(ls $B/harfbuzz-v3/perf/texts/fa-thelittleprince.txt 2>/dev/null)
ENTEXT=$(ls $B/harfbuzz-v3/perf/texts/en-thelittleprince.txt 2>/dev/null || echo /usr/share/common-licenses/GPL-3)
CJK=$(find /usr/share/fonts -iname '*cjk*' -o -iname '*noto*sans*.ttf' 2>/dev/null | sort | head -1); echo "cjk/noto $CJK; ar $ARFONT $ARTEXT; en $ENTEXT"
# video inputs: a 1080p clip from FFmpeg's own test source, as raw y4m, then H.264 by x264
[ -s $IN/clip.y4m ] || $B/ffmpeg-v3/ffmpeg -hide_banner -loglevel error -f lavfi -i testsrc2=size=1920x1080:rate=30 -frames:v 120 -pix_fmt yuv420p $IN/clip.y4m
[ -s $IN/clip.264 ] || $B/x264-v3/x264 --quiet --preset medium --crf 23 -o $IN/clip.264 $IN/clip.y4m
[ -s $IN/clip.ffv1.mkv ] || $B/ffmpeg-v3/ffmpeg -hide_banner -loglevel error -i $IN/clip.y4m -c:v ffv1 -level 3 -threads 1 $IN/clip.ffv1.mkv
[ -s $IN/noise.wav ] || $B/ffmpeg-v3/ffmpeg -hide_banner -loglevel error -f lavfi -i "anoisesrc=d=60:c=pink:r=48000:a=0.3" -ac 2 $IN/noise.wav
command -v ffmpeg && ffmpeg -hide_banner -encoders 2>/dev/null | grep -i av1
[ -s $IN/clip.ivf ] || { command -v ffmpeg >/dev/null && ffmpeg -hide_banner -loglevel error -i $IN/clip.y4m -c:v libsvtav1 -preset 8 -crf 35 $IN/clip.ivf 2>&1 | tail -2 || ffmpeg -hide_banner -loglevel error -i $IN/clip.y4m -c:v libaom-av1 -cpu-used 8 -crf 35 $IN/clip.ivf; }
[ -s $IN/clip.ivf ] || { command -v ffmpeg >/dev/null && ffmpeg -hide_banner -loglevel error -i $IN/clip.y4m -c:v libaom-av1 -cpu-used 8 -crf 35 $IN/clip.ivf; }
ls -la $IN
for b in jpeg-v2/out/djpeg jpeg-v3/out/djpeg freetype-v2/ftb freetype-v3/ftb harfbuzz-v2/hbb harfbuzz-v3/hbb png-v2/pngb png-v3/pngb pcre2-v2/pcre2grep pcre2-v3/pcre2grep x264-v2/x264 x264-v3/x264 ffmpeg-v2/ffmpeg ffmpeg-v3/ffmpeg dav1d-v2/out/tools/dav1d dav1d-v3/out/tools/dav1d; do
  f=$B/$b; [ -e $f ] || { echo "$b missing"; continue; }; f=$(readlink -f $f)
  objdump -d --no-show-raw-insn $f > /tmp/isav3-dis.$$ 2>/dev/null
  echo "$b size=$(stat -c %s $f) ymm=$(grep -c ymm /tmp/isav3-dis.$$) bmi2=$(grep -c -E '\s(shlx|sarx|shrx|rorx|bzhi|pdep|pext)\s' /tmp/isav3-dis.$$) vfmadd=$(grep -c vfmadd /tmp/isav3-dis.$$) insns=$(wc -l < /tmp/isav3-dis.$$)"
done; rm -f /tmp/isav3-dis.$$
K=$(printf '%064d' 7); IV=$(printf '%032d' 3)
cat > $W/out/cases2.tsv <<EOC
jpeg-decode	12	for i in 1 2 3 4; do $B/jpeg-{L}/out/djpeg -outfile /dev/null $IN/photo.jpg; done
jpeg-encode	12	for i in 1 2; do $B/jpeg-{L}/out/cjpeg -quality 90 -outfile /dev/null $IN/photo.ppm; done
freetype-hinted	12	$B/freetype-{L}/ftb $FONT 6 1
freetype-unhinted	12	$B/freetype-{L}/ftb $FONT 6 0
harfbuzz-latin	12	$B/harfbuzz-{L}/hbb $FONT $ENTEXT 40
harfbuzz-arabic	12	$B/harfbuzz-{L}/hbb ${ARFONT:-$FONT} ${ARTEXT:-$ENTEXT} 10
png-decode	12	$B/png-{L}/pngb decode $IN/photo.png 3
png-encode	10	$B/png-{L}/pngb encode $IN/photo.png 1
pcre2-grep	12	for p in '[A-Z][a-z]+ing\b' '(?i)error|warning|fatal' '\d{4}-\d{2}-\d{2}' 'lib[a-z0-9_]+\.so\.\d+'; do $B/pcre2-{L}/pcre2grep -c -a "\$p" $IN/corpus64 >/dev/null; done
x264-encode	10	$B/x264-{L}/x264 --quiet --threads 1 --preset medium --crf 23 -o /dev/null $IN/clip.y4m
ffmpeg-h264-decode	12	$B/ffmpeg-{L}/ffmpeg -hide_banner -loglevel error -threads 1 -i $IN/clip.264 -f null -
ffmpeg-ffv1-encode	10	$B/ffmpeg-{L}/ffmpeg -hide_banner -loglevel error -i $IN/clip.y4m -frames:v 60 -c:v ffv1 -level 3 -threads 1 -f null -
ffmpeg-ffv1-decode	12	$B/ffmpeg-{L}/ffmpeg -hide_banner -loglevel error -threads 1 -i $IN/clip.ffv1.mkv -f null -
ffmpeg-scale	12	$B/ffmpeg-{L}/ffmpeg -hide_banner -loglevel error -threads 1 -i $IN/clip.y4m -vf scale=1280:720:flags=bicubic,format=rgb24 -f null -
ffmpeg-aac-encode	12	$B/ffmpeg-{L}/ffmpeg -hide_banner -loglevel error -threads 1 -i $IN/noise.wav -c:a aac -b:a 192k -f null -
ffmpeg-flac-encode	12	$B/ffmpeg-{L}/ffmpeg -hide_banner -loglevel error -threads 1 -i $IN/noise.wav -c:a flac -compression_level 8 -f null -
dav1d-decode	12	[ -s $IN/clip.ivf ] && $B/dav1d-{L}/out/tools/dav1d -q --threads 1 -i $IN/clip.ivf -o /dev/null --muxer null
zstd-19	16	$B/zstd-{L}/programs/zstd -q -T1 -19 -c $IN/corpus16 >/dev/null
zstd-15	16	$B/zstd-{L}/programs/zstd -q -T1 -15 -c $IN/corpus16 >/dev/null
zstd-3	16	for i in 1 2 3; do $B/zstd-{L}/programs/zstd -q -T1 -3 -c $IN/corpus256 >/dev/null; done
xz-6	12	$B/xz-{L}/src/xz/xz -q -T1 -6 -c $IN/corpus16 >/dev/null
xz-d	16	for i in 1 2 3 4; do $B/xz-{L}/src/xz/xz -q -d -c $IN/corpus64.xz >/dev/null; done
openssl-sha256	16	for i in 1 2 3 4 5; do $B/openssl-{L}/apps/openssl dgst -sha256 $IN/corpus256 >/dev/null; done
openssl-sha3-256	12	for i in 1 2; do $B/openssl-{L}/apps/openssl dgst -sha3-256 $IN/corpus256 >/dev/null; done
zlibrs-deflate6	12	$B/rsz-{L}/release/rsz deflate6 $IN/corpus16 2 >/dev/null
zlibrs-deflate1	12	$B/rsz-{L}/release/rsz deflate1 $IN/corpus64 1 >/dev/null
zlibrs-inflate	12	$B/rsz-{L}/release/rsz inflate $IN/corpus64.zz 3 >/dev/null
bzip2rs-compress	10	$B/rsz-{L}/release/rsz bzip2 $IN/corpus16 1 >/dev/null
bzip2rs-decompress	12	$B/rsz-{L}/release/rsz bunzip2 $IN/corpus16.bz2 2 >/dev/null
pixman-over-mask	16	$B/pixman-{L}/pixb over_mask 600 >/dev/null
pixman-gradient	16	$B/pixman-{L}/pixb gradient 120 >/dev/null
openssl-aes256gcm-chacha	12	for i in 1 2 3; do $B/openssl-{L}/apps/openssl enc -aes-256-ctr -K $K -iv $IV -in $IN/corpus256 -out /dev/null; $B/openssl-{L}/apps/openssl enc -chacha20 -K $K -iv $IV -in $IN/corpus256 -out /dev/null; done
EOC
python3 -I $H/ab.py run $W/out/cases2.tsv $W/out/batch2.tsv
python3 -I $H/ab.py judge $W/out/batch2.tsv
# openssl speed: public-key operations, a fixed time each, so its own rate is the number
for r in 1 2 3 4; do for L in v2 v3; do [ $((r % 2)) -eq 0 ] && L=$([ $L = v2 ] && echo v3 || echo v2)
  $B/openssl-$L/apps/openssl speed -mr -seconds 3 rsa2048 ecdsap256 ed25519 2>/dev/null | grep -E '^\+F' | sed "s/^/$L round $r /"; done; done
wait $GPID
echo "glibc build exit $?"
bash $H/glibc.sh
cat /proc/loadavg
```

## `ab.py`

```python
#!/usr/bin/env python3
"""A/B (and A/A) timing of commands built for two ISA levels, interleaved.

Usage: ab.py run <cases.tsv> <out.tsv> [<case-name>...]
       ab.py judge <out.tsv> [<least-change>]

cases.tsv: name <TAB> rounds <TAB> command template (bash), where {L} is replaced
by the level (v2 or v3) and {A} by the arm name. A line "aa:" before the name runs
the v3 command twice (arms v3 and v3b) instead: the noise of the method.

Per round both arms run once; the arm going first alternates (A B, B A, ...).
Measured per run: processor time (user + system of the child and every
descendant it waited for, from wait4's rusage) and wall time.

The statistic is benchgate's (atomos-ci bench::statistics, commit 21e9ffc66):
Hodges-Lehmann factor of the log times (median of all pairwise differences,
exponentiated) with the exact Mann-Whitney interval at 99 % (Bauer 1972).
factor < 1 means v3 takes less processor time than v2.
"""
import math
import os
import subprocess
import sys
import time


def run_once(cmd):
    start = time.monotonic()
    proc = subprocess.Popen(["bash", "-c", cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = proc.stdout.read()
    _, status, ru = os.wait4(proc.pid, 0)
    wall = time.monotonic() - start
    code = os.waitstatus_to_exitcode(status)
    return ru.ru_utime + ru.ru_stime, ru.ru_utime, ru.ru_stime, wall, code, out


def load_cases(path):
    cases = []
    with open(path) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            name, rounds, template = line.split("\t", 2)
            aa = name.startswith("aa:")
            cases.append((name, int(rounds), template, aa))
    return cases


def cmd_run(cases_path, out_path, only):
    cases = load_cases(cases_path)
    new = not os.path.exists(out_path)
    with open(out_path, "a") as out:
        if new:
            out.write("case\tround\tarm\torder\tcpu_s\tuser_s\tsys_s\twall_s\texit\tload1\tnote\n")
        for name, rounds, template, aa in cases:
            if only and name not in only:
                continue
            arms = [("v3", "v3"), ("v3b", "v3")] if aa else [("v2", "v2"), ("v3", "v3")]
            # one untimed warm-up of each arm: page cache, lazy binding
            for arm, level in arms:
                run_once(template.replace("{L}", level).replace("{A}", arm))
            for r in range(rounds):
                order = arms if r % 2 == 0 else list(reversed(arms))
                for pos, (arm, level) in enumerate(order):
                    load = open("/proc/loadavg").read().split()[0]
                    cpu, user, sys_, wall, code, text = run_once(
                        template.replace("{L}", level).replace("{A}", arm))
                    note = text.decode(errors="replace").strip().splitlines()[-1][:300].replace("\t", " ") if text.strip() else ""
                    out.write(f"{name}\t{r}\t{arm}\t{pos}\t{cpu:.4f}\t{user:.4f}\t{sys_:.4f}\t{wall:.4f}\t{code}\t{load}\t{note}\n")
                    out.flush()
                    if code != 0:
                        sys.stderr.write(f"{name} {arm} round {r} exit {code}\n{text[-2000:].decode(errors='replace')}\n")
            judge_one(out_path, name)


def arrangements(n, m):
    width = n * m + 1
    rows = [[1] + [0] * (width - 1) for _ in range(m + 1)]
    for _ in range(n):
        nxt = [[1] + [0] * (width - 1)]
        for j in range(1, m + 1):
            row = []
            for u in range(width):
                beaten = rows[j][u - j] if u >= j else 0
                row.append(beaten + nxt[j - 1][u])
            nxt.append(row)
        rows = nxt
    return rows[m]


def interval(n, m, confidence=0.99):
    counts = arrangements(n, m)
    total = sum(counts)
    tail = (1 - confidence) / 2
    below, rank = 0.0, 0
    for u, c in enumerate(counts[: n * m // 2]):
        nxt = below + c / total
        if nxt > tail:
            break
        below, rank = nxt, u + 1
    rank = max(rank, 1) - 1
    outside = 2 * counts[0] / total if rank == 0 else 2 * below
    return rank, 1 - outside


def median(v):
    v = sorted(v)
    k = len(v) // 2
    return v[k] if len(v) % 2 else (v[k - 1] + v[k]) / 2


def compared(before, cand, confidence=0.99):
    diffs = sorted(math.log(c) - math.log(b) for c in cand for b in before)
    rank, attained = interval(len(cand), len(before), confidence)
    return math.exp(median(diffs)), math.exp(diffs[rank]), math.exp(diffs[len(diffs) - 1 - rank]), attained


def signed_rank_interval(d, confidence=0.99):
    """Paired reading: the Hodges-Lehmann estimate of the within-round log ratio
    (median of the Walsh averages) and its exact Wilcoxon signed-rank interval."""
    n = len(d)
    walsh = sorted((d[i] + d[j]) / 2 for i in range(n) for j in range(i, n))
    total = n * (n + 1) // 2
    counts = [1] + [0] * total
    for k in range(1, n + 1):
        for s_ in range(total, k - 1, -1):
            counts[s_] += counts[s_ - k]
    alpha = (1 - confidence) / 2
    cum, c = 0, -1
    for s_ in range(total + 1):
        if (cum + counts[s_]) / 2 ** n > alpha:
            break
        cum += counts[s_]
        c = s_
    k = c + 1
    if k < 1:
        return math.exp(median(walsh)), float("nan"), float("nan")
    return math.exp(median(walsh)), math.exp(walsh[k - 1]), math.exp(walsh[len(walsh) - k])


def rows_of(out_path):
    rows = []
    with open(out_path) as f:
        next(f)
        for line in f:
            p = line.rstrip("\n").split("\t")
            rows.append(p)
    return rows


def judge_one(out_path, name, least=0.05):
    rows = [r for r in rows_of(out_path) if r[0] == name and r[8] == "0"]
    arms = sorted({r[2] for r in rows})
    if len(arms) != 2:
        print(f"{name}: arms {arms}, not judged")
        return
    a, b = ("v2", "v3") if "v2" in arms else ("v3", "v3b")
    for col, label in ((4, "cpu"), (7, "wall")):
        xa = [float(r[col]) for r in rows if r[2] == a]
        xb = [float(r[col]) for r in rows if r[2] == b]
        if len(xa) < 2 or len(xb) < 2 or min(xa + xb) <= 0:
            print(f"{name} {label}: too few runs")
            continue
        f, lo, hi, conf = compared(xa, xb)
        verdict = "v3 faster" if hi < 1 / (1 + least) else ("v3 slower" if lo > 1 + least else "within the line")
        sa = (max(xa) - min(xa)) / median(xa)
        sb = (max(xb) - min(xb)) / median(xb)
        rounds = {}
        for r in rows:
            rounds.setdefault(r[1], {})[r[2]] = float(r[col])
        d = [math.log(v[b]) - math.log(v[a]) for v in rounds.values() if a in v and b in v and v[a] > 0 and v[b] > 0]
        pf, plo, phi = signed_rank_interval(d) if len(d) >= 6 else (float("nan"),) * 3
        mins = min(xb) / min(xa)
        print(f"{name}\t{label}\tpaired x{pf:.4f} [{plo:.4f}, {phi:.4f}]\tmin-ratio x{mins:.4f}")
        print(f"{name}\t{label}\t{b}/{a}\tx{f:.4f}\t[{lo:.4f}, {hi:.4f}] @{conf:.3f}\tmedian {a} {median(xa):.4f}s {b} {median(xb):.4f}s\tn={len(xa)}/{len(xb)}\tspread {sa:.1%}/{sb:.1%}\t{verdict if label == 'cpu' else ''}")
    sys.stdout.flush()


def main():
    if sys.argv[1] == "run":
        cmd_run(sys.argv[2], sys.argv[3], set(sys.argv[4:]))
    elif sys.argv[1] == "judge":
        least = float(sys.argv[3]) if len(sys.argv) > 3 else 0.05
        names = []
        for r in rows_of(sys.argv[2]):
            if r[0] not in names:
                names.append(r[0])
        for n in names:
            judge_one(sys.argv[2], n, least)
    elif sys.argv[1] == "selftest":
        assert arrangements(3, 4) == [1, 1, 2, 3, 4, 4, 5, 4, 4, 3, 2, 1, 1]
        print(interval(6, 6), interval(12, 12), interval(20, 20))


if __name__ == "__main__":
    main()
```

## `c/pixb.c`

```c
/* pixman operations a compositor and cairo use, fixed work, one thread. */
#include <pixman.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static pixman_image_t *img(int w, int h, pixman_format_code_t f, unsigned seed) {
    pixman_image_t *i = pixman_image_create_bits(f, w, h, NULL, 0);
    uint32_t *d = pixman_image_get_data(i); int n = pixman_image_get_stride(i) / 4 * h;
    for (int k = 0; k < n; k++) { seed = seed * 1103515245u + 12345u; d[k] = seed ^ (k * 2654435761u); }
    return i;
}
int main(int argc, char **argv) {
    const char *op = argv[1]; int reps = atoi(argv[2]);
    int W = 1920, H = 1080;
    pixman_image_t *dst = img(W, H, PIXMAN_a8r8g8b8, 1), *src = img(W, H, PIXMAN_a8r8g8b8, 2);
    pixman_image_t *mask = img(W, H, PIXMAN_a8, 3);
    for (int r = 0; r < reps; r++) {
        if (!strcmp(op, "over")) pixman_image_composite32(PIXMAN_OP_OVER, src, NULL, dst, 0,0,0,0,0,0,W,H);
        else if (!strcmp(op, "over_mask")) pixman_image_composite32(PIXMAN_OP_OVER, src, mask, dst, 0,0,0,0,0,0,W,H);
        else if (!strcmp(op, "src")) pixman_image_composite32(PIXMAN_OP_SRC, src, NULL, dst, 0,0,0,0,0,0,W,H);
        else if (!strcmp(op, "bilinear")) {
            pixman_transform_t t; pixman_transform_init_scale(&t, pixman_double_to_fixed(0.7), pixman_double_to_fixed(0.7));
            pixman_image_set_transform(src, &t); pixman_image_set_filter(src, PIXMAN_FILTER_BILINEAR, NULL, 0);
            pixman_image_composite32(PIXMAN_OP_OVER, src, NULL, dst, 0,0,0,0,0,0,W,H);
        } else if (!strcmp(op, "fill")) { pixman_color_t c = {0x1000,0x8000,0xf000,0xc000};
            pixman_image_t *s = pixman_image_create_solid_fill(&c);
            pixman_image_composite32(PIXMAN_OP_OVER, s, mask, dst, 0,0,0,0,0,0,W,H); pixman_image_unref(s); }
        else if (!strcmp(op, "gradient")) { pixman_point_fixed_t p1={0,0}, p2={pixman_int_to_fixed(W),pixman_int_to_fixed(H)};
            pixman_gradient_stop_t st[2]={{0,{0,0,0,0xffff}},{pixman_int_to_fixed(1),{0xffff,0x8000,0x1000,0x8000}}};
            pixman_image_t *g = pixman_image_create_linear_gradient(&p1,&p2,st,2);
            pixman_image_composite32(PIXMAN_OP_OVER, g, NULL, dst, 0,0,0,0,0,0,W,H); pixman_image_unref(g); }
        else { fprintf(stderr, "op?\n"); return 2; }
    }
    printf("%08x\n", pixman_image_get_data(dst)[12345]);
    return 0;
}
```

## `c/ftb.c`

```c
/* FreeType: load and render every glyph of a font at several sizes, fixed work. */
#include <ft2build.h>
#include FT_FREETYPE_H
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    FT_Library lib; FT_Face face; int reps = atoi(argv[2]); int hint = argc > 3 ? atoi(argv[3]) : 1;
    if (FT_Init_FreeType(&lib) || FT_New_Face(lib, argv[1], 0, &face)) return 1;
    unsigned long sum = 0; int sizes[] = {11, 14, 20, 32, 48};
    for (int r = 0; r < reps; r++)
        for (int s = 0; s < 5; s++) {
            FT_Set_Pixel_Sizes(face, 0, sizes[s]);
            for (FT_UInt g = 0; g < (FT_UInt)face->num_glyphs; g++) {
                if (FT_Load_Glyph(face, g, hint ? FT_LOAD_DEFAULT : FT_LOAD_NO_HINTING)) continue;
                if (FT_Render_Glyph(face->glyph, FT_RENDER_MODE_NORMAL)) continue;
                sum += face->glyph->bitmap.rows * face->glyph->bitmap.width;
            }
        }
    printf("%lu\n", sum); return 0;
}
```

## `c/hbb.c`

```c
/* HarfBuzz: shape every line of a text with a font, fixed work. */
#include <hb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
    hb_blob_t *blob = hb_blob_create_from_file(argv[1]); hb_face_t *face = hb_face_create(blob, 0);
    hb_font_t *font = hb_font_create(face); int reps = atoi(argv[3]);
    FILE *f = fopen(argv[2], "r"); static char text[1 << 24]; size_t n = fread(text, 1, sizeof text - 1, f); text[n] = 0; fclose(f);
    hb_buffer_t *buf = hb_buffer_create(); unsigned long glyphs = 0;
    for (int r = 0; r < reps; r++) {
        char *line = text;
        while (*line) {
            char *end = strchr(line, '\n'); int len = end ? (int)(end - line) : (int)strlen(line);
            hb_buffer_clear_contents(buf); hb_buffer_add_utf8(buf, line, len, 0, len);
            hb_buffer_guess_segment_properties(buf); hb_shape(font, buf, NULL, 0);
            glyphs += hb_buffer_get_length(buf); line = end ? end + 1 : line + len;
        }
    }
    printf("%lu\n", glyphs); return 0;
}
```

## `c/pngb.c`

```c
/* libpng: decode (and encode) a large RGB image with the simplified API, fixed work. */
#include <png.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
    int reps = atoi(argv[3]); unsigned long sum = 0;
    for (int r = 0; r < reps; r++) {
        png_image im; memset(&im, 0, sizeof im); im.version = PNG_IMAGE_VERSION;
        if (!png_image_begin_read_from_file(&im, argv[2])) return 1;
        im.format = PNG_FORMAT_RGB; png_bytep b = malloc(PNG_IMAGE_SIZE(im));
        if (!png_image_finish_read(&im, NULL, b, 0, NULL)) return 1;
        sum += b[12345];
        if (!strcmp(argv[1], "encode")) { png_image o = im; o.opaque = NULL;
            if (!png_image_write_to_file(&o, "/dev/null", 0, b, 0, NULL)) return 1; }
        free(b); png_image_free(&im);
    }
    printf("%lu\n", sum); return 0;
}
```

## The image editor's runs

```sh
# the drag's own per-slider table (busiest thread's processor time per frame), four runs a level, interleaved
for r in 1 2 3 4; do for L in $([ $((r % 2)) -eq 1 ] && echo "v2 v3" || echo "v3 v2"); do
  $E/atomos-image-viewer-model-measurements-$L $T a_slider_drag_is_timed_in_the_processor_time_of_its_threads > $W/out/drag-$L-$r.txt 2>&1
  echo "drag $L $r exit $? load $(cut -d' ' -f1 /proc/loadavg)"; grep -E '^\|' $W/out/drag-$L-$r.txt; done; done
```

with `T="--ignored --exact --nocapture --test-threads=1"` and `$E` the directory of the test programs built by (the loop was stopped after three runs a level)

```sh
  export RUSTFLAGS="-C target-cpu=x86-64-$L" CFLAGS_x86_64_unknown_linux_gnu="-march=x86-64-$L" CARGO_TARGET_DIR=$W/ws-$L
    exe=$(cargo test --release -p $1 --test $2 --no-run 2>&1 | sed -n 's/.*Executable .*(\(.*\))$/\1/p' | tail -1)
```

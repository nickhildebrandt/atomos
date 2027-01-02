# 0385 -- A library's interface held to real libraries

**Date:** 2026-12-25
**Question:** Does the interface digest a recipe that links a library is
keyed by (`atomos_recipe::artefact`, `atomos_image::elf::interface`) hold
on real libraries -- a program linked against either of two builds with
one interface digest is the same bytes -- and what does it cost in builds
it asks for needlessly? basebuildplan §3.2's probes were one C library of
five symbols; 02-recipekeys asks for zlib-rs, libpng, OpenSSL and GLib with
LLVM 23 and GCC 16, and whether `llvm-ifs` stubs stay rejected.
**Answer:** **It holds on all four, and it found one hole, now closed.**
In 224 cases on real libraries -- four libraries, seven pairs of builds,
two linkers, PIE and not, in two views -- an equal interface digest never
linked two different programs; a changed function body kept the digest and
the program in 32 of 32 cases. An object of the second kind with no dynamic
segment -- an `llvm-ifs` stub -- was read as an interface of four empty
lines, and two stubs that differ in a data object's size had one digest and
linked two programs; the reader now holds such an object whole
(`elf::library`). `llvm-ifs` stubs drop every symbol version and change
every program that binds a versioned symbol: they stay rejected.

## Setup

- atomos-build13 (64 processors, Debian 13, kernel 6.12.122), the lane's
  tree at the interface reader of 02-recipekeys.
- LLVM 23.1.8 (Clang, lld, `llvm-ifs`), the release archive's SHA-256 equal
  to its published digest and its attestation's signature checked against
  its leaf certificate (the chain to Sigstore's root not: no client on the
  machines); GCC 16.2.0 from its signed release, built `--disable-bootstrap
  --enable-default-pie`, with Debian's binutils 2.44 (BFD).
- Each library built four ways with each compiler (32 builds): the line's
  profile at `-O2`; at `-O1`; at `-O2` with one statement added to one
  exported function's body; the previous point release at `-O2`.
  zlib-rs 0.6.10 and 0.6.9 as its plan builds it, libpng 1.6.59 and 1.6.58
  by CMake, OpenSSL 3.5.10 and 3.5.9 with the recipe's 39 switches, GLib
  2.90.3 and 2.90.2 by meson. Debug information separated as the plan does.
- One program per library -- GLib's reads five data objects, so copy
  relocations are made -- linked by GCC with BFD and by Clang with lld, PIE
  and not, against each build at one path.
- Read by the ignored test `interface_probe` (`ATOMOS_INTERFACE_PROBE`),
  over two views of each install tree: the recipe's outputs, and those
  without their programs (what a recipe that links reads).

### Directories

Everything lies under one working directory, `W=/srv/work/slots/<user>/rkprobe`:

| Path | What |
| --- | --- |
| `$W/dl/` | the downloads and their signatures |
| `$W/llvm23/`, `$W/gcc16/` | the two toolchains |
| `$W/b/<library>/src`, `$W/b/<library>/build` | the one source and build directory every build of a library ran in, so that paths in its objects are alike |
| `$W/out/<library>/<compiler>-<variant>/usr/...` | each build's install tree (`DESTDIR`); compiler `gcc` or `clang`, variant `o2`, `o1`, `patch` or `prev` |
| `$W/debug/<library>/<compiler>-<variant>/` | the debug information separated from it |
| `$W/fix/tree`, `$W/fix/program.c` | the one place a program was linked from: the build copied there before each link |
| `$W/programs/<library>/<compiler>-<variant>.<gcc\|clang>.<pie\|nopie>` | each program |
| `$W/views/<outputs\|linked>/<library>/<compiler>-<variant>/` | a view of an install tree, laid by hard links |
| `$W/probe-<view>/<library>.<pair>.<gcc\|clang>.<pie\|nopie>/{a/,b/,a.program,b.program}` | one case of the probe: two views and the program linked against each |

The pairs are, for each compiler, `<compiler>-opt` (`o2` against `o1`),
`<compiler>-patch` (`o2` against `patch`) and `<compiler>-release` (`prev`
against `o2`), and `gcc-vs-clang` (`gcc-o2` against `clang-o2`): seven per
library, each in four ways of linking -- 112 cases per view.

The view `outputs` drops static archives (`.a`, `.la`) and, for OpenSSL,
keeps only what its recipe lists (`usr/bin/openssl`,
`usr/lib/libcrypto.so{,.3}`, `usr/lib/libssl.so{,.3}`,
`usr/lib/ossl-modules/legacy.so`, `etc/ssl/openssl.cnf`,
`usr/include/openssl/`, `usr/lib/pkgconfig/{libcrypto,libssl,openssl}.pc`);
the view `linked` drops from that every ELF file under a `bin/` or
`libexec/` directory. Directories keep their modes; empty ones are not laid.

### Toolchains

```sh
# LLVM 23.1.8: the archive's SHA-256 is the release asset's published digest
curl -fsSL -o LLVM-23.1.8-Linux-X64.tar.zst \
  https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.8/LLVM-23.1.8-Linux-X64.tar.zst
curl -fsSL -o LLVM-23.1.8-Linux-X64.tar.zst.jsonl \
  https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.8/LLVM-23.1.8-Linux-X64.tar.zst.jsonl
echo 'd14d3b1a4aa77813d489e79ea27c9dd8f9d560f6be416ece307dffaf8e3a4c0b  LLVM-23.1.8-Linux-X64.tar.zst' | sha256sum -c
tar -I 'zstd -d --long=31' -xf LLVM-23.1.8-Linux-X64.tar.zst -C $W/llvm23 --strip-components=1

# GCC 16.2.0 (e6738e29597f733270731aa90600f37ffdc045079dfc27ec7e8192cc81085c3e)
curl -fsSL -o gcc-16.2.0.tar.xz https://ftpmirror.gnu.org/gcc/gcc-16.2.0/gcc-16.2.0.tar.xz
curl -fsSL -o gcc-16.2.0.tar.xz.sig https://ftp.gnu.org/gnu/gcc/gcc-16.2.0/gcc-16.2.0.tar.xz.sig
curl -fsSL -o gnu-keyring.gpg https://ftp.gnu.org/gnu/gnu-keyring.gpg
gpgv --keyring ./gnu-keyring.gpg gcc-16.2.0.tar.xz.sig gcc-16.2.0.tar.xz
tar -xf gcc-16.2.0.tar.xz -C $W/gcc-src --strip-components=1
cd $W/gcc-build && $W/gcc-src/configure --prefix=$W/gcc16 --enable-languages=c,c++ \
  --disable-bootstrap --disable-multilib --enable-default-pie \
  --build=x86_64-linux-gnu --host=x86_64-linux-gnu --target=x86_64-linux-gnu
make -j20 && make install
```

### Sources

| Archive | From | SHA-256 |
| --- | --- | --- |
| `zlib-rs-0.6.10.tar.gz` | `https://github.com/trifectatechfoundation/zlib-rs/archive/refs/tags/v0.6.10.tar.gz` | `a8a304c285d037b1cf224cdacb9aff1838a03a8cf8c3915d6c592043c0793a37` |
| `zlib-rs-0.6.9.tar.gz` | the same, `v0.6.9` | `3e0ede4c8cb9d8a050d1ab9d22a1cac11c8576beb894b7d0c546585959480c6e` |
| `libpng-1.6.59.tar.gz` | `https://github.com/pnggroup/libpng/archive/refs/tags/v1.6.59.tar.gz` | `2540302a1844ad2b2b501977abecfa850f265f97b78f065a712ab4074a89f5b5` |
| `libpng-1.6.58.tar.gz` | the same, `v1.6.58` | `a9d4df463d36a6e5f9c29bd6f4967312d17e996c1854f3511f833924eb1993cf` |
| `openssl-3.5.10.tar.gz` | `https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz`, its `.asc` checked by `gpgv` against the recipe's `data/keys/openssl.asc` | `809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03` |
| `openssl-3.5.9.tar.gz` | the same, `3.5.9` | `603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a` |
| `glib-2.90.3.tar.xz` | `https://download.gnome.org/sources/glib/2.90/glib-2.90.3.tar.xz` | `03210c169b2e5f122fd7e12070c7423f4fbf9139cecdeb9c6a11ef4d46773574` |
| `glib-2.90.2.tar.xz` | the same, `2.90.2` | `edf473b4f5ee70a31d2410622ee605dc4a2c8c46dbc0ec53c9abbaf3960232fd` |

Each archive was unpacked afresh into `$W/b/<library>/src` with
`tar -xf <archive> -C $W/b/<library>/src --strip-components=1`.

### Builds

Every build ran with the line's profile and epoch:

```sh
export SOURCE_DATE_EPOCH=1797362165
PROFILE_C="-march=x86-64-v3 -O2 -g -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections"
PROFILE_L="-Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections"
# gcc:   CC=$W/gcc16/bin/gcc     CXX=$W/gcc16/bin/g++      LDX=
# clang: CC=$W/llvm23/bin/clang  CXX=$W/llvm23/bin/clang++ LDX=-fuse-ld=lld
CF=$PROFILE_C            # variant o1: -O2 replaced by -O1
LF="$LDX $PROFILE_L"
```

zlib-rs, in `$W/b/zlib-rs/src/libz-rs-sys-cdylib` (opt-level 3; variant
`o1`: 2):

```sh
CARGO_TARGET_DIR=$PWD/target CARGO_PROFILE_RELEASE_OPT_LEVEL=3 CARGO_PROFILE_RELEASE_LTO=fat \
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 CARGO_PROFILE_RELEASE_PANIC=abort \
CARGO_PROFILE_RELEASE_STRIP=symbols CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true \
RUSTFLAGS="-C target-cpu=x86-64-v3" \
  cargo rustc --release --lib --crate-type staticlib --locked --features gz
$CC -shared -Wl,--whole-archive target/release/libz_rs.a -Wl,--no-whole-archive \
  -Wl,--version-script=include/zlib.map -Wl,--undefined-version \
  -Wl,-soname,libz.so.1 $LF -lc -o target/release/libz.so.1
install -m 0644 target/release/libz.so.1 $O/usr/lib/libz.so.1
install -m 0644 include/zlib.h include/zconf.h $O/usr/include/
ln -s libz.so.1 $O/usr/lib/libz.so
```

libpng, against the zlib-rs build of the same compiler at `-O2`
(`Z=$W/out/zlib-rs/<compiler>-o2/usr`):

```sh
L="$LF -Wl,-rpath-link,$Z/lib"
cmake -S $W/b/libpng/src -B $W/b/libpng/build -G Ninja -DCMAKE_BUILD_TYPE=None \
  -DCMAKE_C_COMPILER=$CC -DCMAKE_C_FLAGS="$CF" \
  -DCMAKE_EXE_LINKER_FLAGS="$L" -DCMAKE_SHARED_LINKER_FLAGS="$L" -DCMAKE_MODULE_LINKER_FLAGS="$L" \
  -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_INSTALL_LIBDIR=lib -DPNG_STATIC=OFF -DPNG_TESTS=OFF \
  -DZLIB_INCLUDE_DIR=$Z/include -DZLIB_LIBRARY=$Z/lib/libz.so
ninja -C $W/b/libpng/build -j20
DESTDIR=$O ninja -C $W/b/libpng/build install
```

OpenSSL, in `$W/b/openssl/src`, with the recipe's 39 switches:

```sh
CFLAGS="$CF" CXXFLAGS="$CF" LDFLAGS="$LF" ./Configure linux-x86_64 --prefix=/usr --libdir=/usr/lib \
  --openssldir=/etc/ssl enable-ktls enable-ec_nistp_64_gcc_128 enable-tls1 enable-tls1_1 \
  enable-legacy enable-md4 enable-des enable-rc4 enable-deprecated no-aria no-bf no-camellia \
  no-cast no-comp no-docs no-ec2m no-engine no-gost no-idea no-mdc2 no-psk no-quic no-rc2 \
  no-rc5 no-seed no-sm2 no-sm3 no-sm4 no-srp no-weak-ssl-ciphers no-whirlpool no-ssl3 \
  no-ssl3-method no-dtls1 no-dtls1-method
make -j20
make DESTDIR=$O install_sw install_ssldirs
```

GLib:

```sh
CFLAGS="$CF" CXXFLAGS="$CF" LDFLAGS="$LF" meson setup $W/b/glib/build $W/b/glib/src \
  --prefix=/usr --libdir=lib --buildtype=plain --wrap-mode=nodownload -Dtests=false \
  -Dinstalled_tests=false -Dintrospection=disabled -Dlibmount=disabled -Dselinux=disabled \
  -Dman-pages=disabled -Ddocumentation=false -Dsysprof=disabled -Dnls=disabled -Dlibelf=disabled
ninja -C $W/b/glib/build -j20
DESTDIR=$O meson install -C $W/b/glib/build --no-rebuild
```

The variant `patch` inserts one line before one line of the unpacked source:

| Library | File | Before | The line |
| --- | --- | --- | --- |
| zlib-rs | `libz-rs-sys/src/lib.rs` | `    adler32_z(adler, buf, len as size_t)` | `    core::hint::black_box(0x5eed_u32);` |
| libpng | `png.c` | `   png_debug(1, "in png_create_info_struct");` | `   { volatile int atomos_probe = 1; (void)atomos_probe; }` |
| OpenSSL | `crypto/mem.c` | `    INCREMENT(malloc_count);` | `    { volatile int atomos_probe = 1; (void)atomos_probe; }` |
| GLib | `glib/ghash.c` | `  return g_hash_table_insert_internal (hash_table, key, value, FALSE);` | `  { volatile int atomos_probe = 1; (void) atomos_probe; }` |

After each build, every ELF file `f` of the install tree `$O` had its debug
information separated: `objcopy --only-keep-debug f $W/debug/.../f.debug`,
then `objcopy --strip-debug f`.

### Programs

Each program was linked from one place: the build copied to `$W/fix/tree`
(`T=$W/fix/tree/usr`), the program's source to `$W/fix/program.c`, and in
`$W/fix`:

```sh
$CC $PROFILE_C <-fPIE -pie | -fno-PIE -no-pie> -I$T/include <includes> program.c -o program \
  $LDX $PROFILE_L -L$T/lib -Wl,-rpath-link,$T/lib <more> <libraries>
```

with `CC` and `LDX` as above (GCC with BFD, Clang with lld), and:

| Library | `<includes>` | `<more>` | `<libraries>` |
| --- | --- | --- | --- |
| zlib-rs | | | `-lz` |
| libpng | | `-Wl,-rpath-link,$W/fix/zlib/usr/lib` (`$W/out/zlib-rs/gcc-o2` copied there) | `-lpng16` |
| OpenSSL | | | `-lssl -lcrypto` |
| GLib | `-I$T/include/glib-2.0 -I$T/lib/glib-2.0/include` | | `-lglib-2.0` |

Each program was run against its tree
(`LD_LIBRARY_PATH=$T/lib:$W/fix/zlib/usr/lib ./program`) and printed what
it read. The sources:

- `zlib-rs.c`: `compress` and `uncompress` of one line, `zlibVersion`,
  `adler32`, and `deflateEnd`'s address taken (a canonical PLT entry in a
  program that is not PIE).
- `libpng.c`: `png_create_read_struct`, `png_create_info_struct`,
  `png_get_libpng_ver`, `png_access_version_number`, and
  `png_destroy_read_struct` by its address.
- `openssl.c`: `EVP_Digest` of `abc` by `EVP_sha256` (its address taken),
  `SSL_CTX_new(TLS_method())`, `OpenSSL_version`, `OpenSSL_version_num`,
  `SSL_CTX_free`.
- `glib.c`, which reads five data objects -- copy relocations in a program
  that is not PIE, and in a GCC PIE one:

  ```c
  #include <glib.h>
  #include <stdio.h>

  int main(void)
  {
      GHashTable *table = g_hash_table_new(g_str_hash, g_str_equal);
      g_hash_table_insert(table, (gpointer)"key", (gpointer)"value");
      const gchar *text = "\xc3\xa4x7";
      const gchar *next = g_utf8_next_char(text);
      gchar *line = g_strdup_printf("%u.%u.%u %s %d %d", glib_major_version, glib_minor_version,
                                    glib_micro_version, (const char *)g_hash_table_lookup(table, "key"),
                                    (int)(next - text), g_ascii_isdigit(next[1]) ? 1 : 0);
      printf("%s\n", line);
      g_free(line);
      g_hash_table_unref(table);
      return 0;
  }
  ```

- For the order of a library's imports, one program each for zlib-rs,
  libpng and OpenSSL that calls through `volatile` function pointers the
  two C library functions whose order differs between the library's Clang
  `-O2` and `-O1` builds: `memcpy` and `bcmp`, `ferror` and `remove`,
  `malloc` and `calloc`; linked as above against `clang-o2` and
  `clang-o1` of the view `linked`, into `$W/probe-order/`.

### `llvm-ifs`

For each library, every ELF shared object of the view `linked` of
`clang-o2` (OpenSSL's modules aside) was replaced in a copy by its stub,
`llvm-ifs --input-format=ELF --output-elf=<stub> <library>`, and the
programs linked against both, into `$W/probe-ifs/<library>.real-vs-stub.*`.
For the hole, `llvm-ifs --input-format=ELF --output-ifs` wrote
`libglib-2.0.so.0.9000.3`'s text; a copy with `glib_major_version`'s `Size`
changed from 4 to 8 and the original were turned back into objects by
`llvm-ifs --input-format=IFS --output-elf`, and the programs linked against
both, into `$W/probe-stubs/`.

### The probe

In the lane's tree, for each of `outputs`, `linked`, `order`, `ifs` and
`stubs`:

```sh
ATOMOS_INTERFACE_PROBE=$W/probe-<view> cargo test --locked -p atomos-recipe \
  --test interface_probe -- --ignored --nocapture
```

It reads, for each case, the two trees' output digests and interface
digests (`atomos_recipe::artefact`) and compares them with the two
programs' bytes.

## Results

Each cell is output / interface / program, `=` equal, `≠` differing, over
the four ways of linking; where they disagree the cell says how.

| Pair | zlib-rs | libpng | OpenSSL | GLib |
| --- | --- | --- | --- | --- |
| a function's body changed (either compiler) | ≠ = = | ≠ = = | ≠ = = | ≠ = = |
| GCC `-O2` against `-O1` | ≠ = = | ≠ = = | ≠ ≠ = | ≠ ≠ ≠ (but lld PIE: =) |
| Clang `-O2` against `-O1` | ≠ ≠ = | ≠ ≠ = | ≠ ≠ = | ≠ ≠ = |
| the previous point release | ≠ ≠, programs ≠ with lld | ≠ ≠ ≠ | ≠ ≠ = | ≠ ≠ = |
| GCC's build against Clang's | ≠ ≠, programs ≠ with BFD | ≠ ≠, programs ≠ with BFD | ≠ ≠, programs ≠ with BFD | ≠ ≠, = only with lld PIE |

What the differing interfaces held:

- **Read by the linker** (the program changed with it): a data object's
  copy alignment -- GLib's `g_utf8_skip` from 8 to 32 between GCC's `-O2`
  and `-O1`, and the programs' copy areas with it; the order of a library's
  symbols, which BFD lays a program's string table by; the version in
  `zlib.h` and `png.h`.
- **Not read** (a build asked for needlessly): the order of the symbols a
  library takes, which lld writes as code first refers to them -- twelve
  programs importing the very names it swapped were equal; a few imports
  coming and going with the optimisation level (`__strcpy_chk`); a
  program among the outputs (libpng's `pngfix` at `-O1`); the version in
  headers and `.pc` files on every point release -- OpenSSL 3.5.9 and
  3.5.10 built by GCC have equal `libcrypto.so.3` and `libssl.so.3`
  interfaces and differ in headers alone.
- **The hole:** two `llvm-ifs` stubs of `libglib-2.0.so.0` differing only
  in `glib_major_version`'s size (4 and 8) read as one interface -- the
  stub has no program headers, and the reader followed the loader's view
  where BFD and lld read section headers -- and BFD linked two programs
  from them (`st_size` 4 against 8 in the copy's entry). A library is now
  an object with a dynamic segment; one without is held whole.
- **`llvm-ifs`:** no stub held a symbol version (0 of 13,727 symbols); a
  program linked against a stub of OpenSSL or libpng lost its
  `OPENSSL_3.0.0` or `PNG16_0` requirement (8 of 8); no stub can be
  loaded; lld refused one link outright.

## Limits

- The two views agreed for every object lld or BFD wrote here. An object
  made to hold a dynamic segment and section headers that place its
  dynamic section, symbols, names or versions apart is not read the way a
  linker reads it; the reader now refuses such a library
  (`elf::Error::ViewsApart`) and the artefact holds it whole. The ignored
  oracle `readelf_and_the_reader_agree_that_a_library_s_two_views_place_its_symbols_alike`
  holds the reader to readelf on the machine's own libraries.
- Sorting the symbols a library takes would remove most needless builds
  of lld's libraries between optimisation levels; whether their order
  never reaches a program, a weak one's included, is not shown.
- One pair of each kind; the libraries' own tests were not run.

## Consequence

A recipe that only links a library is keyed by its interface digest
(REQ-BUILD-703): a change to the library's code that keeps its interface
builds its users again only where the interface changed. The cut-off pays
fully for a rebuild of one version -- a patch, a toolchain's fix -- and a
new release builds its direct users again, its version being in its
headers. Raw data and scripts:
[0385-a-library-s-interface-held-to-real-libraries/](0385-a-library-s-interface-held-to-real-libraries/)
-- the probe's scripts (`probe-scripts/`) are the lab's as they ran, with
the paths made the repository's, beside its smaller logs (`probe-logs/`);
the lab's own notes, `probe-real-libraries.md`, and its other logs and
programs, 76 MB, are not in the repository, each named by its size and
SHA-256 in
[not-in-the-repository.tsv](0385-a-library-s-interface-held-to-real-libraries/not-in-the-repository.tsv).

# 0229 -- The toolchain bootstrapped twice: StageX against LLVM's release

**Date:** 2026-12-23 (two rounds the same day: the block's, and its review's
fix round, whose numbers these are)
**Question:** The toolchain of the base line (M24.5, decision 0300) is
binutils 2.47, GCC 16.2.0 and glibc 2.44, built by the GNU cross bootstrap
of `crates/atomos-recipe/data/toolchain.yaml` from a stage 0. Which stage 0
-- StageX's images, a distribution bootstrapped from source alone, or
LLVM 23.1.8's release binaries -- should it be? Does what the toolchain
makes depend on the stage 0 (a diverse double compilation, decision
0115's two builders on two host distributions), on the machine the same
stage 0 runs on, on the packages of the host, or on anything else? Which
of GCC's compile units keep the profile's `-ftrivial-auto-var-init=zero`
now that GCC's recipe takes it from `CFLAGS_FOR_TARGET` alone? Does the
stage 0's Rust run? And how much does it cost on a build VM?
**Answer:** **StageX's images, by what they need and what they make; the
diverse double compilation holds for everything but GCC's own programs.**
StageX's stage 0 run three times on two VMs gives the same bytes: on one
VM all 4697 files twice, once with the three images pinned since; on the
other all but the info pages' index `share/info/dir`, which a parallel
install writes in its own order and no recipe ships; all 348 build IDs
each time. StageX's GCC 15 on musl and LLVM 23.1.8's clang on
Debian 13's glibc give the same bytes for **GCC's runtime libraries
(libgcc_s, libstdc++, libatomic), all of glibc and binutils, and Linux's
headers** -- 4620 files and 335 of 348 build IDs equal -- but **not for
GCC's own 13 programs** (`cc1`, `cc1plus`, `lto1`, the drivers), because
GCC's generators number its instruction patterns in an order that follows
the C library they run on, the stage 0's; a GCC built by the line's GCC on
the line's glibc (roadmap M24.65) is what would make them a fixpoint.
Removing seven of the host's development packages changes **nothing**: all
4708 files equal. libgcc_s and libatomic are built without
`-ftrivial-auto-var-init=zero` (0 of 146 and 0 of 87 compile units), and
libstdc++ (191 of 193) and `cc1` (1116 of 1161) with it. StageX's
`rustc` and `cargo` 1.97.1 run in the stage 0's root once its LLVM C++
library, ABI library and unwinder are laid. The bootstrap costs **3.7 to
4.4 vCPU-hours and 17 to 21 minutes** on a 64-vCPU build VM from StageX
(2.8 and 17 from LLVM on Debian's userland), all ten passes. Everything
the toolchain ships carries CET (IBT and SHSTK), and a program, a shared
library and a C++ program compiled in a root of its destination alone
run.

---

## Input and hardware

- **Plan:** the golden `crates/atomos-recipe/tests/fixtures/plans/toolchain.txt`
  of the fix round, each of its lines executed as printed -- no step added,
  none left out -- by the runner of the appendix in a root of its own
  (`unshare -r -m`, `chroot`): the fixed places `/source`, `/build`,
  `/tools`, `/sysroot` and `/destination`, a clean environment (`env -i`:
  `PATH`, `HOME=/tmp`, `LC_ALL=C`, `TZ=UTC`, `SOURCE_DATE_EPOCH=1766448000`,
  `MAKEFLAGS=-j60`), each pass in a `/source` and `/build` of its own and
  each destination pass moved aside when done. The runner separated the
  debug information of every ELF file of a destination with the cross
  binutils' own `objcopy` (`/tools/bin/x86_64-pc-linux-gnu-objcopy`), as
  the plan's last step says. glibc's recipe is held (its plans declare no
  outputs until its maintained branch is settled), but the bootstrap builds
  it, and the runner keeps every destination whole.
- **Sources:** the releases the recipes pin, each held to its SHA-256 and
  size: binutils 2.47, GCC 16.2.0 with GMP 6.3.0, MPFR 4.2.2 and MPC 1.3.1
  beside it, glibc 2.44, Linux 7.3.10.
- **Chain b, the stage 0 chosen:** StageX sx2026.11.1's images of
  `toolchain.yaml`, pulled by manifest digest from the registry and laid
  one over another (each layer held to its digest): GCC 15.3.0, binutils
  2.47 and musl as the compilers' C library, make 4.4.1, bash, BusyBox,
  Python 3.14.7, Perl 5.44, bison 3.8.2, rsync 3.5.0, Rust 1.97.1 and their
  libraries. The root is the images alone: the host lends its kernel.
  Chains b and b2 ran with 39 images, before `core-libunwind`,
  `core-libcxxabi` and `core-libcxx` were pinned; chain b3 ran with all
  42 of the final `toolchain.yaml`.
- **Chain b2 and b3, chain b again:** the same plan and stage 0 on another
  VM.
- **Chain a, the diverse partner:** the build VM's own Debian 13 userland
  (`/usr` and `/etc` of the host, bound read-only into the root) with
  LLVM 23.1.8's release clang (`LLVM-23.1.8-Linux-X64.tar.xz`, SHA-256
  `086f7f95...3d9e`, equal to the subject of the release's attestation,
  built by `release-tasks.yml` at `llvmorg-23.1.8`) standing in for the
  plan's `gcc` and `g++` through a two-line wrapper each (appendix): another
  compiler, another C library (glibc 2.41) for the build machine's
  programs, another make, shell, Perl and Python.
- **Chain c, the host's packages:** chain a in a copy of the host's `/usr`
  from which every file of these packages was deleted: `libzstd-dev`,
  `libjansson-dev`, `libmpfr-dev`, `libmpc-dev`, `zlib1g-dev`, `flex`,
  `libgmp-dev` (and `libisl-dev`, `texinfo`, not installed) -- each a
  library or tool the three releases' configure scripts look for.
- **Hardware:** Azure build VMs, each 64 vCPUs of an AMD EPYC 9V45 with
  Debian 13's cloud kernel 6.12.122: `atomos-build` (chain b, 125 GiB),
  `atomos-build2` (chain a), `atomos-build3` (chains b2 and b3),
  `atomos-build8` (chain c) and `atomos-build12` (the Rust probe), 251 GiB
  each, shared with other lanes' gates (load averages of 16 to 78 when the
  chains ended).

## Command

The appendix's scripts, through `vm-run.sh <worktree> -- bash -c ...`, one
chain a VM:

```
STAGEX=1 bash prep-host.sh crates/atomos-recipe/data/toolchain.yaml   # chain b
bash prep-host.sh && bash prep-llvm.sh                                  # chains a, c
J=60 bash plan-run.sh <chain> crates/atomos-recipe/tests/fixtures/plans/toolchain.txt
bash verify.sh <chain>
```

`verify.sh` wrote a manifest of every destination (path, kind, mode, link
target and SHA-256 of each file, debug files included) and every ELF file's
build ID, laid the four destinations into a root of their own, and
compiled, linked and ran in it a C program, a shared library and a C++
program with the destination's GCC, reading each back with `readelf`. The
manifests were compared with `comm`, and the compile units read from the
separated debug information's `DW_AT_producer` (appendix).

## Raw numbers

**Per pass**, wall seconds at `-j60` on loaded VMs:

| Pass | a (LLVM, Debian) | b (StageX) | b2 (StageX) | b3 (StageX, 42 images) | c (a less 7 packages) |
| --- | --- | --- | --- | --- | --- |
| binutils, tools | 45 | 31 | 33 | 45 | 47 |
| gcc (own: false), tools | 177 | 267 | 179 | 206 | 189 |
| linux-headers, sysroot | 18 | 21 | 12 | 15 | 27 |
| glibc, sysroot | 51 | 74 | 49 | 94 | 76 |
| gcc, tools | 207 | 341 | 226 | 251 | 225 |
| glibc, sysroot | 94 | 68 | 58 | 57 | 74 |
| linux-headers, destination | 13 | 7 | 7 | 6 | 12 |
| glibc, destination | 69 | 68 | 57 | 58 | 120 |
| binutils, destination | 61 | 41 | 44 | 38 | 99 |
| gcc, destination | 305 | 367 | 329 | 257 | 503 |
| **whole plan** | **1040** | **1285** | **994** | **1027** | **1373** |

**Processor time**, bash's `times` over every process of the plan:

| Chain | user | system | vCPU-hours |
| --- | --- | --- | --- |
| a | 144 min 53 s | 24 min 13 s | 2.82 |
| b | 219 min 59 s | 43 min 54 s | 4.40 |
| b2 | 202 min 34 s | 29 min 32 s | 3.87 |
| b3 | 198 min 8 s | 26 min 16 s | 3.74 |
| c | 148 min 21 s | 27 min 38 s | 2.93 |

**The destinations compared**, every file's SHA-256 (debug files included)
and every ELF file's build ID:

| Pair | Files equal | Build IDs equal | What differs |
| --- | --- | --- | --- |
| b, b2 | 4696 of 4697 | 348 of 348 | `share/info/dir` of GCC's destination: the index of the info pages, 20 entries against 27, which `install-info` fills in the order a parallel install reaches it |
| b2, b3 | 4697 of 4697 | 348 of 348 | nothing (the two manifests' SHA-256 equal): the three images pinned after b2 change nothing |
| b, b3 | 4696 of 4697 | 348 of 348 | `share/info/dir`, as between b and b2 |
| a, c | 4708 of 4708 | 348 of 348 | nothing (the two manifests' SHA-256 equal) |
| a, b | 4620 | 335 of 348 | GCC's `c++`, `cpp`, `g++`, `gcc`, `gcov`, `lto-dump`, `cc1`, `cc1plus`, `lto1` and the four `x86_64-pc-linux-gnu-` drivers, their debug files, the plugin headers `insn-codes.h` and `insn-flags.h`, `gtype.state`, `mkheaders`; the man pages (Perl's `pod2man` writes its version); info pages only in b (StageX has `makeinfo`, the host not); glibc's translations only in a (glibc's configure refuses StageX's `msgfmt`: "v. ?.??, bad") |

`insn-codes.h` differs from its line 780 on: the same 9213 lines, the
instruction patterns numbered in another order.

**The compile units and their flags**, chain b2's debug information, one
`DW_AT_producer` per compile unit (the assembler's not counted):

| File | Units | With `-ftrivial-auto-var-init=zero` | With `-O2` | The units without it |
| --- | --- | --- | --- | --- |
| `libgcc_s.so.1` | 146 | 0 | 146 | all: libgcc's C, `CFLAGS_FOR_TARGET` |
| `libatomic.so.1.2.0` | 87 | 0 | 87 | all: libatomic's C, the same variable |
| `libstdc++.so.6.0.36` | 193 | 191 | 193 | `cp-demangle.c` and `atomicity.cc`, which libsupc++ compiles by its C rule (`libstdc++-v3/libsupc++/Makefile.am:126,136`), with `CFLAGS_FOR_TARGET` |
| `cc1` | 1161 | 1116 | 1161 | 45 objects of libstdc++ (libsupc++ 28, `src/c++11` 11, `src/c++98` 3, `cp-demangle.c`) and libgcc (2), linked statically from the `gcc, tools` pass |
| `gcc` (the driver) | 155 | 111 | 155 | the same kind: libstdc++'s and libgcc's static objects |

The static objects in GCC's programs come from the target libraries of
the `gcc, tools` pass, which take GCC's own defaults and none of the
line's profile: `-mtune=generic -march=x86-64-v3 -g -O2
-fno-implicit-templates -ffunction-sections -fdata-sections
-fcf-protection=full -fPIC`, no stack protector, no fortification, no
zeroed variables.

**What the recipes declare**, held to chain b's destinations in the first
round: all 97
outputs of binutils, GCC, glibc and Linux's headers are there; every
runtime output is equal in a and b; of the development outputs only GCC's
programs above differ.

**Read back** in each chain's destination root (`readelf -n`, `-l`,
`-d`): `libc.so.6`, `ld-linux-x86-64.so.2`, `crt1.o`, `crti.o`, `crtn.o`,
`libgcc_s.so.1`, `libstdc++.so.6.0.36` and `libatomic.so.1.2.0` carry
`x86 feature: IBT, SHSTK`; a C program, a shared library and a C++
program compiled there with the line's compile and link line carry IBT
and SHSTK and are PIE (the programs), RELRO, BIND_NOW, with a stack not
executable; `hello`, `libhello.so` and the C++ program ran (`hello,
atomos`; `libstdc++ of atomos`). `gcc -v`: 16.2.0; `ld --version`: 2.47;
`libc.so.6`: "stable release version 2.44". The program and library of
chain b are the fixtures of the test `what_the_toolchain_links_keeps_cet`.

**Rust in the stage 0**, a root of StageX's `core-musl`, `core-busybox`,
`core-libunwind`, `core-libcxxabi`, `core-libcxx`, `core-zlib`,
`core-libzstd`, `core-openssl` and `core-rust` on `atomos-build12`, and the
whole stage 0 of chain b3: `rustc 1.97.1`, `cargo 1.97.1`. Without the
three LLVM images: "Error loading shared library libc++.so.1: No such file
or directory (needed by /lib/librustc_driver-902f4d72c4def589.so)".

## What it means

- **The stage 0 is StageX's.** Both stage 0s give the line the same
  bytes for its runtime, glibc, binutils and Linux's headers, so the
  choice falls on what the rest of the chain needs: LLVM's release brings
  a compiler, and a chain on it takes make, the shell, Perl, Python, bison
  and their C library from whatever host runs it -- a second stage 0 that
  nobody pins. StageX's images are the whole root, pinned by digest and
  bootstrapped from source by several maintainers; the host lends the
  kernel. LLVM's chain used less processor time (2.8 against 3.7 to 4.4
  vCPU-hours), most in GCC's passes; the first round's large gap in
  binutils' first pass (25 s against 141 s) did not come back (45 s
  against 31 to 33 s), so it was the VMs' load. LLVM stays what it was
  here: the diverse partner that decision 0115's second builder can run.
- **The same stage 0 gives the same bytes on another machine**, but for
  the info pages' index, which no recipe ships; a recipe that ships info
  pages one day has to write that index itself.
- **The host does not reach the toolchain.** Chain c, chain a with seven of
  the host's development libraries and tools deleted, made every file
  equal: every optional library the three releases look for is switched
  off where the release names it, and a cross compiler searches only its
  sysroot.
- **Diverse double compilation holds for what the line ships to its
  images, not yet for GCC's own programs.** GCC's generators run on the
  build machine and their output order follows its C library; two stage
  0s on two C libraries give two orders. Building the generators with the
  cross tools instead (`CC_FOR_BUILD`) fails in StageX's root, where no
  glibc loader runs a dynamically linked program and GMP's configure runs
  one. The fixpoint for GCC's programs is a GCC built by the line's own
  GCC on the line's own C library -- a pass in a root of the toolchain's
  destination, which needs the line's own make, shell and Perl (roadmap
  M24.65). That pass also ends the static objects of the tools' GCC in
  GCC's programs, which are built without the line's profile.
- **The profile's flag is where the recipe says.** Taken from
  `CFLAGS_FOR_TARGET` alone, it is missing from libgcc and libatomic
  (whose C shares that variable) and from libstdc++'s two units compiled
  as C, and present everywhere else that the line's profile reaches.
- **Things the toolchain left behind:** glibc's translations and the
  binutils', GCC's and glibc's manuals are made only where a tool happens to
  be there; no recipe ships them, and the line's choice of them is a
  question of its own (the block's report).

## Caveats

- **The chains ran on five VMs of the same kind** under other lanes'
  load, so the times compare roughly; the processor time is the better
  figure. Chain c's list named nine packages; `libisl-dev` and `texinfo`
  were not installed on its VM, so seven were deleted (27, 9, 13, 10, 30,
  92 and 14 files); one file of the host's `/usr` was unreadable to the
  lane and not copied.
- **The first round** (the block's, with `-ftrivial-auto-var-init=zero`
  taken from all of GCC's flags and chain c on `atomos-build3`) gave the
  same comparisons: a and c equal in all 4708 files, a and b in 4620 and
  335 of 348 build IDs, the same 13 programs differing.
- **Chain a's userland is a host's**, bound into the root, not a VM of
  another distribution: two distributions' userlands and compilers on one
  kind of kernel. The kernel is not an input of the build's bytes
  (`SOURCE_DATE_EPOCH`, `LC_ALL=C`, `TZ=UTC`), which the equality of a and
  b bears out.
- **LLVM's attestation** was read for its subject (the archive's SHA-256)
  and workflow; its bundle's signature was not verified -- no sigstore
  verifier exists in atomos or on the VMs. StageX's images are held to
  their digests; their maintainers' signatures are not verified (no image
  signature kind in `atomos_engine::release` yet).
- **No release's test suite ran** (`check: none` in each recipe): what
  each pass makes for the target first runs in a root of the destination,
  the next pass of the toolchain's row.
- **The runner is the appendix's scripts, not the build facility**, which
  will execute plans (M24.3, M24.14) and does not exist yet. The scripts
  name the work directory of the lane that ran them
  (`/srv/work/slots/lane96/toolchainboot`) and the worktree's copy on the
  VM (`/srv/work/blocks/atomos-toolchainboot`).

## Appendix: the scripts, as they ran

Each ran under `bash`; the chain's runner was the concatenation of
`prep-host.sh`, for chains a and c `prep-llvm.sh`, `plan-run.sh` written
out to the work directory, and the call. `plan-run.sh` writes the
sandbox's own `inner.sh`, which executes the plan line by line, and for
chains a and c the two wrappers that put LLVM's clang under the names
`gcc` and `g++`.

### prep-host.sh: the sources and the stage 0, each held to its pin

```sh
# prep-host.sh: fetch every source the toolchain's recipes pin and the
# stage 0's images by their pinned digests, each held to its pin.
set -u
W=/srv/work/slots/lane96/toolchainboot; mkdir -p $W/src $W/stagex/blobs; cd $W/src
pin() { # url sha256
  f=$(basename "$1"); [ -s "$f" ] || curl -fsSLO --retry 3 "$1"
  echo "$2  $f" | sha256sum -c --quiet || { echo "PIN FAILED $f"; exit 9; }
}
pin https://ftp.gnu.org/gnu/binutils/binutils-2.47.tar.xz 154ab23b60070e8f27013c22977f1129425d67d1e8acd6e13010e617811e4cff
pin https://ftp.gnu.org/gnu/gcc/gcc-16.2.0/gcc-16.2.0.tar.xz e6738e29597f733270731aa90600f37ffdc045079dfc27ec7e8192cc81085c3e
pin https://ftp.gnu.org/gnu/glibc/glibc-2.44.tar.xz 37f600f2bef3c5e8300147059568b2a2e40a7ad6ccc65ce942556d49429cc667
pin https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-7.3.10.tar.xz 42d0e97a7573f377b98f372b69a71c4e7551c9694937917134f076d4961030a1
pin https://ftp.gnu.org/gnu/gmp/gmp-6.3.0.tar.xz a3c2b80201b89e68616f4ad30bc66aee4927c3ce50e33929ca819d5c43538898
pin https://ftp.gnu.org/gnu/mpfr/mpfr-4.2.2.tar.xz b67ba0383ef7e8a8563734e2e889ef5ec3c3b898a01d00fa0a6869ad81c6ce01
pin https://ftp.gnu.org/gnu/mpc/mpc-1.3.1.tar.gz ab642492f5cf882b74aa0cb730cd410a81edcdbec895183ce930e706c1c759b8
echo "sources pinned"
if [ "${STAGEX:-0}" = 1 ]; then
python3 - "$1" <<'PY'
import json,urllib.request,os,hashlib,sys,re
root='/srv/work/slots/lane96/toolchainboot/stagex'
text=open(sys.argv[1]).read()
imgs=re.findall(r'- name: ([a-z][a-z0-9-]+)\n\s+digest: ([0-9a-f]{64})',text)
out=[]
for img,dig in imgs:
  tok=json.load(urllib.request.urlopen(f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:stagex/{img}:pull"))['token']
  def get(path,accept):
    return urllib.request.urlopen(urllib.request.Request(f"https://registry-1.docker.io/v2/stagex/{img}/{path}",headers={'Authorization':'Bearer '+tok,'Accept':accept}))
  acc='application/vnd.oci.image.index.v1+json,application/vnd.oci.image.manifest.v1+json'
  body=get('manifests/sha256:'+dig,acc).read()
  assert hashlib.sha256(body).hexdigest()==dig, img
  m=json.loads(body)
  if 'manifests' in m:
    mm=[x for x in m['manifests'] if x.get('platform',{}).get('architecture')=='amd64'][0]
    b2=get('manifests/'+mm['digest'],acc).read(); assert hashlib.sha256(b2).hexdigest()==mm['digest'].split(':')[1]; m=json.loads(b2)
  layers=[l['digest'] for l in m['layers']]
  for l in layers:
    p=root+'/blobs/'+l.split(':')[1]
    if not os.path.exists(p):
      data=get('blobs/'+l,'*/*').read(); assert hashlib.sha256(data).hexdigest()==l.split(':')[1]; open(p,'wb').write(data)
  out.append((img,'sha256:'+dig,layers))
json.dump(out,open(root+'/images.json','w'),indent=1)
print("stage 0 images pinned:",len(out))
PY
R=$W/stagex/root; rm -rf $R; mkdir -p $R
python3 -c "
import json
for img,dig,layers in json.load(open('$W/stagex/images.json')):
  for l in layers: print(l.split(':')[1])
" | while read b; do tar --no-same-owner -xf $W/stagex/blobs/$b -C $R 2>/dev/null || echo "untar fail $b"; done
fi
```

### prep-llvm.sh: LLVM's release, held to its SHA-256

```sh
cd $W/src
if [ ! -s LLVM-23.1.8-Linux-X64.tar.xz ]; then curl -fsSLO https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.8/LLVM-23.1.8-Linux-X64.tar.xz; fi
echo "086f7f95f2273575072ad9adaabb5336eaa81ea3a9636543c08ef956de4e3d9e  LLVM-23.1.8-Linux-X64.tar.xz" | sha256sum -c --quiet || { echo "PIN FAILED llvm"; exit 9; }
[ -x llvm/bin/clang ] || { rm -rf llvm; mkdir llvm && tar -xf LLVM-23.1.8-Linux-X64.tar.xz -C llvm --strip-components=1; }
llvm/bin/clang --version | head -1
```

### plan-run.sh: the plan, as printed, in a root of its own

```sh
# plan-run.sh CHAIN PLAN: runs the toolchain's printed plan (the golden
# crates/atomos-recipe/tests/fixtures/plans/toolchain.txt) in a sandbox root,
# as the facility would: fixed places /source /build /destination /tools
# /sysroot, a clean environment, every command exactly as printed.
# CHAIN b: the stage 0 the toolchain names, StageX sx2026.11.1's images.
# CHAIN a: the diverse partner: Debian 13's userland (the build VM's) with
#          LLVM 23.1.8's release clang standing in for the plan's gcc/g++.
set -u
CHAIN=$1; PLAN=$2; J=${J:-60}
W=/srv/work/slots/lane96/toolchainboot
C=$W/plan-$CHAIN
R=$C/root
rm -rf $C; mkdir -p $C
if [ $CHAIN = b ]; then
  cp -a $W/stagex/root $R
elif [ $CHAIN = c ]; then
  # Chain a with host packages removed: the host's /usr copied (reflinks on
  # xfs) and every file of each package in REMOVE deleted from the copy.
  mkdir -p $R/etc $R/stage0 $C/compat
  cp -a --reflink=auto /usr $R/usr 2> $C/cp.err; echo "unreadable to the lane, not copied: $(grep -c "Permission denied" $C/cp.err)"; [ -x $R/usr/bin/make ] || exit 7
  ln -s usr/bin $R/bin; ln -s usr/lib $R/lib; ln -s usr/lib64 $R/lib64; ln -s usr/sbin $R/sbin
  for pkg in $REMOVE; do
    n=0; for f in $(dpkg -L $pkg); do [ -f "$f" ] || [ -L "$f" ] && [ "${f#/usr/}" != "$f" ] && rm -f "$R$f" && n=$((n+1)); done
    echo "removed $pkg: $n files"
  done
  printf '#!/bin/sh\n[ -z "$STAGE0_WRAPPED" ] || exit 1\nSTAGE0_WRAPPED=1 exec /stage0/bin/clang "$@"\n' > $C/compat/clang-c
  printf '#!/bin/sh\n[ -z "$STAGE0_WRAPPED" ] || exit 1\nSTAGE0_WRAPPED=1 exec /stage0/bin/clang++ "$@"\n' > $C/compat/clang-cxx
  chmod 755 $C/compat/*
else
  mkdir -p $R/usr $R/etc $R/stage0
  ln -s usr/bin $R/bin; ln -s usr/lib $R/lib; ln -s usr/lib64 $R/lib64; ln -s usr/sbin $R/sbin
  mkdir -p $C/compat
  # The stage 0's compilers under the names the plan runs. clang hands a
  # language it lacks (configure's Ada probe) to the gcc on PATH, which is
  # this wrapper again: a second entry refuses instead of recursing.
  printf '#!/bin/sh\n[ -z "$STAGE0_WRAPPED" ] || exit 1\nSTAGE0_WRAPPED=1 exec /stage0/bin/clang "$@"\n' > $C/compat/clang-c
  printf '#!/bin/sh\n[ -z "$STAGE0_WRAPPED" ] || exit 1\nSTAGE0_WRAPPED=1 exec /stage0/bin/clang++ "$@"\n' > $C/compat/clang-cxx
  chmod 755 $C/compat/*
fi
mkdir -p $R/source $R/build $R/destination $R/tools $R/sysroot $R/src $R/tmp $R/out $R/proc $R/dev
for f in binutils-2.47.tar.xz gcc-16.2.0.tar.xz linux-7.3.10.tar.xz gmp-6.3.0.tar.xz mpfr-4.2.2.tar.xz mpc-1.3.1.tar.gz glibc-2.44.tar.xz; do cp $W/src/$f $R/src/; done
cp "$PLAN" $R/plan.txt
cat > $R/inner.sh <<'EOF'
set -u
declare -A SRC=([binutils]=binutils-2.47.tar.xz [gcc]=gcc-16.2.0.tar.xz [glibc]=glibc-2.44.tar.xz [linux-headers]=linux-7.3.10.tar.xz)
BASE_PATH=$PATH
separate() {
  find "$1" -type f | sort | while read -r f; do
    if [ "$(head -c4 "$f" | od -An -c | tr -d ' ')" = '177ELF' ]; then
      d=/out/debug-$recipe$f.debug; mkdir -p "$(dirname "$d")"
      # The cross binutils' objcopy, built from the same release in every
      # chain: the stage 0's own would make the comparison its version's.
      OC=/tools/bin/x86_64-pc-linux-gnu-objcopy
      $OC --only-keep-debug "$f" "$d" && $OC --strip-debug --add-gnu-debuglink="$d" "$f" || echo "SEPARATE FAILED $f"
    fi
  done
}
finish() {
  if [ "$place" = destination ]; then mv /destination /out/$recipe; mkdir -p /destination; fi
  echo "=== $(date +%T) end $title"
}
title=""; place=""; recipe=""
while IFS= read -r line; do
  case "$line" in
    "== "*)
      [ -n "$title" ] && finish
      title=${line#== }; recipe=${title%%,*}; place=${title#*, }
      echo "=== $(date +%T) begin $title"
      unset CC CXX CFLAGS CXXFLAGS LDFLAGS; export PATH=$BASE_PATH
      if [ "$title" != sysroot ]; then
        rm -rf /source /build; mkdir -p /source /build
        tar --no-same-owner -xf /src/${SRC[$recipe]} -C /source --strip-components=1 || exit 3
      fi
      [ "$place" = destination ] && { rm -rf /destination; mkdir -p /destination; } ;;
    "environment "*)
      kv=${line#environment }; export "${kv%%=*}=${kv#*=}" ;;
    "unpack "*)
      rest=${line#unpack }; f=${rest%% into *}; d=${rest#* into }
      mkdir -p "$d"; tar --no-same-owner -xf "/src/$f" -C "$d" --strip-components=1 || exit 3 ;;
    "run in "*)
      rest=${line#run in }; d=${rest%%: *}; cmd=${rest#*: }
      echo "+ ($d) $cmd" | cut -c1-300
      ( cd "$d" && eval "$cmd" ) > /out/log.tmp 2>&1; rc=$?
      cat /out/log.tmp >> "/out/$(echo "$title" | tr ', ' '__').log"
      if [ $rc -ne 0 ]; then tail -n 40 /out/log.tmp; echo "FAILED $title: $cmd"; exit 4; fi ;;
    "link "*)
      rest=${line#link }; p=${rest%% -> *}; t=${rest#* -> }; mkdir -p "$(dirname "$p")"; ln -sfn "$t" "$p" ;;
    "separate the debug"*) separate /destination ;;
    "output "*) echo "$line" >> /out/outputs-$recipe.txt ;;
    "") ;;
    *) echo "UNKNOWN LINE: $line"; exit 5 ;;
  esac
done < /plan.txt
[ -s /plan.txt ] || { echo "NO PLAN"; exit 6; }
[ -n "$title" ] && finish
echo "=== plan complete"
echo "=== cpu (user sys, the shell then its children):"; times
EOF
if [ $CHAIN = b ]; then P=/usr/bin:/bin:/usr/sbin:/sbin; elif false; then :; else P=/usr/bin:/usr/sbin:/bin; fi
start=$(date +%s)
unshare -r -m --fork bash -c "
set -e
if [ $CHAIN = c ]; then
  mount --rbind /etc $R/etc; mount --rbind $W/src/llvm $R/stage0
  for p in gcc cc; do mount --bind $C/compat/clang-c $R\$(readlink -f /usr/bin/\$p); done
  for p in g++ c++; do mount --bind $C/compat/clang-cxx $R\$(readlink -f /usr/bin/\$p); done
fi
if [ $CHAIN = a ]; then
  mount --rbind /usr $R/usr; mount --rbind /etc $R/etc; mount --rbind $W/src/llvm $R/stage0
  for p in gcc cc; do mount --bind $C/compat/clang-c $R\$(readlink -f /usr/bin/\$p); done
  for p in g++ c++; do mount --bind $C/compat/clang-cxx $R\$(readlink -f /usr/bin/\$p); done
fi
mount --rbind /proc $R/proc; mount --rbind /dev $R/dev
exec /usr/sbin/chroot $R /usr/bin/env -i PATH=$P HOME=/tmp TMPDIR=/tmp LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1766448000 MAKEFLAGS=-j$J /bin/bash /inner.sh
"
rc=$?
echo "chain $CHAIN exit $rc after $(( $(date +%s) - start )) s"
exit $rc
```

### verify.sh: the manifest, the build IDs, and the toolchain run on its own

```sh
# verify.sh CHAIN: what the plan made, as a manifest (every path, its kind,
# mode, link target and SHA-256), and the toolchain made run on its own: a
# program and a shared library compiled and linked by the destination's GCC
# in a root of the destination's outputs alone, read back for CET.
set -u
CHAIN=$1
W=/srv/work/slots/lane96/toolchainboot
O=$W/plan-$CHAIN/root/out
cd $O || exit 2
for d in linux-headers glibc binutils gcc debug-glibc debug-binutils debug-gcc; do
  [ -d "$d" ] || { echo "MISSING $d"; continue; }
  (cd "$d" && find . -printf '%y %m %p -> %l\n' | sort | while read -r kind mode path arrow target; do
     case $kind in
       f) echo "$d f $mode $path $(sha256sum "$path" | cut -c1-64)";;
       l) echo "$d l $path -> $target";;
       d) echo "$d d $mode $path";;
     esac
   done)
done > $W/manifest-$CHAIN.txt
wc -l $W/manifest-$CHAIN.txt; sha256sum $W/manifest-$CHAIN.txt
# Every ELF file's build ID, which the linker computes over the unstripped
# output: equal IDs say the code and its debug information are the same.
for d in glibc binutils gcc; do
  (cd $d && find . -type f | sort | while read -r f; do
     id=$(readelf -n "$f" 2>/dev/null | sed -n 's/.*Build ID: //p'); [ -n "$id" ] && echo "$d $f $id"
   done)
done > $W/buildids-$CHAIN.txt
wc -l $W/buildids-$CHAIN.txt
du -sh $O/* | sort -h | tail -8
# A root of the destination alone.
T=$W/plan-$CHAIN/selfroot; rm -rf $T; mkdir -p $T
for d in linux-headers glibc binutils gcc; do cp -a $O/$d/. $T/; done
ln -sfn usr/lib $T/lib64; ln -sfn usr/lib $T/lib; ln -sfn usr/bin $T/bin; [ -e $T/usr/lib64 ] || ln -sfn lib $T/usr/lib64; mkdir -p $T/tmp $T/proc $T/dev
cat > $T/tmp/hello.c <<'EOF'
#include <stdio.h>
#include <string.h>
int greet(const char *who) { char line[64]; strcpy(line, "hello, "); strcat(line, who); return puts(line); }
#ifndef LIBRARY
int main(void) { return greet("atomos") < 0; }
#endif
EOF
cat > $T/tmp/cxx.cc <<'EOF'
#include <iostream>
#include <string>
#include <vector>
int main() { std::vector<std::string> v{"libstdc++", "of", "atomos"}; for (auto &s : v) std::cout << s << ' '; std::cout << '\n'; return 0; }
EOF
unshare -r -m --fork bash -c "
mount --rbind /proc $T/proc; mount --rbind /dev $T/dev
/usr/sbin/chroot $T /usr/bin/gcc -march=x86-64-v3 -O2 -g -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections -o /tmp/hello /tmp/hello.c && echo BUILT hello
/usr/sbin/chroot $T /usr/bin/gcc -march=x86-64-v3 -O2 -g -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections -fPIC -shared -DLIBRARY -o /tmp/libhello.so /tmp/hello.c && echo BUILT libhello.so
/usr/sbin/chroot $T /usr/bin/g++ -march=x86-64-v3 -O2 -g -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections -o /tmp/cxx /tmp/cxx.cc && echo BUILT cxx
/usr/sbin/chroot $T /tmp/hello; echo hello exit \$?
/usr/sbin/chroot $T /tmp/cxx; echo cxx exit \$?
/usr/sbin/chroot $T /usr/bin/gcc -v 2>&1 | tail -2
/usr/sbin/chroot $T /usr/bin/ld --version | head -1
/usr/sbin/chroot $T /usr/lib/libc.so.6 | head -1
"
for f in hello libhello.so cxx; do
  echo "== $f"; readelf -n $T/tmp/$f | grep 'x86 feature' | tr -s ' '
  readelf -lW $T/tmp/$f | grep -E 'GNU_RELRO|GNU_STACK|INTERP' | tr -s ' '; readelf -dW $T/tmp/$f | grep -E 'FLAGS|NEEDED' | tr -s ' '
done
for f in usr/lib/libc.so.6 usr/lib/libgcc_s.so.1 usr/lib/libstdc++.so.6.0.36 usr/lib/libatomic.so.1.2.0 usr/lib/crt1.o usr/lib/crti.o usr/lib/crtn.o usr/lib/ld-linux-x86-64.so.2; do
  echo "== $f $(readelf -n $T/$f 2>/dev/null | grep -A1 'x86 feature: IBT' | head -1 | tr -s ' ')"; readelf -n $T/$f 2>/dev/null | grep 'x86 ISA needed' | tr -s ' '
done
mkdir -p $W/fixtures-$CHAIN; cp $T/tmp/hello $T/tmp/libhello.so $W/fixtures-$CHAIN/; ls -la $W/fixtures-$CHAIN
```

### The comparison

```sh
# Two chains' manifests and build IDs, fetched from their VMs.
files() { awk '$2=="f"' "manifest-$1.txt" | sort; }
echo "files equal: $(comm -12 <(files a) <(files b) | wc -l)"
comm -3 <(sort manifest-a.txt) <(sort manifest-b.txt)          # every line that differs
echo "build IDs equal: $(comm -12 <(sort buildids-a.txt) <(sort buildids-b.txt) | wc -l)"
comm -3 <(sort buildids-a.txt) <(sort buildids-b.txt)

# The compile units of one file of a destination's debug information
# (out/debug-gcc/destination/...), the assembler's left out.
units() { readelf --debug-dump=info "$1" | grep DW_AT_producer | grep -v 'GNU AS'; }
units libgcc_s.so.1.debug | grep -c 'GNU C'
units libgcc_s.so.1.debug | grep -c -- '-ftrivial-auto-var-init=zero'
units libgcc_s.so.1.debug | grep -c -- '-O2'
# Each unit without the flag, by its source's directory.
readelf --debug-dump=info --dwarf-depth=1 cc1.debug | grep -E 'DW_AT_(producer|name) ' |
  awk '/DW_AT_producer/ { p = $0; next }
       /DW_AT_name/ { if (p != "" && p !~ /GNU AS/ && p !~ /ftrivial-auto-var-init=zero/) {
                        n = $NF; sub(/\/[^\/]*$/, "", n); print n }
                      p = "" }' | sort | uniq -c
```

### rustprobe.sh: StageX's Rust in a root of its images

```sh
W=/srv/work/slots/lane96/rustprobe; rm -rf $W; mkdir -p $W/blobs $W/root
python3 - <<'PY'
import json,urllib.request,hashlib,os
W='/srv/work/slots/lane96/rustprobe'
imgs=[("core-musl","94f77e4b1841987a42efce52aac54dbf230c152cb55c62da1967189a2705df89"),("core-busybox","a094d1b5ad06943713e75849248d7f89546d15a3e74f42ec5b8f02375fd3706d"),
("core-libunwind","6310c829edc37d0b498c1d746cf9e43687d7f44dee2496ff8ab16978af3e9355"),
("core-libcxxabi","1c463e7d179f048ae97ceddfa16571096ac6f6d1d30e63155e25561f4d401ac1"),
("core-libcxx","e5b17b99287cbfbe1d1ad55d6fba13d1cbed217f9f73b1c84ac0f77e16b756f8"),
("core-zlib","6b843e1875989a330d0b2051ddd1ab0178f01c9f476fb64727c8bd388eda9839"),("core-libzstd","84c78c0000a4134df8a45661ab7e8ecb91dead720ff6b46c315380fb33cd0607"),("core-openssl","ef5159f30dd8c7c69fea779e609a50b0b0f3b47021c05595ae8f5467d41bf1d2"),
("core-rust","05455cc9bd0dda129462a535da0443c58bc741e1de04577d018bd530e9f4a135")]
order=[]
for img,dig in imgs:
  tok=json.load(urllib.request.urlopen(f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:stagex/{img}:pull"))['token']
  get=lambda p,a: urllib.request.urlopen(urllib.request.Request(f"https://registry-1.docker.io/v2/stagex/{img}/{p}",headers={'Authorization':'Bearer '+tok,'Accept':a}))
  acc='application/vnd.oci.image.index.v1+json,application/vnd.oci.image.manifest.v1+json'
  body=get('manifests/sha256:'+dig,acc).read(); assert hashlib.sha256(body).hexdigest()==dig
  m=json.loads(body)
  if 'manifests' in m:
    mm=[x for x in m['manifests'] if x.get('platform',{}).get('architecture')=='amd64'][0]; m=json.loads(get('manifests/'+mm['digest'],acc).read())
  for l in m['layers']:
    d=l['digest'].split(':')[1]; p=W+'/blobs/'+d
    data=get('blobs/'+l['digest'],'*/*').read(); assert hashlib.sha256(data).hexdigest()==d; open(p,'wb').write(data); order.append(d)
open(W+'/order','w').write('\n'.join(order))
PY
for b in $(cat $W/order); do tar --no-same-owner -xf $W/blobs/$b -C $W/root 2>/dev/null; done
unshare -r /usr/sbin/chroot $W/root /usr/bin/env -i PATH=/usr/bin:/bin rustc --version 2>&1 | head -3
unshare -r /usr/sbin/chroot $W/root /usr/bin/env -i PATH=/usr/bin:/bin cargo --version 2>&1 | head -3
rm -rf $W
```

# 0571 -- Frame pointers and packed relocations in the base line's C and atomos's Rust; the debug artefact's compression and symbol table

**Date:** 2026-12-31
**Question:** The base line's build profile (`atomos_recipe::profile`,
roadmap M24.55) and the workspace's rustflags state what a host's C
compiler driver used to add, and two link settings were never measured
(the study inheritedchoices, IC-19, T5, T10, T26; brief linkdefaults,
item 6): do **frame pointers** (`-fno-omit-frame-pointer
-mno-omit-leaf-frame-pointer`; Rust's `-C force-frame-pointers=yes`) stay
within Q-340's 1 % of processor time, and do call chains come out whole
with them? Do **packed relative relocations** (`-Wl,-z,pack-relative-relocs`,
`DT_RELR`) pass the size rule -- smaller at no measured speed loss? And for
the recipes' debug artefact: what does zstd give against zlib, and what does
a program or a library weigh with its symbol table (`.symtab`) and without?
**Answer:** **Packed relocations are taken** in the recipes' profile
(the coordinator, 2026-12-31, on these figures): every program and
library measured is smaller -- 1.6 to 12.2 % of the stripped file, 5.4 %
over the nine files of OpenSSL, systemd and Mesa, 2.9 and 3.0 % for two
of atomos's services -- at the same instructions in the C (+0.005 %,
+0.06 % and -0.002 %; the services' instructions were not measured); the
bench resolved no processor time. **Frame pointers are not taken**: they
cost the C 4.0 % (systemd), 4.4 % (Mesa) and 5.0 % (OpenSSL) of the
instructions it retires, four times Q-340's 1 %; their processor time is
not resolved on the shared build VMs (every interval wider than 4 % either
way); with them, 76 to 86 % of the call chains reach `main`, without them
none. Rust's frame pointers wait for 04-debugtrace. The debug artefact is
written with **zstd**: 6.0 % smaller than zlib, in 42 % of its time. A
program or a library is stripped of its symbol table, 6.7 % of its bytes
(2.3 to 22.5 % a file), but the C library's loader and the C library,
which keep theirs for valgrind and gdb's thread debugging.

## Input

- **Sources**, held to the recipes' SHA-256
  (`crates/atomos-base-line/data/recipes/*.yaml`): OpenSSL 3.5.10
  (`809c7302...`), systemd v263 (`0749f85a...`), Mesa 26.3.3
  (`36d5dd6f...`); and two build tools the build VMs lack, laid apart:
  util-linux 2.42.4's libmount (`fbd62a10...`, 0449's pin) and GNU gperf
  3.1 (`588546b9...`, recorded, no recipe pins it).
- **Three arms**, each built from the sources in its own directory by the
  build VMs' Debian Clang 19.1.7 with LLD 19 standing in for M24.5's official
  Clang (as measurement 0449). The base arm is the profile as measured,
  before packed relocations were taken into it:
  `CFLAGS="-march=x86-64-v3 <release flags> -g -D_FORTIFY_SOURCE=3
  -fstack-protector-strong -fstack-clash-protection -fcf-protection=full
  -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections
  -fdata-sections -Wformat -Werror=format-security"`, `LDFLAGS="-fuse-ld=lld
  -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections
  -Wl,--hash-style=gnu"`; `fp` adds `-fno-omit-frame-pointer
  -mno-omit-leaf-frame-pointer` to the compile, `relr` adds
  `-Wl,-z,pack-relative-relocs` to the link. OpenSSL by its `Configure`
  (`linux-x86_64 shared no-tests no-docs`, its release's `-O3` first, as the
  recipe names it), systemd and Mesa by meson's release
  (`--buildtype=release -Dauto_features=disabled`; systemd's
  `systemd-hwdb`, `udevadm`, `journalctl`, `systemd-analyze` and
  `libsystemd-shared`; Mesa's GLSL compiler, `glsl_compiler`, with
  `-Dtools=glsl -Dllvm=disabled` and no driver but softpipe).
- **atomos's services**, `atomos-printd` and `atomos-scand`, built by `cargo
  build --locked --release` on develop d2e9486d5de (the workspace's release
  profile: fat LTO, one codegen unit, `strip = "symbols"`) with `RUSTFLAGS="-C
  target-cpu=x86-64-v3 -C link-arg=-Wl,--compress-debug-sections=zlib -C
  link-arg=-Wl,--hash-style=gnu"`, `fp` adding `-C force-frame-pointers=yes`,
  `relr` adding `-C link-arg=-Wl,-z,pack-relative-relocs`.
- **The scenarios**, each a command of fixed work:
  - OpenSSL: `openssl pkcs7 -in bundle.p7 -print_certs -text -noout`, a
    PKCS #7 bundle of the build VM's 148 CA certificates forty times over
    (5,920 certificates, 8.6 MB), every one parsed and printed as text --
    ASN.1, X.509 and the BIO layer, OpenSSL's C rather than its assembly;
  - systemd: `systemd-hwdb --root=<root> update`, the hardware database
    compiled from v263's own `hwdb.d` (9.5 MB of text);
  - Mesa: `glsl_compiler --version 460` over six generated fragment shaders
    of 120 functions each (a seeded script, `method.md`).
- **The statistic** is the bench's own: `cargo xtask bench command` of
  05-benchcommand (efbc9b84f26, handed, not on develop; built from that
  commit on the VM), an A/A first, then each A/B, the arms alternating
  round by round, one unmeasured run each, judged by `bench::statistics`
  (Hodges-Lehmann factor, exact Mann-Whitney 99 % interval) against
  `--least 1`, Q-340's 1 %. Beside it, instructions retired by valgrind
  3.24's cachegrind without cache simulation (the VMs expose no
  performance counters), on a tenth of OpenSSL's input and one shader.

## The machines

Azure build VMs, AMD EPYC 9V45 (Zen 5), 64 vCPUs, 239 GiB of memory
for a run (its bound), Debian 13, Linux 6.12.122, the work on the VM's
local disk: atomos-build12 for the builds, the bench, the sizes and the
instructions of systemd and Mesa, at a load of 1.2 to 3.8 a core from
other lanes' gates; atomos-build8 for OpenSSL's instructions and the call
chains, at 1.6 to 3.4.

## Packed relocations: the size rule

Bytes of each file after `llvm-objcopy --strip-all` (what is shipped), and
the change from `base`:

| File | base | relr | change | fp | change |
| --- | ---: | ---: | ---: | ---: | ---: |
| OpenSSL `openssl` | 1,097,208 | 963,136 | -12.2 % | 1,091,928 | -0.5 % |
| OpenSSL `libcrypto.so.3` | 6,120,720 | 5,535,104 | -9.6 % | 6,202,736 | +1.3 % |
| OpenSSL `libssl.so.3` | 1,056,984 | 999,808 | -5.4 % | 1,066,712 | +0.9 % |
| systemd `libsystemd-shared-263.so` | 5,971,176 | 5,624,208 | -5.8 % | 5,914,248 | -1.0 % |
| systemd `systemd-hwdb` | 9,160 | 8,656 | -5.5 % | 9,192 | +0.3 % |
| systemd `udevadm` | 670,784 | 623,496 | -7.0 % | 667,904 | -0.4 % |
| systemd `journalctl` | 101,704 | 95,888 | -5.7 % | 101,160 | -0.5 % |
| systemd `systemd-analyze` | 241,224 | 217,664 | -9.8 % | 240,168 | -0.4 % |
| Mesa `glsl_compiler` | 10,166,400 | 10,004,400 | -1.6 % | 10,169,632 | +0.0 % |
| **the nine** | 25,435,360 | 24,072,360 | **-5.4 %** | 25,463,680 | +0.1 % |
| atomos `atomos-printd` | 2,122,592 | 2,061,160 | -2.9 % | 2,105,024 | -0.8 % |
| atomos `atomos-scand` | 2,376,040 | 2,304,784 | -3.0 % | 2,354,888 | -0.9 % |

Instructions retired (cachegrind; a run's whole, the loader's relocation
included):

| Scenario | base | relr | change |
| --- | ---: | ---: | ---: |
| systemd `hwdb update` | 2,441,670,507 | 2,441,796,880 | +0.005 % |
| Mesa, one shader | 82,908,641 | 82,956,809 | +0.06 % |
| OpenSSL, 592 certificates | 1,031,304,468 | 1,031,279,417 | -0.002 % |

The bench (processor time, 12 rounds, `--least 1`, atomos-build12):

| Scenario | A/A factor [99 %] | relr factor [99 %] | verdict |
| --- | --- | --- | --- |
| OpenSSL | 0.961 [0.638, 1.180] | 1.017 [0.982, 1.043] | undecided |
| systemd | 0.999 [0.967, 1.044] | 1.066 [0.891, 1.415] | undecided |
| Mesa | 1.092 [0.958, 1.281] | 1.005 [0.784, 1.282] | undecided |

**Taken** (the coordinator, 2026-12-31). The size rule
(`docs/build/recipes.md`, "The tuning row") is a recipe's departure to
`-Os`, which asks the image to shrink by 5 % at no measured speed loss;
read so, a change of the common part could never pass before the line
builds an image (M24.4), and the lane handed the figures on rather than
read the rule its own way. The programs and libraries measured shrink by
5.4 % over the nine C files (to 12 % for a program with many pointers in
its data, 1.6 % for Mesa's compiler, which has few) and by 3 % for
atomos's Rust services; the C's instructions are the same within 0.06 %,
and the bench resolves nothing on these machines (its A/A intervals are as
wide as its A/B's). It costs nothing at run time that the loader does not
save -- one bit a relocation where `RELA` writes 24 bytes, fewer pages the
loader writes -- and glibc's loader reads it since 2.36 (the line's is
2.44, Debian 13's 2.41). glibc itself packs its own where it can and is
spared the profile's flag (its recipe's constraint). The workspace's own
Rust programs do not take it.

## Frame pointers: Q-340's 1 %

Instructions retired:

| Scenario | base | fp | change |
| --- | ---: | ---: | ---: |
| systemd `hwdb update` | 2,441,670,507 | 2,538,709,784 | **+3.97 %** |
| Mesa, one shader | 82,908,641 | 86,532,639 | **+4.37 %** |
| OpenSSL, 592 certificates | 1,031,304,468 | 1,082,540,942 | **+4.97 %** |
| atomos `validate` (0449, Rust) | 182,954,317 | 183,530,397 | +0.31 % |

The bench (processor time, 12 rounds, `--least 1`, atomos-build12):

| Scenario | fp factor [99 %] | verdict |
| --- | --- | --- |
| OpenSSL | 1.023 [0.841, 1.265] | undecided |
| systemd | 1.013 [0.871, 1.070] | undecided |
| Mesa | 1.059 [0.862, 1.383] | undecided |


Whether a chain comes out whole -- a sample's call chain, walked by frame
pointers as perf walks it (`perf record -e cpu-clock:u --call-graph fp
--user-callchains`, 4,999 samples a second), reaches `main` or the C
library's call of it:

| Scenario | samples, `base` | reaching `main` | samples, `fp` | reaching `main` | mean depth, `fp` |
| --- | ---: | ---: | ---: | ---: | ---: |
| OpenSSL | 2,614 | 0 % | 2,543 | **84.6 %** | 12.6 |
| systemd | 1,120 | 0 % | 1,088 | **75.9 %** | 5.7 |
| Mesa | 215 | 0 % | 169 | **86.4 %** | 8.3 |

Without frame pointers no chain is whole (a mean of one to four frames,
read from whatever the register held). With them, the chains that stop
short stop in the C library's own code -- `malloc` and its helpers,
`fwrite`, `memmove` -- which the build VMs' glibc, Debian's, is compiled
without frame pointers, and in frames perf names `[unknown]` past them:
the line's glibc, built with the profile, would carry them too
(atomos-build8, a load of 1.8 to 3.4 a core, which does not move a
chain).

**Not taken; the figures go to the coordinator.** The C's instructions
rise by 4 to 5 % with frame pointers -- a push, a move and a pop in every
function, and one register fewer for the code -- four times the rule's
1 %; the processor time is not resolved here, and the rule takes no
departure that a measurement cannot resolve. Rust's cost was 0.31 % of the
instructions of `atomos validate` (0449); the services' was not measured,
the bench having no scenario for a service under load, and taken alone it
would give whole chains only through atomos's own frames, the standard
library and every C library beneath it having none. What frame pointers buy
is 04-debugtrace's profiler stacks without copying stack memory (its brief
refuses `PERF_SAMPLE_STACK_USER`), so whether to pay 4 % of the C's
instructions for whole-system stacks is the coordinator's choice beside
that brief; Fedora, Ubuntu and Arch took them (inheritedchoices T5, not
verified here). Neither profile changes until then.

## The debug artefact

`llvm-objcopy --only-keep-debug` of each `base` file, its debug sections as
they are, by zlib and by zstd, and the stripped file by the two rules:

| File | debug, none | zlib | zstd | `--strip-debug` | `--strip-all`, `.comment` kept |
| --- | ---: | ---: | ---: | ---: | ---: |
| `openssl` | 1,776,072 | 898,096 | 896,144 | 1,213,184 | 1,097,376 |
| `libcrypto.so.3` | 11,583,424 | 5,393,424 | 5,171,480 | 6,853,256 | 6,120,888 |
| `libssl.so.3` | 3,383,056 | 1,642,976 | 1,518,144 | 1,199,680 | 1,057,152 |
| `libsystemd-shared-263.so` | 12,121,696 | 5,918,064 | 5,674,080 | 6,433,680 | 5,971,336 |
| `systemd-hwdb` | 21,032 | 17,472 | 17,536 | 12,040 | 9,328 |
| `udevadm` | 1,526,296 | 726,624 | 730,880 | 733,936 | 670,952 |
| `journalctl` | 237,008 | 131,352 | 130,520 | 125,360 | 101,872 |
| `systemd-analyze` | 629,744 | 312,920 | 311,904 | 270,448 | 241,392 |
| `glsl_compiler` | 14,720,808 | 6,209,136 | 5,530,600 | 10,409,168 | 10,166,568 |
| **the nine** | 45,999,136 | 21,250,064 | **19,981,288** | 27,250,752 | **25,436,864** |

- **zstd** writes the nine debug files 6.0 % smaller than zlib, in 0.98 s
  against 2.33 s (one run each, the nine in a row; reading was not
  timed). They are never shipped;
  gdb, elfutils and LLVM's tools read zstd's sections. The workspace's
  test programs keep zlib (measurement 0495).
- **The symbol table** is 6.7 % of the nine files as shipped with it
  (`--strip-debug`), from 2.3 % of Mesa's compiler to 22.5 % of the
  small `systemd-hwdb` (11.9 % of `libssl.so.3`). Stripped of it --
  `--strip-all --keep-section=.comment --add-gnu-debuglink=<debug file>`
  -- a library keeps `.dynsym` (603 functions of `libssl.so.3` exported,
  its two `NEEDED`), `.comment` and its link, and the debug file keeps
  `.symtab` (2,872 functions): read back by `readelf` on the files above.
  The recipes strip it (`docs/build/recipes.md`, "The debug artefact";
  REQ-BUILD-210), but for the C library's loader and the C library:
  valgrind sets its mandatory redirections on the loader by its symbols,
  and gdb's thread debugging finds the C library's own by them.

## The recipes built with the profile

The line's run (M24.4) does not run yet, so glibc's pass that the line
ships and every recipe the plans golden prints with an autotools build --
and zstd and zlib-rs, elfutils's inputs -- were built on build VMs by their
plans as the golden prints them, after this block's change: each plan's
environment and its steps (`create`, `run in`, `capture in`, `install`,
`link`), the sandbox's fixed places mapped into a work directory
(`recipes-build.py`, `method.md`). Standing in for the line: the official
LLVM 23.1.8 (its archive held to the toolchain's SHA-256) for the plans'
`clang`, the build VMs' Debian 13 root for the line's root, and for glibc
Debian's GCC 14 for the line's GCC 16.2 with the kernel's headers laid by
`make headers_install` of the linux-headers recipe's release; glibc's
source fetched by git at its pinned commit and held to the recipe's tree
(`b79cb117`; the snapshot service answered no gzip for ten minutes). Two
recipes' own notes name what no recipe lays yet, and it was laid as their
evidence builds had it: GNU gperf 3.1 for libseccomp's configure, and
libgpg-error 1.62 for libgcrypt (both by the VM's GCC, outside the
destination).

| Recipe | Built | ELF files | with `DT_RELR` | format-security diagnostics |
| --- | --- | ---: | ---: | ---: |
| glibc (destination pass) | yes | 300 | 290 (its own) | 0 |
| expat, gmp, jemalloc, lame, libffi, libogg, libtirpc, libxcrypt, mpfr, xz, kvazaar-main10 | yes | 1 each | 1 each | 0 |
| kvazaar, curl | yes | 2 each | 2 each | 0 |
| libcap-ng | yes | 5 | 5 | 0 |
| libseccomp | yes | 2 | 2 | 0 |
| libgcrypt | yes | 4 | 4 | 0 |
| ncurses | yes | 12 | 12 | 0 |
| kbd | yes | 21 | 21 | 0 |
| libtheora, libvorbis | yes | 3 each | 3 each | 0 |
| zstd, zlib-rs | yes | 1 each | 1 each | 0 |
| elfutils | yes | 20 | 20 | 0 |
| util-linux | **no** | -- | -- | 0 |

- **No recipe needs a departure for `-Werror=format-security`**: none of
  the 24 that build, nor util-linux up to where it stops, says a
  format-security diagnostic.
- **util-linux fails for a cause of its own**: `sys-utils/irqtop.c:94`
  declares `vw_printw` static, which ncurses 6.6's header, its input,
  declares already ("static declaration of 'vw_printw' follows
  non-static declaration"). Its breaker -- the same plan with this block's
  three settings (`-Wformat`, `-Werror=format-security`,
  `-Wl,-z,pack-relative-relocs`) taken out -- fails at the same line, so the
  profile does not cause it; the recipe's own question (ncurses 6.6 against
  util-linux 2.42.4) is the coordinator's.
- **Packed relocations take**: every ELF file the profile links carries
  `DT_RELR`; glibc's, spared the profile's flag by its constraint, packs
  290 of its 300 itself (the rest are objects and static archives' members
  or files glibc leaves unpacked, `$(@F)-no-dt-relr`).
- glibc builds with `-Wformat -Werror=format-security` and
  `-Wl,--hash-style=gnu` under its own `-Werror`.

### Cut 5's recipes

The block was moved onto the line's base 2e09ef8e6bc (cut 5's joined top,
the coordinator, 2026-12-31), which adds five recipes that take the
profile: GSL, MPFI and Giac (autotools), libsepol and libselinux
(makefile). They were built the same way (runs 6 and 7 in `results.txt`),
with the harness as `method.md` holds it, its code taken from there on the
VM. Their inputs were built before them, by their plans: gmp, mpfr and
pcre2 (cmake). Each input's libtool archive (`/usr/lib/lib<name>.la`),
which the recipes leave out of what they lay (`left_out`,
D-20261223-0556-4), was removed by its name before the next recipe was
built. Otherwise libtool reads the input's `.la` file and stops at the
`/usr/lib` path it names. That stop has nothing to do with the profile.

| Recipe | Built | ELF files | with `DT_RELR` | format-security diagnostics |
| --- | --- | ---: | ---: | ---: |
| gsl | yes | 4 | 4 | 0 |
| mpfi | yes | 1 | 1 | 0 |
| giac | yes | 7 | 6 | 0 |
| libsepol | yes | 6 | 6 | 0 |
| pcre2 (libselinux's input) | yes | 2 | 2 | 0 |
| libselinux | **no** | -- | -- | 0 |

- **None needs a departure for `-Werror=format-security`.**
- **libselinux stops for a cause outside the profile.** Its library builds,
  then its utilities' link fails: GNU ld reports
  `undefined reference to 'pcre2_match_8@PCRE2_10.47'` and the like.
  libselinux.so was linked against the recipe's pcre2 10.50, whose
  symbols carry versions (`PCRE2_10.47` and on). To resolve the library's
  own needs, GNU ld then finds the build VM's Debian pcre2, which has no
  version nodes. That is the stand-in root, not the line's. Its breaker,
  the same plan with this block's three settings taken out, fails at the
  same link with the same references (run 7).
- Giac's seventh ELF file has neither `DT_RELR` nor a needed library;
  the look that was to name it ran on another VM, where Giac was not
  built.

### Again with the owner's `.cargo/config.toml` (run 8)

The owner laid the change of `.cargo/config.toml` on 2026-12-31
(D-20261231-1910-3), and every recipe above but libsepol and libselinux
was built again on 2e09ef8e6bc, 28 in one run (run 8 in `results.txt`).
The harness now does a plan's `remove, as` step and, after each build,
removes what the recipe leaves out (`left_out`), as the line does: the
files counted are those the recipe lays (kbd's 2 rather than 21, GSL's 2,
Giac's 2), and no input's libtool archive was removed by hand.

| Recipe | Built | ELF files | with `DT_RELR` | format-security diagnostics |
| --- | --- | ---: | ---: | ---: |
| glibc (destination pass) | yes | 300 | 290 (its own) | 0 |
| expat, gmp, jemalloc, kvazaar-main10, lame, libffi, libogg, libtirpc, libxcrypt, mpfi, mpfr, xz, zlib-rs, zstd | yes | 1 each | 1 each | 0 |
| curl, gsl, kbd, kvazaar, libseccomp | yes | 2 each | 2 each | 0 |
| giac | yes | 2 | 1 | 0 |
| libtheora, libvorbis | yes | 3 each | 3 each | 0 |
| libgcrypt | yes | 4 | 4 | 0 |
| libcap-ng | yes | 5 | 5 | 0 |
| ncurses | yes | 12 | 12 | 0 |
| elfutils | yes | 20 | 20 | 0 |
| util-linux | **no** | -- | -- | 0 |

27 of the 28 build with no format-security diagnostic, so no recipe leaves
a protection out. util-linux stops at `sys-utils/irqtop.c:94` as before,
and so does its breaker: a finding for util-linux and the recipe's own
question, not the profile's.

### The speed against the base (runs 9 and 10)

Q-340's 1 % held against the profile as it was before this block: the
recipes' C by the harness's breaker (`ADDED` left out) on atomos-build18
(run 9); atomos's Rust by `RUSTFLAGS` without the hash style, which cargo
takes in place of `.cargo/config.toml`'s rustflags, on atomos-build7 (run
10). Run 9's own Rust arm set the target's rustflags variable, which cargo
joins to the file's rather than replacing them, so that arm kept the hash
style and is not used; run 10 shows the hash style once in the new arm's
link line and not in the base's (`method.md`, `results.txt`):

| What | base | this block | change |
| --- | ---: | ---: | ---: |
| xz's `liblzma.so.5.8.5`, bytes | 767,056 | 763,032 | -0.5 % |
| instructions, `xz -6` over 8 MB with it (4 runs each) | 14,290,975,280 | 14,290,976,665 | +0.00001 % |
| zstd's `libzstd.so.1.6.0`, bytes | 3,025,056 | 3,025,128 | +0.002 % |
| `atomos-printd`, bytes (run 10) | 2,147,840 | 2,147,840 | 0: the same bytes |
| instructions, `atomos-printd --version` (run 10, 2 runs each) | 4,264,095 | 4,264,095 | 0 |

- Each arm's count is the same in every run; nothing comes near 1 %.
  `-Wformat -Werror=format-security` makes no code. The hash style changes
  nothing that was built: the plans' Clang and rustc's link through
  Debian's GCC (whose specs pass `--hash-style=gnu`) already write GNU's
  table alone (`DT_GNU_HASH`, no `DT_HASH`, in both arms), and
  `atomos-printd` is the same file, byte for byte, with the flag and
  without. It states what the build machines' driver chooses, so that a
  driver which chooses otherwise does not change it. The libraries' `.text`
  is the same size in both arms; its bytes move with the addresses that
  packing the relocations shifts.
- zstd's own program on the VMs carries its library linked in, so zstd's
  speed was not measured here; the packed relocations' instructions are
  measured above (OpenSSL, systemd, Mesa).
- The C the workspace's crates compile through the `cc` crate: psm's
  assembly file, the one such object linked into a program, has the same
  instructions with the profile's compile half and without (`objdump -d`);
  libz-sys compiles a probe it does not link; bzip2-sys, liblzma-sys,
  zstd-sys, stacker and wayland-backend compile no C here (the system's
  libraries, by pkg-config). Their own tests, in both arms (run 10, the
  base by `RUSTFLAGS` and the base's `CFLAGS`): psm 5, liblzma-sys 13 and
  stacker 6 pass alike; bzip2-sys, libz-sys and zstd-sys have none;
  wayland-backend's cannot run outside its own workspace ("requires
  dev-dependencies and is not a member of the workspace").

## Facts beside, each read on the build VMs

Each by `facts.sh` (`method.md`; its output in `results.txt`) unless it
names another script.

- LLD 19's own default writes both hash tables (`DT_HASH`, `DT_GNU_HASH`);
  Debian's `ld.bfd` 2.44 writes GNU's alone (`measure.sh`). Debian's GCC
  14.2 passes `--hash-style=gnu`, `%{!fsanitize=*:--as-needed}`,
  `%{!r:--build-id}` and `%{shared: -Bsymbolic}` by its specs (`gcc
  -dumpspecs`).
- rustc 1.101 links a program through `cc` with `-fuse-ld=lld` (its own
  LLD, by `-B .../gcc-ld`) and passes `-Wl,--as-needed`,
  `-Wl,-z,noexecstack`, `-Wl,--gc-sections`, `-pie` and
  `-Wl,-z,relro,-z,now` itself (`rustc --print link-args`): of what the
  driver's specs add, the hash style alone is left to the driver.
- Debian's GCC 14 and Clang 19 mark no object for CET and add no stack
  protector and no fortified call by their own default, at `-O2` (`readelf
  -n` and `nm` of a function with a buffer): the breaker of the
  `cc`-crate test (`the_c_a_crate_compiles_carries_the_profile_s_hardening`
  in `atomos-recipe`'s profile) holds on the build machines.
- GCC 14 refuses an implicit declaration, an incompatible pointer and an
  integer made a pointer by default; Clang 19 refuses the first and the
  third and compiles the second (with a warning).
- glibc at the line's commit (21db70be) names `$(hashstyle-LDFLAGS)` in its
  link lines (`Makeconfig:438`, `507`, `548`) and defines it nowhere, and
  takes the environment's `$(LDFLAGS)` (`Makeconfig:437`): it leaves the
  hash style to the driver, so the profile's stands. It packs its own
  relative relocations where the linker can (`configure.ac:1320-1323`,
  `Makeconfig:384-389`).
- The official LLVM 23.1.8's `llvm-objcopy` (the archive held to the
  toolchain's SHA-256) writes zstd-compressed debug sections
  (`--only-keep-debug --compress-debug-sections=zstd`, exit 0, the
  sections flagged `C`), so the line's own tool does what the recipes'
  debug step asks of it.
- OpenSSL, systemd's four programs and `libsystemd-shared`, and Mesa's GLSL
  compiler build with `-Werror=format-security` in all three arms.
- **Two builds of one recipe are the same bytes**: OpenSSL built twice in
  one place with `SOURCE_DATE_EPOCH` set as a plan sets it, with the profile
  and packed relocations -- `openssl`, `libcrypto.so.3`, `libssl.so.3` and
  `legacy.so` identical, and so are their zstd debug files and their
  stripped files.
- perf on the build VMs (`kernel.perf_event_paranoid` 2) samples a process
  of the user's own only with user-space call chains alone
  (`--user-callchains`); without it, the kernel's chains are asked and
  refused.

## Raw data

In [`0571-frame-pointers-and-packed-relocations/`](0571-frame-pointers-and-packed-relocations/):
every script as it ran
([`method.md`](0571-frame-pointers-and-packed-relocations/method.md)) and
each run's whole output
([`results.txt`](0571-frame-pointers-and-packed-relocations/results.txt)).

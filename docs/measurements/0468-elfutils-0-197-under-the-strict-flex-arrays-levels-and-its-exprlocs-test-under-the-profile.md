# 0468 -- elfutils 0.197 under the strict-flex-arrays levels, and its exprlocs test under the profile

**Date:** 2026-12-27; run 4 and the amended answer 2026-12-28
**Question:** elfutils is built from its official release, with
`-fstrict-flex-arrays=3` left out for this one recipe (D-20261227-1936,
Nick, 2026-12-27 19:36). Three things follow:
- **The level.** GCC bounds trailing arrays at level 1 (`[]`, `[0]` and
  `[1]` are flexible), level 2 (`[]` and `[0]`) or level 3 (`[]` alone).
  Which is the strongest level that elfutils 0.197 builds under, with
  every other setting of the profile kept?
- **Its suite.** Built so, its suite fails one test,
  `run-exprlocs-self.sh`. What causes it? Does the same happen in its
  project's own default build with this compiler, or does it come from
  the profile, and if so from which part?
- **The compiler** (run 4, after the coordinator's ruling of 2026-12-28
  below). Once no test is built, does elfutils build by the profile's
  Clang, as every other recipe does?

**Answer:**
- **Level 2 is the strongest that builds**, by either compiler. By GCC 14,
  level 3 gives 249 errors under the release's own `-Werror`; by Clang 23,
  13 (run 4). Each is a trailing array declared `[0]` indexed past its
  declared size. GCC's:
  - libelf's `struct Elf_Scn data[0]` (`libelf/libelfP.h:258`): 121;
  - libdw's `struct Dwarf_Line_s info[0]` of `Dwarf_Lines`
    (`libdw/libdwP.h:353`): 54;
  - libdw's `struct Dwarf_Fileinfo_s info[0]` of `Dwarf_Files`
    (`libdw/libdwP.h:318`): 23;
  - the rest on further `[0]` arrays of libdw, libdwfl, libdwelf and
    `lib/fixedsizehash.h`: 46, five of them as `-Werror=stringop-*` on a
    region of size 0.

  By GCC levels 2 and 1 build with no error, and by Clang level 2 does.
  The recipe takes level 2.
- **The test fails under the profile's section collection.**
  `-ffunction-sections` together with `--gc-sections` makes the link drop
  three functions of libelf.so: `eu_tsearch`, `eu_tfind` and `eu_tdelete`
  (`lib/eu-search.c:35-64`).
  - libelf links them from `libeu.a` and calls only their `_nolock` forms.
  - ld writes each dropped function's `DW_AT_low_pc` as 0.
  - `tests/varlocs.c:1006-1016` takes that 0 for an address and asks the
    call frames for it, which fails (`tests/varlocs.c:296`):
    `dwarf_cfi_addrframe 0x0: no matching address range`.
- **Its project's own build fails the same way under those two settings.**
  Its own `-g -O2` with `-ffunction-sections -fdata-sections` and
  `-Wl,--gc-sections` fails the test in exactly this way. With either
  alone, the test passes, and its default build passes the whole suite.
- **Under the profile at level 2 without `--gc-sections`**, the whole
  suite passes (runs 2 and 3).
- **The recipe keeps `--gc-sections`** (the coordinator's ruling of
  2026-12-28). Foreign projects' own suites are neither built nor run
  (D-20261225-0414-8). The failure is in the suite reading its own debug
  information, the tombstones of dropped functions, not in what libelf
  does. So it is no reason to depart, and elfutils is linked like every
  other library. The finding stays here as a record. The suite's counts in
  runs 1 to 3 are a record of these lab runs, not evidence the recipe rests
  on.
- **By Clang its libraries build** (run 4): level 2 with `--gc-sections`
  builds with no error, no test built. So the recipe is built by Clang,
  as every recipe is. Its libraries export the same symbols at the same
  versions as the former plan's build by GCC without `--gc-sections`
  (`libelf.so` 120, `libdw.so` 296, `libasm.so` 32). Mesa's libgallium,
  where radeonsi lives, resolves all 12 versioned symbols it asks of
  libelf in the planned one.
- **Upstream has no fix and no report.** `tests/varlocs.c` on elfutils'
  `master` (read 2026-12-27) equals 0.197's, and elfutils' Bugzilla has
  no report of exprlocs, varlocs or section collection to match.

## What was measured

**The builds.** These are lab builds only, in a Debian 13 build root on
the build VMs:
- the compiler is GCC 14.2.0-19, and in run 4 the official Clang 23.1.8
  too; the linker is GNU ld 2.44;
- the release is elfutils 0.197, held to the recipe's SHA-256;
- the configure switches are the recipe's: zlib and zstd with, bzip2 and
  xz without, no debuginfod.

Each arm names its `CFLAGS` and `LDFLAGS`:
- `default` is configure's own, `-g -O2`, with no `LDFLAGS`;
- the plan's flags are the line's profile with elfutils' release
  `-O2` before it:
  `-march=x86-64-v3 -O2 -g -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS
  -fstack-protector-strong -fstack-clash-protection -fcf-protection=full
  -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections
  -fdata-sections` and
  `-Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections`,
  the level swapped or a part left out where the arm says so.

**The checks** (runs 1 to 3; run 4 builds no test and runs none).
- The build runs with `make -k`, so that every error is counted.
- The suite is `make check`, or `make -C tests check
  TESTS=run-exprlocs-self.sh` for the one test.
- Each arm also runs `tests/varlocs --exprlocs -e libelf/libelf.so` by
  hand.
- Each arm counts the functions of libelf.so's DWARF whose
  `DW_AT_low_pc` is 0, from `readelf --debug-dump=info`.

**The machines** are the build VMs: AMD EPYC 9V45, 64 vCPUs, 251 GiB,
kernel 6.12.122. Run 1 was on atomos-build11, run 2 on atomos-build10,
run 3 on atomos-build14 and run 4 on atomos-build3. Counts of errors and tests do not depend on the machine.

## The levels (run 1)

| Arm | Build | Suite |
| --- | --- | --- |
| `default`, configure alone | exit 0 | 267: 257 passed, 10 skipped, 0 failed |
| `default`, the recipe's switches | exit 0 | 267: 257 passed, 10 skipped, 0 failed |
| the plan, level 3 | exit 2, 249 errors | -- |
| the plan, level 2 | exit 0 | 267: 256 passed, 10 skipped, 1 failed (`run-exprlocs-self.sh`) |
| the plan, level 1 | exit 0 | 267: 256 passed, 10 skipped, 1 failed (`run-exprlocs-self.sh`) |

Level 3's 249 errors by the array GCC names:

| Array | Declared | Errors |
| --- | --- | --- |
| `struct Elf_Scn[0]` | `libelf/libelfP.h:258` | 121 |
| `struct Dwarf_Line_s[0]` | `libdw/libdwP.h:353` | 54 |
| `struct Dwarf_Fileinfo_s[0]` | `libdw/libdwP.h:318` | 23 |
| `struct <anonymous>[0]` | `libdwfl/derelocate.c:44` | 18 |
| `struct Dwarf_Arange_s[0]` | `libdw/libdwP.h:367` | 12 |
| `struct nlist_fshashent[0]` | `lib/fixedsizehash.h:87` | 7 |
| `struct Dwfl_Line[0]` | `libdwfl/libdwflP.h:335` | 5 |
| `char[0]`, `const char[0]` | `libdwelf/dwelf_strtab.c:53,60`, `libdwfl/libdwflP.h:718` | 4 |
| a region of size 0 (`-Werror=stringop-overflow`, `-overread`) | the same arrays, through `../lib/system.h:279` and glibc's fortified `strcpy` | 5 |

Every error line is in `run1-level3-errors.txt`. The run's own summary
in `run1-build11.txt` counts the twelve most frequent sites, led by
`elf_strptr.c:84` (18), `elf_end.c:159` (12) and `dwarf_getsrc_file.c:87`
(9). That summary drops the digits of each message before counting, so
`[0]` shows there as `[]`.

Run 1's arms that left one part of the profile out each gave no verdict
(the method says why). Run 2 asked again.

## The test (run 2)

| Arm | `run-exprlocs-self.sh` | Functions at address 0 |
| --- | --- | --- |
| `default` (`-g -O2`) | passed | 0 |
| `-g -O2 -ffunction-sections -fdata-sections` | passed | 0 |
| `-g -O2`, `-Wl,--gc-sections` | passed | 0 |
| `-g -O2 -ffunction-sections -fdata-sections`, `-Wl,--gc-sections` | **failed** | 3 |
| the plan, level 2 | **failed** | 3 |
| the plan, level 2, without `-Wl,--gc-sections` | passed; the whole suite 257 passed, 10 skipped, 0 failed | 0 |

The three functions are the same in both failing arms: `eu_tsearch`,
`eu_tfind` and `eu_tdelete`. varlocs meets `eu_tdelete` first. Its DIE has
`DW_AT_low_pc: 0`, `DW_AT_high_pc: 0x9` and
`DW_AT_frame_base: DW_OP_call_frame_cfa` (`run2-exprlocs.txt`).

**So the failure follows section collection alone, not the profile's
protection.**
- Without `-ffunction-sections`, `eu-search.o` is one `.text` that libelf
  uses, so nothing is dropped.
- Without `--gc-sections`, nothing is dropped either.
- With both, the three functions go, and the test reads their tombstone
  as an address.

The shipped `libelf.so` carries no debug information (it is separated
and never shipped, roadmap M24.55), and its code is the same either way.
What the test refuses is DWARF that describes dropped code, which is
what GNU ld writes for any project linked so.

## The plan as built (run 3)

Run 3 is the lab's whole chain (atomos-build14, 2026-12-27, the build
root and scripts of
[measurement 0457](0457-build-tuning-mesa-s-aco-and-elfutils-under-their-release-configurations.md),
its run 3). It builds elfutils as its recipe planned it that day -- level 2, no
`--gc-sections`, by GCC -- installs it, and builds Mesa against it.

| Build | Result |
| --- | --- |
| the profile unchanged, level 3 | exit 2: stops at its first failing directory, libelf, 62 errors, all on `struct Elf_Scn[0]` |
| the plan: level 2, no `--gc-sections` | exit 0; `make check` 267: 258 passed, 9 skipped, 0 failed |
| level 2 with `--gc-sections`, for its sizes alone | exit 0 |
| Mesa 26.3.3 against the plan's elfutils | exit 0; `meson test` 78 passed, 0 failed, 0 skipped |

Section collection's yield, the same build with it against without it:

| File | Size, bytes, without / with | `.text`, bytes, without / with |
| --- | --- | --- |
| `libelf.so` (shipped) | 1,014,672 / 1,014,528 (-144) | 75,241 / 75,193 (-48) |
| `libdw.so` | 4,735,824 / 4,712,864 (-22,960) | 383,641 / 372,793 (-10,848) |
| `libasm.so` | 216,880 / 216,792 (-88) | 14,152 / 13,944 (-208) |
| `eu-readelf` | 2,743,152 / 2,742,920 (-232) | 302,566 / 302,502 (-64) |

The nine skipped are those of the matrix's ten but `run-large-elf-file.sh`,
which runs here.

## By Clang (run 4)

Run 4 is the lab's whole chain again (atomos-build3, 2026-12-28, the same
build root, the official Clang 23.1.8 beside GCC 14.2.0-19), with no
project's suite built or run. elfutils is built four ways, all with
`make -k` and no `make check`:

| Build | Compiler | Result |
| --- | --- | --- |
| the profile unchanged, level 3, `--gc-sections` | Clang | exit 2, 13 errors |
| level 2, `--gc-sections` (the plan) | Clang | exit 0 |
| level 2, `--gc-sections` | GCC | exit 0 |
| level 2, no `--gc-sections` (the former plan) | GCC | exit 0 |

Clang's 13 errors are `-Werror,-Warray-bounds` on constant indices alone:
eleven on `struct Elf_Scn[0]` (`elf32_newphdr.c:101`, `elf_newscn.c:115`,
`elf32_updatenull.c:200`, `elf_getshdrstrndx.c:98,100,163,165`,
`elf32_offscn.c:62`, the `elf32_` ones twice, compiled again as
`elf64_`), and two on `[0]` strings of `dwfl_segment_report_module.c:726`
and `:752`. GCC, which also bounds variable indices, finds 249.

The planned build against the former plan's:

| Library | Exported symbols, former / planned | Differing | Size, bytes, former / planned | abidiff |
| --- | --- | --- | --- | --- |
| `libelf.so` | 120 / 120 | 0 | 1,014,688 / 911,928 | exit 0 |
| `libdw.so` | 296 / 296 | 0 | 4,735,888 / 4,069,640 | exit 4 |
| `libasm.so` | 32 / 32 | 0 | 216,896 / 202,288 | exit 0 |

The symbols are compared with their versions (`nm -D --defined-only
--with-symbol-versions`). abidiff's exit 4 is its "ABI change" bit, not
its "incompatible change" bit (8). It names two functions, both read
from the two builds' DWARF:
- `dwarf_new_oom_handler`, described as returning `void` with one
  parameter by GCC's DWARF and as `Dwarf_OOM (Dwarf *, Dwarf_OOM)` by
  Clang's. The release declares it the latter way (`libdw/libdw.h:1174`).
- the private `struct Dwarf` (`libdw/libdwP.h:161`), its member
  `oom_handler` (`:291`) present in Clang's DWARF alone, its size the
  same.

Both builds compile the same source, so these are differences in how the
two compilers describe it, not in the interface. Clang's description is
the source's.

Mesa 26.3.3, built against the planned elfutils, found it at 0.197
(`Run-time dependency libelf found: YES 0.197`). Its libgallium asks
libelf for 12 versioned symbols (`elf_end@ELFUTILS_1.0` to
`elf_getshdrstrndx@ELFUTILS_1.5`), and the planned `libelf.so.1` defines
all of them. `ldd -r` with it first resolves every symbol.

## What follows

- **elfutils' recipe departs from the profile once**:
  `-fstrict-flex-arrays=2` in place of `-fstrict-flex-arrays=3`, the
  owner's exception at the strongest level that builds. Every other
  setting of the profile stays, `--gc-sections` among them, and it is
  built by Clang.
- **A test refuses the departure on any other release**
  (`elfutils_departs_from_the_profile_only_for_the_release_that_needs_it`).
  A new release is built under the profile first, at level 3. Where it
  builds, the departure goes. Where not, the cause is shown again for
  that release.
- **The recipe of 2026-12-27** took two departures, the second leaving
  `--gc-sections` out so that the suite would pass, and was built by GCC
  for its tests' sake (Clang 23 refuses `tests/varlocs.c:40` under the
  release's `-Werror`). Both went with the suite.

## Raw data

In [`0468-elfutils-0-197-under-the-strict-flex-arrays-levels-and-its-exprlocs-test-under-the-profile/`](0468-elfutils-0-197-under-the-strict-flex-arrays-levels-and-its-exprlocs-test-under-the-profile/):
- each run's whole output: `run1-build11.txt` and `run2-build10.txt`;
- every error of level 3: `run1-level3-errors.txt`;
- run 3's elfutils lines and suite: `run3-build14.txt`;
- run 4's builds, Clang's level-3 errors, the symbol counts, abidiff's
  whole output and the radeonsi check: `run4-build3.txt`;
- per arm of run 2, the test's log and the functions at address 0, with
  `eu_tdelete`'s DIE and varlocs' last lines: `run2-exprlocs.txt`;
- the scripts as they ran:
  [`method.md`](0468-elfutils-0-197-under-the-strict-flex-arrays-levels-and-its-exprlocs-test-under-the-profile/method.md).

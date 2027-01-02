# 0562 -- libselinux keeps its release's stack protector

**Date:** 2026-12-30
**Question:** What does libselinux 3.12.2 cost when it keeps its
release's `-fstack-protector-all` (`src/Makefile:90`) rather than the
line's profile's `-fstack-protector-strong`, which the plan gives after
the release's flags and which would take its place (roadmap M24.104, the
selinuxrecipes review's finding 3)? The library is loaded by PID 1, which
loads the policy and labels what it creates with it. And does the recipe's
plan, with the release's own `EXTRA_LD_FLAGS=--undefined-version`, link
under LLD, the line's linker (the review's finding 1)?
**Answer:**
- **Guarded:** with `-all`, 381 of the library's 684 functions check
  their stack guard; with `-strong`, 147. The 234 functions more are
  those with no array and no local whose address is taken, which
  `-strong` leaves unguarded.
- **Size:** `.text` 161,725 bytes against 152,589 (+6.0 %);
  `libselinux.so.1` 817,848 bytes against 802,696 (+1.9 %).
- **Processor time** of what PID 1 asks of it -- `selabel_open` of a
  `file_contexts` and `selabel_lookup_raw` of paths: **no difference
  the build VMs resolve.** Lookups, the median of the rounds' paired
  ratios `-all`/`-strong`, x1.002 (run 1, range 0.66 to 1.50) and x1.015
  (run 2, range 0.90 to 1.10), the A/A twin (a second `-all` build of the
  same bytes against the first) x0.979 and x0.983 in the same rounds; the
  open, about 1.2 ms either way, x0.98 and x1.10 paired, its twin x0.97.
  Below the rule the profile sets for dropping a hardening flag (1 % of
  processor time, Q-340) is not shown either way: the twin's own spread
  is larger than any difference measured.
- **LLD:** the recipe's plan with `-fuse-ld=lld` added to its link flags
  links (`.comment` "Linker: Debian LLD 19.1.7"), with the same 381
  guarded functions and the same `.text`; without `EXTRA_LD_FLAGS` LLD
  refuses the release's version script ("version script assignment of
  'LIBSELINUX_3.8' to symbol 'matchpathcon_filespec_add64' failed: symbol
  not defined", the selinuxrecipes lab of the same day on atomos-build10).
- **Reproducible:** the recipe's plan built twice gives the same bytes in
  every file (594 entries), in both runs.

So the recipe removes the profile's `-fstack-protector-strong` as a
departure on this measurement, and the release's `-all` stands: the
stricter side (D-20261227-1526-6; the coordinator's ruling of 2026-12-30
18:50 on the review's finding 3), at a size cost of 6 % of the library's
code and no processor time a build VM resolves.

## Input

- libsepol and libselinux 3.12.2, the release's archives held to the
  recipes' SHA-256 and verified with `gpgv` by the key the recipes carry.
- libsepol built by its recipe's plan, laid as libselinux's input;
  Debian's PCRE2 standing in for the line's `pcre2` recipe.
- libselinux built by its recipe's plan as `tests/fixtures/plans/plans.txt`
  prints it (the profile's `-fstack-protector-strong` removed), twice;
  once more with `-fstack-protector-strong` where the profile gives it,
  after `-D_FORTIFY_SOURCE=3` (as before the departure); and once with
  `-fuse-ld=lld` added to its `LDFLAGS`.
- A `file_contexts` of 2,002 lines: a catch-all, 1,500 expressions of the
  form `/usr/lib/pkgN(/.*)?`, 400 of the form
  `/usr/lib/pkg[0-9]*N/sub[0-9]+/fileM\.so`, 100 under `/etc` and one
  exact path.
- A benchmark program (C, Clang -O2, linked against the first `-all`
  build and run under each library by `LD_LIBRARY_PATH`): opens the file
  with `selabel_open(SELABEL_CTX_FILE)`, looks up one path (which
  compiles the expressions), then looks up `/usr/lib/pkg<i % 997>/sub<i %
  13>/file<i % 31>.so` for `i` below the round's count, and prints the
  processor time (`CLOCK_PROCESS_CPUTIME_ID`) of the open with the first
  lookup and of the lookups. Every lookup finds a context in every run.

## Hardware

Build VMs, each a 64-core guest with other runs beside it: run 1 on
atomos-build7 (load per core 1.26 at its start), run 2 on atomos-build13
(3.83). A build VM's processor time is noisy, which the A/A twin shows;
the speed of a library on the laptop the line is judged on was not
measured.

## Command lines

In a throwaway Debian 13 root (`mmdebstrap --mode=unshare --variant=buildd
--include=clang,lld,llvm,pkgconf,libpcre2-dev,gnupg,gpgv,binutils`;
Debian's Clang 19.1.7, GNU ld 2.44, LLD 19.1.7), on the build machine:

- each build: the plan's own steps, `env -i` with the plan's environment;
- guarded functions: `objdump -d --no-show-raw-insn libselinux.so.1`, the
  functions with a call to `__stack_chk_fail`; size: `size -A`;
- the benchmark: `LD_LIBRARY_PATH=<variant> bench file_contexts <count>`,
  run 1 with 200,000 lookups a round for 25 rounds, run 2 with 20,000 for
  15, each round the three variants in turn (`-all`, `-strong`, the `-all`
  twin).

## Results

| | `-all` (the recipe) | `-strong` (the profile alone) |
| --- | --- | --- |
| functions guarded | 381 of 684 | 147 of 684 |
| `.text` | 161,725 bytes | 152,589 bytes |
| `libselinux.so.1` | 817,848 bytes | 802,696 bytes |

| Run | Lookups a round | Rounds | Lookups, median of the paired `-all`/`-strong` | Its range | A/A twin `-all`/`-all` | Its range |
| --- | --- | --- | --- | --- | --- | --- |
| 1 (atomos-build7) | 200,000 | 25 | x1.0019 | 0.662 to 1.496 | x0.9787 | 0.679 to 1.502 |
| 2 (atomos-build13) | 20,000 | 15 | x1.0151 | 0.901 to 1.104 | x0.9833 | 0.882 to 1.228 |

Median processor time of the lookups: run 1, 28.58 s (`-all`), 28.54 s
(`-strong`), 23.51 s (twin); run 2, 2.821 s, 2.745 s, 2.733 s. The open
with its first lookup: 1.23 to 1.26 ms in every variant and run.

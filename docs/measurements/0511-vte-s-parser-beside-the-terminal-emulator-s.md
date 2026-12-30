# 0511 -- VTE's parser beside the terminal emulator's, on the study corpus

**Date:** 2026-12-29
**Question:** The study rustterminal's budgets (its section 5) set the
emulator's own throughput "from VTE's parser-only figure, at least equal",
a figure the study did not take: VTE's parser alone was to be timed by
VTE's own developers' program, `parser-cat`. How fast is VTE 0.80.1's
parser alone on the study's corpus, and how fast are
`atomos-terminal-emulator`'s parser alone and its whole emulator on the
same corpus, on the same machine, in the same run?
**Answer:** It depends on how VTE is built, by a third. Built as VTE's own
build makes it (meson's release default, `-O3`), VTE's parser alone reads
**about 305 to 319 MiB/s** (`parser-cat --quiet --benchmark`, its best of
five passes); built as Debian builds it (`-O2`), **219 to 228 MiB/s**. The
emulator's parser alone reads **216 to 228 MiB/s** (the median of five
rounds) and its whole emulator 165 to 171, in the same runs on a build VM at
about 0.8 a core. The parser holds VTE's at `-O2` and reads 0.72 of VTE's
at `-O3`: REQ-TERMINAL-9, at least VTE's parser as VTE's build makes it, is
not met. Neither vectorisation (`-O3 -fno-tree-vectorize
-fno-tree-slp-vectorize`: 297 to 307 MiB/s), the processor's level (`-O3
-march=x86-64-v3`, the level atomos builds for: 288 to 302) nor the
emulator's overflow checks (off: 211 to 215 MiB/s) account for the gap;
the VMs' `perf` has no processor counters to say where it lies. Both
parsers complete the same 62,412,989 sequences of the corpus.

## The input

The study's corpus as `tests/measurement.rs` writes it (measurement 0505,
"The input"): 500,000 lines, 81,144,694 bytes, 77.4 MiB. The test
`the_parser_alone_is_timed_on_the_study_corpus` leaves it in the tests'
scratch directory, `target/tmp/study-corpus.bin`, from which `parser-cat`
reads it. VTE's statistics of it (`parser-cat --quiet --statistics`):
56,647,580 graphic characters, 1,000,000 controls (500,000 CR and as many
LF), 4,765,408 control sequences and one OSC -- 62,412,989 sequences, the
count the emulator's parser completes too.

## The two parsers

- **VTE's:** `parser-cat` of VTE 0.80.1, built from VTE's own files
  (`crates/atomos-terminal-emulator/tests/fixtures/parser-cat/`, each held
  to the release), its command tables as VTE's `parser-seq.py` writes them
  (`generated/`), with `-std=gnu++20 -DVTE_COMPILATION
  -DPARSER_INCLUDE_NOP` and one optimisation of five: `-O3`, as VTE's
  `meson.build` makes it by default (`buildtype=release`) and as the oracle
  tests build it; `-O2`, as Debian's `dpkg-buildflags` give it; `-O3` with
  GCC's vectorisers off; `-O2` and `-O3` with `-march=x86-64-v3`. Against
  Debian 13's GLib 2.84.4 and g++ 14.2. `--quiet --benchmark --repeat 5
  --buffer-size 8192`: VTE's UTF-8 decoder and parser over each 8 KiB
  read, every sequence handed to a sink that does nothing (`Sink::VT`); it
  prints the best, worst and average time of the five passes.
- **The emulator's:** the same work in Rust, the test's five rounds: the
  corpus in chunks of 8 KiB through `utf8::Decoder::decode_into` and
  `Parser::feed`, each completed sequence counted and handed to
  `black_box`; built for release (`opt-level = 3`, fat LTO, one codegen
  unit, `target-cpu=x86-64-v3`, overflow checks on), and once more with
  the overflow checks off.
- **The whole emulator:** `the_study_corpus_is_timed` (measurement 0505):
  `Terminal::feed`, every sequence carried out on a terminal of 120 columns
  and 40 rows.

## The hardware

Build VMs of one kind: AMD EPYC 9V45, 64 processors, Linux 6.12.122
(Debian 13's cloud kernel), rustc 1.101.0. The first VM's load over one
minute 53.8, 53.8 and 52.1 at the starts of its three runs (0.8 a core);
the second's 52.7, 43.1 and 67.5 (0.7 to 1.1). `perf` is there, but
`perf stat` counts nothing and `perf record` stops with a floating point
exception: the VMs give no processor counters.

## The command lines

parser-cat, each build, from the repository's root, in a scratch
directory `$d` that holds the `config.h` VTE's build would write for it
(the two lines the oracle tests of `tests/parser.rs` write too):

```sh
F=crates/atomos-terminal-emulator/tests/fixtures/parser-cat
printf '#define VTE_DEBUG 0\n#define VERSION "0.80.1"\n' > "$d/config.h"
c++ -std=gnu++20 -O3 -DVTE_COMPILATION -DPARSER_INCLUDE_NOP \
    -I"$d" -I"$F/generated" \
    "$F/parser-cat.cc" "$F/parser.cc" "$F/utf8.cc" "$F/debug.cc" "$F/glib-glue.cc" \
    $(pkg-config --cflags --libs glib-2.0) -o "$d/pc-O3"
```

`-O3` as above is VTE's own build, and the build the oracle tests keep as
`target/tmp/parser-cat-0.80.1`; the other builds change only the
optimisation: `-O2`; `-O3 -fno-tree-vectorize -fno-tree-slp-vectorize`;
`-O2 -march=x86-64-v3`; `-O3 -march=x86-64-v3`. Every build holds
`PARSER_INCLUDE_NOP`, as VTE's build gives it to parser-cat. One such
compile took 2.6 to 5.0 s on a build VM at 2.2 a core. Then:

```sh
cargo test --locked --release -p atomos-terminal-emulator --test measurement -- --ignored --nocapture --test-threads=1
"$d/pc-O3" --quiet --benchmark --repeat 5 --buffer-size 8192 target/tmp/study-corpus.bin
```

the first, then parser-cat of each build, three times, in one run of
`~/tcc/atomos-coordination/vm-run.sh`, `cat /proc/loadavg` before each.
The overflow checks were turned off for the second VM's other run of the
emulator by `CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=false
CARGO_PROFILE_BENCH_OVERFLOW_CHECKS=false`, in a target directory of its
own.

## The raw numbers

In MiB/s, 77.385 MiB over the time; VTE's from its best and its average
pass of five, the emulator's the median, least and most of its five
rounds.

The first VM, VTE at `-O2` and `-O3`, the emulator's parser and the whole
emulator:

| Run | VTE `-O3`, best [average] | VTE `-O2`, best [average] | Emulator's parser, median [least, most] | Whole emulator, median [least, most] |
| --- | --- | --- | --- | --- |
| 1 | 311.6 (248.4 ms) [291.1] | 218.6 (353.9 ms) [204.8] | 200 [139, 215] | 155 [112, 172] |
| 2 | 318.5 (243.0 ms) [315.7] | 227.4 (340.3 ms) [226.3] | 216 [205, 227] | 165 [135, 167] |
| 3 | 318.8 (242.8 ms) [311.0] | 228.5 (338.6 ms) [224.8] | 228 [228, 229] | 171 [170, 174] |

The first run's least rounds, 139 and 112, came with the run's own
compilation still settling; its medians are left out of the answer.

The second VM, what the gap is not:

| Run | VTE `-O3` | `-O3`, no vectorisers | `-O3 -march=x86-64-v3` | `-O2` | `-O2 -march=x86-64-v3` | Emulator's parser | Without overflow checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 315.0 [293.8] | 306.7 [292.2] | 302.2 [300.4] | 206.1 [187.6] | 221.7 [217.5] | 219 [216, 221] | 215 [187, 220] |
| 2 | 306.1 [297.9] | 272.6 [213.5] | 290.3 [287.8] | 223.9 [220.4] | 222.1 [168.8] | 223 [222, 226] | 212 [204, 221] |
| 3 | 305.2 [302.0] | 303.0 [296.3] | 289.7 [283.4] | 225.6 [221.0] | 226.0 [225.2] | 222 [221, 223] | 211 [208, 219] |

An earlier run of the day, VTE at `-O2` only, on a third VM at 0.6 a core:
VTE's parser 198.8 to 200.0 MiB/s at best, the emulator's 200 to 203, the
whole emulator 151.

## The conclusion

The study's budget for "the emulator alone" (section 5: "set from VTE's
parser-only figure, at least equal") is read as like against like, by
the coordinator's ruling of 2026-12-29: the parser alone against VTE's
parser alone, REQ-TERMINAL-9; the whole emulator, which carries out every
sequence on its screens, is not held to VTE's parser, which carries out
none, but to REQ-TERMINAL-7. VTE's parser is held as VTE's own build makes
it, `-O3`, not as one distribution builds it: "faster than VTE"
(D-20261224-1333) is held to VTE at its best.

The translation is not there: 0.72 of VTE's parser at `-O3`, as fast as
VTE's at `-O2`. What `-O3` gives VTE's C++ that the Rust build does not
have lies elsewhere than in vectorisation, the processor's level or the
overflow checks; a profile on a machine with processor counters can name
it, and none was taken here. REQ-TERMINAL-9 stands "not met
until M22.736", the roadmap's row of the parser's speed-up. REQ-TERMINAL-7's 120 MiB/s holds, at 165 to 171. Run it
again when the parser, the decoder or the handlers change, on a VM whose
load is under one a core.

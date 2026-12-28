# Fuzz targets

One target per surface that takes input from outside the project (§7: every
parser boundary), each a file of [`targets/`](targets/) whose module
comment (§5d rule 5) is the one place it is described: what it reads and
what of it the fuzzer reaches.

The seeds of `read_pdf_cross_reference` named `corpus-<source>-<name>` are files of the PDF engine's corpus (decision 0254 section 8): the small ones of terms that let them be redistributed, which the corpus's survey marks as seeds and `cargo xtask build seeds` writes here as the whole set, removing a `corpus-` file the table no longer makes a seed. Each one's source, origin and SHA-256 are its row of `crates/atomos-pdf-lab/data/corpus.tsv`, which atomos-pdf-lab's test `the_committed_seeds_are_the_seed_rows_files` holds them to, and its terms -- the Apache License 2.0 of pdf.js's and PDFBox's repositories, the BSD 3-Clause licence of PDFium's, the veraPDF corpus's Creative Commons Attribution 4.0 -- are `terms.tsv` beside it, which is their attribution.

The seeds of `decode_brotli` named `ukkonooa*` hold the google/brotli repository's test stream `tests/testdata/ukkonooa.compressed` (MIT licence, "Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors"), the fixture `brotli-ukkonooa.compressed` of atomos-pdf-syntax's tests, whose test names its source; the other seeds of `decode_brotli` and `decode_lzw` are written by hand, by the bits RFC 7932 and ISO 32000-2 section 7.4.4.2 lay down.

Two seeds of `read_edid` are real displays' EDIDs with a gamut wider than sRGB's, from the Linux Hardware Project's EDID collection (<https://github.com/linuxhw/EDID>, CC-BY-4.0, the text in `LICENSES/CC-BY-4.0.txt`), each serial number written as nought and its serial descriptor's text as `0`, its checksums made anew (decision 0430): `apple-imac-appae31.edid`, an Apple iMac's panel, APPAE31, of `Digital/Apple/APPAE31/0E2A52E2FFC2`, and `apple-studio-display-appae3a.edid`, an Apple Studio Display, APPAE3A, of `Digital/Apple/APPAE3A/13C3057226B7`. `displayid-2-states-another-gamut.edid` is the test laptop's base block with a `DisplayID` 2.0 extension whose Display Parameters block states Display P3 -- a display stating two gamuts --, written for the reader's tests and read back by `edid-decode` as those primaries; atomos-hardware's `edid` and the compositor's colour step are tested against all three.

The vault's file is read as far as no key is needed (`read_vault`, through `Vault::names`): a vault whose header parses goes on to derive a key with a gibibyte of memory, which no fuzzer can do millions of times an hour, and its sealed parts are held by property tests inside its own crate. So are the test daemon's readers
— the claims file and the JSON it is asked in and reads `nft` with — which run
only inside a test image (Q-102).

They are a cargo project of their own rather than workspace members, because
AFL builds its targets with instrumentation the rest of the tree must not
inherit.

## One fixed stack

Every target's `main` is one call of the harness, `atomos_fuzz::run(exercise)`
(`src/lib.rs`; `run_with` where something is made once, in the process that
runs the inputs before its first -- never before AFL's fork server, whose
children would not hold what a fork withholds), which
lowers the process's `RLIMIT_STACK` to `atomos_fuzz::STACK_BYTES`, 512 KiB,
before anything else and runs each input on the main thread within it, whoever
runs the target -- AFL, the replay, AFL's minimisation, or you with a crash on
standard input (CONTRIBUTING.md §7, C-FUZZ-1). A recursion a reader does not
count against its bound (C-DEPTH-1) is then a crash AFL saves -- the program
ends with `SIGSEGV`, the limit being the process's own and not Rust's guard page
-- and it reproduces the same way everywhere: under whatever limit the runner
left, a template of 10,000 chained `elif` passed every fuzzer. The size and the
build it holds in are measured (measurement 0249): every committed input, and
each reader's input at its depth bound (`at-the-depth-bound-*` in its corpus),
passes on it in the instrumented build and in the replay's, which this workspace
optimises at level 1 so that its frames are near the instrumented build's: AFL's
needs from a third less to a quarter more, reader by reader, so a crash AFL
saves at the margin may pass the replay, and is reproduced with AFL's own build
(`fuzz/target-afl/debug/<target> < crash`). The calculator's two targets alone
run on the stack its program evaluates on (`atomos_fuzz::run_on`, a grant of
`ci/owners.tsv` to those two files, until roadmap M0.291's item ends it), and
nothing else may call AFL's loop, its function or its macros.
AddressSanitizer's build, which the sanitizers' job replays every corpus in
(decision 0259 §10), runs on a stack of its own, 16 MiB: it keeps each local of
a frame apart, between red zones, and the template engine's frames grow some 35
times there, so that `render_operator_template`'s seed of a thousand chained
filters needs 6.1 MiB where the replay's build needs 184 KiB (measurement 0546).
`build.rs` tells the harness's code which build it is, by the target triple the
job builds for (`x86_64-unknown-linux-gnuasan`): stable Rust names no sanitizer
to `cfg`. Every other build, the instrumented one and the replay's, keeps the
512 KiB, so that a nesting a bound misses still overflows within kilobytes.
`hold_the_fixed_stack` is the harness's own target: it reads the limit its input
runs under, so that the replay fails a harness that sets none; and the lint
stage holds every target's `main` to one call of the harness.

## Running

```sh
cargo install cargo-afl                       # once
cargo afl build --manifest-path fuzz/Cargo.toml --target-dir fuzz/target-afl
AFL_SKIP_CPUFREQ=1 cargo afl fuzz -i fuzz/corpus/check_machine \
    -o fuzz/out/check_machine fuzz/target-afl/debug/check_machine
```

The instrumented build goes into a target directory of its own: the same
binary built two ways in one place has the two builds overwriting each other.

A template is words before it is anything else, and AFL finds Jinja's slowly
byte by byte: a campaign on `render_template` gives it them, with
`-x fuzz/dict/render_template.dict`.
A protocol's XML is words too, `wayland.dtd`'s and libwayland's scanner's: a
campaign on `read_wayland_protocol` gives it them, with
`-x fuzz/dict/read_wayland_protocol.dict`.
A PDF file is words too, its keywords, the keys that steer its reading and
its filters' and its encryption dictionary's names: a campaign on
`read_pdf_objects`, `read_pdf_cross_reference`, `read_pdf_object_stream`,
`read_pdf_revisions`, `apply_pdf_overlay`, `decode_pdf_filter` or
`read_pdf_encryption` gives it them, with `-x fuzz/dict/pdf.dict`.
So is PostScript as PDF embeds it, a `CMap`'s operators and a Type 4
function's: a campaign on `read_postscript_tokens` or
`decode_postscript_strings` gives it them, with
`-x fuzz/dict/postscript.dict`.
So is a Type 1 font program, its header, its dictionaries' entries and
procedures, `eexec` and its trailer, PFB's markers, and the numbers at
16.16's edge its clear text's values are read at: a campaign on
`read_type1` gives it them, with `-x fuzz/dict/type1.dict`.
A number's text reaches MPFR only through its alphabet, and the exponent
range's ends are nine digits AFL seldom writes: a campaign on
`read_multiprecision_numbers` gives it the specials, the signs and the
edges' exponents, with `-x fuzz/dict/read_multiprecision_numbers.dict`.
XML's productions are words too, its markup's openings and closings, the
declaration's and a document type's keywords and the reserved prefixes: a
campaign on `read_xml` gives it them, with `-x fuzz/dict/read_xml.dict`,
and its seed `document-type.xml` begins with a declaration of the type
`a` that its second reading takes.
A rule is keywords, sticky buffers and their punctuation: a campaign on
`read_intrusion_rules` gives it them, with
`-x fuzz/dict/read_intrusion_rules.dict`.

`AFL_SKIP_CPUFREQ` because AFL otherwise refuses to start on any machine whose
governor is on demand, which is every laptop. It costs throughput, and for a
smoke run throughput is not the point. For a real campaign, switch the governor
as AFL suggests.

`cargo xtask test fuzz` does a run of the same thing for every target, a
campaign `ATOMOS_FUZZ_SECONDS` long (two minutes unless named), by name only:
fuzzing is in no tier ([decision
0059](../docs/decisions/0059-the-test-strategy.md)). As many targets run at once
as the cores the driver grants the stage, each only where the host has its
memory free, and each for its share of the campaign on a processor of its own:
the time one of the host's processors gave it when every target ran at once,
which took a build host's memory ([measurement 0519](../docs/measurements/0519-the-fuzz-stage-admitted-by-the-machine.md)).
Each run says the executions AFL made and its share of a processor; a target
below half the executions of its last runs is listed as not fuzzed enough, no
failure, for the server's campaigns to take first.
`ATOMOS_FUZZ_TARGETS=read_a,read_b cargo xtask test fuzz` fuzzes those alone: a
change's own targets. The coverage-guided runs
happen on the server around the clock, and anything they find becomes a corpus
entry and a regression test, which then runs in stages 2 and 3.

The gates fuzz nothing: the `replay` stage, in stages 2 and 3, builds every
target as below and runs it once over every input its corpus holds in the
index -- an ordinary regression test (`cargo xtask test replay`).

## Reproducing a crash

Every target also compiles without AFL, reading one input from stdin:

```sh
cargo run --manifest-path fuzz/Cargo.toml --bin check_machine < fuzz/out/check_machine/crashes/id:000000,...
```

That is the form to use under a debugger, and the form the `replay` stage runs
every committed input in, on a machine that has no fuzzer installed. The input
runs on the harness's fixed stack there too, so a stack overflow AFL found is
one here, `SIGSEGV`.

## The corpus is committed

A corpus that starts empty on every run never gets deep: AFL spends its first
minutes rediscovering that the file begins with `schema:`. The seeds under
`corpus/` are the shapes worth starting from — a full example, a minimal one,
the empty file, and one file per area that reaches a different part of the
model.

Every seed is run through its target in every gate (`replay`), and again,
instrumented and timed, before a campaign. A seed that already crashes would
make the campaign fail for a reason that has nothing to do with the commit
under test, and the stage would report the wrong thing.

**A campaign's queue is not committed wholesale.** Thirty seconds already
produces some fifteen hundred inputs, and `cargo afl cmin` narrows that to
eight hundred — all of them anonymous, none of them readable. Committing that
would replace a set of shapes somebody can read with a directory nobody ever
opens. What gets promoted into `corpus/` is an input that found something: a
crash, or a genuinely new shape. A seed written by hand gets a name saying
what it is, like every seed already there. What `cargo xtask __continuous
import` brings back from the router's campaigns (docs/ci.md, "The router's
finds") holds to the same rule, and is named by where it came from:
`crash-<input>`, a crash the targets no longer have and its regression; and
`YYYY-MM-DD` (`-2`, `-3` after it where a day brings more), an input of
the router's corpus that adds coverage over the committed one: of the
router's new inputs, by size, each that reaches an edge the committed
corpus and the smaller ones before it do not, as `afl-cmin -e` judges
coverage (`cargo afl showmap -Z -e`), and that runs within a seed's
budget. Whoever learns what one of them is renames it
so. A crash whose input no file of the repository may hold -- a text beyond
ASCII (CONTRIBUTING.md §1), or one past a seed's budget -- is held by a unit
test instead, its bytes escaped, which `ci/fuzz-regressions.tsv` names.

## A checksum is sealed by the target

AFL's feedback is coverage, and a mutated input whose CRC32 or SHA-256 no
longer holds is refused at the checksum: what lies behind it is never
reached. A target of a format that carries one reads its input as it is,
so that the check of the checksum stays fuzzed, and with its checksums
taken anew as the format's specification computes them -- every input, or
where sealing costs far more than the reading, every input that begins
with a byte the target names -- the sealing the harness's, never the
product's (CONTRIBUTING §7;
archreview-r28 R28-8). `read_partition_table` reseals a GPT's header and
entry array, `read_disk_holding` has the image crate's writer seal a table
its input shapes, `repair_esp` a FAT long name's pieces, and `read_esp` lays an
input that begins with `Z` into four sealed ZFS labels.

## What the replay and fuzz stages actually check

Four things, and each was verified by causing it to fail:

1. the targets still compile, on a machine with no fuzzer installed (`replay`);
2. every target has a committed corpus, and no committed input crashes its
   target, takes more than 4 GiB of address space, or runs past 20 s of the
   processor or 120 s of the clock (`replay`; a target past a bound is not
   run on its later inputs, and the finding says how many);
3. every seed runs within its budget in the instrumented program (`fuzz`);
4. an instrumented run saves no crash (`fuzz`) — AFL reports a finding by
   writing it to disk rather than by failing, so a stage that only looked at
   the exit status would pass with crashes sitting in `out/`.

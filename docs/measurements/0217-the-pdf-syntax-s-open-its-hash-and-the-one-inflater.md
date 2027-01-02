# 0217 -- The PDF syntax's open, its hash and the one inflater

**Date:** 2026-12-23
**Question:** Three numbers decision 0254 leaves to this lane (roadmap
M22.187):
1. How fast does `atomos-pdf-syntax` open a document to its page count --
   the ISO 32000-1 copy (756 pages) and the corpus's 20 largest other
   files -- against upstream hayro-syntax at the pinned commit and against
   qpdf, in its configuration (flate2 on Debian's zlib, the standard
   library's SipHash, overflow checks on)?
2. What does SipHash cost against FxHash on a document's tables, and what
   did dropping `smallvec` cost?
3. Which of the lock's inflaters is the workspace's one (the addendum of
   archreview-r22, R22-7): their throughput and memory on the PDF corpus and
   on the image pipeline's inputs, and what activates `zlib-rs`?

**Answer:**
1. **atomos opens as fast as hayro, and in about half qpdf's time.** All 21
   files: atomos 8.59 ms, hayro 8.64 ms (ratio 0.994, 95 % interval 0.844 to
   1.251: no difference), qpdf 18.8 ms without its process start-up (atomos
   over qpdf 0.456 [0.401, 0.598]). The ISO copy: atomos 6.80 ms, hayro 5.59
   ms, qpdf 24.3 ms (19.9 ms without start-up). Every reader counts the same
   pages in every file. atomos needs twice hayro's heap to open the ISO copy
   (19.3 MB against 9.8 MB).
2. **SipHash costs about 32 % of the open's time** (FxHash over SipHash 0.759
   [0.601, 0.806]); the keys are object numbers a document chooses, so
   SipHash stays (decision 0254). `smallvec` was not measured alone: atomos
   without it and with FxHash opens in 0.755 [0.641, 0.803] of hayro's time
   with it, so dropping it cost nothing measurable on this path.
3. **One inflater: `miniz_oxide` 0.9 through flate2's `rust_backend`**,
   recommended for the whole workspace once its compression is measured
   (below). On the PDF streams it decodes at 1.36 times Debian's zlib
   through flate2 (599 against 441 MB/s), on the image inputs at 9.9 times.
   Nothing activates `zlib-rs`: it stands in the lock through flate2's weak
   feature `zlib-rs?/std`, which `png` 0.18.1's default-featured flate2
   brings, and is never built.

## The machine

atomos-build12, a build VM: 64 processors (AMD EPYC 9V45, Zen 5), 251 GB of
memory; the kernel's release was not recorded by the run. All runs went on
it, from a checkout of the block, as the slot user, under `nice -n 19`. The
VM was shared: its load average was 61 to 118 during the runs (logged each
round), so the absolute times are pessimistic. The candidates ran
interleaved, in a shuffled order each round, each round a fresh process
(Georges et al. 2007; Mytkowicz et al. 2009), so the ratios are fair; their
intervals say how firm.

rustc and cargo 1.100.1; the product's release profile (opt-level 3, fat
LTO, one codegen unit, `panic = "abort"`, `overflow-checks = true`) and the
worktree's `.cargo/config.toml`. Debian's zlib is `zlib1g`
1:1.3.dfsg+really1.3.1-1+deb13u1, linked dynamically.

## The statistics

A round's value is the median of its passes; over the 12 rounds, the median
and the interquartile range. A ratio is the ratio of the medians, with a 95 %
percentile-bootstrap interval over the rounds (10,000 resamples, seed 1;
Kalibera and Jones 2013), as M0.137 prescribes.

## 1 and 2. Open to the page count

**The input.** The ISO 32000-1 copy from opensource.adobe.com and the 20
largest other files of strand C's corpus (the pdf.js test set at commit
fee7cd0a70f98f3b3daed070ea6a3e16596b842d, GovDocs1's `000.zip`), each
checked against strand C's SHA-256 list: 1334 of 1341 files verified, none
mismatched.

**A finding first: the ISO copy is encrypted** (the standard security
handler, an empty user password), as are GovDocs 000187, 000282 and 000029.
atomos refuses all four with `Error::Encrypted(Standard)`, as REQ-PDF-8 asks
until M22.189. So the figures below read copies decrypted by
`qpdf --decrypt --stream-data=preserve --object-streams=preserve` (the same
objects, cross-reference data written anew; the ISO copy 22,274,278 bytes
instead of 22,491,828). The other 17 files are as published.

**The readers.**
- atomos-pdf-syntax at source-tree hash 09339c6170c8541e (2026-12-23
  02:43 UTC, the lane's tree before the tables held their bytes):
  `Document::read(bytes, Context::new(Budget::new(Limits::UNLIMITED),
  context::Limits::DEFAULT))`, then `page_count()`.
- The same tree with `HashMap` and `HashSet` replaced by rustc-hash 2's
  `FxHashMap` and `FxHashSet` in `xref` and `page`, the only hash tables on
  this path (FxHash).
- hayro-syntax at abc33a272b68c018b12c9f56b918925fe97e54d4, its sources
  unchanged, features `std` and `brotli` (its `images` feature needs a
  hayro-ccitt newer than the published 0.6.0; opening and counting pages
  reaches no image decoder): `Pdf::new(bytes)`, then `pages().len()`.
- qpdf 12.2.0 (Debian's 12.2.0-1, the packages unpacked with
  `dpkg-deb -x`, not installed): `qpdf --show-npages`, one process an open,
  its start-up measured on the one-page `Simple PDF 2.0 file.pdf` and also
  given subtracted.

Each file read into memory once, each open on a fresh copy; one warm-up and
three timed opens a file a round; 12 rounds.

**The command lines** (from the lane's lab, `lab-pdfsyntax/`, run on the VM;
its scripts lie in
[the record's lab](0217-the-pdf-syntax-s-open-its-hash-and-the-one-inflater/)
as they ran, the statistics it printed in
[parse-decrypted-stats.md](0217-the-pdf-syntax-s-open-its-hash-and-the-one-inflater/parse-decrypted-stats.md);
the raw log, 326305 bytes, SHA-256
`556369da36ba242f36152d8c26651a472891ae0f831331528d2904e7cdbd332c`, is not in
the repository):

    env R=12 DECRYPT=1 bash docs/measurements/0217-the-pdf-syntax-s-open-its-hash-and-the-one-inflater/bench-parse.sh
    python3 -I docs/measurements/0217-the-pdf-syntax-s-open-its-hash-and-the-one-inflater/stats.py parse parse-decrypted-raw.log

**Each file** (ms, median and interquartile range; pages):

| File | Bytes | atomos (FxHash) | atomos (SipHash) | hayro-syntax | qpdf |
| --- | --- | --- | --- | --- | --- |
| PDF32000_2008.pdf | 22274278 | 5.103 (4.755..5.277) 756 | 6.796 (6.439..8.549) 756 | 5.591 (5.158..6.362) 756 | 24.326 (23.972..24.565) 756 |
| 000187.pdf | 9137578 | 0.105 (0.100..0.109) 55 | 0.131 (0.126..0.156) 55 | 0.145 (0.143..0.148) 55 | 4.562 (4.491..4.649) 55 |
| issue3188.pdf | 8125374 | 0.063 (0.057..0.065) 1 | 0.074 (0.068..0.082) 1 | 0.077 (0.074..0.080) 1 | 4.483 (4.331..4.682) 1 |
| 22060_A1_01_Plans.pdf | 6264322 | 0.005 (0.005..0.006) 1 | 0.006 (0.006..0.007) 1 | 0.006 (0.006..0.006) 1 | 4.147 (3.886..4.475) 1 |
| issue19517.pdf | 6262577 | 0.004 (0.004..0.005) 1 | 0.004 (0.004..0.005) 1 | 0.003 (0.003..0.003) 1 | 4.361 (4.225..4.601) 1 |
| issue12841_reduced.pdf | 5852805 | 0.004 (0.004..0.004) 1 | 0.004 (0.004..0.004) 1 | 0.003 (0.003..0.003) 1 | 4.287 (3.802..4.391) 1 |
| 000208.pdf | 5582269 | 0.148 (0.147..0.153) 76 | 0.169 (0.166..0.192) 76 | 0.211 (0.208..0.217) 76 | 4.250 (3.992..4.456) 76 |
| issue9262_reduced.pdf | 5536057 | 0.003 (0.003..0.003) 1 | 0.003 (0.003..0.004) 1 | 0.003 (0.003..0.003) 1 | 4.414 (4.185..4.514) 1 |
| 000143.pdf | 5189989 | 0.018 (0.017..0.018) 1 | 0.022 (0.021..0.023) 1 | 0.019 (0.019..0.020) 1 | 4.149 (4.009..4.563) 1 |
| 000152.pdf | 4406954 | 0.063 (0.062..0.065) 76 | 0.072 (0.071..0.073) 76 | 0.114 (0.111..0.116) 76 | 4.048 (3.835..4.403) 76 |
| issue8795_reduced.pdf | 4244537 | 0.003 (0.003..0.003) 1 | 0.003 (0.003..0.003) 1 | 0.003 (0.003..0.003) 1 | 4.295 (4.079..4.478) 1 |
| 000859.pdf | 4119909 | 0.204 (0.203..0.218) 23 | 0.363 (0.356..0.376) 23 | 1.328 (1.286..1.344) 23 | 5.480 (5.245..6.242) 23 |
| 000595.pdf | 4090732 | 0.189 (0.186..0.191) 226 | 0.230 (0.225..0.235) 226 | 0.319 (0.310..0.321) 226 | 4.349 (4.033..4.788) 226 |
| 000159.pdf | 4051537 | 0.158 (0.156..0.160) 147 | 0.225 (0.220..0.229) 147 | 0.278 (0.273..0.281) 147 | 4.566 (4.457..4.897) 147 |
| 000282.pdf | 3849963 | 0.187 (0.183..0.190) 194 | 0.224 (0.220..0.228) 194 | 0.278 (0.273..0.282) 194 | 4.418 (4.135..4.621) 194 |
| 000029.pdf | 3725578 | 0.005 (0.005..0.005) 1 | 0.006 (0.005..0.006) 1 | 0.004 (0.004..0.004) 1 | 3.986 (3.801..4.521) 1 |
| 000146.pdf | 3652867 | 0.126 (0.125..0.129) 1 | 0.130 (0.128..0.132) 1 | 0.117 (0.114..0.123) 1 | 6.730 (6.611..7.431) 1 |
| 000737.pdf | 3613556 | 0.056 (0.055..0.057) 59 | 0.073 (0.072..0.075) 59 | 0.069 (0.068..0.071) 59 | 4.236 (3.913..4.554) 59 |
| PDFJS-9279-reduced.pdf | 3090252 | 0.004 (0.004..0.004) 1 | 0.004 (0.004..0.004) 1 | 0.003 (0.003..0.003) 1 | 4.014 (3.777..4.195) 1 |
| xfa_filled_imm1344e.pdf | 3023968 | 0.011 (0.011..0.011) 1 | 0.013 (0.012..0.014) 1 | 0.008 (0.007..0.008) 1 | 4.147 (4.023..4.446) 1 |
| 000807.pdf | 2768386 | 0.051 (0.051..0.053) 58 | 0.058 (0.057..0.058) 58 | 0.078 (0.076..0.079) 58 | 4.242 (4.059..4.443) 58 |

qpdf exits 3 (warnings) on issue8795_reduced.pdf and 0 on the rest.

**The raw totals**, each round the sum of every file's median (ms; qpdf with
its start-up):

| Round | atomos (FxHash) | atomos (SipHash) | hayro-syntax | qpdf |
| --- | --- | --- | --- | --- |
| 1 | 6.54 | 11.49 | 8.75 | 120.42 |
| 2 | 6.47 | 8.49 | 8.54 | 110.37 |
| 3 | 6.51 | 7.38 | 8.09 | 133.83 |
| 4 | 5.80 | 8.58 | 8.74 | 108.69 |
| 5 | 6.78 | 10.18 | 8.17 | 119.73 |
| 6 | 12.94 | 8.60 | 12.07 | 114.65 |
| 7 | 6.75 | 8.77 | 6.82 | 122.61 |
| 8 | 6.63 | 11.74 | 11.93 | 111.83 |
| 9 | 5.57 | 7.67 | 8.11 | 111.41 |
| 10 | 6.32 | 12.95 | 11.07 | 108.01 |
| 11 | 6.53 | 8.39 | 8.31 | 111.05 |
| 12 | 6.11 | 7.83 | 9.18 | 108.74 |

Medians of the totals: atomos (FxHash) 6.52 ms (6.264..6.664), atomos
(SipHash) 8.59 (8.251..10.5), hayro-syntax 8.639 (8.158..9.656), qpdf 111.6
(110..119.9) and 18.84 (15.83..21.11) without its start-up of 4.47 ms a
process. Ratios: FxHash over SipHash 0.759 [0.601, 0.806]; atomos (SipHash)
over hayro 0.994 [0.844, 1.251]; atomos (SipHash) over qpdf without start-up
0.456 [0.401, 0.598]; hayro over qpdf without start-up 0.458 [0.396, 0.571].
A first run on the files as published (the encrypted four refused) gave
FxHash over SipHash 0.756 [0.716, 0.792].

**Heap at its peak, one open of the ISO copy** (beyond the input's own
copy, by a counting allocator): atomos 19,267,992 bytes with either hash,
hayro 9,830,976.

**What follows.**
- atomos is faster than hayro where page trees are large (000859: 0.36
  against 1.33 ms) and slower on the ISO copy (1.22 times) and on the
  one-page files; in total the two are the same.
- SipHash stays: its 32 % is the price of tables no document can flood.
  Object numbers are dense by the specification, so a list indexed by the
  number, bounded by the budget, would be neither floodable nor hashed; it
  is not measured here, and is left to the engine's performance rows.
- The heap's double is the cross-reference slots' (each holds the repair's
  position beside the entry); since this run, the tables hold their bytes
  from the document's budget (REQ-PDF-5), so a document cannot grow them
  past it, but they are not smaller. Shrinking them is left to the same
  rows.

## 3. The one inflater

**What the lock holds** (`cargo tree -e features -i <crate> --workspace`):

| Crate | How it comes in | Built | Runs |
| --- | --- | --- | --- |
| libz-sys 1.1.33, Debian's zlib | flate2's `zlib` feature, the workspace's flate2; 13 crates name flate2 | yes | yes: flate2 prefers a C zlib over its other backends |
| miniz_oxide 0.9.1 | flate2's default `rust_backend`, which `png` 0.18.1 asks for with flate2's default features | yes | no: with `zlib` on, flate2 leaves it out |
| miniz_oxide 0.8.9 | `png` 0.18.1 depends on it directly | yes | no: png names it only in a comment |
| fdeflate 0.3.7 | `png` 0.18.1 | yes | yes: png's own decoder |
| zlib-rs 0.6.10 | flate2's default `runtime_detection = ["zlib-rs?/std", ...]`, again through png's flate2 | no | no |

**What activates `zlib-rs`:** nothing. A weak dependency feature
(`zlib-rs?/std`) makes Cargo write the optional dependency into the lock
without building it (rust-lang/cargo#10801);
`cargo tree -e all --target all -i zlib-rs --workspace` prints nothing.
`cargo metadata`'s unpruned graph still lists it under flate2, where a ban
of deny.toml can see it. It leaves the lock only when png asks for flate2
without default features (upstream, or once png is adopted).

**The input.**
- PDF: every verified corpus file in a fixed shuffled order (seed
  20261223), each stream whose only filter is FlateDecode taken whole,
  admitted when flate2 on zlib decodes it completely: 29,747 streams from
  842 files, 128.2 MB compressed, 665.2 MB decoded. That is the whole
  corpus's decodable Flate, short of the 200 MB the lab aimed at. Rejected:
  44 corrupt, 21 truncated, 44 documents not opened (encrypted).
- Images: the IDAT data of the first 200 PNG files of the workspace
  (`find crates -name '*.png' | sort | head -200`): 4.8 MB, 227.0 MB
  decoded. These are synthetic and compress 47 to 1, so they favour long
  matches.

Each stream gets a fresh decoder (its creation timed, as in use) and decodes
into an output allocated beforehand, checked against its length and an
FNV-1a of the bytes in an untimed pass. 12 rounds, each of three passes over
the PDF sample and ten over the images, a binary for each candidate.

    env R=12 bash docs/measurements/0217-the-pdf-syntax-s-open-its-hash-and-the-one-inflater/bench-inflate.sh
    python3 -I docs/measurements/0217-the-pdf-syntax-s-open-its-hash-and-the-one-inflater/stats.py inflate docs/measurements/0217-the-pdf-syntax-s-open-its-hash-and-the-one-inflater/inflate-raw.log

**PDF streams** (MB/s of output; ratio to flate2 on zlib):

| Candidate | Median | IQR | Ratio [95 %] | Decoder heap at peak (B) | Decoder state on the stack (B) |
| --- | --- | --- | --- | --- | --- |
| zlib-rs | 969.8 | 940.5..982.6 | 2.200 [2.065, 2.359] | 47552 | 0 |
| fdeflate 0.3 | 963.0 | 909.0..984.0 | 2.185 [2.006, 2.367] | 19968 | 0 |
| flate2 on zlib-rs | 948.8 | 914.1..967.0 | 2.152 [2.001, 2.310] | 47552 | 0 |
| miniz_oxide 0.8 | 644.5 | 623.7..659.7 | 1.462 [1.367, 1.572] | 0 | 10504 |
| miniz_oxide 0.9 | 612.2 | 597.3..641.6 | 1.389 [1.312, 1.518] | 0 | 10504 |
| flate2 on miniz_oxide 0.9 | 598.9 | 566.1..632.5 | 1.359 [1.256, 1.479] | 43296 | 0 |
| flate2 on zlib | 440.8 | 413.1..460.9 | 1.000 [0.918, 1.089] | 7280 | 0 |

Each round's median (MB/s):

| Round | fdeflate 0.3 | flate2 on zlib | flate2 on miniz_oxide 0.9 | flate2 on zlib-rs | miniz_oxide 0.8 | miniz_oxide 0.9 | zlib-rs |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 982 | 462 | 633 | 958 | 664 | 642 | 963 |
| 2 | 984 | 461 | 639 | 966 | 672 | 642 | 979 |
| 3 | 985 | 440 | 638 | 928 | 632 | 647 | 953 |
| 4 | 834 | 400 | 570 | 829 | 638 | 689 | 826 |
| 5 | 864 | 415 | 541 | 940 | 616 | 564 | 745 |
| 6 | 850 | 407 | 555 | 911 | 600 | 594 | 980 |
| 7 | 944 | 430 | 598 | 915 | 614 | 568 | 906 |
| 8 | 984 | 400 | 545 | 978 | 653 | 599 | 998 |
| 9 | 1057 | 442 | 608 | 831 | 626 | 610 | 1077 |
| 10 | 924 | 462 | 592 | 970 | 660 | 639 | 990 |
| 11 | 988 | 461 | 600 | 977 | 650 | 613 | 952 |
| 12 | 943 | 460 | 632 | 958 | 660 | 612 | 976 |

**Image inputs** (MB/s of output; ratio to flate2 on zlib): zlib-rs 7359.9
(13.04), flate2 on zlib-rs 7357.3 (13.03), fdeflate 0.3 7335.3 (12.99),
miniz_oxide 0.9 5711.2 (10.12), flate2 on miniz_oxide 0.9 5575.2 (9.88),
miniz_oxide 0.8 5521.8 (9.78), flate2 on zlib 564.5 (1.00); the intervals
are in the lab's
[inflate-stats.md](0217-the-pdf-syntax-s-open-its-hash-and-the-one-inflater/inflate-stats.md)
and all exclude 1. zlib 1.3.1 has no wide-copy path for long matches.

zlib's 7,280 bytes are its state alone: decoding in one call into an output
large enough, it never allocates its 32 KiB window, which a decode in small
pieces adds.

**What follows.**
- Debian's zlib is the slowest candidate on both inputs.
- `zlib-rs` is the fastest, tied with fdeflate; it is banned (decision
  0068) and carries much `unsafe`.
- fdeflate is as fast and forbids `unsafe`, but it decodes the zlib format
  only: no raw deflate (the repair's fallback), no gzip (archives, OCI
  layers), no compressor. It cannot be the one; it stays inside png, whose
  decoder gives no choice.
- **`miniz_oxide` 0.9 through flate2's `rust_backend`** forbids `unsafe`, is
  already built into every build, decodes zlib, raw deflate and gzip,
  compresses, and decodes 1.36 times as fast as zlib on PDF and about 10
  times on images. It is the one inflater this record recommends
  (`flate2 = { default-features = false, features = ["rust_backend"] }`):
  libz-sys goes, so no third comes, and a C library leaves the build.
- **Not measured, and needed before the switch:** compression's speed and
  ratio against zlib (atomos-archive, atomos-oci and atomos-scan compress
  with flate2), and the bytes of every gzip and zlib output change with the
  backend, which tests hashing compressed artefacts will see. The switch is
  M22.198's, with that measurement; until then the workspace stays on zlib
  (decision 0039) and the PDF syntax adds no inflater of its own.

## Reproducing

The lab's scripts above, its statistics script and its inflate log lie in
[its folder](0217-the-pdf-syntax-s-open-its-hash-and-the-one-inflater/),
as they ran; the corpus is fetched from its public origins and checked
against strand C's SHA-256 list.

**Not reproducible:** the lab's other sources -- its Cargo project, which
builds the `parse-*` and `inflate-*` programs the scripts run, the crate
snapshots and the hayro-syntax copy it builds them from, and the corpus's
list `lab-pdfsyntax/data/corpus-sha256.csv` the scripts read -- were kept
with the lane's evidence and are not in the tree, so the scripts do not
run from it alone. The qpdf reference data the crate's
differential test reads, and how it was made, are in
`crates/atomos-pdf-syntax/tests/fixtures/qpdf/`.

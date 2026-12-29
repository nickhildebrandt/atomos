# 0515 -- How long the PDF engine's corpus takes to lay, cold and warm

**Date:** 2026-12-29
**Question:** How long does `cargo xtask pdf-lab lay`, the preparation
that lays the files the parse-level gate reads (roadmap M0.608,
REQ-PDF-247), take into an empty store and into a full one, for stage 2's
seeded sample and for the release tier's every file? How long does the
driver's job that runs it in a stage (`cargo xtask pdf-corpus lay`) take,
and how long does the gate then take to read the release tier's files
offline? The gate used to fetch them inside its own test, which made
stage 3's mechanism stage red after 300 s.
**Answer:** **Stage 2's 300 files (13,518,958 bytes) are laid cold in
1.2 to 4.0 s, and warm in 0.55 to 0.61 s. The release tier's 7,177 files
(3,203,363,297 bytes) are laid cold in 452 s by the code staged, and warm
in 1.9 s; the driver's job laid them cold in 511 s, its build of the task
among it.** Every file was fetched, and none failed. The release tier's
gate then reads every file offline in 170 s, with no panic. The bound the
lay gives itself is the fetch scheduler's longest for the bytes it fetches
(`Settings::longest`): 244 s for the sample, and 24,580 s for the release
tier -- the bytes at the slowest line the scheduler waits out,
128 KiB/s, longer than a stage may take. The job therefore tells the lay
its own share, 3,600 s, which the lay keeps where it is the shorter: its
release lay said "within 3600 s". A warm lay reads no file whole: it
takes the size of each file's place in the store (`Store::holds`), and a
file damaged where it lies at its own size is found by the gate, which
names its place to remove.

## Input

The tree of block corpuslaid on develop `fb96b963e00`: its first round
for the sample and for a first cold release lay, and the tree of its fix
round 1 -- the code staged -- for the release tier's lays, the job and the
gate (the second table). The first round's release lay, 354.9 s cold and
0.68 s warm, ran under a bound of 12,809 s that code no longer has; it is
kept in the first table as what it was, and the answer is the staged
code's. The manifest is `crates/atomos-pdf-lab/data`, which the block
leaves as it found it. The sample is `Manifest::parse_gate(Reach::Sample)`:
the seeded 300 files of sources listed as a tree. The release tier is
`Manifest::parse_gate(Reach::Whole)`: every file the parse gate reads.

## Hardware

Three Azure build VMs of one size: AMD EPYC 9V45, 64 logical processors,
251 GiB of memory, Debian 13, kernel 6.12.122+deb13-cloud-amd64. The load
per core was below 0.7 at the first round's runs' start and end, and
1.87 at the end of the staged code's. The files came from their origins
over the VMs' own lines.

## Command lines

Each run was made from the block's directory, after a build of the task
(`cargo build --locked -p atomos-manual-build -p atomos-xtask`) and one
`cargo xtask pdf-lab --help`, so that no build is timed but the job's.
Each cold lay got a fresh directory of its own, but the job's, which lays
into the block's target directory as Cargo states it:

```sh
cargo --locked xtask pdf-lab lay --into <dir>/cold<i>            # sample, i = 1..3
cargo --locked xtask pdf-lab lay --into <dir>/cold1              # warm, three times
cargo --locked xtask pdf-lab lay --tier release --into <dir>/release   # cold, then warm
env ATOMOS_PDF_CORPUS=<dir>/release ATOMOS_CI_TIER=release \
  cargo test --locked -p atomos-pdf-syntax --features network --test corpus
cargo --locked xtask pdf-corpus lay <dir>/history.tsv release release   # the job, cold
```

Each time is the wall clock from before the command to after it,
`date +%s.%N`; the job's own, written down in its history, beside it.

## Results

The first round:

| Run | Files | Bytes | Fetched | Seconds |
|---|---:|---:|---:|---:|
| sample, cold 1 | 300 | 13,518,958 | 300 | 4.038 |
| sample, cold 2 | 300 | 13,518,958 | 300 | 1.272 |
| sample, cold 3 | 300 | 13,518,958 | 300 | 1.233 |
| sample, warm 1 | 300 | 13,518,958 | 0 | 0.549 |
| sample, warm 2 | 300 | 13,518,958 | 0 | 0.612 |
| sample, warm 3 | 300 | 13,518,958 | 0 | 0.584 |
| release, cold, the bound of then | 7,177 | 3,203,363,297 | 7,177 | 354.882 |
| release, warm, the bound of then | 7,177 | 3,203,363,297 | 0 | 0.681 |

The code staged (fix round 1):

| Run | Files | Bytes | Fetched | Bound said | Seconds |
|---|---:|---:|---:|---:|---:|
| release, cold | 7,177 | 3,203,363,297 | 7,177 | 24,580 s | 452.423 |
| release, warm | 7,177 | 0 lacking | 0 | 171 s | 1.930 |
| the job, cold | 7,177 | 3,203,363,297 | 7,177 | 3,600 s | 511.154 (510.4 written down) |

The sample's gate, read offline from the store of cold 1, passed. Its 300
files were read: 293 opened and 7 refused, as the engine's verdicts are.
The release tier's gate, read offline, passed in 102.44 s in the first
round and in 169.97 s on the code staged, under the higher load. Both
times its 7,177 files gave 6,964 opened and 213 refused, with 49,360
pages, 1,784,302 objects and 304,572 streams.

## Reading

The first cold sample lay took 4.0 s, and the next two took 1.2 s. The
first one's extra time is the first look-ups and connections to the
origins, which the later runs found already warm. The sample is less
than 1 % of the bound the lay gives itself, so a stage 2 run lays it in
seconds.

The release tier's cold lay is limited by the origins' lines: 355 s and
452 s on two days, 9 MB/s and 7 MB/s across all of them. The bound the
bytes give at the scheduler's slowest line, 24,580 s, is past the two
hours the stages that run the network suite are given at the least, so
the job's share of 3,600 s -- eight times the slower cold lay -- is the
lay's bound there: a line slower than about 0.9 MB/s overruns it, says
where it stood, and the next run goes on where it stopped. A full store
makes the lay a look at each file's size, 1.9 s for the release tier.

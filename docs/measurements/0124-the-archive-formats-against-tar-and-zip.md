# 0124 — atomos's own tar and ZIP against the `tar` and `zip` crates

**Date:** 2026-12-20
**Question:** `atomos-archive` replaces `tar` 0.4.46 and `zip` 9.10.0
([decision 0135](../decisions/0135-tar-and-zip-are-atomos-s-own.md)).
Before they left, what did it cost or save in a binary's size, in a clean
build, and in reading and writing speed?
**Answer:** It adds 166 KiB to a release binary where the two crates add
260 KiB (36 % less); its dependency set builds 11 crates instead of 25, in
2.1 s instead of 3.7 s of wall time and 3.9 s instead of 10.4 s of CPU.
Reading and writing tar, and deflated ZIP, run within 3 % of the crates.
One gap: a *stored* ZIP is written at 0.64 to 0.67 of the `zip` crate's
speed and read at 0.87 to 0.95 -- 14 ms more per 400 MB, the price of
taking an entry's data as a reader (`&mut dyn Read`) and copying it through
a buffer, where the crate is handed a slice.

## The setup

A scratch project outside the workspace held three binaries and two
libraries: (a) a baseline that reads its arguments, (b) one that writes and
reads a tar and a ZIP with `tar = "=0.4.46"` (default features, `xattr`) and
`zip = "=9.10.0"` (no default features, `deflate-flate2-zlib`), (c) the same
with `atomos-archive` by path, at the tree of this change. Both sides
deflate through `flate2` 1.1.10's `zlib` feature over Debian's `libz.so.1`
(zlib 1:1.3.dfsg+really1.3.1-1+deb13u1); both sum CRC-32 with `crc32fast`
1.5.2; every crate both share at the workspace lock's version. The
workspace's release profile (opt-level 3, fat LTO, one codegen unit, abort
on panic, symbols stripped, overflow checks), `-C target-cpu=x86-64-v3`.
AMD Ryzen 7 PRO 8700G (8 cores, 16 threads), 60 GiB; rustc 1.100.1. The
machine was shared (load 5 to 11 on 16 threads).

## Size

| Binary | Bytes, stripped | Over the baseline |
| --- | ---: | ---: |
| Baseline | 288,488 | -- |
| `tar` + `zip` | 555,048 | +266,560 |
| `atomos-archive` | 458,568 | +170,080 |

## A clean build of the dependency set

`cargo clean` before each, the two alternating, `CARGO_BUILD_JOBS=6`,
`nice -n 19`; three runs each.

| Library | Wall (s) | Median wall | Median CPU (user) | Crates built (with build dependencies) |
| --- | --- | ---: | ---: | ---: |
| `tar` + `zip` + `flate2` | 3.60, 4.65, 3.74 | 3.74 s | 10.37 s | 25 (31) |
| `atomos-archive` | 2.86, 2.10, 1.90 | 2.10 s | 3.87 s | 11 (16) |

Inside the workspace `flate2`, `libz-sys`, `thiserror` and `syn` are shared
with other crates, so a whole build saves less than this; the workspace also
took `zip`'s `zstd` feature, left out here, which made its side heavier.

## Speed

2000 files of 64 KiB and one of 256 MiB, 399,507,456 bytes: pseudo-random
for tar (xorshift64\*), lines of text with a counter for ZIP (deflate at
level 6 makes 6.6 % of them). Everything in memory, the output buffers made
once; every byte read through a 64 KiB buffer; opening a ZIP timed, each
entry's CRC-32 checked on both sides. Each side's archives were read by
the other and compared with the input before anything was timed. Median of
five runs after one to warm up; two such sets, the sides alternating which
ran first. MB is 10^6 bytes of the files' data.

| Case | Crates, MB/s | `atomos-archive`, MB/s | Ratio, set 2 | Ratio, set 1 |
| --- | ---: | ---: | ---: | ---: |
| tar, write | 10,914 | 10,726 | 0.98 | 1.01 |
| tar, read | 25,280 | 25,827 | 1.02 | 1.03 |
| ZIP deflated, write | 238.2 | 241.6 | 1.01 | 1.01 |
| ZIP deflated, read | 3,945 | 3,918 | 0.99 | 0.99 |
| ZIP stored, write | 13,861 | 9,264 | 0.67 | 0.64 |
| ZIP stored, read | 19,444 | 16,862 | 0.87 | 0.95 |

The tar cases and the stored ZIP take 15 to 45 ms a run: memory's
bandwidth, not the formats' work. The archives are not the same bytes: the
tar writer writes a device's numbers as `0000000\0` where the crate leaves
the field empty, and the ZIP writer gives each entry Info-ZIP's extended
timestamp, 18 bytes in its local header and its directory record together;
the deflated data are the same length on both sides.

## What follows

Nothing waits on the numbers. The stored-write gap is a copy through a
buffer that a reader-taking interface implies; an entry handed over as a
buffered reader would take it away, should a caller ever write stored ZIP
archives at memory's speed.

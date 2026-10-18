# 0046 — Debian's libzstd against the one compiled for x86-64-v3

**Date:** 2026-10-19
**Question:** Every C library is linked against Debian's now (decision 0039).
libzstd was compiled from `zstd-sys`'s bundled sources with
`-march=x86-64-v3`; Debian's is compiled for every x86-64 and chooses its
fast paths when it runs. What does the squashfs writer's compression cost
with Debian's?
**Answer:** **about 4 % more time, the same output size**: 200 MiB in
128 KiB blocks at level 15, 12.2 s with the bundled library and 12.7 s with
Debian's, on one thread.

---

## Input

The first 200 MiB of the files under `/usr/lib/x86_64-linux-gnu` of the build
machine — libraries, much like what an image holds — read into memory and
compressed in 128 KiB blocks, as the squashfs writer takes them, with
`zstd::bulk::compress` at level 15, the writer's level.

## Hardware

An AMD Ryzen 7 PRO 8700G, Debian 13, the owner's desktop running beside it
(load about 2).

## Method

Two programs on `zstd` 0.13.3, release builds with `-C target-cpu=x86-64-v3`:
one with the crate's default build of libzstd 1.5.7 from its bundled sources
and `CFLAGS=-march=x86-64-v3`, as atomos compiled it; one with the feature
`pkg-config`, linking Debian's `libzstd1` 1.5.7 (`ldd` shows
`libzstd.so.1`). Run three times each, alternating.

## Raw numbers

| Run | Bundled, x86-64-v3 | Debian's |
| --- | --- | --- |
| 1 | 12.33 s | 12.70 s |
| 2 | 12.27 s | 12.74 s |
| 3 | 12.03 s | 12.67 s |
| Output | 64 MiB | 64 MiB |

## What it means

The price of Debian's security updates reaching libzstd is a few per cent of
the compression's time — less on a machine compressing on several threads,
where the writer spends it in parallel. Taken (decision 0039).

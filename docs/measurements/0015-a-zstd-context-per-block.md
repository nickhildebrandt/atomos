# 0015 — A zstd context per block

**Date:** 2026-10-05
**Question:** The squashfs writer compresses each block with
`zstd::bulk::compress`, which makes a compression context, uses it once and
frees it. Does keeping one context per thread and reusing it make a cold image
faster?
**Answer:** **No.** Over 620 blocks the difference is under one percent and
within the noise, and the compressed bytes are identical either way. The writer
keeps the one-call form.

---

## Input

The tar of `debian:stable-slim`'s one layer (`sha256:520c7157b4b1…`), 81 MB,
cut into the writer's 128 KiB blocks: 620 of them. Compressed at the writer's
level, 15, on one thread, by a throwaway release-mode program built with the
workspace's flags (`x86-64-v3` for both the Rust and libzstd): first every block
with `zstd::bulk::compress`, then every block with one
`zstd::bulk::Compressor` reused. Run twice.

## Results

| Run | A context per block | One context, reused | Same bytes |
| --- | --- | --- | --- |
| 1 | 4.452 s | 4.450 s | yes |
| 2 | 4.422 s | 4.397 s | yes |

81 MB became 26.9 MB both ways.

## Why

At level 15 a 128 KiB block takes about 7 ms to compress. Making and freeing a
context is a few allocations of a size libzstd works out from the input, which
it already knows in the one-call form — microseconds against milliseconds. The
time is the search for matches, and only the level or the block size moves it
([0005](0005-block-size.md)).

# 0017 — Where a build's memory goes

**Date:** 2026-10-05
**Question:** A cold build of the office gateway peaks at about 1.4 GB in the
`atomos` process, for a root filesystem of 245 MB. What is that memory, and how
much of it is the allocator rather than the build?
**Answer:** **About 430 MB of the peak is memory the build has freed and glibc's
allocator still holds.** Held by what the build is using, the process sits at
540–600 MB through the steps — about the size of the image at that point — and
peaks near 1.0 GB where a package step's tree replaces the one before it.
jemalloc gives it back, and is the allocator since
[0025](0025-the-allocator-three-ways.md).

---

## Input

`examples/office-gateway.atomos.yaml`, built with `--test` into a cache of its
own with the downloads linked in, so that every step ran and nothing was
fetched but the archive's answers. A script sampled the resident size of the
`atomos` process and, separately, of everything below it (the sandbox) every
quarter of a second, and split the first into anonymous and file-backed memory.
All of it was anonymous: the heap. Release build, at `1ada18e`.

## Results

| Allocator | Peak of `atomos` | Through the steps | Wall clock |
| --- | --- | --- | --- |
| glibc, as configured by default | 1438 MB | rising, 255 → 986 MB | 75–77 s |
| glibc, `mmap_threshold` fixed at 128 KiB | 1211 MB | rising, 165 → 909 MB | 79 s |
| jemalloc 5, as configured by default | 1198 MB | 270 → 817 MB | 76 s |
| jemalloc 5, freed memory returned at once | 1007 MB | 540 → 602 MB | 83 s |

The last row is the nearest to what the build holds: jemalloc told to give back
every page as soon as it is free. The wall clock is mostly the archive and the
package scripts, and varies by several seconds between runs of the same binary.

## Why glibc keeps it

A file's contents are one allocation each, and a package step replaces the
whole tree: tens of thousands of allocations freed at once, of every size. glibc
serves a large allocation from its own mapping and gives it back when freed —
but every time it does, it raises the size it considers large, up to 32 MB, so
the next ones come from the heap, where memory freed in the middle of it is
kept for reuse rather than returned. Fixing the threshold (the second row)
gives back a fifth of it; an allocator built around returning memory gives
back more.

## What is live

Through the steps the process holds the image — the base image's 79 MB, then
everything the packages bring, including the kernel and its modules until they
are taken out for packing — and, during a package step, the tree the sandbox
handed back beside the one it replaces. That is the 1.0 GB moment. Packing
adds little: the root filesystem is packed straight into the image it ends up
in ([0013](0013-packing-the-image.md)), and the tree it packs borrows the files
rather than copying them.

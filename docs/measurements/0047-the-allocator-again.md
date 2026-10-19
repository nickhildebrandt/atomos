# 0047 — The allocator again, with Debian's jemalloc

**Date:** 2026-10-19
**Question:** jemalloc is Debian's `libjemalloc2` 5.3.0 now, linked
dynamically (decision 0039), rather than `tikv-jemallocator`'s bundled 5.3.1.
Does it still give back what a build frees, and how does it compare with
glibc's allocator today?
**Answer:** **The peak of a fresh build of the office gateway: 1.33 GB with
Debian's jemalloc, 1.26 GB with the bundled one, 1.42 GB with glibc's
allocator; the time the same for all three.** jemalloc still pays, by about
7 % rather than the half [measurement 0025](0025-the-allocator-three-ways.md)
found: the build has changed since — the tree kept from run to run (Q-117)
frees far less at once.

---

## Input

`examples/office-gateway.atomos.yaml`, built with `--fresh` — every step run
again, the packages and the base image from the warm cache — by three release
binaries of the same source that differ only in their allocator.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GB, the cache on btrfs; the owner's
desktop running beside it (load about 2.5).

## Method

Each build run from Python with `subprocess.run`, the peak read afterwards as
`getrusage(RUSAGE_CHILDREN).ru_maxrss` — the largest resident size of the
build and everything it waited for, as 0025 measured it. That the binary
allocates through jemalloc was checked with `LD_DEBUG=bindings`: `malloc`
and `free` bound to `libjemalloc.so.2` (now a test,
`crates/atomos-cli/tests/allocator.rs`).

## Raw numbers

| Allocator | Runs |
| --- | --- |
| Debian's jemalloc 5.3.0, dynamic | 57.0 s, 1334 MB · 57.3 s, 1324 MB |
| `tikv-jemallocator`'s 5.3.1, bundled | 59.3 s, 1255 MB · 56.8 s, 1261 MB |
| glibc's allocator | 56.7 s, 1430 MB · 57.3 s, 1411 MB |

## What it means

Debian's jemalloc is kept (decision 0020, linked as 0039 says): about 90 MB
less at the peak than glibc's, for nothing in time. If a later build's shape
narrows that gap into the noise, jemalloc is a library that can go.

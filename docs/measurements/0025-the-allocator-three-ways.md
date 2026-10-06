# 0025 — The allocator, three ways

**Date:** 2026-10-06
**Question:** [0017](0017-where-a-builds-memory-goes.md) found that glibc's
allocator holds memory a build has already freed. Do jemalloc and mimalloc give
it back, what do they cost in time, and is either better than the other
(Q-098)?
**Answer:** **Both halve the peak — 2.4 GB to 1.15 GB with jemalloc and 1.38 GB
with mimalloc — and neither changes the wall clock measurably.** Told to return
freed memory at once, both come down to about 1.12–1.15 GB, which is not worth
the setting. jemalloc is taken ([decision 0020](../decisions/0020-jemalloc.md)).

---

## Input

`examples/office-gateway.atomos.yaml`, built with `--test` by release binaries
of `7d10960` that differ only in their global allocator. Every build had a step
store of its own, so every step ran; the packages and the base image's blobs
were linked in from one build before them, so nothing was fetched but the
archive's answers. The five variants ran one after another, twice. The peak is
`getrusage(RUSAGE_CHILDREN)`'s largest resident size, which is the `atomos`
process: unlike 0017's samples every quarter of a second it misses no moment,
which is why the glibc row is higher than 0017's.

The machine: 16 cores, 60 GB, the cache on btrfs.

## Results

| Allocator | Round 1 | Round 2 |
| --- | --- | --- |
| glibc, as configured by default | 72.4 s, 2411 MB | 71.0 s, 2489 MB |
| jemalloc 5.3.1 (`tikv-jemallocator` 0.7.0), as configured by default | 65.7 s, 1151 MB | 70.9 s, 1154 MB |
| jemalloc, `dirty_decay_ms:0,muzzy_decay_ms:0` | 68.4 s, 1119 MB | 77.0 s, 1120 MB |
| mimalloc 3.3.2 (`mimalloc` 0.1.52), as configured by default | 71.2 s, 1377 MB | 66.9 s, 1393 MB |
| mimalloc, `MIMALLOC_PURGE_DELAY=0` | 71.5 s, 1159 MB | 70.4 s, 1154 MB |

The wall clock is the archive and the package scripts, and the same binary
varies by five seconds from one build to the next: no allocator is faster or
slower by anything this can see. The peak does not vary — each allocator lands
within 80 MB of itself.

## Which one

The two are equal in time. In memory jemalloc is about a fifth lower as it
comes; mimalloc reaches the same only with a setting that costs an `unsafe`
call or an environment variable nobody would know to set.

In upkeep the order is the other way round. mimalloc is released every few
months by Microsoft Research. jemalloc's repository was archived in June 2025
and brought back, with 5.3.1 the first release in four years; `tikv-jemallocator`
is the crate that follows it, where the older `jemallocator` stopped. Both are
in long use far beyond this project — jemalloc in `rustc` itself on Linux.

The owner's choice was jemalloc unless something better maintained or better
turned up (Q-098). mimalloc is better maintained and not better: jemalloc stays,
and mimalloc is the one to change to if jemalloc's releases stop again —
[decision 0020](../decisions/0020-jemalloc.md) says what that would cost.

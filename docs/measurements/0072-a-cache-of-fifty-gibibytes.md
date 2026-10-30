# 0072 — A cache of fifty gibibytes

**Date:** 2026-10-30
**Question:** The cache's ceiling goes from eight gibibytes a store to fifty
for all of it together, Debian's packages counted with the steps and the
blobs (Q-213). A walk looks at every entry: what does one cost at the number
of entries fifty gibibytes holds, and what does trimming a full cache cost?
**Answer:** **a walk of 140 000 entries takes 0.23 s, and one that takes the
oldest fifth of them away 0.76 s** -- six times today's, and once per build: nothing a
build waits on.

---

## Input

This machine's cache, as it was before the change: `steps` 22 543 entries in
7.8 GiB, against its own ceiling of eight; `blobs` 6 in 57 MiB; and 427 of
Debian's packages, 373 MiB, which nothing counted. Fifty gibibytes of the same
mix is about 140 000 entries.

A throwaway release-mode program against `atomos-cache`, on `/home` -- btrfs on
NVMe, where the cache lives -- filled a store with 22 500, then 140 000,
entries of four kibibytes, then wrote one more through a fresh handle three
times, which walks the whole store, and once through a handle whose ceiling
the store passed by a tenth, which walks it and takes the oldest away until a
tenth of the ceiling is free. The page cache was warm: dropping it needs root,
which no measurement here takes.

## Results

| | 22 500 entries | 140 000 entries |
| --- | --- | --- |
| A walk, three times | 38, 37, 37 ms | 228, 228, 227 ms |
| A walk, and the oldest fifth taken away | 119 ms | 759 ms |

About 1.6 microseconds an entry to walk, as [0018](0018-a-walk-per-write.md)
found, and some 20 microseconds to take one away: a store passed by a tenth is
trimmed to a tenth under, some 26 600 entries of the 140 000.

## What it means

A build walks at its first write and then counts; it walks again only when
its count says the ceiling is passed, and then leaves a tenth of the ceiling
-- five gibibytes -- free, so the next walk is that far away. A quarter of a
second at the start of a build that takes minutes is not worth a second index
of the cache to save. A cold page cache makes the walk slower by what the
disk takes to read the directories; it is still once per build.

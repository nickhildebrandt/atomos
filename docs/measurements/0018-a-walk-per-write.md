# 0018 — A walk per write

**Date:** 2026-10-05
**Question:** Every entry the cache kept outside the compressed blocks — a
step's layer, the folded base image, a blob, the archive's answer — was synced
to the disk and then followed by a walk of the whole store to see whether it
had passed its ceiling. What did that cost, and what does writing without the
sync, and walking only when the store may be full, cost instead?
**Answer:** **five layers of 50 MiB from 278 ms to about 80 ms on a store of
10 000 entries, and from 1.40 s to 0.30 s on one of 150 000.** What is left is
one walk per build and the writes themselves.

---

## Input

A throwaway release-mode program against `atomos-cache`, on this machine's
`/home` — btrfs on NVMe, where a real cache lives; a sync on a tmpfs costs
nothing and would have measured nothing. The store was filled with 10 000, and
then 150 000, entries of a kilobyte each — a cache here holds about 4 400, one
image's compressed blocks, and every further image adds as many — and then
given five payloads of 50 MiB of pseudo-random bytes, the size of a package
step's layer, twice each.

## Results

| | 10 000 entries | 150 000 entries |
| --- | --- | --- |
| One walk on its own | 16.6 ms | 241 ms |
| Five layers, each synced and followed by a walk | 278, 277 ms | 1409, 1392 ms |
| Five layers, unsynced, no walk | 59, 58 ms | 59, 58 ms |
| Five layers through a fresh handle, as now: one walk, the rest counted | 86, 79 ms | 300, 300 ms |

So a walk is about 1.6 microseconds an entry, and a sync about 30 ms for a layer of
50 MiB. A cold build keeps some twenty entries this way — every step that ran,
the base image twice over, the archive's answer — and a warm one two.

## Why the sync can go

Every reader of the store checks what it reads: a step's layer, the folded base
image and the archive's answer against the hash noted when they were kept
([Q-080](../QUESTIONS.md)), a blob against its own digest. An entry a crash left
with bytes that never reached the disk is therefore a miss, which is what the
compressed blocks already relied on ([0013](0013-packing-the-image.md)). The
rename stays, so nobody reads an entry while it is being written.

## Why the walk can wait

The store notes what it held at its last walk and adds every write to it; the
first write of a build walks, and so does the first that would pass the
ceiling by that count. Another build writing to the same store at the same time
is not counted, and is found at the next walk — the ceiling is housekeeping,
not a limit anything depends on.

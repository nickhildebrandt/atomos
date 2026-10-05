# 0019 — The audit on every core

**Date:** 2026-10-05
**Question:** Before anything is packed, every build reads every file of the
finished tree for a private key — a binary by its beginning, a text file a line
at a time. What does that cost, and what does asking first whether the words
are in a file at all, and asking it of every file on every core, cost instead?
**Answer:** **53.6 ms to 4.9 ms** for the office gateway's tree, on every build,
warm ones included. The same verdict, and the same file named when there is one.

---

## Input

The root filesystem of `examples/office-gateway.atomos.yaml` as built here —
18 701 paths, 73 MB of it text — unpacked from the image's squashfs and read
into a tree with the sandbox's own `collect`. A throwaway release-mode program,
built for x86-64-v3 like the tool, ran `audit::fit_to_ship` on it seven times.

## Results

| | Each of seven runs |
| --- | --- |
| Before: every text file split into lines, a byte at a time | 53.4–54.6 ms |
| First asking whether the text holds the words at all | 21.3–21.6 ms |
| The same, every file on every core, in shares in path order | 4.8–5.5 ms |

## Why each step is the same answer

A line that opens a key holds `PRIVATE KEY-----`, so text that does not hold it
anywhere has no such line; `str::contains` asks that of UTF-8 text many bytes at
a time. Text that is not UTF-8 is read line by line, as before.

The files are read in shares that keep their path order, and the first share
that finds a key has the first one there is — so the file a refusal names does
not depend on which core finished first. The other rules are asked in the same
order as before, with that answer in hand.

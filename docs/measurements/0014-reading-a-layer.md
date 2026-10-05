# 0014 — Reading a layer without holding it twice

**Date:** 2026-10-05
**Question:** A cold build reads the base image's layer and folds it into a
tree. The layer reader decoded the whole tar into memory before reading a file
out of it, and folding copied every file again. What does reading the tar
straight from the decoder, and folding by moving rather than copying, change?
**Answer:** **about a fifth of the time and close to half the memory: 256 ms to
207 ms, and a peak of 221 MB to 126 MB,** with the same tree.

---

## Input

`debian:stable-slim` at `sha256:520c7157b4b1…`: its one layer, 29.8 MB of gzip
that unpacks to a tar of about 80 MB and 3,268 entries. A throwaway release-mode
program read the layer from a file, called `layer::read` and then
`layer::flatten`, and printed the time of each and the process's peak resident
size (`VmHWM`). Built twice, once against the code before the change (a
`git archive` of the commit before it) and once after; the two were run
alternately, three times each, while the machine was also running a test suite.

## Results

| | read | read and fold | peak resident |
| --- | --- | --- | --- |
| Before | 213, 214, 210 ms | 255, 259, 253 ms | 221, 221, 222 MB |
| Streamed, unbuffered | 400, 325, 268 ms | 440, 342, 285 ms | 123, 122, 123 MB |
| Streamed, buffered | 197, 197, 199 ms | 207, 207, 209 ms | 127, 126, 125 MB |

The peak includes the 30 MB of compressed layer the program read first, as a
build has it in hand when it reads one.

## What the rows say

- **Before**, the decoded tar (80 MB) and the files read out of it (another
  80 MB) were held at once, and folding cloned every entry, contents included —
  the 40 ms between the two columns.
- **Streamed, unbuffered**, the copy is gone and so is 100 MB of peak — but
  reading got slower. The tar reader asks for 512 bytes at a time, and a gzip
  decoder asked that often spends more time being asked than decoding.
- **Streamed, buffered**: a 256 KiB buffer between the two gives the speed back
  and then some, and folding by moving takes 10 ms instead of 40.

## The tree

The folded tree hashes the same from both builds (the `Debug` rendering of the
whole map, every path, kind, mode, owner, attribute and file contents, through
`DefaultHasher`): `4e249d664f66465d` for both.

## What it costs

Nothing kept: the ceiling on how far a layer may unpack is still on the whole
decoded stream, padding after the archive's end included, and a layer cut off
by it is refused as too large rather than as malformed.

A warm build does not read the layer at all — the folded tree is kept
([0011](0011-the-kept-base-tree.md)) — so this is the first build on a machine,
and the first after Debian moves `stable-slim`.

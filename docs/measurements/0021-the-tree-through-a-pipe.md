# 0021 — The tree through a pipe

**Date:** 2026-10-05
**Question:** After its programs, the inside of the sandbox writes the whole
tree to a file in the sandbox's directory, and the build reads it back once the
inside has ended — half a gigabyte for a finished image, through the page cache
and towards the disk. What does handing it over through a named pipe instead,
read and applied while it is written, cost?
**Answer:** **about a tenth of the boundary: a median of 1.17 s to 1.04 s** on
the office gateway's finished tree, and nothing of it reaches the disk.

---

## Input

The same tree and harness as [0020](0020-the-tree-on-every-core.md): 18 701
paths, `/usr/bin/true` in the sandbox, its directory on btrfs. Two builds of the
harness, one per version, run alternately three times each with three
boundaries a run. The machine was busier than for 0020 — its swap was full —
which is why the boundary is slower here than there in both columns; what is
compared is the two, under the same load.

## Results

| | Nine boundaries | Median |
| --- | --- | --- |
| Through a file, read after the inside ended | 1.06–1.46 s | 1.17 s |
| Through a named pipe, read while it is written | 1.00–1.33 s | 1.04 s |

## How it is the same tree

The inside writes exactly what it wrote before, with its length in front: a
pipe has no length, and the reader is bounded by it as it was by the file's.
The build opens the pipe before the inside starts, without waiting, so the
inside finds a reader as soon as it looks; until the inside has the pipe open a
read finds nobody and asks again a millisecond later, and once it has, a read
waits for what is written. An inside that ends without writing — a program that
failed — is a read that ends early, and the inside's own error is what the build
reports.

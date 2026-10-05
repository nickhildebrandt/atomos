# 0020 — The tree on every core

**Date:** 2026-10-05
**Question:** A package step writes the whole tree out for the sandbox, gives it
away inside, reads it back and takes it away again — one path after another.
What does that cost on a tree the size of a finished image, and what does doing
each path on every core cost instead?
**Answer:** **1.63 s to 0.86 s** for the boundary on the office gateway's
finished tree, 18 701 paths. A whole build whose steps all run, with Debian's
packages cached, from 76.6 s to 71.2 s on average. The image is byte-identical.

---

## Input

The root filesystem of `examples/office-gateway.atomos.yaml` as built here,
unpacked from its squashfs and read into a tree with `collect`. A throwaway
release-mode program, built for x86-64-v3, ran `/usr/bin/true` in the sandbox
against it — everything the boundary costs and nothing else, as in
[0006](0006-the-package-step.md) — with its working directory on this
machine's `/home`, btrfs on NVMe, where a build's sandbox lives beside its
cache. Each phase was timed separately for the breakdown below, in a build of
the engine that was then thrown away.

## Results

| Phase | One path after another | On every core |
| --- | --- | --- |
| Writing the tree out | 487 ms | 167 ms |
| Giving it away inside (owner, mode, attributes) | 100 ms | 18 ms |
| Reading it back | 345 ms | 138 ms |
| Writing what was read for the build | 120 ms | 124 ms |
| Taking the tree away | 394 ms | 270–300 ms |
| The build reading that back | 130–260 ms | 67–121 ms |
| **The boundary** | **1.60–1.75 s** | **0.86–0.93 s** |

Taking the tree away gains least: 16 446 files of 18 701 paths go in 220 ms
however many cores ask, because btrfs frees each file's data under locks of its
own.

The whole build, old and new binaries alternating, every step running and the
packages from the cache: 79.2, 74.1 and 76.5 s against 68.1, 77.5 and 68.1 s.
apt asks the archive for its indexes in every package step, which is most of the
spread.

## Why the answers are the same

Each path is a question of its own: writing a file, giving one path its owner
and then its mode and attributes, reading one, removing one. The work is
strided across the cores and answered in path order, so the first error is the
one a single pass would have stopped at; directories are made before anything
goes into them and removed after what was in them, a level at a time; and which
of two names for one file is the file is still decided in path order, after the
reading.

One thing changed on purpose: the builder no longer sets a mode while writing
the tree out. Inside, every mode is set after the owner anyway — `chown` clears
set-user-ID — and a directory the image keeps read-only had refused the files
that go in it.

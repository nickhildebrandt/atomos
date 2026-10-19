# 0049 — The tar reader written here, against the `tar` crate

**Date:** 2026-10-19
**Question:** `atomos-oci` reads tar with a reader of its own now (Q-205)
rather than the `tar` crate. Does it read a real base image's layer as the
formats say, and what does it cost?
**Answer:** **Every one of the 3,271 members of Debian 13's base layer as
Python's `tarfile` reads them, and 7 ms for its 79 MB against the crate's
9 ms.** A layer's reading is gzip's: 185 ms for the whole, the tar a twentieth
of it.

---

## Input

Debian 13's `debian:trixie-slim` layer for amd64, as the cache keeps it
(blob
`sha256:90ecb15ebb389405c9fa3c6d01d1f22d7be80cbb79a2691150993046f3a23dc7`):
29.8 MB of gzip, 81.3 MB of tar, 3,271 members.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GB; the owner's desktop running
beside it (load about 0.2). Release builds.

## Method

The tar decompressed once into memory, then read five times by each: this
reader, every member's contents read whole; the `tar` crate, each entry's PAX
records, path and contents read, as the layer reader asked of it before. And
`layer::read` on the gzip, end to end. For the agreement, the oracle of
`crates/atomos-oci/tests/tar.rs` run on the decompressed layer: every field of
every member, this reader against Python 3.13's `tarfile`.

## Raw numbers

| | Five runs |
| --- | --- |
| This reader | 8.6 · 6.9 · 7.2 · 7.1 · 6.9 ms |
| The `tar` crate | 7.5 · 9.3 · 8.8 · 9.3 · 8.7 ms |
| `layer::read`, gzip and tar | 206 · 189 · 183 · 182 · 182 ms |

## What it means

The reader costs nothing a build notices, and reads what a registry sends as
Python and GNU tar do. The `tar` crate stays a development dependency, to
write the layers the tests read.

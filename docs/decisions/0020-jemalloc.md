# 0020 — jemalloc as the allocator

**Date:** 2026-10-06 · **Status:** amended; accepted (Q-098); since 2026-10-19
Debian's `libjemalloc2`, linked dynamically by `crates/atomos-cli/build.rs`
rather than `tikv-jemallocator` ([decision
0039](0039-linked-against-debian.md)), and worth about 7 % of the peak
rather than half ([measurement
0047](../measurements/0047-the-allocator-again.md)); kept so for the Debian
package by [0069](0069-a-debian-package-for-debian-13.md), whose research
measured it at 24 % less peak than glibc's malloc in a full build, and
mimalloc 3.3.2 no longer equal in time (2.7 times the system time) ·
**Paragraphs:** §3, §4, §13 · **Amended by:**
[0300](0300-the-exit-from-debian.md) (2026-12-23: Debian's jemalloc gives
way to atomos's own build of its release, in M24.18); reconciliation R-51
(2026-12-20: mimalloc no longer equal in time, so no ready fallback)

## Context

A build frees a whole tree's worth of allocations at once every time a package
step hands back a tree that replaces the one before it, and glibc's allocator
keeps most of that rather than returning it: half of a cold build's peak, 2.4 GB
for the office gateway, is memory the build no longer uses
([measurements 0017](../measurements/0017-where-a-builds-memory-goes.md) and
[0025](../measurements/0025-the-allocator-three-ways.md)). On a build machine
with little memory that is the difference between a build and an out-of-memory
kill.

## Decision

**`atomos` allocates through jemalloc**, by `tikv-jemallocator` as the global
allocator of the one binary, configured as it comes. The libraries do not
choose an allocator; `atomos-init` and `atomos-testd` keep theirs.

- **What it does:** the peak of a cold build from 2.4 GB to 1.15 GB, the wall
  clock unchanged within the noise (0025).
- **Why this one:** the owner's choice, on the condition that nothing better
  maintained or better had turned up. The crate is the one that follows
  jemalloc's releases — 0.7.0 bundles 5.3.1 — where `jemallocator` stopped.
  jemalloc has been in production for twenty years, `rustc` among it.
- **The alternative:** mimalloc, through `mimalloc`. Measured equal in time and
  about a fifth higher in peak memory as it comes (1.38 GB); the same as
  jemalloc only with its purge delay set to zero, which is an `unsafe` call (§3
  keeps those to `atomos-init`) or an environment variable. It is the better
  maintained of the two — jemalloc's repository was archived in 2025 and brought
  back, with 5.3.1 the first release in four years — and so the one to change to
  if jemalloc's releases stop again.
  *Amended 2026-12-20 (reconciliation R-51): "equal in time" is the
  measurement of 2026-10-06 (0025) and no longer holds -- decision 0069's
  research measured mimalloc 3.3.2 at 2.7 times the system time of
  jemalloc in a full build, so it is no longer the ready fallback this
  bullet names; a change of allocator would need a measurement of its
  own. Q-098 carries the same mark.*
- **What the C costs:** a `*-sys` crate whose build script runs jemalloc's own
  `configure` and `make` — on the machine that compiles `atomos`, never on a
  build path (§15) — and about 470 KB more binary.
- **What dropping it would cost:** two lines in `crates/atomos-cli` — the
  dependency and the `#[global_allocator]` — and the peak memory back.

## What checks it

The binary allocates through it whenever it runs, so every test of the CLI and
every acceptance build runs on it. That it still pays is a measurement, not a
test: 0025 is repeated when the allocator or the build's shape changes.

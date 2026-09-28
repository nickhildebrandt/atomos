# 0010 — Where a warm build's base image goes, and the manifest by digest

**Date:** 2026-09-28
**Question:** With every layer already in the store, a warm build still spends
about a second getting the base image. Where does it go, and what of it can be
kept without a build ever using something old (§13)?
**Answer:** **three quarters of it is the registry conversation, a quarter is
unpacking and folding the layers.** One of the four requests asks for something
named by a digest — the manifest the index names for this machine — and keeping
that one takes **about 170 ms** off every warm build. The rest is either the
question §13 requires be asked, or [Q-076](../QUESTIONS.md).

---

## Input

`debian:stable-slim` (`sha256:520c7157b4b1…` at the time), its one layer already in
the store (29.8 MB compressed, 79 MB as a folded tree of 3,268 entries), on one
machine and one internet connection. Timed with `std::time::Instant` in a
throwaway release-mode test calling `bootstrap::fetch` six times in a row against
the same store; the first call of each series is left out of the averages,
because the first call after the change is the one that stores the manifest.

## Where the second goes, before

| Part | Time |
| --- | --- |
| The whole of `bootstrap::fetch`, warm | 1.05 s |
| Reading the layer from the store and checking its digest | 26 ms |
| Unpacking it: gzip, then tar | 222 ms |
| Folding it into one tree | 30 ms |
| So: the registry | about 770 ms |

The registry part is four requests over one kept-alive connection to the
registry and one to its token service: the index without credentials (which
answers `401` and names where tokens come from), the token, the index again, and
the manifest the index names for `amd64`. Timed separately with `curl`, each pays
a fresh TLS handshake and takes 350–520 ms; over a kept connection they average
about 200 ms.

## After

| Series | Warm `bootstrap::fetch`, calls 2–6 |
| --- | --- |
| Before | 1.049, 1.049, 1.049, 1.058, 1.054 s |
| After | 0.886, 0.860, 0.877, 0.880, 0.882 s |

**About 170 ms a build**, the one request that is no longer made. The digest the
build pins to is the same in both series.

## Why this one may be kept and the others may not

- **The manifest by digest** is content-addressed exactly as a layer is: the index
  just fetched names it by digest, and the kept copy is checked against that
  digest on every read. §13's two conditions — asked fresh, verified rather than
  trusted — both hold. It also closes a gap: before this, the manifest fetched by
  digest was never checked against the digest that named it.
- **The index** is what the tag means *now*, and asking that every time is the
  point of §13's first condition.
- **The token** is a bearer credential. Keeping it would mean writing one to
  disk, and it saves one request.
- **The unpacked and folded tree** (about 250 ms) has no digest anyone else
  names — the registry names the compressed layer — so a kept copy could only be
  checked against a hash atomos wrote itself. Whether that meets §13's "verified,
  not trusted" is the owner's question: [Q-076](../QUESTIONS.md).

## Not measured here

A whole warm build of the example (about 5.8 s before) — the saving is the same
170 ms in it, and a build's own time varies by more than that from run to run.

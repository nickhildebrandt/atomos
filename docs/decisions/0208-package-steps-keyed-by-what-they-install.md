# 0208 -- Package steps are kept under exactly what they install

**Date:** 2026-12-20 · **Status:** accepted 2026-12-20: package steps keyed
by exactly what they install -- name, version, SHA-256 and the moment the
programs stamp -- by the owner's voice (R-106 Q1), Q-079's intent kept; the
chain, the hold on what a step was handed and the environments of a step
that builds from source the builder's, within it ·
**Narrows:** [Q-079](../QUESTIONS.md)'s mechanism, the archive's whole
state as an input of every package step · **Paragraphs:** §13 · roadmap
M15.53 · [the cache](../build/cache.md) · research performance-2026-12,
§7.4 and Q1

## Context

Q-079 keeps every step from the first one that installs packages under the
archive's state -- a digest of every index line the release files name --
so that this morning's security update is never missed: a package step kept
yesterday would otherwise be served today. The state moves when *any*
package of trixie-security or trixie-updates moves. On the office example,
a nightly move that touched nothing the project installs ran every package
step of both machines again: 70 s, against 2.6 s for a build with nothing
to do (performance-2026-12, §2.4).

The intent is narrower than the mechanism: a security update to anything a
step installs must reach the image; one to anything else changes nothing
in it.

## Decision

**A step's result is kept under the packages it and every step before it
install** (`atomos_engine::installed`). The resolver chooses every step's
packages before the first one runs -- atomos's own, from the indexes this
build verified and what the steps before install, never dpkg
(`atomos_engine::supply::planned`) -- and the cache keeps each step from
the first that installs packages on under a chain:

- its start, the moment the programs stamp (`SOURCE_DATE_EPOCH`, Q-277);
- each installing step's link, the chain before it and every package the
  step installs, one line each: name, version, architecture and the SHA-256
  the signed index gives it, length-framed.

An update to anything a step installs changes its link and every link after
it, and exactly those steps run again; an update to anything else changes
no key. A new moment of the release -- trixie's own release file signed
again -- changes the start, and every package step runs again, as the
programs stamp another date.

**Held, not assumed.** A step is held to what it was kept under: every
package handed to its programs is one it was chosen to install, by the
SHA-256 the index names, or its result -- and every one after it, whose
key names a tree it was not built on -- is not kept
(`store::Error::Unplanned`, said as every unkept result is). A step that
installs more than the resolver foresaw keeps nothing until the resolver
is taught it; one that asks for fewer than it declares -- the drivers the
hardware it runs for needs -- is only keyed finer than it needs, which
serves no stale result. Every module's step installs only what it
declares (the contract test of `atomos-modules`' `tests/installs.rs`), so
the resolver, given the same declarations and indexes before the first
step runs, chooses what the steps install.

**A step that builds from source keys what it built with** (OpenZFS, the
XDP program): the facility's environments are chosen by name when the step
runs (`facility::packages`), so the build keeps the names beside the
result, and keeps and serves the result under the packages those names are
chosen as from this build's indexes. A compiler with an update since is
never served the result the old one built; one without is.

When the archive's state is not known, now or from before, those steps
neither come from the cache nor go into it, as before (Q-079).

## Alternatives

- **The archive's whole state** (Q-079 as built): correct and coarse; every
  nightly move of trixie-security reruns the project's whole build.
- **Each step under its own packages only, not the chain.** A step's tree
  is the tree the steps before it left; an update to a package an earlier
  step installed changes what a later step runs on. The chain keeps the
  rule every key already follows: what changes a step changes everything
  after it.
- **Asking dpkg what it installed, after the run.** The key has to be known
  before the step runs to serve it from the cache; the resolver knows it,
  and the hold makes sure dpkg was handed nothing else.

## Consequences

- An archive move that touches nothing the project installs runs no step;
  one that touches a late step's package runs that step and the ones after
  it; libc6 or the kernel, the whole chain, as before.
- The lock list's archive state stays what a build is reproduced from and
  what snapshot.debian.org is asked at; it is no longer part of a step's
  key.
- A record of the build before and the cache name the same step under
  another key than before this decision: every package step runs once more
  on the first build with it (no compatibility before 1.0).

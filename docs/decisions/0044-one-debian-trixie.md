# 0044 — One atomos, one Debian: trixie

**Date:** 2026-11-02 · **Status:** superseded in part; accepted, built; its
base image, `debian:trixie-slim`, **superseded by
[0055](0055-packages-extracted-and-installed-by-dpkg.md)** (2026-12-12): the
base is laid by atomos's extractor from the lock list (M15.28); the one
Debian, by its name in one place, stands · **Paragraphs:** §12c, §13 · round
15's 3.5 · **Superseded in part by:**
[0055](0055-packages-extracted-and-installed-by-dpkg.md)

## Context

Every build started from `debian:stable-slim` and read back which codename
`stable` meant (§12c): the day Debian released the next stable, the same
atomos built on another Debian, untested on it -- every module, every
claim and every measurement made on the one before. The owner decided
(round 15's 3.5): **one atomos version supports exactly one Debian version**,
in one place and argued here; a different `VERSION_CODENAME` read back is a
**hard error** naming both; point releases are no new version; a new Debian
is a prepared port -- a branch of its own, the whole suite green, every
measurement taken again, then a new atomos; and **a build warning as the
supported Debian nears the end of its security support**, as a pin without
an end date would be a silent trap.

## Decision

- **trixie, Debian 13**, released 2025-08-09: `atomos_config::debian::RELEASE`,
  the one place. The base image is `debian:trixie-slim`, held to it by a test;
  the packaged lists the account check knows are trixie's, held to it too.
- **Another Debian is refused**: an image whose `os-release` says another
  `VERSION_CODENAME`, or none, stops the build after its packages are in,
  naming what it is and trixie. The warning `release-not-known`, which said
  such an image was another release than the account check knew, goes: it
  can no longer be raised.
- **Its support, as Debian says it** (wiki.debian.org/LTS): Debian's security
  team supports trixie until its LTS begins, on **2028-08-09**, and LTS --
  fewer packages and architectures, amd64 among them -- until **2030-06-30**.
  From 180 days before each, and once it is past, every build says
  [`debian-support-ending`](../warnings/debian-support-ending.md), naming the
  day and what happens on it. It is not acknowledgeable: it is about the
  atomos building, not the configuration.
- **The next Debian, forky, is a port**: its own branch, `RELEASE` changed in
  that one place, the whole suite green and every measurement taken again,
  then a new atomos. Nothing in atomos is kept for trixie on it.

## Consequences

- A build on the day Debian releases forky builds on trixie, as it did the
  day before, until the atomos that builds on forky is released.
- `stable` appears nowhere a build reads; the measurements made before this
  name the `stable-slim` they were made with, as they were.
- The dates are Debian's and can move; a moved date is a commit that says why.

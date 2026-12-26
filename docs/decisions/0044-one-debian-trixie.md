# 0044 — One atomos, one Debian: trixie

**Date:** 2026-11-02 · **Status:** superseded 2026-12-23 by 0300,
effective at stage B5; before it superseded in part; accepted, built; its
base image, `debian:trixie-slim`, **superseded by
[0055](0055-packages-extracted-and-installed-by-dpkg.md)** (2026-12-12): the
base is laid by atomos's extractor from the lock list (M15.28); the one
Debian, by its name in one place, stands · **Paragraphs:** §12c, §13 · round
15's 3.5 · **Superseded in part by:**
[0055](0055-packages-extracted-and-installed-by-dpkg.md) · **Superseded
by:** [0300](0300-the-exit-from-debian.md) (2026-12-23: one atomos line, one
base line of component versions from their official releases, effective at
stage B5) · **Amended by:** the owner's decisions of 2026-12-24
(D-20261224-0205, -0207; transitionrecords: Debian stable named for the
build environment too)

> **Superseded 2026-12-23** by [decision 0300](0300-the-exit-from-debian.md)
> (the owner, voice, 02:06), effective at stage B5 (roadmap M24.29): atomos
> builds on no Debian release. The principle passes to atomos's own **base
> line**: one atomos line pins one set of component versions, each from its
> project's official release; a different version read back is a hard
> error; the support dates are per component (the kernel's longterm series,
> glibc's release branch, OpenSSL's LTS and the rest), and
> `debian-support-ending` gives way to a warning per component whose
> upstream support for the pinned series nears its end. There is no port to
> forky. Debian stable is named only for the dev environments and for the
> host command line's package
> ([0069](0069-a-debian-package-for-debian-13.md)). Until B5,
> `atomos_config::debian` and the trixie pin keep building the images that
> still come from the Debian path.

> **Amended 2026-12-24** (transitionrecords; the owner, voice, 02:05 and
> 02:07, D-20261224-0205, D-20261224-0207). Debian stable is named in the
> build environment too, laid by atomos's own bootstrapper from a pinned
> state of the archive, which gives the base's build its tools and never a
> header or a library of a product
> ([0300](0300-the-exit-from-debian.md) points 2 and 12 as amended); the
> development environments start from the same bootstrapper. What the
> paragraph above says of the host command line's package reads under
> 0300 point 12 as amended. The build environment's suite is that one
> environment's pin, against which a check reads the minimum versions
> upstream names at each update (roadmap M24.67); atomos's base line names
> no Debian release.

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

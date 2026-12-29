---
type: explanation
---

# Distributions and packages

A kernel alone runs nothing useful: a working system needs thousands of
programs and libraries, built to fit each other, updated when a flaw is
found, and obtained from somewhere you can trust. A **distribution** is the
organisation and the archive that supply them. This page explains what a
distribution does, how a Debian package is made and installed, how the
archive proves that a package is the one Debian built, and what a stable
release promises.

This page builds on
[The kernel, processes and files](kernel-processes-and-files.md) and, for
the signatures, on [Digital signatures](../cryptography/signatures.md) and
[Hashes and hash trees](../cryptography/hashes-and-hash-trees.md).

## What a distribution does

The programs of a Linux system come from thousands of independent projects,
each with its own releases, build system and idea of which versions of its
dependencies it needs. A distribution takes their sources, builds every one
of them against one chosen set of the others, splits the results into
*packages* and publishes them in an *archive*. Its work is mostly
integration:

- **Choosing versions that fit.** A library is shipped in one version, and
  every program that uses it is built against that version.
- **Fixing without changing.** A flaw found after a release is fixed in the
  version already shipped, usually by taking the upstream fix back
  (*backporting*), so that nothing else changes behaviour under you.
- **Policy.** Where files go, how services are started, how a package
  creates the accounts it needs: rules every package follows, so that they
  combine.
- **Signing.** Everything the archive publishes is signed by the
  distribution's keys, so that a mirror anywhere can serve it and nobody can
  change it unnoticed.

Debian, founded in 1993, is one of the oldest distributions and the base of
many others, Ubuntu among them. It is made by volunteers under a written
constitution and the *Debian Social Contract*, and its main archive holds
only software that meets the *Debian Free Software Guidelines*. Firmware and
drivers that are not free are in separate archive areas, `non-free` and
`non-free-firmware`, which a system takes only when it asks for them.

## Releases: stable and the rest

Debian keeps several *suites* at once. New versions enter `unstable`, move
to `testing` when they have caused no serious bug for some days, and about
every two years `testing` is frozen, polished and released as the new
**stable**. Each stable release has a number and a code name from the film
Toy Story: Debian 13, *trixie*, released on 2025-08-09.

A stable release does not change its versions. Its programs receive only
security fixes and fixes of serious bugs, through the `trixie-security`
suite and the point releases. Debian's security team supports a release for
about three years; after that, the Debian LTS team supports a part of it for
two more years. For trixie that is security support until 2028-08-09 and
LTS until 2030-06-30.

The promise of stable is the point: a system built from it on Monday and
on Friday is made of the same programs, and an update fixes flaws without
bringing new behaviour.

## A package

A Debian binary package is a file ending in `.deb`. It is an `ar` archive
of three members:

```text
debian-binary     the format version, "2.0"
control.tar.xz    what the package is, and its maintainer scripts
data.tar.xz       the files, as they are laid into the tree from /
```

The control part names the package, its version, its architecture and its
**relations** to other packages:

| Field | What it says |
| --- | --- |
| `Depends` | the packages that must be installed for this one to work |
| `Pre-Depends` | those that must be ready even before it is unpacked |
| `Recommends`, `Suggests` | what normally goes with it, and what may |
| `Conflicts`, `Breaks` | what cannot be installed beside it |
| `Provides` | a virtual name it stands for, such as `mail-transport-agent` |

It also holds **maintainer scripts**: `preinst`, `postinst`, `prerm` and
`postrm`, programs that run before and after the files are unpacked or
removed. They create accounts, compile caches and start services. They are
the least predictable part of installing a package, because they can do
anything the installing user can.

A version such as `257.13-1~deb13u1` reads as the upstream version, `257.13`,
then Debian's revision, `1`, and here a suffix that marks a stable update.
Debian orders versions by its own rules, under which a `~` sorts before
anything, so that `1.0~rc1` is older than `1.0`.

## Installing with dpkg and apt

Two programs do the work on a classic Debian system.

- **dpkg** installs one package file. It runs the maintainer scripts in the
  right order, unpacks the files, records them in its database under
  `/var/lib/dpkg`, and remembers which files are *configuration files* that
  an administrator may have changed.
- **apt** decides *which* package files to install. It reads the archive's
  indexes, works out the dependencies of what you asked for, downloads every
  package and hands them to dpkg in an order that satisfies `Pre-Depends`.

### How the archive proves a package

{{#diagram distributions-and-packages}}

A mirror is just a web server, and anyone may run one. The archive is built
so that a mirror can serve nothing but what Debian signed:

1. The **archive keys** are shipped with every Debian system, in the
   `debian-archive-keyring` package. They are OpenPGP keys.
2. Each suite has a file **`InRelease`**: a list of the suite's index files
   with the SHA-256 of each, its date, and a signature by an archive key.
3. Each **`Packages`** index lists every package of an area and architecture,
   with its version, its size and its SHA-256.
4. A **`.deb`** is accepted only if its SHA-256 is the one the index states.

So one signature check, on `InRelease`, and a chain of hashes from it cover
every byte of every package. A mirror that changes a single byte of a
package changes its hash, which no longer matches an index whose hash no
longer matches the signed file. `InRelease` also carries a `Valid-Until`
date on the security suite, so that a mirror cannot keep serving an old,
signed state forever without being noticed.

## Caveats

- **Signed is not the same as safe.** The signature proves that a package is
  the one Debian published. It says nothing of whether its code has a flaw;
  that is what security updates are for, and they work only if a system
  takes them.
- **Maintainer scripts are code that runs as root at install time.** A
  package can do anything while it is installed. A system that installs
  packages while it runs also changes while it runs, in ways no file list
  describes.
- **Freshness is not in a single file.** Without the `Valid-Until` date and a
  check of how old the signed state is, an attacker who controls a mirror can
  serve an older, correctly signed state with known flaws: a *freeze* or
  *replay* attack.
- **Stable is old on purpose.** A program in stable may lack features its
  upstream added since the freeze. Backported fixes keep it safe, not
  current.
- **Dependencies are chosen at install time.** Two installs of "the same"
  package list on different days can resolve to different versions, unless
  the versions and their hashes are written down and taken exactly.
- **Not every package is free.** The `non-free-firmware` area holds firmware
  that many machines need to work at all, and that nobody outside its vendor
  can read.

## Where atomos uses it

- Every atomos image is made of Debian 13's packages and nothing but Debian's
  official archive, and a build refuses another release.
  [Debian underneath](../../concepts/debian-underneath.md) is the page on
  atomos's side of it.
- A build reads the signed `InRelease` and the indexes, holds every package
  to its SHA-256 and verifies the archive's signatures with a verifier of
  atomos's own, as [How a build fetches](../../concepts/how-a-build-fetches.md)
  explains.
- A project's *lock list* writes down every package with its version and
  SHA-256 and the archive's state, so that a build takes exactly those, and
  the build's date is the date in the archive's own signed `InRelease`.
  [Build reproducibly](../../guides/building/build-reproducibly.md) is the
  guide to it.
- dpkg installs the packages, maintainer scripts and all, but at build time,
  in a sandbox, and never on a running machine. A finished image carries no
  dpkg, no apt and no debconf: the packages are laid into its system once,
  and an update replaces the whole system.
- Every image takes the firmware outside Debian's free area that its
  hardware needs, and the processor's microcode on a real machine; building
  it agrees to their terms, as
  [What is not free in an image](../../concepts/what-is-not-free.md)
  explains.

## Specifications

- [Debian Policy Manual](https://www.debian.org/doc/debian-policy/), the
  rules every package follows
- [deb(5)](https://manpages.debian.org/trixie/dpkg-dev/deb.5.en.html), the
  binary package format
- [Debian repository format](https://wiki.debian.org/DebianRepository/Format),
  `InRelease`, `Release` and the indexes
- [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580), *OpenPGP*, the format
  of the archive's keys and signatures
- [Debian Social Contract](https://www.debian.org/social_contract), with the
  Debian Free Software Guidelines
- [Debian releases](https://www.debian.org/releases/) and
  [Debian LTS](https://wiki.debian.org/LTS), the support of each release

## Related

- [Hashes and hash trees](../cryptography/hashes-and-hash-trees.md), the
  chain from `InRelease` to a package
- [Digital signatures](../cryptography/signatures.md), what the archive's
  signature proves
- [Declarative configuration](declarative-configuration.md), why a system is
  described once and built, not installed piece by piece
- [Services and systemd](services-and-systemd.md), what a package's services
  run under

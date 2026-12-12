# Debian's packages, fetched by atomos

How a package gets from Debian's archive to the program that installs it: who
checks it, who decides which ones, how they arrive, where they are kept and how
they are handed over.

The owner decided on 2026-12-12 that atomos gets a package front end of its
own -- parallel, cached, installing only what is needed, with no apt in the
image -- while the maintainer scripts keep running through Debian's own dpkg,
untranslated; that images are built from a lock list raised every night
rather than resolved against the mirror as it is; and that the build sandbox
becomes a facility with a cache per project and one across projects. It comes
in three stages:

| Stage | What | State |
| --- | --- | --- |
| 1 | **The fetch side**: verified by atomos, resolved once, fetched at once, kept by content, handed to apt and dpkg | Built, this page |
| 2 | The lock list kept with the project, raised nightly, and every build taken from it | Open: where it lives ([below](#what-is-open)) |
| 3 | atomos's own resolver and unpacking; apt leaves the image; dpkg still runs the scripts | Not started |

The root emulation of the [sandbox](sandbox.md#owners-kept-as-data) stays
underneath until it is replaced; nothing here touches it.

## 1. What atomos checks, and in which order

Nothing is used before it is checked, and nothing is checked against a key
that arrived with it (§13):

1. **The release files.** `InRelease` of the image's release, its updates and
   its security suite, each verified by atomos's own OpenPGP reading
   ([decision 0024](../decisions/0024-a-verifier-of-our-own.md)) against the
   keyring the base image ships -- `debian-archive-keyring.pgp`, the one the
   sources file names (Q-079). One past its `Valid-Until`, or dated in the
   future, is refused like a forged one.
2. **The indexes.** Each `Packages` index the verified release file names,
   fetched in its xz form by its hash, held to that hash compressed and
   unpacked, and only then read (`index.rs`,
   [decision 0025](../decisions/0025-each-package-checksummed-and-an-sbom.md)).
3. **The packages.** Each `.deb` held to the size and SHA-256 that verified
   index names, before it is kept and before any program sees it -- whether it
   was fetched now or found in the cache.

This is the chain that existed before stage 1 (`upstream.rs`, `openpgp/`,
`index.rs`); stage 1 reuses it and adds no second one.

## 2. Which packages: resolved once, into a lock list

A **lock list** is every package an image installs, each as
`(name, version, architecture, SHA-256, file)` -- the file being its path in
the archive's pool -- together with the state of the archive it was resolved
against: the release files and each index by hash, which is what the record
already carries ([the manifest](manifest.md), Q-328).

**The closure is resolved by apt's solver, inside the sandbox, at the time
the list is made** -- not by a resolver of atomos's own. Three reasons:

- **One answer.** Until stage 3, apt and dpkg install the packages. A list
  made by another solver would have to agree with apt's answer at install
  time, package for package, or the install fails; two solvers are two
  answers to one question (§5a).
- **Debian's semantics, not an approximation.** `Pre-Depends`, `Provides`,
  alternatives, version constraints, `Breaks` and `Conflicts`, and Debian's
  ordering of versions are apt's to define. `index.rs` reads only the first
  of each choice, which is enough to weigh an image and not enough to
  install one.
- **It needs nothing a namespace of one id cannot give.** Asking apt what an
  install would fetch (`--print-uris`) runs no maintainer script and changes
  no owner, so it runs in the sandbox without a network and without
  `newuidmap`, now and after the root emulation goes.

A resolver of atomos's own comes with stage 3, when apt leaves the image and
nothing is left to ask; apt, asked the same question on the same indexes,
is then its oracle in the tests.

In stage 1 each package step resolves its share: apt answers which files the
step's install takes, given the image as earlier steps left it, and each
answer is resolved through the verified indexes into the entries above. The
build's record holds the whole list, and `atomos build --from-record` builds
from exactly it ([built from a record](../cli.md#built-from-a-record)).

## 3. Fetched at once, from the one mirror

A step's packages come from the one archive the sources file names, in two
rounds:

1. **Each large one alone**, eight mebibytes and more (`archive::ALONE`),
   over a connection of its own, opened for it: a file that size fills the
   line by itself.
2. **The rest at once**, over at most four connections kept between requests
   (`pool::CONNECTIONS`), the largest first: a package of a few hundred
   kilobytes is a round trip rather than a transfer, and one connection at a
   time spends most of its time waiting on them.

Each is held to its hash on the thread that fetched it, and the first that
cannot be had stops the rest: a build that is going to fail says so before it
fetches what it will not use (§13, both paths).

Why in this order, and why not everything at once: fetched beside the small
ones, the kernel's hundred megabytes shared the line with them, and over a
kept connection that had done so it never had the whole line again -- it took
twice as long as alone. Large first on a fresh connection, then the small
ones at once, was the fastest of the orders measured; more than four
connections bought nothing, and the mirror is somebody else's
([measurement 0085](../measurements/0085-packages-fetched-at-once.md)).

## 4. Kept by what they are, for every project

**The pool** is `packages/pool` in the build cache -- `$XDG_CACHE_HOME/atomos`,
or `~/.cache/atomos`, or `--cache` ([the cache](cache.md#where-it-is)) -- and
holds each `.deb` once, as `<sha256>.deb`:

- **Global.** Every build and every project on the machine shares it: two
  projects that install the same `libc6` keep one file. The name is the hash
  the signed index gives, so the same bytes are found under the same name
  whichever archive, suite or project asked for them.
- **Verified, not trusted.** A file found there is held to its size and hash
  before it is handed over; one that does not hold is fetched again.
- **Under the cache's one ceiling** (Q-213): counted with the steps' results
  and the blobs, the longest unused going first; a file handed over is used.
  A file being written has a name starting with a dot, which nothing counts
  or hands over, and is renamed into place whole.

**The index of a project into the pool is its lock list.** It names every
package by `(name, version, architecture)` and gives each the hash the pool
keeps it under; a second index beside it, in the cache, would be a second
answer to the same question, which can disagree with the first. What the
build machine keeps per project is therefore nothing but that list; what it
keeps across projects is the pool and the indexes' tables (`steps/`, by
each index's hash).

A cache from before stage 1 holds `packages/archives`, which nothing reads or
counts any more; it can be deleted.

## 5. Handed to apt and dpkg as before

The step's programs still install: apt from the image, in the sandbox, with
no network ([decision 0034](../decisions/0034-apt-reaches-no-network.md)),
and dpkg running every maintainer script as it always has. What they install
from is handed to them in **apt's archives, a directory of the build's own**
beside its tree, bound at `/var/cache/apt/archives`: each package a copy of
its own, under the name apt looks for it by -- a clone sharing the pool
file's blocks where the filesystem can (ZFS, Btrfs, XFS), which costs
nothing, and written out where it cannot. Never a second name for the pool's
file: the programs in the sandbox own what they see, and through a link one
build's maintainer script could change what another build is handed, in the
time between apt checking a package and dpkg unpacking it. apt finds every file it wants already
there, checks it against the same indexes once more, and installs in its own
order.

Two other ways were weighed and not taken in stage 1:

- **A local repository** (`file:` with a `Packages` of its own) would need the
  full stanzas of every package, which the build does not keep, and a source
  apt is told to trust without a signature.
- **`dpkg -i` in apt's order** needs the order without apt -- unpacking by
  `Pre-Depends`, configuring by `Depends` -- which is stage 3's resolver.

Because the directory is the build's own, no other build's apt tidies it or
waits for it, and it goes with the build: there is no `apt-get autoclean`
after an install any more. The indexes are still shared between builds, and
one build's programs at a time run against them
([the sandbox](sandbox.md#debians-packages-are-kept-between-builds)).

## What is open

- **Where the lock list lives, and whether a build takes it by default**
  (stage 2). A file beside the project, in its repository, raised by a
  nightly run, is the shape the decision suggests; it reverses §13's "no
  snapshot pinning" and the apt module's "There is no lockfile", and moves
  the archive's state out of the cache key into the project. That needs the
  owner's word on its place and name before it is written.
- **The rescue shell's package** (`busybox-static`, Q-094) is still kept in
  the step store under its hash rather than in the pool.

## Related

- [The sandbox](sandbox.md) -- where the programs run, and what is bound into it
- [The cache](cache.md) -- the ceiling and where the cache is
- [The manifest](manifest.md) -- the record, which is the lock list today
- [The apt module](../modules/apt.md) -- what it asks apt, and in what order

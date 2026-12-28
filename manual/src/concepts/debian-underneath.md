---
type: explanation
area: building
---

# Debian underneath

Every atomos image is made of Debian's packages: the kernel, the system's
libraries and the services a machine runs. atomos lays them into the image
at build time and takes Debian's package tooling out before the image
ships. A project's lock list pins every package, so that a build takes
exactly what the project reviewed. This page explains which Debian a build
takes, how it lays the image, why a finished machine has no package tooling
and how the lock list is kept and raised. [Distributions and
packages](../foundations/linux/distributions-and-packages.md) explains
Debian's archive and its packages from the ground up.

## One Debian

atomos builds on one Debian: release 13, trixie, for amd64, from Debian's
official archive and its security archive. Neither the distribution nor the
release can be configured. Each atomos release builds on the one Debian it
was made for, and the summary of every build names it.

No image starts from a base image. The build lays the image's root from
Debian's essential and required packages, and then installs the packages
the configuration asks for. It needs the network to fetch them, and
fetches each package once: the build cache keeps it for every later build.
Every package is recorded in the build record by its version and SHA-256,
and the lock list pins the state of the archive it came from.

The packages are installed by dpkg, with their maintainer scripts, but in
the build's sandbox and never on a running machine.
[Requirements](../overview/requirements.md#the-computer-that-builds) says
what the sandbox needs of the computer that builds.

## No package tooling on a finished machine

A finished image carries none of Debian's package tooling: apt, dpkg and
its database, debconf, ucf and adduser are not in it, and neither is the
Perl they bring where nothing else needs it. These are tools for changing
a system in place, and an atomos machine is never changed in place: an
update replaces its whole system, as [Image-based and
stateless](image-based-and-stateless.md) explains.

After the build has recorded what dpkg installed, and before it packs the
system, the step `Remove package tooling` takes them out. It decides what
goes from the packages' own relations, as dpkg's records say them, and
keeps whatever a package that stays needs: a package that depends on dpkg
keeps the whole tooling, and a program that stays keeps the interpreter
its first line names. Each package's copyright notice stays. The image's
list of its packages, each with its version and architecture, is written to
`/usr/lib/atomos/packages`, and the build record names what was taken out
and what stayed, and why.

## The lock list

Every project keeps one lock list for all of its machines,
`atomos.project.lock`, beside `atomos.project.yaml`. It goes into the
project's repository, so that a build is reproducible from the repository
alone. It holds:

- Each machine's configuration, the public halves of its signing keys and
  its vault, each by its SHA-256, and the atomos that builds them, by its
  commit, each with the moment it was first locked as it is. A machine's
  version is the newest of its inputs' moments.
- The state of Debian's archive: each release file and each index, by its
  hash and its size.
- Every package any machine of the project installs, with its version,
  architecture, SHA-256, address in the archive and the images that install
  it.
- Every file a module downloads from a publisher that signs nothing, by its
  address, SHA-256 and size.

atomos writes the file a line a fact, in one order, so that a change to it
is a diff of the lines that changed. It reads only a lock list it wrote: a
line out of order, or one changed by hand, is refused, naming the line.

**Every build of a machine takes the lock list.** It takes the archive at
the state the lock list names. Where that state is still the archive's,
everything comes from the archive. Where the archive has moved on, the
build takes the files as they were, from the mirror and else from
`snapshot.debian.org`, and says so with the warning `lock-behind-archive`.
Every release file, index and package is verified as it always is.

A build takes the lock list in one of two ways:

- **By default**, the build adds to the lock list what the machine
  installs beyond it, and takes off what it no longer installs. It locks
  the machine's configuration, signing keys and vault, and this atomos, as
  it took them, each with its moment. It does so in a step of the route, `Update lock list`, before the image is put in
  place, and where anything changed, it says what in a summary of its own.
  A project with no lock list gets one from its first build.
- **With `--locked`**, the build takes the lock list and nothing else, and
  changes nothing in it. A package step that asks for a package the lock
  list does not pin for the machine is refused, `not as locked`, before
  anything is fetched. So is a configuration, signing keys or vault of the
  machine, or an atomos, other than the one the lock list holds: the
  refusal names both and `atomos lock update`. So is a finished image that
  holds more or less than the lock list pins. A project with no lock list is refused before
  anything is read. A CI pipeline, and every build of what is published,
  builds with `--locked`.

A build from a record takes the record's inputs and no lock list, as
[Building from a record](building-from-a-record.md) explains.

## A download pinned in the lock list

Some files an image needs are not Debian packages, and their publisher
signs nothing, such as DB-IP's monthly country database. Nothing vouches
for such a file but the hash of the copy atomos first fetched, so that hash
is what the lock list keeps, with the file's address and size.

A build pins each download in a stage of its own, `Pin downloads`, before
it keys a step. By default, a download the lock list does not pin is
fetched, kept in the build cache and added: this month's file, or the
previous month's where this month's is not published yet. With `--locked`,
a step whose download the lock list does not pin for the machine is
refused, naming the step, and nothing is fetched. Either way, the file is
held to its pinned size and SHA-256 before a module reads a byte of it: a
publisher that posts a different file at the same address fails the build
and never changes the image. [IP reputation and
countries](ip-reputation-and-countries.md) explains what the country
database is for.

## Raising the lock list

`atomos lock update` raises the lock list to Debian's archive as it is now,
within the one Debian release this atomos builds on, never to the next.

It builds every machine of the project against the archive as it is now,
one after another, as `atomos build` of the project builds them. The first
asks the archive, and every other machine is built on the state it found,
so that the lock list names one state of the archive for all of them. The
images go into the build cache, in a directory of the project's own named
by the SHA-256 of its path, `lock/<digest>/<machine file>/`: nobody boots
them, and the next raise builds over them. Nothing is placed beside the
project but the lock list, which also locks each machine's configuration,
signing keys and vault, and this atomos, as they are now, each with its
moment. Every pinned download is fetched afresh.

Its summary says what changed: each machine whose configuration, keys or
vault changed, an atomos of another commit or none held now, the archive's
suites that moved -- a suite signed again naming the same indexes keeps the
moment it had -- each package upgraded, added, removed or now installed by other images, and
whether any change came from the security archive; and, where any download
changed, each one pinned to another file, added, removed or now downloaded
by other images.

It exits with 0 when the lock list changed and was written, and with 3 when
nothing changed, writing nothing. That makes it a daily job: run it, build
and roll out on 0 alone, and commit the file. The diff of the lock list is
the review of what changes.

## When the archive was not checked

A step that installs packages can come from the build cache without the
archive having been checked, and the archive can fail to answer. In either
case the build says so in a warning after its summary, and the build record
says it too.

## Related

- [What is not free: one consent](what-is-not-free.md)
- [Building from a record](building-from-a-record.md)
- [How a build fetches](how-a-build-fetches.md)
- [The build cache](the-build-cache.md)
- [Distributions and packages](../foundations/linux/distributions-and-packages.md)
- [Build reproducibly](../guides/building/build-reproducibly.md)

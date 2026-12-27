---
type: explanation
area: building
---

# Building from a record

A build is reproducible when the same inputs give the same result. Every
build writes a record of its inputs beside its image, and
`atomos build --from-record` builds again from exactly those inputs and
from no others. This page explains what the record holds, what a build
from it takes and why it refuses whatever it cannot have as recorded.

## The record

The build record, `<name>.manifest.json`, says what an image was made of:

- The Debian release, and the state of Debian's archive: every release
  file and index it is made of.
- Every step, with its key and whether it ran or came from the cache.
- Every package installed, with the SHA-256 of its `.deb` file.
- The atomos that built it, by its version and the commit it was built
  from.
- The variables the configuration named, with their values and where each
  came from.

So the record explains an image afterwards, and it is the build's own lock
list: a later build can take its inputs from it. The bill of materials is
made from it, as [The vulnerability scan](the-vulnerability-scan.md)
explains.

## Never the archive as it is now

An update of Debian is a new input. A build from a record therefore never
asks the archive as it is now: it takes the archive as it was when the
recorded build ran. That is also why it takes no lock list, which a
project raises as Debian moves on. [Debian underneath](debian-underneath.md)
explains the lock list.

## What a build from a record takes

- **The same atomos.** The record names the atomos that built it, by its
  version and its commit, as `atomos --version` says them. Another atomos,
  another version or another commit of the same version, is another input,
  and the record is refused before the configuration is read. A commit
  that is not known cannot be had again: a record that names none is
  refused, and so is a build by an atomos that does not know its own
  commit. A commit with `-dirty` after it, built from a tree with changes
  in it, is taken where this atomos says the same, with the warning
  `record-of-a-dirty-build`: developers build from trees with changes, and
  the mark does not show the changes to be the same. The compiler too: a
  record whose toolchain -- the Rust release and the compiler's commit the
  atomos was built with -- is not this atomos's is refused, naming both.
- **The same configuration.** Every variable the record names, of every
  file of the project -- the project's own, this machine's, the other
  machines' -- comes from the same place. A variable a command fills takes
  the record's value, exactly, and its command is not run, whichever file
  declares it and whoever reads that file. One a file fills reads the file
  again, as it is the project's source, and holds it to the SHA-256 the
  record names it by. A literal is the configuration's, held to the record
  with it. The log and the summary say which: `taken from the record, as …
  printed it`, `held to the record's SHA-256`. A variable a file or a
  command fills that the record does not name, names as filled from
  elsewhere, or names by another SHA-256 is refused at its line, naming
  both, before anything is run; a literal the record does not name or
  names otherwise, and a variable the record names that is not declared
  now, are refused with the plan. The plan has to be the same, step by
  step and key by key, which covers the configuration, every file it
  names, the modules and the key material: the project's own source, held
  by the keys. This is a step of the route of its own, `Hold the plan to
  the record`, before anything is fetched.
- **The same state of the archive.** It is taken as a lock list's state
  is ([The lock list](debian-underneath.md#the-lock-list)). Where the
  archive is still in the state the record names, it comes from the build
  machine's mirrors, its release files said as the record names them; a
  mirror behind that state is passed over and named. Where the archive
  has moved on, each release file the record names is taken from
  `snapshot.debian.org`, from the first import of its archive after the
  moment it was signed: an address of that very moment names the import
  before it, which holds the file signed before. It is verified with
  Debian's archive keyring, which atomos carries, and held to the state the
  record names, line by line. Either way the release files make the state
  the record names, and every index is held to the SHA-256 and size that
  state names. That the archive has moved on says nothing about the
  record, and is not warned of.
- **The same packages.** Each package the record names comes from the
  build cache where it is kept, else from the mirrors while they have it,
  and else from those imports, held to the SHA-256 that the verified index
  names. Before any step runs, every
  package the record names is held to what the recorded state's index
  names at its address, so that a record changed after it was written is
  refused, naming the package. The finished image is held to the
  record's packages, each by name, version, architecture and SHA-256,
  before it is packed.

Where the archive has moved on, the summary says the archive was taken as
recorded, from `snapshot.debian.org`, and the new record names, for each
release file, the import it was taken from.

## Not as recorded

Wherever an input cannot be had as recorded, the build stops and says which,
`not as recorded`: a release file that `snapshot.debian.org` says otherwise
of, with its line and the record's; a package in no import; a record of
another atomos; a step whose key is different.

Some records cannot be built from at all:

- A record of a build that never knew its archive's state, because it could
  not ask the archive and had no earlier answer, names no state to build
  from, and is refused as one.
- Only release files of Debian's own archives at `deb.debian.org` can be had
  as they were: `snapshot.debian.org` keeps no other archive's history.

A record names one machine, so a project of several machines is built from
records machine by machine.

## Keep what a record needs

A record is a root of the build cache: what it reached stays in the cache
while the record is where the build wrote it, so a build from it takes its
packages from the cache. A record moved elsewhere keeps them only once
`atomos cache keep` is told where it is, as [The build
cache](the-build-cache.md) explains. Otherwise the build from it fetches
its packages again from `snapshot.debian.org`, as
[How a build fetches](how-a-build-fetches.md#waiting-for-debians-snapshot-archive)
explains.

## Related

- [Debian underneath](debian-underneath.md)
- [What a build delivers](what-a-build-delivers.md)
- [The build cache](the-build-cache.md)
- [Build reproducibly](../guides/building/build-reproducibly.md)

# 0155 -- The archive mirror is the build machine's, chosen by a race on a file the build needs anyway

**Date:** 2026-12-20 · **Status:** accepted 2026-12-20: the mirror a fact of
the build machine, the lock list keeping paths below the archive's root,
and the fastest mirror chosen automatically, by the owner's voice (R-106
Q2); the race on the signed release file, the winner remembered for seven
days or until its throughput halves, by the coordinator the same day;
a named mirror standing alone, the candidates, the bounds and the
template guard the builder's, within it; amended 2026-12-21 after the
independent review: every release file held to the suite its path names,
a race's answer to the network's date, a winner blamed only for its own
archive's refused answers, and an index a raced mirror serves wrong taken
from the network; the residual risk accepted by the owner's voice
2026-12-21: a frozen raced mirror may withhold trixie-updates for at
most a week, bounded by its `Valid-Until`, while security updates come
from Debian's security archive on the network ·
**Amends:** [decision 0077](0077-oracles-from-pinned-debian-packages.md)'s
lock list of addresses · **Paragraphs:** §7, §15.5 · roadmap M15.59 ·
[the CLI](../cli.md) (`--mirror`, `ATOMOS_MIRROR`) ·
research performance-2026-12, §6 and Q2

## Context

Every file of Debian's archives atomos named -- a release file, an index, a
package in the lock list, the record and the step keys -- was named by its
full address at `http://deb.debian.org/`, written by the module that
installs from it. Which host serves the archive is no fact of the project:
every byte a build takes is held to the hash the signed index gives it, so
a mirror changes no output, and which mirror is near is the network the
build machine stands in. The project said it all the same, and a builder
behind a slow line or a firewall could not change it.

Debian's content delivery network is fast where its caches are warm and
often slower than the official mirror of the builder's own country; the
research measured both (performance-2026-12, §2.5).

## Decision

**A file of Debian's archives is named by its path below the root of
Debian's archives, never by an address**: `debian/dists/trixie/InRelease`,
`debian-security/pool/updates/main/o/openssl/...`. The archive's name is
the path's first segment, as deb.debian.org serves it and
snapshot.debian.org keeps its history (`atomos_engine::mirror`). The lock
list, the record, the archive's state, the step keys and the indexes keep
paths; a lock list that names an address where a path belongs is refused
at its line. A bill of materials and a record name a package's distribution
at deb.debian.org's address, the same whichever mirror the build machine
fetched it from.

**Which host serves an archive is the build machine's**
(`atomos_engine::mirror::choice`):

1. **The builder's word stands.** `--mirror <archive>=<address>` on
   `atomos build`, `atomos test` and `atomos lock update`, or
   `ATOMOS_MIRROR` (words of the same form, between white space) where the
   command names none -- the command's words replace the variable's whole.
   An archive named is asked of that mirror **alone**: a builder names its
   own mirror where it may reach nothing else -- behind a firewall, without
   the internet -- and a request past it would leak and wait out its time.
   What no mirror holds is the archive as it was: a state a lock list or a
   record names that the archive has moved on from comes from
   snapshot.debian.org, as before. `cargo xtask oracles` takes
   `ATOMOS_MIRROR` too.
2. **Otherwise the release's archive is raced on a file the build needs
   anyway.** Its signed release file is asked of every candidate at once --
   Debian's network and the official mirror of the build machine's country
   (`ftp.<country>.debian.org`, `uk` for the United Kingdom, the country
   tzdata's `zone.tab` names for the machine's time zone, a link such as
   `Europe/Copenhagen` its own: `TZ`, else `/etc/localtime`'s link) -- and the **first complete answer that
   verifies and is as new as Debian's network's wins**: signed by the
   module's keys, inside its dates, of the suite its path names, not older
   than the newest this machine verified of it (a rollback, as TUF names
   the attack, refused), and not older than the network's own answer in
   the same race. An answer that comes before the network's waits for it:
   a mirror days behind answers as fast as one that is not, and only the
   network's date tells them apart -- on a new builder and an empty cache
   there is no earlier answer to hold it to. A `--fresh` build takes no
   remembered answer, and is held to the newest one all the same: a floor
   only refuses more, and a fresh build that took an older file would
   remember it and lower the floor for every build after it. Where
   the network's answer is refused or does not come, the first accepted
   answer wins. Nobody winning within 20 s leaves Debian's network. The
   security archive is not raced: Debian's network alone mirrors it.
3. **The winner is remembered per build machine**, in its cache, and raced
   again after seven days, or at the next build after one in which it
   carried at least 16 MiB at under half the throughput it was first judged
   at (counted by the invocation's fetch scheduler per host while some
   transfer of it was in flight).
4. **Debian's network stands behind every raced mirror**: a file the mirror
   lacks -- a package a lock list written elsewhere pins, on a mirror a few
   hours behind -- or an index or a package it serves other bytes of than
   the verified index names, is asked of deb.debian.org next; and a winner
   whose own answer for a release file of its archive is refused --
   another suite's, older than verified before, expired, unsigned -- is
   given up for the network at once and raced again at the next build. A
   refusal of another archive's file is not the winner's doing, nor of a
   file the network served behind it, nor a file nobody could fetch: the
   network stood behind it already, and a builder that reaches neither is
   not helped by asking again. A wrong clock on the build machine makes
   every answer look expired or not yet valid, and gives the winner up at
   each build; the build says why.
5. **Every release file is held to the suite its path names**, as apt
   holds it: its `Codename` or its `Suite` is the path's
   (`upstream::Error::OtherSuite`). Debian's keys sign every suite, so
   sid's or trixie-updates' file verifies at trixie's path; taken, a newer
   one would be the newest this machine verified, and trixie's own refused
   as older until its next point release.
6. **No answer of the archive as it is now is older than the last one this
   machine verified**, whoever serves it: a release file dated before the
   one of its path the machine's cache remembers is refused
   (`upstream::Error::Older`), in the race and in every build after it, so
   a remembered winner that stopped following the archive is never taken
   over the newer state -- the build takes the network's, or the last
   answer, and says so. A `--fresh` build takes no last answer and is held
   to it all the same: refused, it has none.

The same code chooses for `atomos build`, the plane's build service and the
CI's build machines: each builder its own fastest mirror, never a project's
or a target machine's, as machines fetch no Debian package at run time.

## Alternatives

- **Addresses kept, a mirror rewriting their host.** Every address would
  stay a fact of the project that the builder overrides; a lock list
  written behind one mirror would name it to every other builder. Paths
  name nothing but the file.
- **A measuring step or command** (`netselect-apt`, `apt-mirror-updater`)
  that downloads a test file from each candidate before a build. It costs
  build time and a setup step; the race costs one small parallel request
  in place of one sequential one -- Happy Eyeballs' shape (RFC 8305) on the
  file the build fetches first.
- **Every mirror of Debian's list as a candidate.** Hundreds of requests
  for a choice the country's official mirror and the network already make
  well; the official mirror of each country is Debian's own name for the
  near one.
- **A named mirror backed by the network too.** It reaches the internet
  from a builder whose owner named a mirror so that it would not.

## Consequences

- A mirror's freezing is bounded, not ruled out. A mirror behind the
  release's last point release never wins a race: the release's file is
  held to the network's, and to the newest this machine verified. That
  file changes only at a point release, so a mirror frozen since then can
  win; what it then withholds is trixie-updates, whose release file
  expires a week after it was signed (its `Valid-Until`), race or not, and
  the build then hears the network. Holding trixie-updates' file to the
  network's in the race too was weighed and left: it is signed anew at
  every run of the archive's publishing, so a mirror minutes or hours into
  its sync would lose the race to the network for a week, and the bound
  after the race would be the same week. The security archive comes from
  the network whatever won. The owner accepted this residual risk by voice on
  2026-12-21: at most a week of trixie-updates withheld, bounded by
  `Valid-Until`, with security updates from Debian's security archive.
- A winner that stops answering costs each build one failed request per
  file, the network answering after it, until its week ends: a fetch
  failure is the line's as often as the mirror's, and is not held against
  it.
- `atomos lock --update` writes paths; a lock list of addresses no longer
  reads (no compatibility before 1.0) and is written again by an update.
- The hosts guard of `atomos-config`'s threat tests reads an address
  template whole (`ftp.{}.debian.org`), and lists it as raced and never
  needed: a mirror a feed refuses loses the race and cuts nobody off.
- A zone no country owns (`Etc/UTC`) races the network alone, which is what a build took before. The
  CI's build VMs are such machines: on atomos-build (Azure, Sweden
  Central, `Etc/UTC`) a 70 MB package came from deb.debian.org at
  64-70 MB/s and from ftp.de, ftp.fi and ftp.dk.debian.org at 62-75 MB/s
  (2026-12-21, three rounds each) -- the network is as fast as any
  country's mirror there, and a race would win nothing.
- The release file a race verified is not handed on: the build asks the
  winner for it once more, a few hundred kilobytes once a week.
- A content delivery network's node serving a release file older than one
  the machine verified -- a cache behind by minutes -- is refused like any
  mirror; the build takes the last answer and says so.

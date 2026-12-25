# 0357 -- The archive's mirror is the build machine's: named, or raced, and trusted with nothing

**Date:** 2026-12-25 · **Status:** accepted: the mirror a fact of the
build machine, raced, the race's winner the first verified answer as new as
Debian's network's, a frozen or withholding mirror told by the release
file's `Date` against the lock list and the other mirrors -- not by a
`Valid-Until` heuristic -- the lock list free of hosts, the security
archive from Debian directly, by the owner's decisions of 2026-12-20
(Q-571, D-20261220-2223; Q-635 Q2, D-20261220-0000-41) and 2026-12-21
(D-20261221-0750: a stuck mirror may hold back updates that are not
security updates for at most a week, security updates from Debian
directly); the variable, the race's candidates and numbers, the warning
and the passing over the lane's (mirrorrace, roadmap M15.58) ·
**Amends:** roadmap M15.36 (a file that comes out wrong from a place is
handed to the next) · **Paragraphs:** §13, §15.5 ·
[the packages](../build/packages.md#the-archives-mirror) ·
[how a build fetches](../../manual/src/concepts/how-a-build-fetches.md#from-the-nearest-mirror)

## Context

Until this block a build fetched Debian's archives from `deb.debian.org`
alone, and named every file by that address: the archive's state, the lock
list, the record and the pool held `http://deb.debian.org/...`. A project
built in an office that reaches the internet only through its own mirror,
or on a machine far from Debian's content network, could not say so, and a
lock list written on one machine named a host the next might not reach.

The owner decided on 2026-12-20 that the mirror is a fact of the build
machine, raced -- the first good answer wins and the others are let go --
and that a mirror is trusted with nothing: every index's signature held
to Debian's keyring and every package to the lock list's digests,
whichever mirror answered; a frozen or withholding mirror detected by the
release file's `Date` against the lock list and the other mirrors, and
named; the lock list free of hosts; the security archive from Debian
directly. On 2026-12-21 he bounded what a stuck mirror may cost: updates
that are not security updates held back for a week at most.

Three facts shape the design:

- **Debian's keys sign every suite.** trixie-updates' `InRelease` is as
  well signed as trixie's; served in trixie's place it verifies. apt
  refuses a release file whose `Codename` or `Suite` is not the one asked
  for; atomos did not, since it asked one host.
- **trixie carries no `Valid-Until`.** Debian signs the release's own
  suite again only when it changes, with no expiry; the updates and
  security suites expire after a week. A mirror that froze keeps serving a
  trixie that verifies for ever.
- **Where a machine is says where its nearest mirror is.** Debian's
  official mirrors are `ftp.<country>.debian.org`; the country of a
  machine's time zone (tzdata's `zone1970.tab`, the reference location's
  first country) names the one most likely near. A cloud machine on
  `Etc/UTC` says nothing.

## Decision

1. **Paths, not addresses.** A release file, an index and a package are
   named by their path below the root of Debian's archives --
   `debian/dists/trixie/InRelease`, `debian-security/pool/...` -- in the
   archive's state, the lock list, the record, the pool and a sandbox's
   wanted files (`atomos_engine::mirror::is_path`). Hosts appear only when
   a file is fetched. A bill of materials names a package's distribution
   at Debian's network (`mirror::address`), the same whichever mirror
   served it. Before 1.0 nothing written in the earlier form is read
   (decision 0082).
2. **The machine names its mirror.** `ATOMOS_MIRROR` holds words
   `<archive>=<address>` for `debian` alone: `debian-security` named is
   refused (`race::Error::Security`) -- security updates come from Debian
   directly (D-20261221-0750), and a build machine behind a firewall reaches
   Debian through its proxy. A named mirror stands alone, nothing past it
   asked; where the newest of its release files a build verified is older
   than a week, every build warns of it, naming it and that date
   (`mirror-behind`, `mirror::behind_warning`) -- the newest, since trixie's
   own is signed again only at a point release and its updates suite at
   least weekly. An address with credentials, a
   query or a fragment is refused, its text withheld from the message. One
   way, like the proxy variables: no command-line flag and no project
   setting.
3. **Otherwise `debian` is raced.** Debian's network and
   `ftp.<country>.debian.org` of the time zone's country (`gb` written
   `uk`, as Debian names it) are asked at once for the release file of
   the raced archive Debian signs most often -- trixie-updates', signed
   again at least every week, else trixie's (`upstream::raced`) -- so that
   a mirror that stopped following shows it by its date
   (`mirror::race::race`, its rule `Judge`); the first answer that
   verifies and is as new as the network's wins; the others are stopped
   once it is decided (`atomos_oci::fetch::Fetcher::stop`: what they wait
   for ends at once, a transfer in flight with its own request). The
   winner's verified answer is the build's: the file is not asked again.
   The winner is kept in the build cache for a week (`EXPIRY`) where the
   network's answer held it, for an hour (`UNCOMPARED`) where not, and only
   while it is one of the machine's candidates (a machine moved to another
   zone races that zone's) -- raced again sooner where it was passed over
   or where the release file it was raced on, fetched again by a later
   build, took three times (`SLOWER`) as long as its fetch in the race,
   timed from 250 ms (`MEASURED_FROM`). The race waits at most 20 s
   (`RACE`); where the network gives no answer in that time, or refuses
   its own, the first answer that verifies wins, said as kept for an hour.
4. **`debian-security` is never raced, nor named**: Debian's network.
5. **A mirror is trusted with nothing.** A release file is taken only of
   the suite its path names (`upstream::Error::OtherSuite`), only as new as
   the newest this machine took of that path and the lock list's date of
   it (`upstream::Error::Older`), only within its `Valid-Until`; an index
   only by its hash (`by-hash/SHA256/<digest>`); a package only by its
   hash. What a raced mirror serves that does not hold is passed over for
   Debian's network (`mirror::Mirrors::fetched`, `recorded::Origin::fetch`
   with the index's digest of the rescue shell's package); a package the
   fetch scheduler finds other than its hash is asked of the next place
   from its first byte (`atomos_oci::fetch`), which answers M15.36's
   question.
6. **Said.** A release file, an index, the rescue shell's package or a
   package a step installs passed over, where and why, is one warning,
   `mirror-passed-over` (security, operational), and the next build races
   again (`atomos_oci::fetch::Fetcher::passed_over` for the packages).
   The build's summary names the mirror and how it was chosen.

## Consequences

- A lock list is the same file on every machine, whichever mirror each
  reaches; the archive's state changed its digest once, its lines naming
  paths now (`ci/oracles/packages.lock` and the behaviour table's header
  rewritten; the table's run lines keep the state's earlier name, of the
  same archive, as measured).
- A frozen mirror is refused by `Date` once this machine or the lock list
  has seen newer; a raced mirror that is behind cannot win. A named mirror
  that froze still serves -- a builder behind a firewall may have no other
  -- but every build past a week says so by name (`mirror-behind`); the
  security archive never waits on one.
- Left: one official mirror per country stands in for Q-635's "official
  mirrors"; the race and the fetches are tested against stand-ins (stage
  1 and 2 claims), and no test reaches a real mirror.
- Cloud build machines on `Etc/UTC` race nothing and ask Debian's network,
  as before; naming a mirror is their way to another.

## Related

- [0082](0082-no-compatibility-before-1-0.md) -- nothing earlier is read
- [0024](0024-a-verifier-of-our-own.md) -- the verifier every mirror is held to

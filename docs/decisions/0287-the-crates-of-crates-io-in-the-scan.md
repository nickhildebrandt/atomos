# 0287 -- The crates of crates.io in the scan, by OSV's records

**Date:** 2026-12-22 · **Status:** accepted 2026-12-22, the
implementation details of roadmap M4.117 (a slice of M4.82), decided by
the developer session within decisions 0075, 0147 and 0162 and the
coordinator's brief `osvcrates`; what holds an image back -- GitHub's
rating, malicious code, informational advisories -- by the coordinator's
rule of the same day, on the block's review · **Amends:**
[0075](0075-the-vulnerability-scan.md) (a crate is matched; severity;
what one finding is), [0147](0147-a-feed-is-current-by-its-content.md)
(a lifetime of its own for OSV's crates) · **Paragraphs:** §6a, §7 ·
roadmap M4.117 · [measurement
0197](../measurements/0197-how-current-osv-s-crates-are.md) · [the
scan](../build/scan.md#a-crate)

**Amended 2026-12-25** (block advisorystep, roadmap M4.82): what holds an
image back is the software-advisory step's ([decision
0162](0162-one-software-advisory-step.md)): GitHub's rating alone is
weighed by the risk analysis as every rating is, never urgent; malicious
code is the step's error; an informational advisory its hint
`component-unmaintained`. The report's `counts.blocking` is now `urgent`,
a count that holds nothing back by itself.

## Context

Since the bill of materials names the crates each program atomos lays is
built from (roadmap M4.102), every scan of an image of atomos's named
them not assessed -- no feed covered `pkg:cargo` -- and withheld its
verdict (exit 3). Decision 0162 makes OSV the feed of the language
ecosystems; OSV publishes the advisories of `crates.io` -- RustSec's, the
ecosystem's own database, GitHub's and OpenSSF's of malicious crates -- as
one archive, `crates.io/all.zip`, in the form the scan already reads for
Debian (decision 0147). What a crate's version is held to, which records
are one vulnerability, which advisories are vulnerabilities at all, what
rates a finding NVD has no CVSS of, and how long OSV's crates may go
unchanged were open.

## Decision

**A crate is matched by OSV's records of `crates.io`.** The scan takes
OSV's archive of the ecosystem beside Debian's, as a feed of its own
(`osv-crates.io`), on every scan, whatever its images hold, read for the
crates the bills name: a `pkg:cargo` component of `crates.io` -- no
namespace, and no `repository_url` but `crates.io`'s or its index's, as
purl's specification of the type says, nor a `vcs_url` or `download_url`
naming a repository or an archive of its own, a fork no record speaks of
-- at each version the image holds, once
however many programs are built from it, its finding carried by those
programs. A crate of another registry, or one named with no version, is
not assessed. The archive is fetched, kept under its SHA-256, read and
dated by the same code as Debian's: no fetch code of its own.

**Ranges are evaluated in SemVer 2.0.0's order** (`atomos_scan::semver`):
cargo's versions are SemVer, and OSV's `SEMVER` ranges and `crates.io`'s
`ECOSYSTEM` ones both mean that order. The text a record writes is read
whatever it is, every text in a total order: a core of fewer numbers is
completed by noughts (`0.65` is `0.65.0`), numbers are compared by their
digits however long. A version yanked from `crates.io` is a version like
any other.

**A CVSS vector is scored as the specification scores it**
(`atomos_scan::cvss`): version 3.x by its base formulae and version 3.1's
round-up, free of floating point's errors; version 4.0 by its MacroVectors
-- the scores of its six equivalence classes, each vector the class's score
less the mean of its proportional distances from the class's most severe
vectors -- as FIRST's reference implementation computes it, but in whole
numbers, every quantity of it being of tenths, and rounded half up. Held to
Red Hat's implementation, the reference's co-author's, on 1,122 vectors --
every one of OSV's archive of `crates.io`, of 3.0, 3.1 and 4.0, and 600
drawn at random of every metric -- it agrees on each; FIRST's reference,
computing in floating point, rounds two of them a tenth low (measurement
0197).

**One vulnerability, one finding.** A record's CVE -- its own name, or one
it names as an alias or was made from -- is the finding's name; where it
names none, those of the records that are the same vulnerability, aliases
of each other however many steps apart; else RustSec's name among them,
else GitHub's, else the record's own. The rule is one for Debian's
records and the crates', and the records of one vulnerability are found
once for a scan, by the union of disjoint sets over their names. The other
names are the finding's aliases (a record `related` is not the same, and
gives none but Debian's advisories); its fix is the highest any record
holding the version affected says, and none where one of them says no
version fixes it.

**Informational advisories are said, as advisories of maintenance.**
RustSec's informational advisories of a crate unmaintained, or a notice,
are no vulnerabilities, and never suppressed: each is a finding of a kind
of its own, `maintenance` -- with GitHub's records of the same, which
mirror some of them and say nothing of it -- that never holds an image
back. A mirror's rating is said beside it (`rating`) and rates nothing,
however severe: every one of GitHub's seven mirrors of an unmaintained
crate is rated critical, four by a vector of 9.8 (measurement 0197). At
which level an image's unmaintained software is a warning is the advisory
step's to say (decision 0162, roadmap M4.82). An advisory that a crate is
unsound -- its safe code able to break memory safety -- is a vulnerability:
what it allows is what a vulnerability of memory corruption allows. A withdrawn record is passed over. (atomos's own lock is
held to RustSec's database by the deps stage besides, which refuses
unmaintained and yanked crates too: that is the policy of atomos's
sources, not what a scan of any image says.)

**Severity:** malicious code is critical whatever else is said, and holds
an image back (OpenSSF's `MAL-` record, or RustSec's category
`malicious`): whoever builds with it is attacked, and malicious code has
no CVSS to wait for. That widens what exit 4 covers beyond decision 0075's
critical CVSS and CISA's catalogue, and is named for the owner as such.
Otherwise CVSS: NVD's, as for every CVE, and where NVD has none, GitHub's
assessment where its record gives a CVSS vector, scored from the vector as
above -- 0075's CVSS, which holds an image back as NVD's does. Where both
are, the newer version of CVSS rates it, NVD's where both are of one: a
newer version supersedes an older as decision 0075 holds of NVD's own, so
that NVD's score of version 2 -- which rates nothing critical -- does not
stand before GitHub's 9.8 of version 3.1. A score of version 4.0 is of
every metric the vector gives, as FIRST's calculator and GitHub score it
-- an exploit unreported (`E:U`) lowers it -- where version 3.x's base
score leaves temporal metrics aside: each version's own definition. Where GitHub's record gives a rating alone
(`database_specific.severity`, no vector: 229 of its 1,556 records, 26 of
them critical -- measurement 0197), the rating ranks the finding and never
holds an image back, until the advisory step settles the sources of
severity (M4.82): a word no score stands behind. Else unknown. GitHub's
assessment and rating are of its record of the vulnerability, whichever
versions that record covers: they are the vulnerability's, not a
version's. The finding says what the advisories say beside NVD
(`advisory`: `cvss`, `rating`, `malicious`, `unsound`). Malicious code and
an unsound crate are vulnerabilities, whatever informational kind another
record of the same names.

**OSV's crates are current for ten days.** OSV's archive of `crates.io`
changes only as advisories are published or mended: at most 5.5 days
without in the year to 2026-12-22, 8.8 in the two years (measurement
0197). It is dated by its newest record, as Debian's archive is.

## Alternatives

- **RustSec's own advisory database** (its Git repository, as
  `cargo audit` reads it): a second format and a Git client for one
  database, where OSV's archive holds RustSec's records and GitHub's and
  OpenSSF's besides, in the format the scan reads already.
- **GitHub's rating, alone, holding an image back** (the review's option
  a): 26 critical ratings of no vector would fail a scan on a word no score
  stands behind, where decision 0075 holds an image back on CVSS.
- **GitHub's rating ranking only, a vector's too** (option b): 1,327 of
  GitHub's records give a vector, which is CVSS as 0075 means it; ranking
  them only would let a scored 9.8 through.
- **RustSec's own vectors scored as well**: 104 of RustSec's records have a
  vector and neither a CVE nor GitHub's assessment. The rule names GitHub's;
  what else rates a finding is the advisory step's (M4.82), with its open
  question on NVD and EPSS.
- **Informational advisories as findings of unknown severity** (option c),
  or suppressed, as this decision first said: the one would call a crate
  unmaintained a vulnerability, the other leave an image's unmaintained
  crates unsaid.
- **FIRST's reference to the floating-point tenth**: two of 1,122 vectors a
  tenth lower than the specification's arithmetic gives -- and a tenth
  decides between high and critical.
- **Debian's lifetime of two days**: held a current archive to no verdict
  every few weeks (measurement 0197).
- **The crates' feed taken only where a bill names a crate**: two sets of
  feeds a report could name, a pinned reproduction refused for one of
  them; four megabytes is no cost to save.

## Consequences

- A scan of an image of atomos's reaches a verdict again: every crate of
  its programs is of `crates.io` and assessed.
- The report counts what it assessed by kind (`assessed`:
  `source_packages`, `crates`), a finding names its `advisory`, and an
  image's advisories of maintenance are its member `maintenance`; a
  critical finding of GitHub's rating alone is counted critical, and not
  among those that hold the scan to failing (`counts.blocking`). The
  report's form is of version 2: a reader of version 1 would misread
  `assessed` and `blocking`.
- Which functions of a crate an advisory names (RustSec's `affects`) is
  not read: a finding stands for every program built from the crate.
- The scan's fetching stays its own (archreview-r2 F14): moving it into
  the one feed catalogue is the advisory step's (M4.82).

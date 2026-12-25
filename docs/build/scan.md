# The scan

`atomos scan` holds what an image's [bill of materials](manifest.md#the-bill-of-materials)
names to what is known to be vulnerable: Debian's security tracker, OSV,
NVD, CISA's catalogue of known exploited vulnerabilities (KEV) and FIRST's
scores of exploitation (EPSS). It runs where images are built, never on a
device (round 16), and reads nothing of the image but its bill. The command
is [in the command line's page](../cli.md#atomos-scan---bill-of-materials-file);
the choices, [decision 0075](../decisions/0075-the-vulnerability-scan.md) and,
for how current a feed is, [decision 0147](../decisions/0147-a-feed-is-current-by-its-content.md).

Once the base is built from upstream releases ([decision
0300](../decisions/0300-the-exit-from-debian.md)), its components are
matched by their upstream identity, and the scan is one step of the way
[from an upstream release to a signed patch version](upstream-sources.md).

## What is matched

Debian files a vulnerability against a **source package**, and an image
holds binary packages. So the bill names, for every Debian package, its
source -- `openssl` for `libssl3t64` -- and every source it carries built
in, by its `Built-Using` -- `linux` for the signed kernel -- or linked
statically, by its `Static-Built-Using` -- the Go standard library in a Go
program, a Rust program's crates -- as the package's `pedigree.ancestors`.
The rescue shell, which no `dpkg` installs, takes its source and what it
carries from the archive's index: `busybox` at its own version, not the
binary-only upload's `+b9`. The scan matches each source at each version
the image holds, and a finding names the image's packages built from it
(`binaries`) and those that carry it (`carried_by`). Only the source
packages the images hold are read of the tracker's export and OSV's
archive.

A package the bill names no source of is not guessed at: its binary name is
often not its source's. It is listed as **not assessed**, with why -- and so
is a component of a kind no feed covers yet: a container's package, a
firmware, a crate of a registry other than `crates.io` (roadmap M4.82,
which takes in M4.4 under [decision
0162](../decisions/0162-one-software-advisory-step.md)).

**What atomos laid itself** -- its programs and trees -- is atomos, the
release that built the image, and named by no package URL; a feed could
know only what each program is built from, the crates the bill names
within it, which the scan reads as components of their own (roadmap
M4.102). A crate scoped `excluded` -- one only a procedural macro brings in,
no part of what runs -- is passed over, and so is the bill's
`formulation`, the package tooling the image was formed with and does not
hold. A program the bill says was handed with no list of its crates
(`atomos:crates` `unknown`) is not assessed either: what it runs is named
nowhere.

### A crate

Each crate the bill names -- `pkg:cargo/<name>@<version>`, of `crates.io`
where no `repository_url` names another registry and no `vcs_url` or
`download_url` a repository or an archive of its own, as purl's
specification of the type says -- is held to OSV's records of `crates.io` at each version
the image holds, once however many programs are built from it, and a
finding names those programs as what carries it (`carried_by`). OSV's
archive of the ecosystem, `crates.io/all.zip`, holds RustSec's advisories
(`RUSTSEC-...`), GitHub's of crates (`GHSA-...`) and OpenSSF's of malicious
crates (`MAL-...`): 3,356 records on 2026-12-22, four megabytes fetched
([measurement 0197](../measurements/0197-how-current-osv-s-crates-are.md),
[decision 0287](../decisions/0287-the-crates-of-crates-io-in-the-scan.md)).
Each record's ranges are evaluated by the OSV schema's rules in SemVer
2.0.0's order of precedence -- a pre-release before its release, build
metadata of no weight -- read as OSV writes versions (`0.65`, two numbers,
is `0.65.0`; RustSec's first version is `0.0.0-0`). A version yanked from
`crates.io` is a version like any other: no record says it, and an image
that holds one holds its code.

One vulnerability is **one finding**, however many records name it:
RustSec's record and GitHub's of the same vulnerability name each other as
aliases, OpenSSF's names both. The finding takes the CVE a record or a
record of the same names, else RustSec's name, else GitHub's, else the
record's own; the other names are its `aliases`, and it is fixed at the
highest version a record that holds the version affected says fixes it --
by none, where one of them says no version does. A record withdrawn is
passed over. An advisory RustSec holds **informational** is no
vulnerability -- a crate unmaintained, a notice, and GitHub's record of the
same with it -- and is said as what it is, an advisory of
**maintenance**, never suppressed and never holding an image back,
whatever rating GitHub's mirror of it gives; the rating is said beside
it. Where RustSec says the crate is **unsound**, its safe code able to
break memory safety, that is a vulnerability. GitHub's assessment and
rating, and whether it is malicious or unsound, are the vulnerability's:
said by every record of it, whichever versions each covers. At which level
an image's unmaintained crates are a warning is the advisory step's word
(roadmap M4.82).

**GitHub's word and GitHub's score.** Where NVD has no CVSS of a crate's
vulnerability -- most have no CVE NVD assessed -- GitHub's record of it
rates it: by its CVSS vector where it gives one, scored as the
specification scores it, which holds an image back as NVD's score does --
and where NVD's assessment is of an older version of CVSS than GitHub's
vector, GitHub's, as a newer version supersedes an older one of NVD's
own;
by its rating alone (`CRITICAL`, `HIGH`, `MODERATE`, `LOW`) where it gives
no vector -- 229 of GitHub's 1,556 records of crates, 26 of them critical
-- which ranks the finding and never holds an image back, a word no score
stands behind, until the advisory step settles the sources of severity.
Malicious code is critical and holds an image back whatever is said.

**A CVSS vector is scored** by `atomos_scan::cvss`: version 3.0 and 3.1 by
their base formulae and 3.1's round-up -- the base score, whatever
temporal metrics the vector names -- and version 4.0 by its MacroVectors
as FIRST's reference implementation computes them, in whole numbers and
rounded half up, every quantity of it being of tenths: the score of every
metric the vector gives, as FIRST's calculator and GitHub score it, so
that a 4.0 vector's `E:U` (no exploit reported) lowers its score where a
3.x vector's `E:U` changes none -- the two versions' own definitions. Its scores agree
with Red Hat's implementation on every one of 1,122 vectors, those of
OSV's archive of `crates.io` and 600 drawn of every metric
(`crates/atomos-scan/data/cvss/scored.tsv`); FIRST's reference, in
floating point, rounds two of them a tenth low.

An image whose every component a feed covers -- atomos's own, whose
crates are all of `crates.io` -- so scans to a verdict again (exit 0, or 4
on a finding that holds it back), as it did before its crates were named
([decisions 0075](../decisions/0075-the-vulnerability-scan.md) and 0162).

### A package atomos built

A package atomos built itself (`pkg:deb/atomos/...`, Q-084) -- today
`atomos-openzfs` -- is no Debian package, and no feed names it. Its code is
an upstream release, though: the bill names the one it was built from, as
the component's `source-distribution` (the record's `built_from`), and
Debian packages the same upstream as a source package of its own, against
which the tracker and OSV's records file that upstream's vulnerabilities.
So the scan matches it as **that source package at the upstream release**:
`atomos-openzfs` built from OpenZFS 2.4.5 is `zfs-linux` at `2.4.5`, and a
finding names `OpenZFS` as its `upstream`. An upstream is known by its
release's address, the one its module pins by its digest
(`atomos_scan::upstream::KNOWN`); a test of the command holds every module
that builds a package to one the scan knows.

An upstream release is not a Debian version, so it is placed among
Debian's versions of its source package as **Debian's first upload of it**
would stand -- `2.4.5-1`, no patch of Debian's -- the epoch put aside, which
reorders only Debian's own versions:

| Debian fixed it at | OpenZFS 2.4.5 is | Because |
| --- | --- | --- |
| `2.4.6-1` | affected, fixable in `2.4.6` | the fix is upstream's next release |
| `2.4.5-2`, `2.4.5-1+deb13u1` | affected, unfixed | the fix is a patch of Debian's to the same release, which no release of upstream's is known to carry |
| `2.4.5-1`, `2.3.2-2` | not affected | the release holds the fix |

A version Debian repacked (`2.4.5+dfsg-1`) stands after the release, which
errs towards a finding. A package atomos built that names no release it was
built from, or one of no upstream the scan knows, is not assessed.

## Who says what

| Feed | What the scan takes of it |
| --- | --- |
| Debian's security tracker | For the image's release, trixie: each issue of each source, resolved at a version (fixable above it, not there at it or below, never there at `0`), open, or not yet looked at; its urgency, its scope, and why Debian plans no advisory. **It decides** |
| OSV, its archive of `crates.io` | RustSec's, GitHub's and OpenSSF's records of the crates the image holds, evaluated in SemVer's order: each vulnerability one finding, by its CVE, else RustSec's name; withdrawn records passed over, informational advisories but `unsound` said as maintenance (above). GitHub's CVSS vector, scored, rates a finding NVD has no CVSS of; its rating of no vector ranks one |
| OSV, its archive of Debian | The records of the image's release, `Debian:13`, of OSV's one archive of every Debian release's (`Debian/all.zip`, below): each record's versions and ranges for that release alone, by the OSV schema's rules and dpkg's order of versions -- for an issue the tracker does not assess for that package. A record is taken as the CVE it is about: Debian's advisory (`DSA-5724-1`) and OSV's record of the tracker's (`DEBIAN-CVE-2024-6387`) name theirs as `upstream`, so that each is one finding with the tracker's, never one more. Where OSV says the version held is affected too, it is named as a source beside the tracker; its advisories are the finding's `aliases` |
| NVD | Each CVE's CVSS assessments: of the newest CVSS version any is made in, NVD's own, else the numbering authority's. Only the years the findings name are fetched; NVD's first feed, of 2002, holds the CVEs of 1999 to 2001 too |
| CISA's KEV | Whether, and since when, a CVE is known to be exploited in the wild |
| FIRST's EPSS | The probability that a CVE is exploited within thirty days, and its percentile |

**A finding's rating** is what its sources say -- Debian's `unimportant`
negligible, whatever else is said, and malicious code critical, whatever
else is said: a crate published to attack whoever builds with it; else the
CVSS assessment's rating -- NVD's, else GitHub's scored from its vector --
else GitHub's rating of the advisory, else Debian's urgency, else unknown.
A rating is no second severity: one table (`Rating::mapped`) maps each onto
atomos's one severity -- negligible to low, unknown to medium as a
precaution (Q-479) -- and onto SARIF's `level`, OCSF's `severity_id`,
CycloneDX's `severity` and the journal's priority:

| Rating | Severity | SARIF | OCSF | CycloneDX | Journal |
| --- | --- | --- | --- | --- | --- |
| `critical` | critical | `error` | 5 | `critical` | 2 `crit` |
| `high` | high | `error` | 4 | `high` | 3 `err` |
| `medium` | medium | `warning` | 3 | `medium` | 4 `warning` |
| `low` | low | `note` | 2 | `low` | 5 `notice` |
| `negligible` | low | `none` | 1 | `none` | 6 `info` |
| `unknown` | medium | `warning` | 0 | `unknown` | 4 `warning` |

A known rating's OCSF severity is its journal priority's, by the one
pairing of the two (`atomos_journal::Priority::ocsf_severity`), which a
security event shipped to a SIEM is classed by too ([decision
0356](../decisions/0356-security-events-classed-by-ocsf-over-otlp.md)): a
finding and an event of one priority are of one severity.

The findings are listed of the greatest severity first, those known to be
exploited first among one severity, then the more likely to be.

**An urgent finding fails the scan** (`Vulnerability::urgent`, the one
definition, the owner's words of 2026-12-23: "KEV, CVSS >= 9, exploited,
embargo lifted"): one CISA lists as exploited in the wild, the strongest
signal of risk there is (Q-338), whatever its rating; one of a CVSS score
of 9.0 or more, NVD's or GitHub's, of whatever version of CVSS; or
malicious code, its own exploitation. The first two hold one exception,
written once: **not where the distribution's record holds it no problem of
its build** -- Debian's `unimportant` (the coordinator's ruling of
2026-12-23 on review finding 2). The advisory step
has no false positives (Q-567, decision 0162), and a listing or a score of
code Debian does not build is one -- CVE-2008-3844, Red Hat's trojaned
OpenSSH, scores 9.3. Such a finding is still listed, negligible, and the
table says why it is not urgent under `Not urgent: the distribution's word
on its build`; in the JSON, its `exploited` and `cvss` stand beside
Debian's `urgency`, `unimportant`, and `blocking` does not count it. The
tracker's other word of the kind, that the release was never affected or
is fixed at the version held, makes no finding at all. Malicious code holds
no exception: the package itself is the attack, whoever builds it. GitHub's
rating alone, of no vector, makes nothing urgent. An embargo lifted is the
fourth, and no feed the scan reads says one yet. It exits with 4.
Acknowledging one, with a reason, is roadmap M4.6.

**A scan that holds no verdict says so**, and exits with 3 -- never 0:

- any of an image's packages could not be assessed, or nothing of an image
  could be at all ([`not-assessed`](../warnings/not-assessed.md)) -- one
  rule for every package, whatever the reason: a bill that names no
  source package, a package atomos built from a release of no
  upstream the scan knows, a component of an ecosystem no feed covers yet;
- a feed is older than a day: confirmed current by its publisher, as a fetch
  on this machine found it, more than a day before -- or never fetched here
  at all ([`feeds-out-of-date`](../warnings/feeds-out-of-date.md));
- a feed is frozen at its source: its content older, when its publisher
  confirmed it, than the publisher ever leaves it, however recently it was
  fetched, or saying no credible moment it is of
  ([below](#how-current-a-feed-is), the same warning).

A finding that holds an image back stands above all three: 4.

| Exit | Meaning |
| --- | --- |
| 0 | Every image assessed against current feeds; nothing holds one back |
| 1 | The scan could not be made: a bill that does not read, a feed not fetched, not kept or not as kept |
| 2 | A usage error |
| 3 | No verdict on all it was given |
| 4 | A finding holds an image back |

## Fetched, held and kept

Each feed is **fetched live** (round 16), from its publisher over the one
HTTPS client -- TLS 1.3 alone, with the hybrid key exchange, as decision
0066 sets it (amended 2026-12-24, D-20261222-2056-2); every feed's publisher
spoke TLS 1.3 when measured on 2026-12-24 -- and asked first whether it
changed since it was kept, by its entity tag and its date. None of the five is signed by its publisher, so the
scan holds what it can: NVD's feed to the size and SHA-256 its `.meta` file
says -- asked for once more where the two disagree, since NVD may change
both between the two requests -- and every feed to its own SHA-256, under
which it is kept in the cache, `<cache>/scan`, as long as the scan's root
reaches it -- the feeds of its last fetch and of every reproduction since
([the cache](cache.md#it-does-not-grow-without-bound)) -- and read back only
if it still is. A report names every feed it
took by that digest.

A feed is written to the cache as it arrives and read from it as it is
parsed -- never held whole in memory: the readers stream, the tracker's
passes over every package the images do not hold, and OSV's archive is read
where it is kept, an entry at a time. A scan's memory is what it keeps of
the packages it matches, not the size of the feeds.

| Option | What is fetched |
| --- | --- |
| (none) | Each feed that changed, over the network |
| `--feeds <report>` | Nothing: exactly the feeds an earlier `--json` report names, as they are kept here -- a **reproduction** of that report, which the same bills make exactly again, said as one ([`feeds-reproduced`](../warnings/feeds-reproduced.md)) |

There is no offline mode: round 16 rules out an offline database, and a
scan of whatever the last fetch left would be one under another name. How
current a reproduction's feeds are is this machine's knowledge -- when a
fetch here last found each current, and the moment its content was of then
-- never the report's word, so that a report handed over cannot make old
feeds look new; older than a day, the scan holds no verdict on today.

### OSV's archive of Debian

OSV publishes every record of an ecosystem in one archive under the
ecosystem's name, `Debian/all.zip`: every Debian release's, eighty-two
thousand records, 94 MB fetched and 321 MB inflated. It stopped writing an
archive of a release alone in 2024 and went on serving the last one --
`Debian:13/all.zip`, last modified on 2024-10-04 -- which the scan read
until decision 0147 and took for current. A record names the release in
each package it affects, often several releases each with its own fix, so
the scan keeps the records that affect a package of the image's release
(`Debian:13`) among those it holds, and holds each to that release's
versions alone: Debian 12's fix is never read as trixie's. Twenty packages
of a router have 22,486 records in the live archive and had 6,397 in the
frozen one ([measurement 0135](../measurements/0135-how-current-each-feed-is.md)).

### How current a feed is

A fetch, or a `304 Not Modified`, shows a document reachable, not current:
a publisher that stops writing a path and keeps serving it answers every
fetch. So a feed is held to two questions, and both must hold: did a fetch
here confirm it within a day, and is its **content** current -- dated by
what it says of itself, and no older than its publisher ever leaves it,
its freshness lifetime:

| Feed | Its content's moment | Freshness lifetime |
| --- | --- | --- |
| Debian's tracker | its `Last-Modified`, as a fetch here received it: the export says no date of its own | 2 days |
| OSV's archive of Debian | the newest `modified` of the release's records, wanted or not | 2 days |
| OSV's archive of `crates.io` | the newest `modified` of its records, wanted or not | 10 days |
| CISA's KEV | its `dateReleased` | 21 days |
| FIRST's EPSS | the `score_date` its first line names | 2 days |
| NVD | NVD's newest publication: the `lastModifiedDate` of its feed of recent changes, rewritten every two hours, asked once by a scan that fetches -- a year's own feed changes only with its year's CVEs | 2 days |

The lifetimes are the longest each publisher was seen to leave its
content, with room for four of them ([measurement
0135](../measurements/0135-how-current-each-feed-is.md)): the tracker
changed at least every 13 hours, OSV rewrites Debian's records every
three, FIRST missed no day in a year, NVD rewrites its recent changes
every two hours; CISA releases its catalogue only when it adds to it, went
18 days without at the longest since 2022 and 26 in its first winter, so
its three weeks are a trade, not room. OSV's records of `crates.io` change
only as advisories of crates are published or mended -- several a week,
yet at most 8.8 days without in the two years to 2026-12-22, 5.5 in the
last of them -- so ten days ([measurement
0197](../measurements/0197-how-current-osv-s-crates-are.md)). A feed past its lifetime, or one
whose content says no credible moment -- an archive with no record of the
release, an export without a `Last-Modified`, a moment more than an hour
past this machine's clock -- holds the scan to no verdict, each said by
its own [`feeds-out-of-date`](../warnings/feeds-out-of-date.md), with what
its content says and when its publisher last confirmed it; NVD's years,
dated by one witness, are said in one. The age is the content's when its
publisher confirmed it, so that a report's feeds taken again days later
are said once to be old, not each to be frozen. The moment is recorded on
this machine with the confirmation, under the feed and the document's
digest: a reproduction is judged by it, never by the report's `dated`. An
OSV record or a CISA catalogue that says no moment, as RFC 3339 writes
one, does not read; an OSV record more than an hour ahead is passed over
in finding the release's newest; a record of another release is that
release's scan's to judge.

The claim is `scan:feed_content_age`: a feed frozen at its source holds no
verdict however recently it was fetched. Its negative counterpart holds a
verdict on content three hours old; its breaker takes the age from the
fetch alone -- each feed dated by when it was confirmed -- and the frozen
feeds pass, which the claim's tests fail on. It is tested in `verdict`'s
unit tests and end to end against a publisher frozen at 2024-10-04
(`tests/scan.rs`), fetched and then found unchanged.

The first scan fetches some hundreds of megabytes: the tracker's export is
a hundred unpacked, OSV's archive of Debian ninety-four and of `crates.io`
four, and an NVD year up to six hundred unpacked; what NVD says of each CVE is kept reduced, a few megabytes a year.

## The report

`--json` writes one answer in the one envelope of every command's answer
(`atomos_output::envelope`, roadmap M3.19) -- `{"result": ..., "findings":
[...]}`, no version or format number in it before 1.0 -- the `findings`
what the scan said beside it,
each its `id`, `kind` and `text` as the catalogue has them. Its `result`
names the `feeds` --
each by `feed`, `url`, `sha256`, `size`, `fetched`, the `modified` and
`entity_tag` its publisher said, and `dated`, the moment its content is of
as this machine knows it -- and each of the `images`: its
`bill_of_materials`, the `image` and its `sha256`, the `release`, how many
`source_packages` and `crates` were `assessed`, the `counts` of each rating and of those
that fail the scan, the urgent (`blocking`), the `vulnerabilities`, the `maintenance`
-- each advisory of its crates that is no vulnerability: its `id`,
`aliases`, `package`, RustSec's kind of it (`informational`:
`unmaintained`, `notice`), `status`, `fixed`, the `rating` a mirror of
GitHub's gives it, `description` and `sources` -- and what is
`unassessed` -- each `component` with its `reason` (`no_source`,
`no_version`, `no_feed`, `unknown_upstream`, `unknown_crates`) and `why`. A vulnerability is:

| Member | |
| --- | --- |
| `id` | Its CVE, else RustSec's name, else GitHub's, else OSV's record's |
| `aliases` | Debian's, RustSec's, GitHub's and OpenSSF's advisories and other names of it |
| `package` | The source package or the crate: its `ecosystem` (OSV's name, `Debian:13`, `crates.io`), `name`, `version`, `binaries` and `carried_by` -- for a crate, the programs built from it; and `upstream`, the project, where the image holds an upstream release in a package atomos built (`OpenZFS`), its `version` then upstream's |
| `status` | `fixable`, `unfixed` or `undetermined` |
| `fixed` | The version that fixes it, where one does: for an upstream release, the release |
| `rating` | `critical`, `high`, `medium`, `low`, `negligible` or `unknown`, as its sources say it |
| `cvss` | Its `version`, `vector`, `score` and `source`, where NVD has one |
| `exploited` | Since when CISA knows it exploited (`added`), the `due` date it set agencies, and whether ransomware used it |
| `epss` | Its `probability` and `percentile` |
| `debian` | Debian's `urgency`, `scope` and `no_advisory` |
| `advisory` | For a crate: GitHub's `cvss` -- `version`, `vector`, `score` (of 4.0, of every metric the vector gives), and the record it is of as its `source` -- where a record of GitHub's gives a vector, its `rating` where one gives one, and whether it is `malicious` or `unsound` |
| `description` | What it is |
| `sources` | The feeds that said the version held is affected |

The model is one for every kind a scan finds: the package's `ecosystem`
says which, so that a container's packages, a crate and a firmware are
findings of the same shape (roadmap M4.4).

## Not yet

The project by default and an image not yet built (round 16), the scan
after every build (roadmap M0.34), acknowledgements, VEX and CycloneDX
output (M4.6), container images and firmware (M4.4); unmaintained crates
and RustSec's notices at the advisory step's levels, the sources of
severity beyond NVD and GitHub's vector -- GitHub's rating alone, RustSec's
own vectors -- and which of a crate's functions an advisory names
(RustSec's `affects`): a finding today stands for every program built from
the crate, whether or not it calls them (M4.82).

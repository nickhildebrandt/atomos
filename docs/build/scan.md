# The scan

`atomos scan` holds what an image's [bill of materials](manifest.md#the-bill-of-materials)
names to what is known to be vulnerable: Debian's security tracker, OSV,
NVD, CISA's catalogue of known exploited vulnerabilities (KEV) and FIRST's
scores of exploitation (EPSS). It runs where images are built, never on a
device (round 16), and reads nothing of the image but its bill. The command
is [in the command line's page](../cli.md#atomos-scan---bill-of-materials-file);
the choices, [decision 0075](../decisions/0075-the-vulnerability-scan.md) and,
for how current a feed is, [decision 0147](../decisions/0147-a-feed-is-current-by-its-content.md).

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
is a component of a kind no feed covers yet: a crate, a container's package,
a firmware (roadmap M4.82, which takes in M4.4 under [decision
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

**Today every scan of an image of atomos's withholds its verdict.** Every
crate is a component of an ecosystem no feed covers yet: until the
advisory step reads a feed of crates -- OSV's `crates.io` ecosystem, the
next slice of roadmap M4.82 -- a scan of any image of atomos's names them
as not assessed, each once however many programs are built from it, and
exits with 3, no verdict, rather than 0 ([decisions
0075](../decisions/0075-the-vulnerability-scan.md) and 0162). A pipeline
that gates on the scan stays held until that slice lands: what was never
looked at lets nothing through.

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
| OSV, its archive of Debian | The records of the image's release, `Debian:13`, of OSV's one archive of every Debian release's (`Debian/all.zip`, below): each record's versions and ranges for that release alone, by the OSV schema's rules and dpkg's order of versions -- for an issue the tracker does not assess for that package. A record is taken as the CVE it is about: Debian's advisory (`DSA-5724-1`) and OSV's record of the tracker's (`DEBIAN-CVE-2024-6387`) name theirs as `upstream`, so that each is one finding with the tracker's, never one more. Where OSV says the version held is affected too, it is named as a source beside the tracker; its advisories are the finding's `aliases` |
| NVD | Each CVE's CVSS assessments: of the newest CVSS version any is made in, NVD's own, else the numbering authority's. Only the years the findings name are fetched; NVD's first feed, of 2002, holds the CVEs of 1999 to 2001 too |
| CISA's KEV | Whether, and since when, a CVE is known to be exploited in the wild |
| FIRST's EPSS | The probability that a CVE is exploited within thirty days, and its percentile |

**Severity** is Debian's `unimportant` -- negligible, whatever else is said
-- else the CVSS assessment's rating, else Debian's urgency, else unknown.
The findings are listed most severe first, those known to be exploited
first among one severity, then the more likely to be.

**A finding that holds an image back fails the scan**: a critical one, or
one CISA knows exploited in the wild that is not negligible -- the strongest
signal of risk there is (Q-338). It exits with 4. Acknowledging one, with a
reason, is roadmap M4.6.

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
HTTPS client -- TLS 1.2 at the least and the hybrid key exchange where the
server speaks 1.3, as decision 0066 sets it, every feed's publisher does
today -- and asked first whether it changed since it was kept, by its
entity tag and its date. None of the five is signed by its publisher, so the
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
| OSV's archive | the newest `modified` of the release's records, wanted or not | 2 days |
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
its three weeks are a trade, not room. A feed past its lifetime, or one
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
a hundred unpacked, OSV's archive ninety-four, and an NVD year up to six hundred
unpacked; what NVD says of each CVE is kept reduced, a few megabytes a year.

## The report

`--json` writes one answer in a versioned envelope -- `{"version": 1,
"result": ..., "warnings": [...]}`, the form roadmap M3.19 gives every
command -- the `warnings` what the scan said beside it, each `id` and
`text`, as a build's record keeps them. Its `result` names the `feeds` --
each by `feed`, `url`, `sha256`, `size`, `fetched`, the `modified` and
`entity_tag` its publisher said, and `dated`, the moment its content is of
as this machine knows it -- and each of the `images`: its
`bill_of_materials`, the `image` and its `sha256`, the `release`, how many
source packages were `assessed`, the `counts` of each severity and of those
that fail the scan (`blocking`), the `vulnerabilities` and what is
`unassessed` -- each `component` with its `reason` (`no_source`,
`no_version`, `no_feed`, `unknown_upstream`) and `why`. A vulnerability is:

| Member | |
| --- | --- |
| `id` | Its CVE, or OSV's name where it has none |
| `aliases` | Debian's advisories and other names of it |
| `package` | The source package: its `ecosystem` (OSV's name of the release, `Debian:13`), `name`, `version`, `binaries` and `carried_by`; and `upstream`, the project, where the image holds an upstream release in a package atomos built (`OpenZFS`), its `version` then upstream's |
| `status` | `fixable`, `unfixed` or `undetermined` |
| `fixed` | The version that fixes it, where one does: for an upstream release, the release |
| `severity` | `critical`, `high`, `medium`, `low`, `negligible` or `unknown` |
| `cvss` | Its `version`, `vector`, `score` and `source`, where NVD has one |
| `exploited` | Since when CISA knows it exploited (`added`), the `due` date it set agencies, and whether ransomware used it |
| `epss` | Its `probability` and `percentile` |
| `debian` | Debian's `urgency`, `scope` and `no_advisory` |
| `description` | What it is |
| `sources` | The feeds that said the version held is affected |

The model is one for every kind a scan finds: the package's `ecosystem`
says which, so that a container's packages, a crate and a firmware are
findings of the same shape (roadmap M4.4).

## Not yet

The project by default and an image not yet built (round 16), the scan
after every build (roadmap M0.34), acknowledgements, VEX and CycloneDX
output (M4.6), container images, RustSec and firmware (M4.4).

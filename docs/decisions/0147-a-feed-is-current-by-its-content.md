# 0147 -- A feed is current by its content, and OSV's is Debian's archive

**Date:** 2026-12-20 · **Status:** amended; accepted 2026-12-20: OSV's live
archive and a feed's age judged by its content as well as by its fetch,
the owner's (fleet part 4, 2026-12-18; roadmap M4.74); where each feed's
content says its moment, the freshness lifetimes and NVD's newest
publication as its witness, the builder's, within it ·
**Amends:** [0075](0075-the-vulnerability-scan.md)'s OSV feed
(`Debian:13`'s archive) and "a feed is as current as this machine knows
it" · **Paragraphs:** §6a, §7 · roadmap M4.74 ·
[measurement 0135](../measurements/0135-how-current-each-feed-is.md) ·
[the scan](../build/scan.md#how-current-a-feed-is) ·
**Amended by:** [0287](0287-the-crates-of-crates-io-in-the-scan.md),
[0412](0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md)

> **Amended 2026-12-22** by [decision
> 0287](0287-the-crates-of-crates-io-in-the-scan.md): OSV's archive of
> `crates.io`, a feed of its own, is dated by its newest record as Debian's
> is, and current for ten days (measurement 0197).

> **Amended 2026-12-27** by [decision
> 0412](0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md):
> a scheduled job's liveness is a dated fact of the one watch, as a feed's
> age is: a job whose last good run is older than twice its period is a
> date item, as a source unread for two days fails the watch's run, and the
> release gate refuses on an item table of the watch older than two of its
> periods -- the watch itself held to the rule it holds the feeds to.

## Context

`atomos scan` took OSV's records from
`https://osv-vulnerabilities.storage.googleapis.com/Debian:13/all.zip`.
OSV stopped writing an archive of a release alone in 2024 -- its data
documentation names the unsuffixed ecosystem's archive, `Debian/all.zip`,
as the one that holds every release's records -- and went on serving the
last one it wrote. On 2026-12-20 that archive was last modified on
2024-10-04, its newest record of Debian 13 modified at 14:58:33 that day;
`Debian/all.zip` was rewritten that afternoon, its newest record of Debian
13 three hours old. For twenty packages of a router, the frozen archive
gave 6,397 records and the live one 22,486 (measurement 0135).

The scan did not notice, because decision 0075 held a feed current from
the last time a fetch here took it or found it unchanged. A download and a
`304 Not Modified` both prove a document reachable; neither proves it
current. Any publisher that stops writing a path, and keeps serving it,
passes so -- a frozen security feed read as a fresh one, the hole a scan
exists to close.

## Decision

**OSV's feed is its archive of Debian, `Debian/all.zip`**, every release's
records, read for one release's: named `osv-debian-13` in a report, as
before, the release still what the feed is of. A record names the release in
each package it affects (`Debian:13`), often several releases each with
its own fix, so the scan keeps the records that affect a package of the
image's release among those it holds, and holds each to that release's
versions alone -- never another release's fix read as trixie's
(`atomos_scan::feeds::osv::archive`, its own fuzz arm). The archive is
read where it is kept, an entry at a time, as before; it needs ZIP64,
which the reader reads.

**A feed is current by its content as well as by its fetch.** Each
document is dated by what it says of itself, as its form allows:

| Feed | Its content's moment |
| --- | --- |
| OSV's archive | the newest `modified` of any record of the release, wanted or not |
| CISA's catalogue | its `dateReleased` |
| FIRST's scores | the `score_date` of its first line |
| Debian's tracker | its publisher's `Last-Modified`, as a fetch here received it: the export, a map of packages, carries no date of its own |
| NVD's year | NVD's newest publication: the `lastModifiedDate` of the `.meta` of its feed of recent changes, asked once by a scan that fetches |

NVD's year feed is rewritten only when a CVE of that year changes --
2002's was last on 2026-11-12 -- so its own date says how old the year
is, not whether NVD still publishes; the feed of recent changes is
rewritten every two hours and is the witness. A document's moment is
recorded on this machine with its confirmation, under the feed's name and
the document's digest -- one archive of OSV's is every release's feed, each
of a moment of its own -- and a reproduction (`--feeds`) takes both from
there, never from the report.

**A moment must be one, and credible.** Every OSV record of the release
says when it last changed, as the schema requires, and CISA's catalogue
when it was released: a record of the release or a catalogue that does
not, as RFC 3339 writes a moment, does not read -- a record of another
release is that release's scan's to judge (all 81,664 records of the
archive said one on 2026-12-20). A moment more than an hour past this
machine's clock -- the skew two clocks that keep time never reach -- dates
nothing: a feed that says it is of the future says no credible moment, and
one OSV record of a clock gone wrong is passed over in finding the
release's newest.

**A feed whose content was older than its publisher ever leaves it when
the publisher confirmed it holds no verdict** (exit 3,
`feeds-out-of-date`), however recently it was fetched; so does one whose
content says no credible moment at all -- an archive with no record of the
release, an export without a `Last-Modified`, a moment yet to come. The
age is measured at the confirmation, not at the judgement: a report's
feeds taken again days later (`--feeds`) are old, which the day-old rule
says once, and are not frozen. One warning a cause: each feed frozen is
said, and NVD's years, dated by one witness, in one. How long each
publisher leaves its content, its **freshness lifetime** (RFC 9111's term
for how long a response stays fresh), is measured -- with room for four of
the five, and for CISA's a trade:

| Feed | Measured (measurement 0135) | Freshness lifetime |
| --- | --- | --- |
| Debian's tracker | changed at least every 13 hours over 77 days | 2 days |
| OSV's archive | Debian's records rewritten every 3 hours | 2 days |
| FIRST's scores | a file every day of the last 365 | 2 days |
| NVD | its recent changes rewritten every 2 hours | 2 days |
| CISA's catalogue | released when it adds; since 2022 at most 18 days without, and 26 in its first winter, 2021-12-15 to 2022-01-10 | 21 days |

The day by which a fetch must have confirmed each feed stays (decision
0075); the two limits are two questions -- has this machine asked lately,
and has the publisher written lately -- and both must hold.

## Consequences

- A publisher that stops writing a path is found within its freshness
  lifetime, each feed said in a warning of its own -- NVD's years in one --
  beside a finding that still exits 4.
- Every record of the release must say when it changed; a record of another
  release is that release's scan's to judge, so one OSV writes oddly for
  Debian 10 does not stop a scan of trixie. Every entry must still be an
  OSV record: which release it is of, only the record says.
- A scan reads OSV's whole Debian archive: 94 MB fetched, 321 MB of
  records inflated, about two seconds on a loaded development machine
  against one for the frozen archive, the memory what is kept of the
  records matched.
- An unsigned feed can still claim a recent moment it is not of: content
  frozen with a date rewritten each day reads as current. Within the hour
  of skew, a future moment does too. The digests and TLS remain what holds
  a feed to its publisher (decision 0075); its moment is its publisher's
  word, checked only for being one, and credible.
- NVD's year feeds are dated by NVD's newest publication, not their own
  content: a year feed NVD stopped rewriting while its recent changes go
  on is not seen. Its `.meta` still holds it to what NVD serves, and a
  year changes only with its CVEs, which the feed of recent changes
  carries; a scan does not read that feed's records (decision 0075).
- CISA's three weeks are a trade. They leave a catalogue frozen at its
  source unseen for that long, and they are below the longest quiet
  stretch of its history, the 26 days of its first winter: a winter as
  quiet again holds the scan to no verdict for five days, which it says.
  Four weeks would hold every gap measured but leave a frozen catalogue
  unseen a week longer; two would fail the 15-to-18-day stretches of 2022
  to 2024.
- NVD's newest publication is asked of the `.meta` of its feed of recent
  changes: where that cannot be fetched or does not say a moment, the scan
  fails as for any feed it cannot fetch (exit 1), rather than judging the
  years undated.
- An HTTP date is read in RFC 9110's preferred form, the IMF-fixdate every
  sender must write; the two obsolete forms a recipient should also accept
  are not read, and a tracker answering in one would be undated (exit 3).
- A feed's moment lives in this machine's record: a cache taken over from
  another machine dates nothing, as before it confirmed nothing.
- Built as a scan of the build side alone (decision 0075); the scan after
  every build is still M0.34's.

# feeds-out-of-date

**The scan's feeds are not current.** · Category: the scan · Kind:
[operational](README.md#four-kinds) -- recorded and shown, never
acknowledged: it is about one scan's feeds, not about the configuration.

## What it says

A feed the scan took was confirmed by its publisher more than a day before
the scan -- what an earlier report named, taken again with `--feeds` -- or
never fetched here. It names the oldest:

```text
warning[feeds-out-of-date]: debian-security-tracker was last confirmed current by its publisher 2026-11-02T08:00:00Z, 42 days ago: the report is of what was known then
```

Or a feed is frozen at its source: its content was older than its publisher
ever leaves it when the publisher confirmed it, however recently it was
fetched -- each such feed said, with the moment its content says it is of
and where that is read, and NVD's years, dated by one witness, in one:

```text
warning[feeds-out-of-date]: osv-debian-13's content is of 2024-10-04T14:58:33Z by the newest modified of its ecosystem's records, 807 days before its publisher confirmed it 2026-12-20T18:46:13Z: older than the 2 days OSV's archive is ever left unchanged, it is frozen at its source -- the report is of what was known then
```

Or a feed's content says no credible moment it is of: none at all, or one
more than an hour past this machine's clock:

```text
warning[feeds-out-of-date]: debian-security-tracker's content is of no credible moment by its publisher's Last-Modified: how current it is cannot be told
```

## Why it warns

What is known of a package changes daily: the tracker marks fixes within
hours, OSV rewrites Debian's records every three, NVD and FIRST publish
every day, CISA adds to its catalogue usually several times a week, went
18 days without at the longest since 2022 and 26 in its first winter. A
scan of feeds a day old or more is a statement about the past, and the
scan **holds no verdict** on today: it exits with 3, where it would have
exited with 0, so that an old report handed to `--feeds` cannot pass a
gate an assessment of today might fail (round 16: the sources are fetched
live; [decision 0075](../decisions/0075-the-vulnerability-scan.md)). A
critical finding still exits with 4.

A fetch, or a `304 Not Modified`, shows a document reachable, not current.
OSV stopped writing its archive of Debian 13 on 2024-10-04 and kept serving
it; the scan fetched it every day and took it for current. So each feed's
content is dated by what it says of itself -- OSV's newest record of the
release, CISA's release, FIRST's score date, the tracker's
`Last-Modified`, NVD's newest publication -- and held to how long its
publisher was ever seen to leave it, its freshness lifetime: two days, and
three weeks for CISA's catalogue ([decision
0147](../decisions/0147-a-feed-is-current-by-its-content.md), [measurement
0135](../measurements/0135-how-current-each-feed-is.md)).

## What to do

Scan without `--feeds`: the feeds are fetched where they changed. Take an
earlier report's feeds only to reproduce that report.

A feed frozen at its source is the publisher's to mend, or atomos's to
follow where the publisher moved it: report it. A scan cannot hold a
verdict on today from a feed nobody writes any more.

# feeds-out-of-date

**The scan's feeds are older than a day.** · Category: the scan · Kind:
[operational](README.md#four-kinds) -- recorded and shown, never
acknowledged: it is about one scan's feeds, not about the configuration.

## What it says

A feed the scan took was fetched from its publisher more than a day before
the scan: what an earlier report named, taken again with `--feeds`. It names
the oldest:

```text
warning[feeds-out-of-date]: debian-security-tracker was fetched 2026-11-02T08:00:00Z, 42 days ago: the report is of what was known then
```

## Why it warns

What is known of a package changes daily: the tracker marks fixes within
hours, NVD and FIRST publish every day, CISA adds to its catalogue several
times a week. A scan of feeds a day old or more is a statement about the
past, and the scan **holds no verdict** on today: it exits with 3, where it
would have exited with 0, so that an old report handed to `--feeds` cannot
pass a gate an assessment of today might fail (round 16: the sources are
fetched live; [decision 0075](../decisions/0075-the-vulnerability-scan.md)).
A critical finding still exits with 4.

## What to do

Scan without `--feeds`: the feeds are fetched where they changed. Take an
earlier report's feeds only to reproduce that report.

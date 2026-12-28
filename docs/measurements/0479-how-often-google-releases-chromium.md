# 0479 -- How often Google releases Chromium for Linux, and what its listing says

**Date:** 2026-12-28
**Question:** What does Google's listing of Chromium's releases
(`chromiumdash.appspot.com`) say of Linux -- which lines, which fields --
and how long does Google go without a release of Stable for Linux: the
freshness lifetime past which the listing is frozen at its source
(decision 0147), for the software-advisory step's fact of how far an
image's browser is behind (roadmap M4.257)?
**Answer:** **Stable alone: Extended Stable for Linux is an empty list.**
Each release names its version, its milestone and the moment it was
published, in milliseconds since 1970; the listing says no moment of its
own and no `Last-Modified` or `ETag`. Since 2023-09 Google went at most
**22.0 days** without a release of Stable for Linux, at most **19.0** in
the two years to 2026-12-28 -- each time across the turn of the year or
early summer -- and half its gaps are under seven days: a freshness
lifetime of **28 days**. Its newest milestone follows the last every 28
days at the median.

---

## Input and method

`https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=Linux&num=120`
as Google served it on 2026-12-28 at 01:21 UTC (`content-length: 72130`,
`content-type: application/json`, no `Last-Modified`, no `ETag`), kept as
the scan's recorded feed `crates/atomos-scan/data/feeds/chromium-releases.json`
(SHA-256 `68d80bac5c700d1543ad6983f656c0ed1ac1041ba799df9127094908bb669cba`);
the same with `num=500`, and `channel=Extended` for Linux and for Windows,
each fetched with `curl` into a scratch directory of its own and read by a
Python script run isolated (`python3 -I`).

## What it says

| Asked | Answer |
| --- | --- |
| Stable, Linux, 120 | 120 releases, 131.0.6778.139 of 2024-12-10 to 159.0.8154.112 of 2026-12-17, newest first |
| Stable, Linux, 500 | 500 releases, back to 30.0.1599.101 of 2013-10-16: 129 milestones |
| Extended, Linux | `[]` |
| Extended, Windows, 12 | 12 releases, among them 156.0.8078.159 of 2026-12-17 -- the version Debian's Chromium of 2026-12-22 is built from |

Every entry names `channel`, `platform`, `milestone`, `version`, `time`
(milliseconds since 1970, UTC) and the commits it is built from; none
says what it fixes. Google publishes Extended Stable for Windows and macOS
alone, so a browser of Extended Stable on Linux is held to Stable, and a
release of Stable is read as a release of security fixes -- Google's
blog says the fixes of each, the listing does not. The listing answers
`gzip`.

## How long it goes without a release

The gaps between successive releases of Stable for Linux, by `time`:

| Since | Releases | Median gap | Longest gaps |
| --- | --- | --- | --- |
| 2023-09-01 | 189 | 6.9 days | 22.0 (2024-06-24 to 07-16), 19.9 (2024-12-18 to 2025-01-07), 19.0 (2025-12-18 to 2026-01-06), 14.9 (2025-11-17 to 12-02) |
| 2024-12-28 | 118 | 6.9 days | 19.0 (2025-12-18 to 2026-01-06), 14.9, 13.0, 11.0 |
| 2025-12-28 | 68 | 5.9 days | 8.0, 8.0, 8.0, 7.9 |

The listing's moment is its newest release: it says no date of its own,
and a fetch is no evidence its content moved. Four weeks holds the
longest gap since 2023-09 with six days to spare; a listing older than
that is frozen at its source, not a quiet turn of the year. A shorter
lifetime would hold every scan of an image with a browser to no verdict
at each turn of the year.

Milestones: since 2023-09, milestone 116 to 159, the first release of each
followed the one before by a median of 28.0 days.

# 0567 -- How long OSV's archive of Go is left unchanged

**Date:** 2026-12-30
**Question:** How long does OSV leave its archive of the `Go` ecosystem
unchanged -- the freshness lifetime of the scan's feed `osv-go`, past
which it is held frozen at its source (decision 0147) -- and does it hold
records of k3s itself, which a member's image downloads (roadmap M4.82,
M15.69)?
**Answer:** **10,303 records, thirteen megabytes: GitHub's 5,258, Go's
vulnerability database's 5,018, OpenSSF's 26 malicious modules, one
other**; 189 withdrawn, every one saying when it last changed. The
content went at most **3.8 days** without a record published or modified
in the year to 2026-12-30 and **5.7 days** in the two years: a freshness
lifetime of **a week**. Eleven affected entries, of four records or
more, name `github.com/k3s-io/k3s` itself (`GO-2025-3646` among them).

---

## Input and method

`https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip` as OSV
served it on 2026-12-30 at 21:16 UTC (`Last-Modified: Wed, 30 Dec 2026
21:04:25 GMT`, 13,441,397 bytes, an entry a record), fetched with `curl
-fsS -D headers -o go-all.zip` into a scratch directory of its own on a
build machine (atomos-build13, through `vm-run.sh`), and read there by a
Python script run isolated (`python3 -I - go-all.zip`), which, for every
entry of the archive:

- counted it by the prefix of its `id` (`GO`, `GHSA`, `MAL`, `OSV`),
  whether it is `withdrawn`, and whether it has a `modified`;
- noted the record's id where an `affected` package is named
  `github.com/k3s-io/k3s`;
- took its `published` and its `modified` as two moments.

The moments sorted, the three longest gaps between two successive ones
were taken in the 365 and the 730 days before the newest moment. The
script and the archive were deleted after the run; the same commands on
a later archive measure it again. The machine plays no part in the
numbers: what is measured is the archive's content.

## How long it is left unchanged

As for crates.io ([measurement
0197](0197-how-current-osv-s-crates-are.md)), a record says only when it
last changed, so the moments taken are every record's `published` and
`modified` together -- a publication is never overwritten -- and the
longest gap between two successive ones is an upper bound on the longest
time OSV left the content as it was:

| Window before 2026-12-30 | Moments | Longest gaps |
| --- | --- | --- |
| 365 days | 13,292 | 3.81 (2026-01-16 to 01-20), 3.58 (2026-10-09 to 10-13), 3.55 (2026-05-23 to 05-26) days |
| 730 days | 15,284 | 5.71 (2025-10-02 to 10-08), 5.64 (2025-05-07 to 05-12), 5.10 (2025-07-03 to 07-08) days |

The archive's own `Last-Modified` was twelve minutes after its newest
record (21:00:14 UTC): OSV writes the archive as records change.

**The lifetime: a week.** Go's advisories are published by Go's own
security team and GitHub's reviewers, several a day; their quiet
stretches are long weekends -- 3.8 days at the longest in the last year,
5.7 in the last two. Two days, the lifetime of OSV's archive of Debian,
would hold a scan to no verdict several times a year while OSV is
current; a week holds the longest of the last two years with room and
still tells a frozen export within a week.

## k3s's own records

Eleven affected entries name `github.com/k3s-io/k3s`; the script printed
the first ten ids, sorted, which are four records -- GitHub's
`GHSA-864f-7xjm-2jp2`, `GHSA-jxr7-mqhw-9p98` and `GHSA-m4hf-6vgr-75r2`
(named by several of their entries) and Go's `GO-2025-3646` -- and the
eleventh entry's id was not printed. A member's k3s, whose build
information names its main module of no version (`(devel)`), is held to
them only where the bill names it at the release its module pins
(`Wanted::module`, roadmap M15.69).

# 0135 -- How current each of the scan's feeds is, and how often each changes

**Date:** 2026-12-20
**Question:** Is the OSV archive `atomos scan` fetched still written, which
archive holds Debian 13's records now, what does reading it cost, and how
long does each feed's publisher leave its content unchanged -- the bound
past which a feed is frozen at its source (decision 0147)?
**Answer:** **`Debian:13/all.zip` is frozen since 2024-10-04 and still
served; `Debian/all.zip` holds every Debian release's records, rewritten
every three hours.** Read for twenty packages of a router, the frozen
archive gave 6,397 records, the live one 22,486. The live archive costs
1.7 to 1.9 s to read, against 0.85 s for the frozen one, at a peak of
304 MB. The publishers' longest gaps: the tracker's data 12.9 hours, FIRST
none in 365 days, NVD's recent changes two hours, CISA's catalogue 18
days -- so 2 days for every feed but CISA's, which gets 21.

---

## Input and hardware

The development machine (16 cores, Debian 13, Rust 1.100.1), loaded by
other builds throughout (load 5 to 7), every run under `nice -n 19`. The
feeds as their publishers served them on 2026-12-20 between 18:20 and
19:45 UTC, fetched with `curl` into a scratch directory; the timings from
a release build of `atomos_scan::feeds::osv::archive::read`, reading each
archive from the disk three times, of twenty source packages (`openssl`,
`openssh`, `linux`, `glibc`, `systemd`, `zlib`, `curl`, `busybox`,
`nftables`, `chrony`, `unbound`, `kea`, `zfs-linux`, `golang-1.24`,
`rustc`, `python3.13`, `perl`, `bash`, `coreutils`, `util-linux`).

## The two archives

| | `Debian:13/all.zip` | `Debian/all.zip` |
| --- | --- | --- |
| `Last-Modified` | Fri, 04 Oct 2024 15:53:24 GMT | Sun, 20 Dec 2026 18:03:36 GMT |
| Size | 42,996,718 bytes | 93,536,954 bytes |
| Entries | 28,999 | 81,664 (ZIP64: more than 65,535) |
| Inflated, all of them | 236,697,244 bytes | 321,036,116 bytes |
| Largest entry | 1,124,484 bytes | 67,502 bytes |
| Central directory | 1,870,889 bytes | 5,731,845 bytes |
| Newest `modified` of a Debian 13 record | 2024-10-04T14:58:33Z | 2026-12-20T18:00:07Z |
| Records kept for the twenty packages | 6,397 | 22,486 |
| Read (three runs) | 0.85 to 0.89 s | 1.70 to 1.95 s |

Every one of the 81,664 records says its `modified`. By the releases its
packages name, the live archive holds records of `Debian:3.0` to
`Debian:14`: 64,000 of `Debian:13`, 61,243 of `Debian:12` and 65,315 of
`Debian:14`, most of them records of the tracker's (`DEBIAN-CVE-*`,
69,188) that name several releases, each with its own fix. 290 are named
for a CVE, 207 are `DTSA`s, and three name a repository by its commits
alone. The newest records of Debian 13 were modified at 15:00:06 and
18:00:07 that day: OSV rewrites Debian's every three hours. Read for
Debian 12, the same archive kept 18,563 records in 2.09 s. The peak
resident memory of the process over four reads was 304,152 kB.

## How often each publisher writes

| Feed | Evidence | Longest gap seen |
| --- | --- | --- |
| Debian's tracker | the commits to `data/CVE/list` of `security-tracker-team/security-tracker` on salsa.debian.org, 6,000 from 2026-10-04 to 2026-12-20; the export's `Last-Modified` 35 minutes before the request | 12.9 hours (2026-10-04) |
| OSV's archive | the `modified` of the archive's Debian 13 records: every day from 2026-11-24 to 2026-12-20 has one, the newest two 3 hours apart | 3 hours, now |
| FIRST's scores | a `HEAD` of each daily file `epss_scores-<day>.csv.gz` of the 365 days before: 365 answered 200; the current file's `score_date` 2026-12-20T12:00:21Z | none missing |
| NVD | the `.meta` of `nvdcve-2.0-modified`, `lastModifiedDate` 2026-12-20T12:00:07-05:00, its file's `Last-Modified` 17:15:07 GMT; of the year feeds, 2026's 2026-12-20T03:00, 2025's and 2016's 2026-12-19T03:0x, 2002's 2026-11-12T03:02 | 2 hours (recent changes); a year's own feed weeks |
| CISA's catalogue | `dateReleased` 2026-12-18T19:46:51.5617Z (two days before); the days entries were added over its whole history, measured again on 2026-12-21: 518 days with additions from 2021-11-03, 1,861 entries | 26 days in its first winter (2021-12-15 to 2022-01-10); since 2022 at most 18 (2024-03-07 to 2024-03-25): 17 in 2022, 15 in 2023, 12 in 2025, 8 in 2026 |

A year's feed of NVD is rewritten only when one of its CVEs changes, so
its own date cannot tell a living publisher from a frozen one; the feed of
recent changes can.

## The freshness lifetimes

A feed is frozen at its source once its content is older than its
publisher was ever seen to leave it, with room for a late day: 2 days for
the tracker (4 times its longest gap), OSV (16 times), FIRST (twice its
daily rhythm) and NVD (24 times); 21 days for CISA, three more than its
longest quiet stretch since 2022 -- and five fewer than the 26 days of its
first winter, 2021-12-15 to 2022-01-10, the one gap of its history the
lifetime does not cover. A release mends entries between additions too, so
a quiet stretch of releases is no longer than one of additions; it may be
shorter. Room is what the tracker, OSV, FIRST and NVD have; CISA's is a
trade (decision 0147).

## How to measure again

```text
$ curl -sI https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip
$ curl -s https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.meta
$ cargo test -p atomos-scan --features network --test network
```

The network test fetches every feed from its publisher and fails where
one's content is older than its freshness lifetime; it passed on
2026-12-20 in 20.8 s.

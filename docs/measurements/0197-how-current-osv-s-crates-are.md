# 0197 -- What OSV's archive of crates.io holds, and how long it is left unchanged

**Date:** 2026-12-22
**Question:** What does OSV's archive of the `crates.io` ecosystem hold --
whose records, of which forms, with which ratings -- what of it must the
scan read to match a crate, and how long does OSV leave its content
unchanged: the freshness lifetime past which it is frozen at its source
(decision 0147)? And what does it say of the crates atomos's own programs
are built from?
**Answer:** **3,356 records, four megabytes: RustSec's 1,664, GitHub's
1,659, OpenSSF's 33 malicious crates.** Every record says when it last
changed; versions are SemVer but for ten written with two numbers
(`0.65`). GitHub rates every record of its own; RustSec holds 548 of its
records informational (293 unmaintained, 248 unsound, 7 notices); 130
records are withdrawn. Of GitHub's 1,556 standing records, 1,327 give a
CVSS vector and **229 a rating alone, 26 of them critical**; atomos's
scores of every vector agree with Red Hat's implementation. The content went at most **5.5 days** without a
record published or modified in the year to 2026-12-22 and **8.8 days**
in the two years: a freshness lifetime of **ten days**. None of the 305
crates of the workspace's lock is affected by any record, informational
ones included.

---

## Input and method

`https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip` as
OSV served it on 2026-12-22 at 11:54 UTC (`Last-Modified: Tue, 22 Dec
2026 09:48:46 GMT`, 4,174,771 bytes, an entry a record, 8,291,437 bytes
inflated, the largest 146,124), fetched with `curl` into a scratch
directory of its own and read by a Python script run isolated (`python3
-I`), which counted each form below. The index of `crates.io` for two
crates (`index.crates.io/sm/al/smallvec`) for what is yanked; and the
workspace's `Cargo.lock` at develop `73472ece6`, its 305 crates of
`crates.io`, held to every record by an evaluation of OSV's ranges written
for this measurement in Python, independently of atomos's.

## Whose records, and in which form

| | Records |
| --- | --- |
| RustSec (`RUSTSEC-`) | 1,664 |
| GitHub (`GHSA-`) | 1,659, of which 920 name a RustSec record of the same as an alias |
| OpenSSF's malicious packages (`MAL-`) | 33 |
| Withdrawn | 130 (GitHub 103, RustSec 27) |
| Without `modified` | 0 |
| Affecting another ecosystem as well | 184 records name two packages or more, among them NuGet's, npm's, Go's and PyPI's |

Ranges: 4,337 `SEMVER`, 205 `ECOSYSTEM`; events 5,005 `introduced`, 4,167
`fixed`, 247 `last_affected`; 339 affected packages list versions by name.
Of the versions in `crates.io`'s ranges and lists, all but ten are SemVer
2.0.0; the ten have two numbers (`0.65`, `0.9`, `1.72`, `0.20`). RustSec
writes its first version as `0.0.0-0`, the least version SemVer has, and a
fix as `0.10.1-0`, before every pre-release of 0.10.1. Pre-releases appear
in 213 events (`1.0.0-rc.1`, `2.0.0-alpha.16`).

**What a finding is rated by.** No record of RustSec's is rated by
RustSec in a field a scan can take without computing CVSS: 508 carry a
CVSS 3 vector, 111 a CVSS 4 one, 1,045 none. Every record of GitHub's
carries GitHub's own rating in `database_specific.severity` (`CRITICAL`
218, `HIGH` 592, `MODERATE` 646, `LOW` 203). Of the 2,700 records that are
neither withdrawn nor an informational advisory (526 are), the identities as a scan joins
them (a record and those its aliases name, however many steps apart):

| Kind | Records | A CVE | GitHub's rating |
| --- | --- | --- | --- |
| GitHub's | 1,556 | 1,175 | all |
| RustSec's | 1,111 | 663 | 671 |
| OpenSSF's | 33 | 0 | 1 |

So NVD rates a finding where it has a CVE and NVD has assessed it, and
GitHub's rating covers 1,556 of GitHub's and 671 of RustSec's
vulnerabilities besides; 191 of RustSec's records have neither a CVE, a
rating of GitHub's nor a vector, and 104 a vector alone. The table leaves
out the informational advisories, of which the scan reports the 247 that
say a crate is unsound: 57 of them have a CVE and a rating of GitHub's, 98
a rating alone, 3 a CVE alone and 89 neither -- findings of unknown
severity, unless NVD rates their CVE.

**GitHub's vectors and its word.** Of GitHub's 1,556 standing records,
1,327 give a CVSS vector in the record's `severity` -- 930 of version 3.x
alone, 289 of 4.0 alone, 108 of both -- and are rated `CRITICAL` 188,
`HIGH` 508, `MODERATE` 484, `LOW` 147. The other **229 give a rating
alone**: `CRITICAL` 26, `HIGH` 60, `MODERATE` 108, `LOW` 35. Those are the
findings GitHub's word alone ranks, and that hold no image back (decision
0287). GitHub's mirrors of RustSec's informational advisories are rated
too: the seven of unmaintained crates all `CRITICAL`, four of them by a
vector of 9.8 (`anymap`'s CVE-2021-38187, an incorrect cast, among them);
the three of notices `MODERATE` twice and `LOW` once.

**Scoring the vectors.** The archive holds 522 distinct vectors, RustSec's
and GitHub's: 11 of CVSS 3.0, 261 of 3.1, 250 of 4.0. With 600 more drawn
at random of a fixed seed -- 400 of 4.0, 100 each of 3.0 and 3.1, with
threat, environmental, supplemental and temporal metrics -- each was
scored by Red Hat's `cvss` library 3.6 (PyPI, run isolated from a scratch
directory; `crates/atomos-scan/data/cvss/make-scored.py`) and by atomos's
`atomos_scan::cvss`: the 1,122 scores agree. FIRST's reference
implementation of 4.0 (`cvss_score.js`, its repository's main branch of
2026-12-22) computes in floating point and rounds by `Math.round`, and a
port of it in the same order of operations gave two of them a tenth less
than Red Hat's -- `CVSS:4.0/AV:L/AC:H/AT:N/PR:N/UI:A/VC:L/VI:H/VA:N/SC:N/SI:N/SA:N`,
a vector of the archive, 5.6 for 5.7, and one drawn, 4.9 for 5.0: each a
score halfway between two tenths (5.65, 4.95), a hair below it in floating
point.
Red Hat's adds a millionth before rounding; atomos computes in whole
numbers -- every quantity of the scoring is of tenths -- and rounds half
up, as the specification's arithmetic does. No less severe MacroVector of
FIRST's table scores higher than the one it follows, so Red Hat's
counting only differences of nought or more changes nothing.

**Informational advisories** are written in the affected package's
`database_specific.informational`, its categories beside
(`memory-corruption` 317, `denial-of-service` 223, `malicious` 101): not
in the record's own `database_specific`, which holds RustSec's licence.

**Identities.** No RustSec record of no CVE has a GitHub record of the
same that names a CVE: where GitHub knows the CVE, RustSec names it too.
GitHub mirrors some of RustSec's informational advisories as records of
its own that say nothing of it: 179 of unsound crates, 7 of unmaintained
ones and 3 notices -- so whether a vulnerability is informational is read
of RustSec's record of it, not of each record.
OpenSSF's record of a malicious crate and RustSec's and GitHub's of it
alias each other (`MAL-2022-1`, `RUSTSEC-2022-0042`,
`GHSA-7pwq-f4pq-78gm`) and name no CVE.

## How long it is left unchanged

A record says only when it last changed, so the gaps between the moments
of an archive's records overstate how long the archive went unchanged:
a record modified twice keeps only its second moment. The moments taken
are therefore every record's `published` and `modified` together -- a
publication is never overwritten -- and the longest gap between two
successive ones is an upper bound on the longest time OSV left the
content as it was:

| Window before 2026-12-22 | Moments | Longest gaps |
| --- | --- | --- |
| 30 days | 320 | 1.6, 1.0, 1.0 days |
| 90 days | 1,162 | 2.2, 2.0, 1.6 days |
| 180 days | 2,159 | 3.1, 2.2, 2.1 days |
| 365 days | 3,167 | 5.5, 4.6, 4.2 days |
| 730 days | 3,919 | 8.8, 7.2, 6.2 days |
| 1,460 days | 5,545 | 16.7, 11.2, 11.0 days |

Taken from `modified` alone, the longest gaps of the last year are 8.7
days and of the last two years 18.6 days: the overstatement the
publications correct. The archive's own `Last-Modified` was three minutes
after its newest record: OSV writes the archive as records change, and a
fetch says nothing of whether they did.

**The lifetime: ten days.** The quiet stretches of crates.io's
advisories are the publishers' -- RustSec's and GitHub's reviewers over
holidays -- not OSV's export: 5.5 days at the longest in the last year,
8.8 in the last two (the turn of the year 2024/2025 and April 2025). Two
days, Debian's archive's lifetime, would hold a scan to no verdict every
few weeks while OSV is current; ten days holds the longest of the last two
years with room and still tells a frozen export within ten days, where
CISA's catalogue is given three weeks (decision 0147). Four years back,
the longest was 16.7 days (2023): when RustSec's publishing slows to that
again, a scan withholds its verdict for a day or more, which says so, and
this lifetime is measured again.

## Yanked versions

`smallvec` 0.6.3 to 0.6.9 and 1.4.0 are yanked from `crates.io`;
RUSTSEC-2021-0003 affects 0.6.3 to before 0.6.14 and 1.0.0 to before
1.6.1, and says nothing of what is yanked. No record of the archive does:
a version yanked is held to the ranges like any other.

## atomos's own crates

Of the 305 crates of `crates.io` in the workspace's lock, no record of the
archive -- vulnerability, informational or malicious, withdrawn records
aside -- affects a version held. A scan of an image of atomos's finds no
crate vulnerable today, as `cargo deny` and `cargo audit` on the lock
agree (the deps stage, against RustSec's own database).

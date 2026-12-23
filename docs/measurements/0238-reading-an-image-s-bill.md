# 0238 -- Reading an image's bill: the one CycloneDX reader against the scan's former

**Date:** 2026-12-23
**Question:** Roadmap M4.104 replaces the scan's tolerant reader of bills
(`atomos-scan/src/bill.rs`) with the product's one CycloneDX reader
(`atomos-security-documents`, decision 0281). Is the new reader slower than
the one it replaces on an image's bill, by how much and why, and what budget
holds it from here on?
**Answer:** **The new reader takes 1.2 to 1.4 times as long as the old one;
the SHA-256 of the document, which the old reader never took, is a fifth
of that.** On a bill of 3.1 MB the old reader took 10.7 to 11.3 ms (the
median of 101 rounds), the new 14.5 to 14.8 ms; on 8.6 MB, 29.0 against
39.4 to 39.8 ms. The digest of the document, which decision 0281's origin
requires, costs 1.6 and 4.3 ms of that. Without it the new reader takes 1.2
times as long: it keeps what the old one passed over -- every hash, a
component's type, its supplier, its references -- and counts the document
against its bounds. The budget held from here on is about twice the fastest
round measured: 30 ms for a bill of 4 MB, 80 ms for one of 11 MB, in a
release build (`tests/measurement.rs`, ignored as a measurement).

All runs are on atomos-build: 64 processors (AMD EPYC 9V45), kernel
6.12.122+deb13-cloud-amd64, a release build of the workspace's toolchain,
other gates sharing the machine.

## 1. The bills

No example image's bill was at hand, so the bills are generated in the
shape `atomos build` writes (`atomos_engine::sbom`): Debian packages, each
with a SHA-256, its supplier, its source package and one it is built using
as ancestors with `atomos:relation`, and programs atomos laid, each with
its crates within it, every crate with a SHA-256 and a scope.

| Bill | Packages | Programs | Crates each | Bytes |
| --- | --- | --- | --- | --- |
| small | 1,600 | 40 | 250 | 3,105,540 |
| large | 3,000 | 80 | 400 | 8,611,380 |

## 2. The old reader against the new

A scratch program held a copy of the old reader as it was on develop at
0442d3ba5f and the new one, read each bill 101 times with each, in turn,
and gave the median and the fastest round of each. The new reader is read
as atomos's (`Writer::Atomos`), as the scan reads its bills.

| Bill | Old, median (fastest) | New, median (fastest) | Ratio of medians | SHA-256 alone |
| --- | --- | --- | --- | --- |
| small, run 1 | 10.7 ms (9.7) | 14.5 ms (12.8) | 1.35 | 1.6 ms |
| small, run 2 | 11.3 ms (9.5) | 14.8 ms (12.0) | 1.31 | 1.6 ms |
| large, run 1 | 29.0 ms (26.9) | 39.4 ms (35.1) | 1.36 | 4.3 ms |
| large, run 2 | 29.0 ms (25.8) | 39.8 ms (35.3) | 1.37 | 4.3 ms |

An earlier form of the new reader took the digest on a thread of its own,
beside the parsing, and came to 1.05 (small) and 1.1 to 1.2 (large). It
was given up: starting a thread can fail, and `std::thread::scope` panics
when it does, so that a refused `clone3` or a process's limit of threads
would end the program that reads instead of giving it an error; and a
reader of no I/O starts no threads. A callgrind profile of the two readers
counted the same instructions for parsing; the rest of the difference is
the memory of what the new reader keeps.

## 3. The budget

`tests/measurement.rs` generates both bills with whitespace as a person
reads them -- 4,060,075 and 11,222,795 bytes -- and holds the fastest of 21
rounds to its budget. Its first run, in a release build: 11.2 ms and 32.6
ms, against budgets of 30 and 80 ms.

## 4. What was decided

The new reader is not "no slower than the reader it replaces", as the
roadmap row asked: on the medians above it takes 3.8 ms more on the bill of
3.1 MB (14.5 against 10.7, 14.8 against 11.3) and 10.4 to 10.8 ms more on
the bill of 8.6 MB (39.4 and 39.8 against 29.0), 1.6 and 4.3 ms of it the
digest decision 0281 asks for. The coordinator accepted the budget as
measured on 2026-12-23 (its ruling on the review of M4.104): a few
milliseconds on bills of several megabytes are negligible beside the
matching that follows, and a reader of no I/O starts no threads.

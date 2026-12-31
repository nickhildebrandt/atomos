# 0490 -- atomos-xml's adopted tokeniser against quick-xml 0.41.0

**Date:** 2026-12-28
**Question:** Decision D-20261227-1953-2 has quick-xml leave atomos for
atomos's own XML, and D-20261226-1648 asks adopted code to be at least as
fast as what it replaces. Is `atomos-xml` with its tokeniser adopted from
quick-xml 0.43.0 (roadmap M3.331) -- the whole document checked as UTF-8
once, every well-formedness rule of XML 1.0 and of Namespaces in XML 1.0
held, the namespaces resolved on the reader's own stack -- at least as
fast as `atomos-xml` on quick-xml 0.41.0's `NsReader`, as it was before,
on each kind of document atomos reads? And does it meet the verdicts of
the W3C's XML Conformance Test Suite?
**Answer:** **Yes, faster on every document in every round.** It reads
in 0.34 to 0.77 of the time it took before, in six rounds on two
machines; on the steadier of them, 0.50 to 0.52 on a Wayland protocol,
0.48 to 0.51 on an SVG picture, 0.58 to 0.62 on a settings schema and
0.65 to 0.72 on a document of every construct. It runs 23 % fewer
instructions over all four (1,827,333,353 against 2,375,955,870, each
counted twice, the same within 0.0002 %).
Every case of the W3C's release of 2013-09-23 that refers to no external
entity, 1,736 of XML 1.0 (fifth edition) and Namespaces in XML 1.0,
meets its verdict: each of the 951 not well-formed ones is refused, 330
for what XML or its namespaces forbid and 621 already for what the reader
refuses by design, before its own rules are reached.

---

## Input and hardware

- **Machines:** atomos-build8 (rounds 1 to 3) and atomos-build11 (rounds 4
  to 6), and atomos-build8 again for the count of instructions: build VMs
  of 64 cores each (as `vm-run.sh` says of each), Debian 13, Rust 1.101.0,
  the workspace's release profile (`opt-level = 3`, fat LTO, one codegen
  unit, overflow checks on) and its `-C target-cpu=x86-64-v3`; valgrind
  3.24.0. The processor was read on atomos-build19, a machine of the same
  pool, not on the two measured: 64 vCPU AMD EPYC 9V45, 251 GiB, kernel
  6.12.122+deb13-cloud-amd64. Shared machines: the load per core at the
  start of each run is said with it below.
- **Before:** the tree of develop `8e9f68344f1` (`git archive`), where
  `atomos-xml` reads through quick-xml 0.41.0's `NsReader` from a
  `&[u8]`, built in a target directory of its own, with this block's
  `tests/measured.rs` copied into it (the test asks only `read`, `Bounds`,
  `Element` and `Spaces`, which both trees have alike).
- **After:** the block `ownxml` as staged, `atomos-xml` on its own
  `src/read/`.
- **The documents**, the largest of each kind the workspace reads, and one
  made by the test:

| Document | File | Bytes | Elements |
| --- | --- | --- | --- |
| wayland.xml | `crates/atomos-wayland-protocols/protocols/wayland.xml`, a Wayland protocol: long texts and comments | 168,656 | 812 |
| weather-storm-large.svg | `crates/atomos-weather/data/resources/icons/scalable/status/weather-storm-large.svg`: many namespaces, long attributes | 23,979 | 54 |
| SystemMonitor.gschema.xml | `crates/atomos-system-monitor/data/de.ts13.atomos.SystemMonitor.gschema.xml`, a settings schema | 13,529 | 162 |
| made-10000.xml | 10,000 items, each a comment, an element in a declared namespace with three attributes (one prefixed, one with a reference), text with three references and a CDATA section | 1,434,557 | 10,001 |

## Method

`crates/atomos-xml/tests/measured.rs` holds both measurements, each
ignored (CONTRIBUTING.md §5d rule 33). The time: three passes to warm,
then 41 samples of the own time of the thread
(`atomos_testkit::own_time`: the clock less what the thread waited for a
processor), each over as many passes as fill 20 ms; a pass reads the
document into a tree and counts its elements. A row's figure is the
median sample. Before and after ran one after the other in each round,
before first, through `vm-run.sh`:

```
cargo test --release --locked -p atomos-xml --test measured -- --ignored --nocapture --test-threads=1
```

(before: the same in the base tree with `CARGO_TARGET_DIR` its own).

The instructions: the second test reads each document ten times; each
binary ran under valgrind's callgrind, twice, in turn:

```
valgrind --tool=callgrind --callgrind-out-file=/dev/null <measured binary> --ignored --exact each_document_is_read_ten_times_for_a_count_of_instructions --test-threads=1
```

The conformance: `crates/atomos-xml/tests/conformance.rs`, its ignored
test over the release downloaded from <https://www.w3.org/XML/Test/>
(`xmlts20130923.tar.gz`, SHA-256
`9b61db9f5dbffa545f4b8d78422167083a8568c59bd1129f94138f936cf6fc1f`):

```
ATOMOS_XMLCONF=<the release> cargo test --locked -p atomos-xml --test conformance -- --ignored
```

Since 2026-12-29 ([decision 0442](../decisions/0442-public-test-collections-pinned-laid-and-watched.md))
that ignored test is gone: the release is a row of atomos-suites' table,
laid by the stage, and `tests/w3c_suite.rs` reads every case of every
catalogue it includes (2,585), a document of a version 1.x read as one of
1.0; its counts are that test's, and the figures below are this
measurement's alone.

## Results

Median own time of one pass in ns, and its MB/s (10^6 bytes a second).

### Rounds 1 to 3, atomos-build8 (load per core at the start 1.29)

| Round | Document | Before | After | After / before |
| --- | --- | --- | --- | --- |
| 1 | weather-storm-large.svg | 104,548 (229.4) | 48,849 (490.9) | 0.47 |
| 1 | SystemMonitor.gschema.xml | 98,014 (138.0) | 52,826 (256.1) | 0.54 |
| 1 | made-10000.xml | 13,681,208 (104.9) | 10,570,045 (135.7) | 0.77 |
| 2 | weather-storm-large.svg | 136,655 (175.5) | 46,421 (516.6) | 0.34 |
| 2 | SystemMonitor.gschema.xml | 77,885 (173.7) | 51,894 (260.7) | 0.67 |
| 2 | made-10000.xml | 13,874,631 (103.4) | 10,669,549 (134.5) | 0.77 |
| 3 | weather-storm-large.svg | 92,093 (260.4) | 46,578 (514.8) | 0.51 |
| 3 | SystemMonitor.gschema.xml | 133,557 (101.3) | 49,925 (271.0) | 0.37 |
| 3 | made-10000.xml | 13,961,677 (102.7) | 9,717,628 (147.6) | 0.70 |

The before rows of the two small documents spread widely (their fastest
samples, 85,631 to 95,296 ns and 76,865 to 82,128 ns, much less); the
after rows hardly at all. wayland.xml was not yet among the documents.

### Rounds 4 to 6, atomos-build11 (load per core at the start 0.90)

| Round | Document | Before | After | After / before |
| --- | --- | --- | --- | --- |
| 4 | wayland.xml | 1,154,043 (146.1) | 581,312 (290.1) | 0.50 |
| 4 | weather-storm-large.svg | 109,049 (219.9) | 52,062 (460.6) | 0.48 |
| 4 | SystemMonitor.gschema.xml | 92,845 (145.7) | 53,914 (250.9) | 0.58 |
| 4 | made-10000.xml | 16,377,396 (87.6) | 10,926,441 (131.3) | 0.67 |
| 5 | wayland.xml | 1,075,189 (156.9) | 562,101 (300.0) | 0.52 |
| 5 | weather-storm-large.svg | 95,725 (250.5) | 49,040 (489.0) | 0.51 |
| 5 | SystemMonitor.gschema.xml | 86,343 (156.7) | 53,785 (251.5) | 0.62 |
| 5 | made-10000.xml | 16,009,511 (89.6) | 10,420,685 (137.7) | 0.65 |
| 6 | wayland.xml | 1,080,052 (156.2) | 549,266 (307.1) | 0.51 |
| 6 | weather-storm-large.svg | 99,068 (242.0) | 47,611 (503.6) | 0.48 |
| 6 | SystemMonitor.gschema.xml | 85,193 (158.8) | 52,190 (259.2) | 0.61 |
| 6 | made-10000.xml | 14,481,576 (99.1) | 10,379,055 (138.2) | 0.72 |

### Instructions, atomos-build8 (load per core at the start 1.08)

| Count | Before | After |
| --- | --- | --- |
| 1 | 2,375,955,870 | 1,827,333,353 |
| 2 | 2,375,959,397 | 1,827,333,313 |

After / before: 0.769.

### The conformance suite

1,736 cases of the release's catalogues of XML 1.0 and Namespaces in
XML 1.0 refer to no external entity. How they end, by the suite's type
-- read; refused for what the reader refuses by design (a document
type's internal subset, a reference to an entity it would declare, an
encoding but UTF-8, a version but 1.0); refused for another reason:

| Type | Read | By design | Other |
| --- | --- | --- | --- |
| not-wf | 0 | 621 | 330 |
| valid | 0 | 601 | 0 |
| invalid | 71 | 102 | 2 |
| error | 1 | 8 | 0 |

Every case meets its verdict: every not well-formed case is refused, and
no well-formed case of Namespaces in XML is refused but by design. A not
well-formed case refused by design -- 621 of them -- is refused before the
reader's own rules are reached, so it tests them not; the 330 refused for
another reason do. Every valid case declares its elements in an internal
subset, so none is read. The two invalid cases refused for another reason
are marked as no namespace's (`NAMESPACE="no"`) and break Namespaces in
XML, which the reader always holds. A second document type declaration, or
one inside or after the root element, is refused as no XML even where its
type is the one taken (production 22); counted again on 2026-12-28 after
that change, every figure above is the same. Of the release, only the
University of Edinburgh's cases may be redistributed as their files; the
test every gate runs holds those (`tests/fixtures/xmlconf/eduni.tar.gz`),
474 cases:

| Type | Read | By design | Other |
| --- | --- | --- | --- |
| not-wf | 0 | 26 | 62 |
| valid | 0 | 332 | 0 |
| invalid | 25 | 23 | 0 |
| error | 1 | 5 | 0 |

## Conclusion

The adopted tokeniser is faster than quick-xml 0.41.0 as atomos used it
on every document, in every round on both machines, by time and by
instructions; D-20261226-1648 is met with room. Where the time goes in
either was not profiled. It is measured again when the reader's tokeniser
changes, with the same file in a tree of the reader before it.

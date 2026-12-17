# 0100 — What an edit of a configuration file costs

**Date:** 2026-12-17
**Question:** The configuration editor ([decision
0101](../decisions/0101-the-configuration-editor.md)) reads a file with
`granit-parser`, plans an operation as one replacement of a range of the
text, and reads the result again to hold it to the intended change. What
does that cost on the largest configuration atomos has, against the line
editor `atomos admin` used before, which read no YAML and verified nothing?
The owner's standing rule asks for well under a millisecond per operation.
**Answer:** **A read costs about 0.7 ms on the largest file (17,290
bytes), and every operation about 0.8 ms more -- its verifying read by the
editor and by `serde-saphyr` included -- 1.4 ms with the read that opened
the file; measured under a load of 13 to 17 on 16 threads, at `nice -n
19`, so upper bounds.** Before the review's fix round, which added the
reader's own reading to every read and every verification (a value the
editor took for text that `serde-saphyr` reads as null was written and
passed), a read cost 0.25 ms and an operation 0.3 ms. The cost is
**linear**: a mapping of 100,000 keys, 1.6 MB, reads in 0.19 s, 1.5 times
the reader alone. The line editor took 15 to 43 us per change and verified
nothing: the difference is the two readings, which are the point.
---

## Input and hardware

AMD Ryzen 7 PRO 8700G (Zen 4, 8 cores, 16 threads), 60 GB of memory, Linux
6.12.121+deb13-amd64, rustc 1.100.1, `granit-parser` 1.3.0. The repository
at `0dd5b3f5` with the editor's block on it, after the review's fix
round; the rows marked *before the fix round* are the same tests on the
block as first handed over, the parser's own events and the line editor
measured then too. The machine was under other
load (several blocks' builds and tests beside it), and every run was at
`nice -n 19`: **the numbers are upper bounds.**

The file is the largest of the corpus the editor's tests walk,
`docs/schema/reference/reference.atomos.yaml`: 17,290 bytes, 908 parser
events with its comments. The line editor was measured on the reference
project, `docs/schema/reference/atomos.project.yaml` (17,039 bytes), the
file it edited.

## Method

**After**: the ignored test
`an_operation_on_the_largest_file_costs_well_under_a_millisecond` of
`crates/atomos-config/tests/edit.rs`, release build:

```text
cargo test --release -p atomos-config --test edit \
  an_operation_on_the_largest -- --ignored --nocapture
```

It reads the file 2,000 times, and 2,000 times reads it and makes one
operation: a value set (`keyboard`), a block inserted (an admission into
`users[0]`), an item removed (`packages[0]`), one appended (`packages`), a
key renamed (`locale`), a comment written (above `packages[1]`). The mean
of each is printed.

**Many entries**: the ignored test
`reading_a_mapping_of_many_entries_costs_time_linear_in_them` of the same
file, release: one mapping of 10,000, 50,000 and 100,000 keys, written as
a block and as one line of a flow mapping (the review's pathological
input), each read once by `serde-saphyr` into a JSON value, once by
`edit::read`, and one value set.

**The parser alone**: a program of one loop drawing every event of the same
file from `granit_parser::Parser::new_from_str`, 2,000 times, release.

**Before**: the line editor's `listed`, `admitted_in` and `removed_from`,
copied from `crates/atomos-cli/src/admin/mod.rs` at `0dd5b3f5` into a
program of their own, each run 2,000 times on the reference project,
release.

## Raw numbers

| What | Mean per run |
| --- | --- |
| A read (`edit::read`) | 667 to 753 us |
| An operation on a document read once (each of the six) | 782 to 1,640 us |
| A read and a set | 1.42 to 1.76 ms |
| A read and a block inserted | 1.44 to 2.03 ms |
| A read and an item removed | 1.42 to 1.73 ms |
| A read and an item appended | 1.41 to 2.51 ms |
| A read and a key renamed | 1.41 to 2.62 ms |
| A read and a comment written | 1.42 to 3.26 ms |
| *Before the fix round:* the parser's events alone | 172 us |
| *Before the fix round:* a read | 242 to 255 us |
| *Before the fix round:* a read and an operation (each of the six) | 529 to 568 us |
| *Before:* `listed` (an entry appended, as text) | 32 us |
| *Before:* `admitted_in` | 43 us |
| *Before:* `removed_from` | 15 us |

Three runs; the ranges are the three. The third, the quietest, gave a read
721 us, an operation alone 783 to 804 us, with its read 1.41 to 1.45 ms;
the outliers of the second run (1.6 ms for an append) are the machine's
load.

| Keys in one mapping | Shape | Bytes | `serde-saphyr` alone | `edit::read` | One set |
| --- | --- | --- | --- | --- | --- |
| 10,000 | block | 137,780 | 20 ms | 29 ms | 23 ms |
| 10,000 | flow | 127,784 | 13 ms | 20 ms | 27 ms |
| 50,000 | block | 777,780 | 66 ms | 101 ms | 108 ms |
| 50,000 | flow | 727,784 | 62 ms | 110 ms | 112 ms |
| 100,000 | block | 1,577,780 | 128 ms | 195 ms | 216 ms |
| 100,000 | flow | 1,477,784 | 125 ms | 188 ms | 203 ms |

The review measured 14.4 s for the read of 100,000 keys before the fix
round: a check for a key written twice that compared each key with every
other.

## What it means

- **An operation is two readings.** Planning it is a few microseconds;
  the rest is reading the result again -- by the editor, to place the
  next operation and to hold the comments to where they were, and by
  `serde-saphyr`, the reader `atomos validate` uses, to hold the values
  to what the editor meant. The second reading is what the review's
  first finding asked for, and it roughly tripled the cost.
- **Close to the owner's millisecond, not well under it.** Under this
  machine's load an operation costs 0.8 ms; on an idle machine less, by
  the factor the load costs (not measured here). A command changes a file
  a few times; the assistant's `--dry-run`, its plan and its validation of
  the project cost far more.
- **Where it would matter** -- a plan of hundreds of operations on one
  file -- they can be planned on one reading and verified once, by both
  readers, at the cost of the one replacement each makes now; and the
  reader's reading (`meaning::agreed`) could borrow its strings instead of
  copying them. Neither is built: no caller makes more than a handful of
  operations on one file.
- **Linear.** 10 times the keys cost 7 to 9.5 times the time; the editor's
  read is 1.5 times the reader's own.

## What is not measured here

- An idle machine: every number here is an upper bound under other load.
- The atomic write of several files (`edit::replaced`), whose cost is the
  disk's: a write and a sync per file, a journal, a rename, and a sync per
  directory.

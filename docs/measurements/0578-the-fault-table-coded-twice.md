# 0578 -- The fault table coded twice

**Date:** 2026-12-31 (block ledgerbackfill; roadmap M0.711)
**Question:** The study qualityconcept classified the 468 faults mended
on `develop` from 2026-12-10 to 2026-12-28 by four readers in parallel
against one taxonomy, spot-checked 20 rows and measured no agreement;
work the size of a class -- the race classes, the policy tables, the
protocol models -- rests on the shape of its matrix of classes against
finders. How far does a second, blind coding of its rows agree with the
first, column by column, and does the matrix's shape stand? And how many
faults since 2026-12-13 escaped by §7a rule 14's list of finders, and how
many by the escape ledger's own definition of places, against what the
ledger holds?
**Answer:** **The class stands; the finder, and with it the escape
verdict, does not.** Of fifty fixes drawn by seed and coded again from the
commits alone, in the ledger's words, the class agrees with kappa 0.69
(standard error 0.07), the kind that should have found the fault 0.49
(0.08), the finder 0.35 (0.10) -- 0.51 (0.14) on the sixteen both coders
could name -- and whether the fault escaped 0.25 (0.12). Either coder left
the finder unknown for half the fifty (the study 27, the second coding
25), and they disagree on which half. Rule 14's list gives 34 rows of
product faults since 2026-12-13, 33 faults (ESC-3 and its mend are two
rows); the study's report said 31, the rows less its three without a
commit (ESC-2, ESC-3, ESC-5). The ledger's places
give 109 escapes among the 260 faults whose finder and should-find are
known, 191 not judged. The ledger now holds 29 of the 34 -- 6 it held
before, 23 entered as ESC-26 to ESC-48 -- and 5 were read and judged no
escape; 81 of the 109 it does not hold, 4 of them among those 5, the
other 77 unread and named in [`unread.tsv`](0578-the-fault-table-coded-twice/unread.tsv).
These figures are of the 36 entries the record read, and of no entry
written after it: ESC-1 to ESC-7, ESC-10, ESC-11, ESC-14, ESC-17,
ESC-18, ESC-23 and ESC-26 to ESC-48 -- the numbers between them other
blocks hold (ESC-24 and ESC-25 testaudit1's), and an entry another
block writes at one of them, or after ESC-48, moves none of them.

---

## Input

- **The study's table**, [`faults.tsv`](0578-the-fault-table-coded-twice/faults.tsv),
  as strand D of the study qualityconcept wrote it (2026-12-28): one row a
  fault -- 445 fix commits and 23 faults without one (entries of the
  ledger, findings of archreview, chance reds) -- with its class, where it
  was (product, test, both, ci, docs, unknown), its finder, what should
  have found it, the study's own escape verdict, its confidence and a
  note.
- **The second coding**, [`recoded.tsv`](0578-the-fault-table-coded-twice/recoded.tsv):
  fifty of the fix commits, each read from `git show` alone -- its message
  and its diff, nothing of the study -- by one reader, a helper of the
  block given the ledger's vocabulary and no other text, who wrote its
  type, trigger, impact, class, finder, should-find and subject in the
  words of `atomos_conformance::faults`, `unknown` where the commit does
  not say what found it, with a confidence and the evidence.
- **The ledger**, [`docs/escapes.md`](../escapes.md), as this block
  leaves it.
- **The unread**, [`unread.tsv`](0578-the-fault-table-coded-twice/unread.tsv):
  the 77 faults since 2026-12-13 that escaped by the places, which the
  ledger does not hold and no lane has read, each with its day, finder,
  should-find and where the fault was in the study's words, in the
  study's order; `fault_table` derives the list from the two others and
  holds this file to it.

## Method

- **The sample.** The 445 commit rows ranked by the SHA-256 of
  `20261231:<hash>`, the fifty lowest taken, in that order -- the draw the
  review assurance-r12 used for its own sample, with this block's seed.
  The 23 rows without a commit cannot be read from a commit and are not
  drawn.
- **The study's words in the ledger's**, one table each, in the test
  `crates/atomos-ci/tests/fault_table.rs` (`class_of`, `kind_of`):
  - the class: a fault whose `where` is `test` or `ci` is `test-and-ci`,
    as the vocabulary has the tests' and the CI's own faults a class of
    their own, whatever their kind; `env` is `environment`, `security`
    `security-policy`, `perf` `performance`; the study's `build` and `ui`,
    which the vocabulary lacks, are `integration` and `logic`; `none` is no
    fault. Read literally, without the first rule, the class agrees with
    kappa 0.55, 20 disagreements against 13: 10 of them the study's
    `race`, `resource` or `integration` of a fault of the test harness,
    which the second coding called `test-and-ci`.
  - the kinds: a QEMU test is `acceptance`, a flake `chance-red`, a
    measurement after the landing `audit`, the laptop `hardware`, a
    performance gate `budget`, fault injection `fault-injection`, an
    upgrade `update`, the long run `endurance`; `unknown`, `n/a` and
    `none` are no kind.
- **Agreement** is Cohen's kappa, `(p_o - p_e) / (1 - p_e)`, with Cohen's
  large-sample standard error `sqrt(p_o (1 - p_o) / (n (1 - p_e)^2))`
  ([`atomos_statistics::Agreement`](../../crates/atomos-statistics/src/agreement.rs)),
  over every label of both coders, `unknown` and `n/a` among them. The
  escape verdict is each coding's own: escaped where its finder acts at a
  later place than its should-find, `unknown` where either is no kind.
- **The escapes since 2026-12-13**, over the study's 451 rows of that
  window: by rule 14's list as it stood (the brief's filter), a finder of
  `stage3`, `laptop` or `owner` and a `where` of `product` or `both`; by
  the ledger's places, a finder at a later place than its should-find
  (`atomos_conformance::faults::Kind::place`). A fault is held where an
  entry's id is its row's (the study's rows `ESC-2`, `ESC-3`, `ESC-5`) or
  an entry's `Seen in` names its fix as what mended it
  (`atomos_conformance::escapes::mended`).
- **The backfill:** each of the 34 rows of rule 14's list read from its
  commit, the briefs and reports it names, and entered in the ledger's
  words where it escaped and the ledger did not hold it.

## Hardware and command lines

Nothing here is a time: the figures are counts over the two tables, the
same on any machine. They are computed, and held to this record, by

```
cargo test --locked -p atomos-ci --test fault_table
```

on a build VM.

## Raw numbers

### The agreement

| Column | Items | Agreed | Kappa | Standard error |
| --- | --- | --- | --- | --- |
| class | 50 | 0.740 | 0.690 | 0.074 |
| finder | 50 | 0.540 | 0.354 | 0.099 |
| finder, both known | 16 | 0.562 | 0.507 | 0.140 |
| should-find | 50 | 0.540 | 0.492 | 0.078 |
| escaped | 50 | 0.540 | 0.248 | 0.115 |

The class's marginals in the second coding: `test-and-ci` 15, `race` 7,
`logic` 7, `security-policy` 5, `integration` 4, `environment` 4,
`resource` 3, `parse` 3, `performance` 2.

**The disagreements, read.**

- *The class* (13 of 50): no pair recurs more than twice. The study's
  `logic` the second coding called `environment` twice (a build on
  another computer made a second vault; ZFS gave a dataset's top to root),
  and `integration` twice; `security-policy` against `integration` or
  `test-and-ci` twice (a BIO that did not report a stream's end; an exit
  status a claim took for a handshake) -- the vocabulary's
  `security-policy` is a verdict of a policy, narrower than the study's
  `security`; `performance` against `race` once (a poll where a wait on
  the bus belonged).
- *The finder* (23 of 50): 8 where the study said `unknown` and the second
  coding named one from the commit (a property test, the flakes stage, a
  later block, the compiler, stage 3), 7 the other way round; 4 where the
  study said a QEMU test or a reading and the second coding a later block,
  a kind the study's taxonomy lacked; 2 where the study's `review` was a
  reading after the landing (`audit`); 1 the flakes stage against a red by
  chance. The commits rarely say what found the fault, and each coder
  inferred it now and then where the other did not.
- *The should-find* (23 of 50): 10 where the second coding named the
  `flakes` stage, a kind the study's taxonomy lacked, for a race the study
  said a unit test, a QEMU test, a model or a review should have found;
  the rest one kind apart (`integration` against `unit` three times and
  against `acceptance` or `review`, `acceptance` against `unit` or
  `fault-injection`).

### The escapes since 2026-12-13

| | Faults |
| --- | --- |
| rows of the window | 451 |
| rule 14's list (finder stage 3, laptop or owner; product or both) | 34 |
| held by the ledger before this block | 6 (ESC-1 by e59da04898e, ESC-2, ESC-3 and its mend 88a4aa6c900, ESC-4 by 6f34058a87a, ESC-5) |
| entered by this block | 23 (ESC-26 to ESC-48; of 11278aa5165 the keyring's accept loop, not testd's claim the same fix mended, a fault of the tests alone) |
| read and judged no escape | 5 |
| escaped by the ledger's places | 109 |
| not judged (finder or should-find no kind) | 191 |
| escaped by the places and not held | 81: 4 of the 5 above, 77 unread (`unread.tsv`) |

The 5 judged no escape: `bceb85f7326`, the pointer plane's 270 mW, which
only the laptop's hardware tests could show and found (its finder and
the kind that should have found it both `hardware`); `b12a7db5617`, an
example's build, and `8978a9a6da0`, a guard test, each found by QA's
feature tier before its block landed; `aaf97c71dfc`, the owner's change
of decision 0274, which the owner had proposed and which mended no fault
of code that was in use; `2f676f3fe99`, the lock's path for a list older
than Q-375, a compatibility decision 0082 ruled out and `acd154f6a70`
removed. The 77 unread are, by the study's finder, 47 flakes, 18 stage-3
reds, 9 measurements and one each of the laptop, the owner and fuzzing;
by where the fault was, 39 the test harness's own, 6 the CI's, 15 the
product's, 8 both and 9 unknown.

## Conclusion

- **The matrix's rows stand; its cells do not.** The class is coded
  alike well beyond chance (kappa 0.69, substantial by Landis and Koch's
  reading), so the classes' sizes -- races and the tests' own faults the
  largest -- are not one reader's view. The finder agrees fairly (0.35)
  and the escape verdict, which rests on it, barely (0.25): the study's
  rates of escape by class ("race 81 % late") are not reproducible from
  the commits, and with half the finders unknown to either coder they
  cannot be. Work sized by a class's escape rate rests on the trailers
  that name the finder from 2027-01-01 (roadmap M0.555), not on this
  table.
- **Two kinds the study lacked change the should-find**: the `flakes`
  stage and a later block. A race the study said a unit test should have
  found is, in the ledger's words, the flakes stage's to find.
- **Two definitions gave 34 and 109.** The ledger now has one, the
  places' (CONTRIBUTING §7a rule 14 as amended by this block); the 77
  unread escapes, each named in `unread.tsv` with its date, finder,
  should-find and where the fault was, are the coordinator's to size:
  no row carries them yet (roadmap M0.712 carries the 23 entries' open
  parts alone).

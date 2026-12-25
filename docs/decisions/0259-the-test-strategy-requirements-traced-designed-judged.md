# 0259 -- The test strategy: every test verifies a written requirement, by a named technique, against a named oracle, to the depth its risk demands

**Date:** 2026-12-22 · **Status:** amended; accepted 2026-12-22 as the builder's
framework within the owner's brief (voice, about 10:30: "everything tested
the way it professionally, academically, scientifically belongs"; about
10:35: every quality characteristic, in depth; the coordinator's additions
of about 10:40; 11:25: the specification is the structural memory of every
decision, old ones and amendments included; 05:29 CET, which the
coordinator's note gives as 13:58: construction instead of absence
checks, section 14; at intake, the coordinator:
one registry of bare ids, the trace form `Verifies: <id>`, and the
desktop rulebook's R-ids as the desktop's requirement ids, section 1),
phase 1 of three: the
framework is written, the specification of requirements and the audit of
every test (phase 2, roadmap M0.129, M0.130) and the gates (phase 3, M0.131
to M0.133) are not built yet. The three questions it put to the owner
(Q-642, Q-643, Q-644) are answered ([below](#the-owners-questions)); section
9 as **amended 2026-12-22** by the owner's answer to Q-643; section 6
**amended 2026-12-23** by the coordinator's reading of "persistent data" and
"a gate"; section 8 **amended 2026-12-31** by the reviews norms-r15 and
assurance-r12 (roadmap M0.711); section 11 **amended 2026-12-31** by the
coordinator's rulings eval-1 (a) and ctx-1 (a) ·
**Amends:** [0059](0059-the-test-strategy.md) and Q-516, as section 13
lists: what each test must establish and the depth by integrity level are
added to 0059's stages; sanitizer runs and bounded proofs would join
fuzzing and mutation outside the stages; endurance is Q-266's long run
(M0.78), its resources judged by their slope, on a build VM as Q-516 has
every machine booted; and §5c's guard that what is removed stays
removed (roadmap M1.8), which section 14 reverses, subject to the
owner's confirmation (his list's item 1.1; 0279), given 2026-12-23 · **Measured:**
[0182](../measurements/0182-the-tests-sampled-region-coverage-and-asan-on-stable.md) ·
**Part:** [0279](0279-the-rules-and-checks-of-the-test-strategy.md),
the rules and checks that hold the project's standards: one registry of
ids, check classes, budgets and expiring debt (the coordinator, R8-4:
this record is the parent of verification) · **Paragraphs:** §5c, §7,
§7a (new), §10 · roadmap M0.128 to M0.142, M0.155 · [the
escape ledger](../escapes.md) · **Amended by:** [0358](0358-what-stops-a-landing.md), 2026-12-25
(section 9: the quarantine's proof on a commit of the base's history,
its last day seven days after entry, security refused by the registry
class); [0424](0424-how-a-change-lands.md), 2026-12-28 (section 9: the list honoured by the
landing's verdict, a run whose every failure is classified exits 2 and
lands; past its last day a row holds only the landings that change its
test's crate); the coordinator's ruling of 2026-12-31 06:45 on
assurance-r14 D3 (D-20261231-0645-6; section 10: a confined helper's own
tests judged by stage 2 alone, counted by the sanitizers' job under that
cause)

## Context

### What the owner asked

Some tests read as "oddly specific": tests that exist because one thing
once happened, and test only that, with no visible method behind them. The
owner asked for a test strategy with a requirements framework, grounded in
the standards and the literature, covering every quality characteristic,
and for an audit of every test against it.

### What atomos has (develop at b38da90c7, 2026-12-22)

- 110 crates, 12,380 `#[test]` functions, 340 `proptest!` blocks, 270
  oracle tests (`#[ignore = "an oracle: ..."]`), 20 measurements run by
  hand, 73 QEMU acceptance tests and 183 fuzz targets.
- A level hierarchy L1 to L4 (§7); a table of external oracles, the tool
  that reads a file judging it (§7); every line covered (§7, the owner's
  decision of 2026-12-05); mutants of all the code on the router's VM
  (0059); the `flakes` stage (M0.100); claims with negative counterparts
  and breakers (§7); the module contract (§7); expectations derived from
  every schema field, held complete both ways
  ([unassertable fields](../unassertable-schema-fields.md)); the test
  kinds of each crate, every kind or the reason for its absence
  ([test-kinds](../test-kinds.md)); the desktop rulebook's numbered rules
  ([rules](../desktop/rules.md)).

What none of these says is *what a test verifies*. No test names a
requirement, and no gate can tell a requirement that no test verifies.

### What the tests are, measured

Measurement 0182 drew 60 of the 12,380 tests uniformly at random, with a
seeded generator, and had each read whole by a reader who had written
none of them, against categories fixed before the first test was read:

| Verdict | Tests |
| --- | --- |
| sound: a requirement, a technique and an oracle that decides | 55 |
| a weak oracle: a plausible wrong output passes | 4 |
| one case standing for a class it does not test whole | 1 |
| oddly specific, tautological or redundant | 0 |

With none of 60 oddly specific, their share is below 5 % at 95 %
confidence (the rule of three); the weak oracles are 6.7 %, 2.6 % to 16 %
at 95 %. The requirement each verifies was written in a decision for 20,
in a page of `docs/` for 20, in the roadmap or CONTRIBUTING for 4, and
**in the code's rustdoc alone for 16**. The 26 places in test code whose
comments cite an incident, the population most likely to hold incidental
tests, were read the same way: 14 sound tests whose comment states the
rule first and cites the incident as its evidence, 2 single cases of a
class, 10 comments of a harness or a fixture, none oddly specific; but a
cited commit hash of a stage-3 run leads nowhere in the repository, and
one incident is told in up to three places. The reading has limits the
measurement states -- one reader, a uniform draw in which the newest
tests weigh no more than the oldest, the window tests outside the
population -- and phase 2 reads every test.

So the suite is not, on this evidence, a collection of incidental tests;
it is a sound suite whose method nobody can see. The defects the
framework has to remove are of another kind:

1. **A requirement no gate holds.** The desktop rulebook's R16.3 and
   R22.9 bound an app to 150 MiB PSS with a typical document and a warm
   start of 220 ms. The ports' pages recorded both exceeded on the build
   VM's software renderer and left the verdict to hardware ("fails on the
   build VM's llvmpipe (236.6 ms warm, 167.1 MiB), as upstream does",
   [the Calculator's](../desktop/ports/calculator.md)); no test held them.
   On the test laptop on 2026-12-22 the apps measured 141 to 304 MB PSS
   ([ESC-2](../escapes.md)).
2. **A requirement nobody wrote.** On the same laptop the whole desktop
   drew on the processor: the compositor's sandbox granted logind's
   `card0` and no render node, so Mesa fell back to software rendering,
   and nothing required, tested or logged which renderer the compositor
   used ([ESC-1](../escapes.md)).
3. **Oracles too weak** (4 in 60): a bounding box that cannot tell three
   quarters of a disc from the whole; a property test whose assertion is
   reached by almost no generated input.
4. **Requirements written nowhere but the code** (16 in 60): verifiable,
   but neither reviewable nor traceable to what the owner decided.
5. **Error paths untested where the line is covered.** Line coverage
   counts a line run once; a `?` whose error is never taken, an operand of
   `&&` never evaluated and an `else` folded onto its line all pass it. On
   three crates at 99.87 % of lines, 7 regions in files whose every line
   is covered were never run, each a `?` whose error no test takes.

### What a stable toolchain gives (§2: never beta, never nightly)

Measured with Rust 1.100.1 (measurement 0182) and read at the sources:

- **Line, region and function coverage** are stable (`-C
  instrument-coverage`). On a two-function crate whose test runs
  `signed && trusted` with `signed` false and an `if` folded onto one
  line, lines are 100 % and regions 88.24 %.
- **Branch coverage** is unstable (`-Zcoverage-options=branch`), and
  **MC/DC instrumentation was removed from rustc** in August 2025
  ([rust-lang/rust#144999](https://github.com/rust-lang/rust/pull/144999));
  a 2026 project goal plans an unstable version first
  ([goal](https://goals.rust-lang.org/2026/mcdc-coverage-support.html)).
  Ferrocene's specification team names the lack of MC/DC tooling as what
  keeps the stricter certification level out of reach
  ([notes](https://hackmd.io/@rust-fls-team/SJuMdxUdZe)).
- **Sanitizers** are unstable as flags
  ([#123615](https://github.com/rust-lang/rust/issues/123615)), but the
  Tier-2 target `x86_64-unknown-linux-gnuasan`
  ([#149644](https://github.com/rust-lang/rust/pull/149644), since 1.95)
  ships a standard library built with AddressSanitizer through rustup;
  on 1.100.1 it reported a read after free with no `-Z` flag. `-gnutsan`
  and `-gnumsan` are distributed beside it, not measured: MemorySanitizer
  needs every linked library instrumented, and atomos links Debian's C
  libraries (§3), so it would report false findings; ThreadSanitizer does
  not see inside an uninstrumented library.
- **Miri** is nightly alone, and of foreign calls runs only what it
  shims: seven Linux system calls through `libc::syscall`, and a few of
  the C library's wrappers. atomos's `unsafe` lives in five crates, almost
  all of it in `atomos-syscall`'s calls of the kernel (`ioctl` among them)
  and in foreign libraries, outside what Miri executes.
- **Kani** compiles with a toolchain of its own: 0.68.0 pins a nightly,
  and its change of 2026-12-20 (PR #5347) moves to stable releases with
  `RUSTC_BOOTSTRAP=1`, which unlocks unstable features on a stable
  compiler -- §2's prohibition in substance. Harnesses under
  `#[cfg(kani)]` leave the stable build untouched.
- **loom** and **shuttle** are ordinary libraries on stable, used through
  a `--cfg`; both require the code's `std::sync` types to be swapped for
  theirs under that `cfg`.

## Research

### Standards

- **ISO/IEC/IEEE 29119** (part 1 2022; parts 2, 3 and 4 2021; part 5
  2024). Part 2 is a risk-based process: "Testing is a key approach to
  risk treatment" (introduction); product risk (3.12) is "risk that a
  product can be defective in some specific aspect of its function,
  quality, or structure". Part 4 names the design techniques this
  decision uses -- equivalence partitioning (5.2.1), classification
  trees (5.2.2), boundary values (5.2.3), syntax testing (5.2.4),
  combinatorial testing (5.2.5), decision tables (5.2.6), cause-effect
  graphs (5.2.7), state transitions (5.2.8), scenarios (5.2.9), random
  testing (5.2.10), metamorphic testing (5.2.11), requirements-based
  testing (5.2.12); statement, branch, decision, condition, MC/DC and
  data-flow coverage (5.3); error guessing (5.4.1) -- and its process
  TD1 to TD4: a test model, its coverage items, test cases, procedures.
  The 2021 edition replaced "test conditions" with "test models". Part 3
  documents the strategy (7.2.7), the risk register (7.2.6) and the
  traceability of test models and cases (8.2.7, 8.3)
  ([29119-4 preview](https://cdn.standards.iteh.ai/samples/79430/28673d807f0b43a19747f0d4de5fdb44/ISO-IEC-IEEE-29119-4-2021.pdf)).
- **ISO/IEC 25010:2023**, nine characteristics of product quality and 40
  subcharacteristics: functional suitability, performance efficiency,
  compatibility, interaction capability (formerly usability), reliability,
  security, maintainability, flexibility (formerly portability) and safety
  (new); new subcharacteristics among them inclusivity,
  self-descriptiveness, resistance and scalability; quality in use moved
  to ISO/IEC 25019 ([preview](https://cdn.standards.iteh.ai/samples/78176/13ff8ea97048443f99318920757df124/ISO-IEC-25010-2023.pdf)).
- **ISO/IEC/IEEE 29148:2018**: a requirement is necessary, appropriate,
  unambiguous, complete, singular, feasible, verifiable, correct and
  conforming (5.2.5); a set is complete, consistent, feasible,
  comprehensible and able to be validated (5.2.6).
- **EARS** (Mavin, Wilkinson, Harwood, Novak, RE 2009,
  [doi:10.1109/RE.2009.9](https://doi.org/10.1109/RE.2009.9)): five
  patterns -- ubiquitous (`The <system> shall <response>`), event-driven
  (`When <trigger>`), state-driven (`While <state>`), unwanted behaviour
  (`If <condition>, then`) and optional feature (`Where <feature is
  included>`) -- and their combinations, against eight defects of prose
  requirements: ambiguity, vagueness, complexity, omission, duplication,
  wordiness, implementation and untestability.
- **DO-178C** and its predecessor: structural coverage by level -- MC/DC
  for level A, decision coverage for A and B, statement coverage for A to
  C (Hayhurst et al., NASA/TM-2001-210876, p. 8); requirements-based
  tests, and coverage as an analysis of their thoroughness, "a measure,
  not a method or a test" (§2.2), whose gaps are closed by better tests,
  better requirements, or the removal of extraneous code. ISO 26262-6
  table 9 and IEC 61508-3 table B.2 grade statement, branch and MC/DC
  coverage by integrity level the same way. DO-330 qualifies a tool whose
  failure could let an error through -- the role of every check's
  breakers in §10.
- **Ferrocene** qualifies the Rust compiler under ISO 26262 and IEC 61508
  by annotating tests with the stable IDs of the specification's
  paragraphs (`// ferrocene-annotations: fls_...`), generating the
  traceability matrix, requiring full coverage with every untestable
  requirement an explicit exception, counting only tests that ran, and
  refusing an annotation that names no paragraph
  ([method](https://public-docs.ferrocene.dev/main/qualification/evaluation-report/rustc/method.html),
  [traceability](https://public-docs.ferrocene.dev/main/qualification/report/requirements-traceability.html)).

### Literature

- **Oracles.** Barr, Harman, McMinn, Shahbaz, Yoo, "The Oracle Problem in
  Software Testing: A Survey", IEEE TSE 41(5), 2015: specified, derived
  (pseudo-oracles, metamorphic relations), implicit and human oracles.
  Chen et al., "Metamorphic Testing: A Review", ACM CSUR 51(1), 2018.
  McKeeman, "Differential Testing for Software", DTJ 10(1), 1998.
- **Combinations.** Kuhn, Wallace, Gallo, IEEE TSE 30(6), 2004, table 1:
  two-way interactions triggered 70 % to 97 % of the faults studied,
  three-way 89 % to 99 %, and none needed more than six; NIST SP 800-142.
- **Mutation and coverage.** Just et al., FSE 2014: mutant detection
  correlates with real-fault detection more strongly than statement
  coverage; 73 % of real faults coupled to mutants. Inozemtseva and
  Holmes, ICSE 2014: coverage is "not strongly correlated" with
  effectiveness once suite size is controlled and "should not be used as
  a quality target". Petrovic and Ivankovic, ICSE-SEIP 2018 and ICSE 2021:
  mutants shown at review make developers write more tests, and are
  coupled with real faults. Kaminski, Ammann, Offutt, AST 2011: a test set
  adequate for the full set of relational-operator-replacement mutants
  satisfies the weakest MC/DC (citing earlier work), and no logic
  criterion subsumes that set; cargo-mutants makes a subset of those
  mutants, so the result does not carry over to it, and none is known for
  logical-operator mutants.
- **Flaky tests.** Luo et al., FSE 2014: asynchronous waits 45 %,
  concurrency 20 %, order dependency 12 % of the causes. Parry et al.,
  ACM TOSEM 31(1), 2021, a survey of 76 papers. Google: about 1.5 % of
  test runs flaky (Micco, 2016), quarantine with a bug filed.
- **Performance.** Georges, Buytaert, Eeckhout, OOPSLA 2007; Kalibera and
  Jones, ISMM 2013 (repetitions dimensioned per level, an effect-size
  interval for the ratio); Mytkowicz et al., ASPLOS 2009 (environment size
  and link order reverse conclusions); Chen and Revels 2016; Daly et al.,
  ICPE 2020 (change-point detection).
- **Crash consistency and distribution.** Pillai et al., OSDI 2014
  (ALICE: 60 vulnerabilities in 11 applications from crash states built
  from a recorded trace); Mohan et al., OSDI 2018 (CrashMonkey: a crash
  right after each persistence point, bounded and exhaustive); the
  kernel's `dm-log-writes` and xfstests' generic/482; Kingsbury and
  Alvaro, PVLDB 14(3) (Elle); FoundationDB's deterministic simulation
  (SIGMOD 2021); Alquraan et al., OSDI 2018 (136 partition failures in 25
  systems, most from isolating one node).
- **Defects.** Chillarege et al., "Orthogonal Defect Classification", IEEE
  TSE 18(11), 1992: eight defect types, each missing or incorrect, and the
  trigger that let a defect surface; a field distribution of triggers
  unlike the test distribution shows a gap in the test environment.
- **Statistics of rare events.** Hanley and Lippman-Hand, "If nothing goes
  wrong, is everything all right?", JAMA 249(13), 1983: no event in n
  independent trials bounds its probability below 3/n at 95 %.
- **Usability and accessibility.** Nielsen's ten heuristics and heuristic
  evaluation by three to five evaluators, each alone (a single evaluator
  finds about 35 % of the problems); Wharton et al.'s cognitive
  walkthrough, 1994; ISO 9241-11:2018 and 9241-110:2020; WCAG 2.2 (1.4.3,
  1.4.11, 2.1.1, 2.4.3, 2.4.7, 4.1.2) and WCAG2ICT for software that is
  no web page.
- **Threats.** STRIDE (Microsoft SDL) and Shostack's four questions;
  attack trees (Schneier, 1999).

### Practice of mature projects

- **SQLite** ([testing](https://www.sqlite.org/testing.html)): four
  independent harnesses, test code 590 times the library; 100 % branch
  and MC/DC; out-of-memory and I/O errors injected at the Nth call for
  N = 1, 2, 3, ... until the operation completes, once and persistently;
  crash tests reordering unsynced writes; mutation of every branch of the
  compiled code; "a bug is not considered fixed until new test cases that
  would exhibit the bug have been added".
- **Linux** (KUnit, kselftest, syzbot, KCSAN, the fault-injection
  framework with `fail-nth`); **systemd** (unit tests, `TEST-*` under
  mkosi in QEMU, OSS-Fuzz, ASan and UBSan on every pull request);
  **Chromium** (sanitizers, ClusterFuzz, LUCI's flake clusters, Pinpoint's
  Mann-Whitney and Kolmogorov-Smirnov with three outcomes); **Mozilla**
  (intermittents filed per test with a triage owner; performance alerts
  above 2 % backed out after one business day); **Google** (test sizes by
  resources, hermetic tests, "test behaviours, not methods", voluntary
  coverage levels, mutation for safety-critical code); **seL4** (a proof,
  with its stated assumptions); **AWS** (Kani on Firecracker, and on
  s2n-quic, whose harnesses run as fuzz tests and as proofs); **rustls**
  (BoringSSL's suite as an oracle); **regex** (one corpus against every
  engine); **Debian** (reproducible builds varied in about twenty
  dimensions, diffoscope); **NixOS** (multi-machine QEMU tests from a
  declarative configuration).

## Decision

The rules are CONTRIBUTING §7a; this is what they establish and why.
What a requirement or a test is held to here, the CI's own rules and
checks are held to by this record's part,
[0279](0279-the-rules-and-checks-of-the-test-strategy.md): the one
registry of ids that both trace into, the classes a check may have, the
budgets and the debt that expires.
§7a is a floor beneath which no part falls, on top of §7: every kind of
test §7 and the module contract require stays required.

### 1. The test basis: one specification of requirements

Every requirement atomos must meet is written once, in
`docs/specification/`, a page per area -- a feature or a crate's purpose
-- as a row of one table: a stable identifier (`REQ-<AREA>-<n>`, never
reused, claimed with `claim-number.sh REQ-<AREA>`), the requirement in one EARS sentence, its source and the
source's latest amendment, its status, its quality characteristic, its
integrity level and how it is verified.

**The specification is the structural memory of every decision** (the
owner, 11:25). Its sources are every decision record, the oldest
included, with its amendments; every settled question of
`docs/QUESTIONS.md`; `docs/planning/decided.md`; the roadmap's rows;
CONTRIBUTING; and the schema's pages. A requirement
cites the decision and its latest amendment. A superseded decision's
requirements stay as rows, marked superseded and pointing at what
superseded them, so that the history of what was required is read where
the requirements are. A decision taken outside the repository -- the
coordinator's notes of the owner's voice -- reaches the specification
through the decision record or the question it is first written into
(the nightly reconciliation). A requirement the design derives -- a
component's contract, today often in rustdoc alone -- is written there
too, as derived, naming what it serves. Quality requirements -- budgets
of time, memory, power and size, security properties, accessibility --
are requirements like any other, with their measure and threshold in the
sentence.

The prefix is `REQ-` because the project's prose is full of other
hyphenated numbers (`CRC-32`, `SHA-256`, `Q-339`, `R-41`) that a short
area name would collide with.

**One registry of ids** (amended 2026-12-22 at intake, the coordinator's
decision of 14:30 and archreview-r10 R10-14). The specification is one
book of ids among several that the one registry (roadmap M0.2) knows:
the specification's pages (`REQ-SEC-1`), the standards (`STD-SEC-32`),
the books' rules (`CLI-004`, `API-306`) and the desktop rulebook
(`R22.35`). Every id is bare -- no
book prefix -- and unique across the registry, which refuses an id with
a prefix, an id no book defines and an id two books define. **The
desktop rulebook's R-ids are the desktop's requirement ids.** A rule of
the rulebook is not written again as a `REQ-` row, which would give it a
second id while briefs, the roadmap and the ports' pages cite the R-id;
its tests trace to it as `Verifies: R22.35`, and what a row of the
specification adds -- source, status, quality key and level -- the
rulebook records beside each rule. Phase 2's desktop slice (M0.129)
begins with the rulebook's sections 22, the session's and the
services' rules, and 16, performance, where the budgets of R16.3 and
R22.9 stood unverified (ESC-2).

### 2. Traceability, both ways

Every test names, in the first line of its doc comment, the requirements
it verifies, the technique its inputs embody and the oracle that decides
it:

```rust
/// Verifies: REQ-VAULT-12. Technique: partition. Oracle: specification.
#[test]
fn a_vault_with_a_line_changed_added_or_taken_away_does_not_open() { ... }
```

**The trace form is `Verifies: <id>`**, the one form of every lane
(the coordinator, 2026-12-22): `Verifies: ` and one id or more, bare and
known to the registry, separated by `, `, the list ending at the first
character that continues no id; no `Holds:` and no `Requirement:`.
`Technique:` and `Oracle:` follow on the same line.

A gate (M0.131, in `atomos-ci`, Rust), on the registry's reader of the
trace line rather than a second reader, reads the specification and
every test's line and fails: a test that names no requirement, or one that does
not exist or is superseded; a requirement in force that no test verifies,
unless it is verified by inspection or analysis, named; a technique its
row demands that no test of it uses; a decision, question or amendment
that yields no requirement and is not listed as yielding none, with why.
This is the completeness rule atomos already holds for schema fields and
expectations, applied to the code. It complements the test-kinds table,
which stays: one says every kind is there, the other what each test
verifies. A doc comment, not an attribute macro: the lint stage reads it
from the syntax tree without compiling, rustdoc ignores it on a test, and
no proc-macro crate is added.

### 3. Levels and test kinds

The levels stay §7's L1 to L4 -- they say what a test *proves*, which
cargo's unit and integration do not. 29119's component, integration,
system and acceptance levels map onto them; the acceptance level is the
owner's and the operator's: `atomos test` on a booted image and stage 3's
walk through the features. §7a lists every kind of test with its purpose
and when it is required; the test *types* of 29119 are the quality
characteristics (section 7 below).

### 4. Test design techniques

A test's inputs are chosen by a named technique of 29119-4: equivalence
partitions, boundary values, decision tables, state transitions,
combinations, syntax, scenarios, random inputs with a property, and
metamorphic relations, plus fault injection, exhaustive enumeration and
differential comparison. Error guessing is not a technique of its own
here: the fault a guess aims at is a class of inputs, and the test names
the class. **Every implementation of an established format or protocol
-- adopted or atomos's own -- is compared with a reference
implementation** (YAML, JSON and Jinja against their upstreams, the PDF
engine against MuPDF or pdf.js, DNS against Unbound), as §7's table
already asks of what atomos writes.

**Amended 2026-12-25** (ntpsound, roadmap M5.183): time is the exception,
by the owner's decision of 2026-12-20 ~23:20, restated as D-20261222-1959
("no chrony anywhere, not even in tests ... we would copy chrony's bugs"),
which this record contradicted when it was accepted on 2026-12-22: the list
said "time and DNS against chrony and Unbound", and CONTRIBUTING's rule 6
"time against ntpd-rs, its upstream". NTP and NTS are tested against the
specification -- RFC 5905 and RFC 8915, with recorded packets of independent
servers and clients (ntp-proto 1.9.0's captured exchanges) whose expected
fields are read from the RFCs' layout by hand -- and against a known true
time, the virtual clock; no other implementation of NTP runs in a test. The
words for time are struck from the list above; DNS's entry is untouched.

**A test for a found defect is an instance of a class.** The defect is
first an entry of the escape ledger; the test states the partition or the
property it belongs to and the requirement it violated; where a property
test exists whose generator did not reach the input, the generator is
mended and the input joins the property's regression seeds, not a test of
its own. An incident is cited by its ledger entry or measurement, never
by a bare commit hash, and told once. The sample found the substance of
this already true; it becomes the rule.

### 5. Oracles

Six kinds decide: the **specification** (an expected value derived from
the requirement, never from the code); a **reference** (another
implementation or the tool that reads the file -- §7's table; what §5d
rule 33 calls an oracle test is a test with this oracle); a **relation**
(metamorphic, round trip); an **invariant** (a property, no panic, a
bound); an **observation** (the running system's effect read through a
channel the code under test does not control: the live service, the
kernel); and an **approved** golden. An expected value computed the way
the code computes it is no oracle. A golden is approval testing: allowed
where the requirement is the exact artefact -- a page, a transcript, a
reference picture, an accessibility tree -- each blessed change
reviewed, and where the artefact is read by another program, paired
with that program as its reference.

### 6. Depth by integrity level

Every requirement has an integrity level, by the impact of its failure,
ranked across every characteristic -- not security first. The levels are
named, not lettered, since the desktop rulebook's `[A]` already means
"every app":

- **critical**: a failure can breach the confidentiality, integrity or
  authenticity of a machine or its secrets; lose or silently corrupt
  persistent data; leave a machine unbootable or unrecoverable without
  physical access; accept or ship an artefact that is not the one signed;
  or let a gate pass that should fail (a check of the CI is a tool whose
  failure hides others' defects, as DO-330 reasons).
- **major**: a function a person or an operator relies on fails, visibly
  and recoverably -- a service down, an app that crashes, a budget
  missed, a build refused wrongly.
- **minor**: cosmetic, or for developers alone.

**Amended 2026-12-23** (the coordinator's reading, on the question the
specification's first measurement put, roadmap M0.129 and measurement 0223):
"persistent data" is a person's own files -- what a person saves, copies,
moves, renames, trashes or extracts -- and the stores of the machine; an
app's own state between runs (its session, drafts of what is not saved yet,
stars, alarms and timers, the windows it reopens) is major. "A gate that
passes when it should fail" is a gate of the CI: atomos-ci and the rules it
runs, and the trace and coverage gates (M0.131, M0.132); the test daemon's
answers, the desktop and hardware test kits, the frame and manual checks and
the vulnerability scan's verdicts are major, each held by the CI's critical
gates above it.

Exposure raises a level: what reads input from outside the machine's
trust boundary is at least major, and critical where its failure is. The
level is a module's or a function's, never a whole crate's because one
module of it is critical: a module takes the highest level of the
requirements its code implements, which the specification's README
records by path. The CI's checks written in Rust follow the table; one
still in shell or Python has its breakers (§10) as its depth until it is
ported (decision 0200).

**Amended 2026-12-24** (the coordinator's ruling on finding 4 of the
review of block obsoleterule): a requirement of **updates, rollback,
backup, the installer or traffic** is at least critical, whatever its
characteristic. A failure there loses or corrupts data, or leaves a
machine unbootable or unreachable, more often than it shows itself, and
the owner's rule of 2026-12-24 (D-20261224-0210, point 4; CONTRIBUTING
§9) keeps every test of them in every run: the floor makes that rule a
class the specification's table states, so that no test of them is ever
left out by `ci/obsolete.tsv`. The specification's
[README](../specification/README.md) states the floor beside the levels.

The level sets the depth (§7a's table). Every level keeps every line
covered, every surviving mutant a task and every kind §7 requires.
Critical adds every **region** covered -- every operand and every arm,
every `?`'s error -- decision tables whose rows include an MC/DC set for
each decision of two or more conditions, three-value boundaries, every
transition, every refused event and every pair of transitions of a state
machine, three-way combinations, fault injection at every I/O and a
crash at every durable write, and no surviving mutant: a survivor of
critical code is the next task, with the priority of a red stage-3 run
(0059), not a stage of its own. Major adds a mutation score that never
falls below its last measured. Regions for critical code alone, not
everywhere: the cost was measured on three crates only (seven regions),
and M0.132 measures the whole workspace first; extending regions to every
level is then put to the owner with its cost.

MC/DC cannot be measured on stable Rust, so it is achieved by design and
checked by its proxies: the decision table names each condition's
independence pair, region coverage proves each operand evaluated, and the
mutants of each condition (`&&` and `||` swapped, `!` deleted,
comparisons turned) must all be caught. None of the three is MC/DC
alone, and no known result makes the third prove it; they are recorded
as what they are.

### 7. Every quality characteristic

§7a holds a table, one row a characteristic of ISO/IEC 25010:2023 and the
attributes the owner added: its key, what a requirement of it states, the
techniques, the oracle, where it runs and what holds it. The ranking is
by integrity level, not by characteristic: a lost update is critical as a
leaked key is. A feature that crosses a trust boundary records its
threat model -- STRIDE per boundary, Shostack's four questions answered
-- in its decision record, and each threat it does not accept becomes an
unwanted-behaviour requirement (`If <threat>, then ... shall refuse
...`).

### 8. Defect escapes

Every defect found outside the stage that should have found it -- on the
test laptop, in stage 3 for a stage-2 defect, by the owner, in a released
image -- is an entry of [the escape ledger](../escapes.md): its symptom,
its root cause, its defect type and trigger after orthogonal defect
classification, its escape class (no requirement, a requirement no test
verifies, a missing partition, a weak oracle, an environment the tests do
not model, a flaky test passed over, a gate that did not run), the gate
that would have caught it and the gate added, in the same block. The
strategy's own measure is escapes per month by class.

> **Amended 2026-12-31** (block ledgerbackfill, roadmap M0.711; the
> reviews norms-r15, finding 3, and assurance-r12, finding 3): a defect
> escaped where what found it acts at a later place than the kind that
> should have found it, by the ledger's places and kinds -- the one
> definition the `commit` stage judges a fix by, of which the list above
> is a part. An entry also gives its level, the integrity level of the
> requirements it violated (section 6), or of the code mended where none
> asked, standing in for an incident's severity (ISO/IEC/IEEE 29119-3:2021
> section 8.11); where it was seen, a commit named, and what mended it;
> its regression test and the commit it was red on, the mend's parent, or
> the rows that carry that run; and, for an environment not modelled, the
> rows of the ledger's table of the test environments' known differences
> it fell through (29119-2:2021 section 8.3.4.2 c). CONTRIBUTING §7a rule
> 14 and C-ESCAPES-2 hold it.

### 9. Flaky tests (Q-643, decided by the owner 2026-12-22)

> **Amended 2026-12-28** ([decision 0424](0424-how-a-change-lands.md)
> points 4 and 5, the coordinator's under D-20261227-1953-6): the list is
> honoured by the one verdict a landing moves develop by (`cargo xtask ci
> land-verdict`, roadmap M0.539): a run whose every failure its run
> classified exits 2, never 0, and lands, each failure named; a skip has
> its own code, 4, and never reads as classified. "After its expiry it
> fails every gate again" is narrowed: past its last day a row holds the
> landings that change the test program's own crate, never its owner's
> mend nor a revert, and is never extended (01-redcourse). A test of
> security is never on the list, as below.

§7's rule stands: a flaky test -- one that passes now and then -- is a
defect, mended at its cause, never retried until it passes. The owner's
answer of 2026-12-22, stricter than the fourteen days proposed first:

- **At most seven days, only on proof, with an owner.** A test whose
  flakiness is proven -- its failures and runs measured under one
  condition, on one unchanged tree -- enters `ci/quarantine.tsv` with the
  roadmap row that mends it, who mends it, the measurement and an expiry
  at most seven days later. After its expiry it fails every gate again,
  and it is not entered a second time for the same cause.
- **A test of security is never exempt**: the vault and its keys,
  signatures, updates, boot, login, permissions; and, by the
  coordinator's reading of that list, the firewall. Flaky, it fails the
  gate until it is mended.
- **It still runs in every gate, several times**, every outcome counted
  and shown. The repetitions classify and nothing else: failing each time,
  it is broken, not flaky, and fails the gate at once; failing some of the
  time, it makes the run exit 2, never 0~~, as an allowed skip does
  (§10)~~ *(amended 2026-12-28, decision 0424 point 4 and
  D-20261226-1633: a skip has its own code, 4; 2 is a classified failure
  alone)*.

It is mended when it has passed 300
times in a row under the condition it failed under: one failure in a
hundred bounded at 95 % (the rule of three). This would replace the
coordinator's informal lists of known flaky tests, which say the same
without an expiry or a count, and amends 0059's "repeated once only to
classify it, then the next task" and §10's rule that the stage fails on
a known flake until it is mended.

*Built 2026-12-23 (M0.134):* the list is `ci/quarantine.tsv`, its ledger
`ci/quarantine-entries.tsv`, held by atomos-conformance's rules
C-QUARANTINE-1 (proof, owner, seven days, one entry per cause) and
C-QUARANTINE-2 (class S, the security set closed and named, a test of it
admitted only by a trace wholly outside security). The driver runs every
failed test five times in all, alone, under its program's recorded start,
classes it broken, flaky, quarantined, unrepeated or unnamed -- the
record of each test, with its conditions, being 02-testrecord's one
record of a test run (archreview-r48 R48-6); a job failed by
quarantined tests alone comes out quarantined and the run exits 2. The
repetitions classify and never make a red green, so §7's "never retried
until it passes" and the rejection of retries below stand. `cargo xtask
rerun` runs a recorded test again, 300 times for the mending.

*Built 2026-12-25 (M0.435):* a test broken or flaky so is run five times
more on the base's own build; where the base fails it of the same cause
and that accounts for the change's failure, it is foreign -- the base's
red, said with its evidence and both captures and counted -- and its job
fails all the same, so that a foreign red, too, is never made green.

### 10. Verification beyond tests

- **Undefined behaviour**: AddressSanitizer through the stable toolchain's
  `-gnuasan` target (M0.135), over the tests of every crate with `unsafe`
  or a foreign library and over every fuzz target, outside the stages, on
  Q-642's answer. Not MemorySanitizer, which needs
  every linked library instrumented. UndefinedBehaviorSanitizer is for C:
  Rust's safe code has no undefined behaviour to find, and its `unsafe`
  is ASan's and the tests'; the C libraries atomos links are Debian's,
  tested by Debian. Not Miri: nightly, and the system calls and foreign
  libraries where atomos's `unsafe` is are outside what it executes.
  **Amended 2026-12-31** (the coordinator's ruling of 06:45 on
  assurance-r14 D3, D-20261231-0645-6): a confined helper bounds its own
  address space first thing (decision 0139 §1), which AddressSanitizer's
  shadow memory cannot fit, so its own tests are judged by stage 2 alone:
  the sanitizers' job counts them as not judged under that cause, never a
  find, and the parsers those helpers run stay fuzzed in process under
  AddressSanitizer.
- **Concurrency**: Rust's types exclude data races from safe code; what
  remains is deadlock, atomicity and order. Every atomic ordering weaker
  than `SeqCst` says why where it is written (about 120 today, phase 2
  reads them); a lock-free protocol of critical code with such orderings
  gets a loom model; the rest is held by the `flakes` stage's thread
  counts and loads, and ThreadSanitizer through `-gnutsan` once the owner
  admits the targets, with its blind spot inside uninstrumented libraries
  said.
- **Proofs**: bounded model checking (Kani) of critical pure decisions --
  signature and policy verdicts, the update writer's state machine,
  readers' bounded properties (M0.140) -- outside the stages, where the
  owner admits its toolchain; otherwise exhaustive enumeration on stable
  over the bounded domains a harness would have taken. Creusot and Prusti
  pin nightly toolchains and Prusti is a prototype; Verus needs the
  compiler's internals; none is taken where Kani or enumeration suffices.

### 11. Reviews of requirements and tests

A block's independent review holds its requirements to 29148's
characteristics and its tests to §7a's checklist: the requirement named
and real; the technique's coverage items complete (every partition, both
sides of each boundary, every rule of the table); an oracle independent of
the code; one behaviour per test; nothing waited for by time; everything
it depends on held. Each app's review adds a heuristic evaluation against
Nielsen's ten by three evaluators or more, each alone, and a cognitive
walkthrough of each main task, recorded with the manual's screenshots of
its steps. Mutation testing tests the tests.

**Amended 2026-12-31** (the coordinator's rulings eval-1 (a) of
2026-12-30, D-20261230-1133-9, and ctx-1 (a), D-20261230-1224-3; block
portingevaluation): an app's three evaluators are fresh reviewer agents,
each alone, and one of them or a fourth walks each main task; the
evaluation reads the app against ISO 9241-110:2020's seven interaction
principles beside Nielsen's ten, for the users and contexts of use the
desktop rulebook's §1 states. How it is made is
[the porting playbook](../desktop/porting.md)'s step 8.3; the method's
literature uses people, and the porting record says that this evaluation
departs from it.

### 12. What follows

| Row | What |
| --- | --- |
| M0.128 | This framework: the decision, §7a, the escape ledger, measurement 0182 |
| M0.129 | Phase 2a: the specification of every area, from every decision with its amendments, superseded ones kept, with integrity levels; the critical share measured first |
| M0.130 | Phase 2b: every test audited and traced, weak oracles strengthened, instances generalised; the counts before and after |
| M0.131 | Phase 3a: the traceability check in `atomos-ci`, with breakers and a list of untraced tests that only shrinks |
| M0.132 | Phase 3b: coverage by integrity level -- regions for critical code, from llvm-cov's export |
| M0.133 | Phase 3c: mutation thresholds by integrity level in the router's runs |
| M0.134 | The quarantine with its statistics (Q-643) |
| M0.135 | AddressSanitizer runs on the stable `-gnuasan` target (Q-642) |
| M0.136 | Crash consistency: an update's and the vault's writes recorded and replayed at every flush |
| M0.137 | Performance regressions judged by statistics |
| M0.138 | The long run's resources judged by their slope (Q-266, M0.78) |
| M0.139 | Faults and partitions for atomos's own distributed parts |
| M0.140 | Bounded proofs of critical pure decisions (Q-642) |
| M0.141 | Pseudo-localisation of every window |
| M0.142 | The desktop's budgets on real hardware, the test laptop in the loop |
| M0.155 | Phase 2's first item: every absence check classified, converted to construction and a positive test, or kept with its reason (section 14) |

### 13. What changes in 0059 and Q-516

- 0059's stages run what they ran; §7a adds what each test must establish
  and how deep each part is tested, which stage 2 and the review hold.
- Outside the stages, on the router's VM (where fuzzing runs; mutation
  runs in stage 2 and across all of atomos since 2026-12-23,
  D-20261223-0803): AddressSanitizer runs and bounded proofs, each on the owner's answer to
  Q-642. They share that VM's six processors with fuzzing and
  mutation; each row measures its load first, and its share of the VM's
  time is said before it runs.
- Endurance is the long run Q-266 already asks, widened by the owner on
  2026-12-20: at least 36 hours of machine time on the virtual clock for
  every image of the example library (M0.46), so that every module runs
  the long run, nightly in the release tier (M0.78). This adds no run
  of its own; M0.138 judges the long run's resource samples by their
  slope ([how](../planning/the-long-run.md#its-resources-judged-by-their-slope);
  CONTRIBUTING §7's budget of test time says the long run's 36 hours). It boots on a build VM, as Q-516 has every machine booted
  there, not on the router's VM, which the brief named. **Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it): 
  "every image kind" became every image of the example library.
- A survivor of critical code is the next task with a red run's priority;
  mutation still runs in no stage. *Amended 2026-12-23 (D-20261223-0803):*
  it runs in stages 2 and 3 over the core, and continuously over every
  crate (decision 0059).

### 14. Construction before absence checks

The owner (2026-12-22, 05:29 CET; the coordinator's note says 13:58):
"Why should I check that something is not added? That's exactly what I
criticised." A check that something is absent -- a scan for a forbidden
spelling, a search proving a thing gone, a test asserting a past
defect's exact symptom -- verifies nothing that the thing *is*: it holds
one known wrong spelling of a fault, misses every other, and grows with
each incident. §7a rule 17 therefore has the wrong state made impossible
by construction -- one shared component, a type, a dependency removed, a
generated file; where the forbidden item is the standard library's or a
dependency's, a refusal at compile time by its resolved path, and for a
dependency or a feature, cargo-deny over the resolved graph -- and the
tests state positively what the component does. Two kinds stay, because
neither is the pattern the owner rejects:

- an absence that is the requirement itself, a security or supply-chain
  invariant, written as an unwanted behaviour refused or as a whole
  stated ("exactly the programs its manifest lists"), and verified where
  the property is decided -- the resolved dependency graph, the artefact,
  the running system -- so that the one check covers every way the
  property could be lost (no secret in an image; no network beside a
  kernel privilege);
- the other half of a positive requirement -- what an output holds only,
  what a refusal leaves unchanged -- asserted beside what it holds.

This is the general form of section 4's rule that a test for a found
defect is an instance of a class: the class is stated positively, the
instance is not hunted.

The existing checks were classified first ([measurement
0182](../measurements/0182-the-tests-sampled-region-coverage-and-asan-on-stable.md),
section 5). Of the 101 `check_` functions of `ci/legacy.sh`, across the
commit, contract, lint, deps, docs, docbuild, coverage and unsafe stages:

- 51 are positive;
- 6 are security or supply-chain invariants that stay, each with its
  reason. Two of them, with the conformance rule beside them, hold §3 by
  scanning the source's text, and their scans give way to compile-time
  refusals;
- 31 hold a project rule by an absence scan, and 23 of them have a
  construction: a clippy lint or a disallowed list, cargo-deny's
  `wrappers` and `[[bans.features]]`, a type or a narrower interface;
- 12 are mixed;
- 1 guards former names: §5c's "what is removed stays removed" (roadmap
  M1.8), which this section reverses, subject to the owner's
  confirmation (his list's item 1.1). The configuration reader's
  refusal of a removed key, naming its decision, is not such a guard
  and stays: it states what the reader tells an operator.
  **Amended 2026-12-23** (the owner, 2026-12-23 08:02, D-20261223-0802-2:
  "yes, the list of forbidden components may go."): the condition is
  met. Roadmap M0.84 removed `check_stale_components`,
  `ci/stale-components.py` and its two tables, and CONTRIBUTING §5c now
  says that what is removed is gone by its structure.

The tests' 881 assertions that an output does not contain something
hold some 646 text absences (Wilson's 95 % interval 423 to 785). A seeded
sample of 15 holds 9 that are the other half of a positive requirement,
2 security invariants, 2 positive properties read through a set's
non-membership, 2 no absence at all, and no past defect's symptom. A
search of their comments found two that assert one, the first to
convert.

The conversion is phase 2's first item (M0.155): each construction
built and its scan removed; the historical check and its tables
removed; the conformance rule, clippy's disallowed lists and the claims
of a built image read as the checks were; the tests' assertions read
one by one. It comes before the specification is written, because each
conversion yields a positive requirement or a security invariant of it.

## Alternatives

| | Why not |
| --- | --- |
| Keep the kinds table as the strategy | It says what kinds a crate has, not what is verified: the Calculator's crates have every kind, and none of their tests held R16.3 |
| DO-178C in full: high- and low-level requirements, independence of verification at every level | Its ceremony answers certification for flight; atomos takes its two ideas that pay -- bidirectional traceability and coverage graded by integrity -- and leaves the rest. One catalog, one check |
| A requirements tool: OpenFastTrace, sphinx-needs, Doorstop, `mantra` | A second toolchain and format beside the docs; the docs' Markdown tables are already read by the contract stage (`test-kinds.md`), and the trace is one line per test |
| An attribute macro, `#[verifies(...)]` | A proc-macro crate and a compile to check a line the syntax tree holds; rustdoc already ignores a test's doc comment |
| The oracle named per requirement only | Two tests of one requirement often have different oracles -- a specification for the partitions, a reference for the whole -- and the reviewer must see which |
| Levels lettered A to C, as DO-178C's | The desktop rulebook's `[A]` means "every app"; names say it without a key |
| One level for a whole crate | Would put most of the core crates wholly in critical for one module each |
| MC/DC by instrumentation | Not on stable: removed from rustc in 2025, a nightly rebuild planned. By design and its three proxies instead |
| Branch coverage on nightly | §2. Region coverage on stable sees what the sample needed: operands and arms |
| A fixed mutation score for every crate (say 90 %) | A number without a measurement behind it; Google enforces none. Critical at no survivor, major a ratchet from its own measured score, as the coverage lists only shrink |
| Miri | Nightly, and blind to the system calls and foreign libraries where atomos's `unsafe` is |
| MemorySanitizer | Needs every linked library instrumented; atomos links Debian's |
| Retries of flaky tests, as nextest and Google's three-in-a-row allow | §7: a flaky test is fixed, never repeated. The proposed quarantine runs it and counts it, and ends |
| Absence checks as the guard of every rule, as today | Each holds one known spelling of a fault and grows with each incident; the owner rejected them (section 14). Construction removes the fault's whole class, and a positive test says what holds |
| Rewriting the suite first and the framework after | The audit needs the framework to judge by; the sample says the suite is sound enough to trace rather than rewrite |

## Consequences

- Every test gains one doc line; every area a page of requirements. The
  phase-2 cost is the reading, not the writing: about 12,400 tests and
  some hundreds of requirements per large area.
- What a block must deliver grows by its requirements' rows, written
  before its tests (§7's "analysis before tests" made concrete).
- A requirement nobody verifies becomes visible the day it is written;
  one nobody wrote, as ESC-1's, is found by the review's question of
  every feature: what must hold on real hardware that no build VM has.
- Region coverage for critical code makes §7's rule against folding an
  arm into one line mechanical there: a folded arm is a region nobody
  runs.
- The ledger makes the strategy measurable: escapes per month, by class.
- Reversing it costs the doc lines and the pages; the tests are untouched.

## The owner's questions

1. **Q-642, analysis toolchains outside the stages.** *Answered 2026-12-22 by the coordinator, to whom the owner left it: as recommended.* §2 forbids depending on
   anything unstable, and CONTRIBUTING refused cargo-fuzz because
   libFuzzer needs a sanitizer flag ("§2 is not bent for it"). The
   sanitizer *targets* need no unstable flag and ship with the pinned
   stable toolchain, though the sanitizers themselves are not stabilised
   as flags. Kani compiles with its own toolchain, a nightly or a stable
   compiler with `RUSTC_BOOTSTRAP=1` -- which is §2's prohibition in
   substance, applied to a tool that builds nothing shipped. Recommended:
   the `-gnuasan` target admitted for tests and fuzz targets (M0.135);
   Kani admitted as an analysis tool on the router's VM alone, in no
   stage, its harnesses under `#[cfg(kani)]` (M0.140). Otherwise: no
   sanitizers, and exhaustive enumeration in place of proofs.
2. **Q-643, the quarantine** (section 9). *Answered by the owner 2026-12-22: yes, for seven days instead of fourteen, only on proof and with an owner, never for a test of security (section 9 as amended).* As asked: A quarantined test fails no gate for up
   to fourteen days, while it still runs, is counted and makes the run
   exit 2. Recommended: yes, replacing the informal lists. Otherwise: the
   `flakes` stage and every gate keep failing on a known flaky test until
   it is mended, as today.
3. **Q-644, contrast as a measured ratio.** *Answered 2026-12-22 by the coordinator, to whom the owner left it: as recommended.* The rulebook's R11.6 holds contrast
   through Adwaita's named colours and a high-contrast and a dark
   reference picture (R1.5: what GTK and libadwaita give, tested). WCAG
   2.2 asks 4.5:1 for text and 3:1 for controls (1.4.3, 1.4.11), which
   Adwaita's normal style does not promise for every control.
   Recommended: the ratios computed from every reference picture and
   reported as a measurement, not a gate, so that a shortfall is seen
   and decided. Otherwise: R11.6 as it stands.

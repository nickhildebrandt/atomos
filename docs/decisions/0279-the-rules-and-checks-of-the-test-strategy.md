# 0279 -- The rules and checks of the test strategy: every standard a hard check, one registry, check classes, budgets and expiring debt

**Date:** 2026-12-22 · **Status:** amended 2026-12-27 by decision 0412
(section 2: the admission rule, the class no longer self-declared) and
2026-12-28 by decision 0427 (section 4's count gate);
accepted as part of [decision
0259](0259-the-test-strategy-requirements-traced-designed-judged.md)
(coordinator, R8-4): 0259 is the parent record of verification, and this
is its part on the rules and checks that hold the project's standards --
not a record beside it. Written from the standardsgate lane's design, as
amended by the coordinator's bare-id decision of 2026-12-22 (14:30) and
the rulings on standardsdebt's review (15:25). The owner's questions of
[the last section](#the-owners-questions-and-their-answers) were answered
on 2026-12-22 at 20:56 under his delegation (D-20261222-2056-11; amended
2026-12-26); **amended 2026-12-28** by decision 0427:
§4's count gate counts instructions by callgrind and is the default
performance gate before the landing, wall time measured on the one test
laptop · **Amended by:**
[0412](0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md)
(section 2: checks admitted by class, CONTRIBUTING §7a rule 19);
[0427](0427-quality-assurance-and-integration-as-one-whole.md), 2026-12-28 (§4: the
count gate by callgrind's instructions before the landing; wall time on
the one test laptop) ·
**Extends:** roadmap M0.2 (the rule
registry, round 16 principle 7), [0200](0200-the-ci-in-rust.md) (the CI
in Rust: new checks in Rust only; read-only rules in stage 1, its Q1) ·
**Relates:** [0059](0059-the-test-strategy.md) (the stages, as amended),
[0154](0154-one-taxonomy-of-findings.md) (one taxonomy of findings),
[0051](0051-every-step-has-a-time-limit.md) (every step a time limit),
CONTRIBUTING §5d rule 45 (a budget in a gate is counted, never on the
wall clock alone), §11a (what ranks above what), Q-317 (a performance
regression fails the CI), Q-339 (one written uniform structure), Q-338
(the risk analysis decides warnings), Q-566 (each property tested once),
[measurement
0182](../measurements/0182-the-tests-sampled-region-coverage-and-asan-on-stable.md)
· **Paragraphs:** the preamble, §5d, §7a, §10, §15 · roadmap M0.2, M0.43,
M0.44, M0.155, M3.79, M15.49

## Context

The owner, 2026-12-22 about 07:40: everything he has said again and
again -- security, performance, stability, documentation, syntax,
semantics, structure, uniformity across the project, the Rust and
security guidelines, performance optimisation, build time -- the CI must
ensure, "so it can't be forgotten anymore". The demand is not new. The
master prompt of 2026-09-20 said "what is not in the CI counts as
non-existent"; on 2026-12-05 (22:26) "every hard rule ever defined that
can be checked is a hard gate, never a statement an AI must remember";
round 16's principle 7 made it roadmap row M0.2, "built first". M0.2 was
at 0 % three weeks later.

**What the standardsgate lane found** (its research report of
2026-12-22, with its table of standards and their sources):

- **469 distinct standards** were mined from every source: the owner's
  2,051 own lines in the coordinator's transcripts (2026-09-20 to
  2026-12-22), the memory files, the follow-ups, the decisions, the
  settled questions, CONTRIBUTING's 302 normative rules and the other
  rulebooks. 307 rest on a recorded source (a decision, a settled
  question, a rulebook rule or a roadmap row); 162 rest on the owner's
  spoken lines and the memory files alone.
- **61 of them (13 %) are held in full by a check; 200 in part, 77 by
  nothing**, 53 by review only; the rest are made impossible by
  construction, planned by other lanes, or working rules of the agents.
- **The checks are in three homes and in poor shape.** At the lane's
  base: 104 `check_*` functions in `ci/legacy.sh` (63 with no breaker, 9
  more whose only breaker deletes their input, six more checks unnamed
  inside stage functions), 26 `ci/*.py` programs, one Rust rule in
  `atomos-conformance`, about 25 policies held in configuration
  (`clippy.toml`, `deny.toml`, `[workspace.lints]`), about 14 Rust tests
  acting as repository-wide guards, and about 1,000 rows of allow and
  exception lists, none with an expiry. The 72 `contract` checks run in
  stage 2 only. Measurement 0182 classified the 101 `check_` functions
  of its own, earlier base.
- **Symptom checks.** 18 checks are one-off symptom greps, not
  standards. The owner rejected that kind outright on 2026-12-22 at
  05:29 CET: "Why should I check that something is not added? Why should
  I check that something is not so? ... We must get away from it."
  0259 section 14 and CONTRIBUTING §7a rule 17 hold that rule.
- **No absolute budget exists.** The only time gate is the judge of each
  stage's time against its own history. CONTRIBUTING §5d rule 45 admits
  only processor time and counts into a gate.
- **Rule numbers collide** (§5d rules numbered twice, §15.15 twice, rule
  numbers claimed by two running lanes), so a registry keyed by paragraph
  numbers or headings cannot address the rules.

## Decision

### 1. One registry, three levels

The rule registry of M0.2 is built once, in the CI's Rust driver (0200),
with three levels and stable identifiers:

| Level | What it is | Identifier | Where it is written |
| --- | --- | --- | --- |
| **Standard** | the owner's intent, in one sentence, with its provenance | `STD-<AREA>-<nn>`, area codes SEC PRIN TEST DOC NAME PROC REL DEP API STAB PERF BUILD DIAG DATA STRUCT UNI RUST HYG YAML SEM DESK MOD | `ci/rules/standards.tsv` |
| **Rule** | a written norm of a book that a person can follow | the book's own stable id where it has one (`API-NNN`, `R<s>.<n>`, `DDS-`/`DAS-`); else `<BOOK>-<TOPIC>-<n>`, e.g. `C-UNSAFE-1` for CONTRIBUTING, `S-CLASS-3` for the schema's rules | beside the rule in its book |
| **Check** | what fails a gate | its name in its home (a conformance rule's const, a driver job, a test's path, a budget row, a configuration entry) | in the check's own definition |

The requirements of 0259's specification (`REQ-<AREA>-<n>`, claimed
with `claim-number.sh REQ-<AREA>`) are a book of the same registry; so
is the desktop rulebook, whose R-ids are the desktop's requirement ids
(0259, section 1).

- **Every id is bare and unique across the one registry** (the
  coordinator, 2026-12-22 14:30): `CLI-004`, `STD-SEC-32`, `REQ-SEC-1`,
  `C-LISTS-1`, `R22.35`, never with a book's prefix. The registry's
  reader refuses an id with a prefix, an id no book defines, and an id
  two books define.
- **One trace form, `Verifies: <id>`.** A test names what it verifies
  in a paragraph of its own, anywhere in its doc comment (amended
  2026-12-25, below; 0259 section 2 and §7a rule 4 wrote the first
  line); a line joined to the summary or to another paragraph is
  refused. A check names the rules it holds in the same form. There is
  no `Holds:` and no `Requirement:`. Stage 1's reader accepts only that
  form; it is the one reader, and 0259's traceability check (M0.131) is
  built on it.
- **An identifier is never reused or renumbered.** A withdrawn rule or
  standard keeps its row, marked withdrawn, with its reason (the API
  standard's convention, and §15's exceptions, kept under the numbers
  they were granted with). The
  paragraph numbers stay as headings for readers; they are no longer
  keys. Ids are added beside the rules; CONTRIBUTING then becomes rules
  with their ids and reasons only, in slices after the registry's first
  (question 12.9, answered; roadmap M0.467).
- **A standard is `recorded` or `unconfirmed`** (amended 2026-12-26,
  question 12.8 (c); the amendment at the end). A standard is `recorded`,
  and inside the contract, when a recorded source states it: a decision, a
  settled question, a decision of the register (`D-`), a rulebook rule or
  a roadmap row. It is also `recorded` when the coordinator has checked it
  against the owner's own message, which it cites by its day and time
  (`owner YYYY-MM-DD HH:MM`). That check is the coordinator's, and it is
  never written as the owner's confirmation. A standard whose sources
  contradict each other is `unconfirmed`: listed, visible, outside the
  contract, and put to the owner as that contradiction until he rules. One
  with no source at all is withdrawn with that reason, and keeps its id.
  The memory files are no source, and a transcribed line counts only as
  the message it quotes. No batch approval from one "yes": 13 of 19 such
  items were recorded wrongly on 2026-12-12.
- **The mapping lives where it cannot drift.** A check declares the rule
  ids it holds and its class in its own definition: `Rule { id, statement,
  verifies, class, .. }` in `atomos-conformance` (one shape for every
  rule and check: its id, its statement, what it verifies); a
  `reason = "... (C-OWN-3)"` in `clippy.toml` and `deny.toml`; a test's
  `Verifies:` line; a budget row's `rule` column. The registry derives
  "which check holds which rule" by reading those homes. Only what no
  check can say is written in the registry: a standard's rules, a rule's
  review reason. Until the shell driver is deleted (0200's CI-8), the
  bash and Python checks name their rules in one shrinking table,
  `ci/rules/legacy-checks.tsv`.
- **Rules that compare with the merge base.** Today a `Rule` checks one
  tree (`fn(&Tree)`) against single-tree cases. The registry's contract,
  the debt rule and the budget table must compare the tree with its merge
  base (develop's commit the change starts from, read from git's objects
  as the index is). The registry adds a second kind of rule,
  `fn(base: &Tree, tree: &Tree)`, whose breakers and passers are pairs of
  trees; the registry test holds both kinds. The repository test that
  today expects every place under `crates/` is widened to the
  repository's root (rules read CONTRIBUTING, `ci/`, `docs/`, the root
  manifests, `clippy.toml`, `deny.toml`). `Finding.rule` and the
  uniqueness assertion are re-keyed from the paragraph to the id.
- **`docs/standards.md` is generated** from the three levels (each
  standard, its rules, their checks and classes), held by a golden test.
  CONTRIBUTING's preamble points at it.

**The registry's contract** is a conformance rule of stage 1, with a
breaker and a passer for each failure kind:

1. a rule id written in a book that no check holds and no review row
   explains;
2. a check that names a rule id no book has, or names no rule at all;
3. a recorded standard with no rule and no review reason; a rule naming a
   standard that does not exist;
4. a named check, stage, test or budget that does not exist in its home;
5. an id reused, renumbered or deleted against the merge base (the set of
   ids only grows; withdrawn rows stay);
6. an id with a book's prefix, an id no book defines, or one two books
   define;
7. more review-only rules than the registry's ceiling, and a ceiling
   higher than at the merge base (it only falls; the rule of the
   2026-12-06 prototype and of the queued rule-registry brief);
8. a check of a debt class (section 2) that is not a row of a debt list
   (section 5).

### 2. Check classes: what a check may be

Every check declares one class. The first five are admitted; the last
two are debt.

| Class | A check of this class ... | Example |
| --- | --- | --- |
| **P** positive | states what the thing *is*, against an oracle: equality with a model derived from the source, a property over all inputs | the crate table equals the workspace's members; a unit's listening sockets equal its declared services |
| **C** construction | tests the construction that makes the wrong state unrepresentable: a sealed type, an exhaustive enumeration, a generated file, one owning module the compiler holds | a `compile_fail` test that only the realisers mint a tree-write token; clippy `disallowed-methods` with a reasoned `#[expect]` at the one sanctioned use |
| **T** test registry | is a property over the inventory of tests | every implementer of the reader trait has a fuzz target; every conflict kind a positive and a negative case |
| **B** budget | holds a measured quantity to a bound (section 4) | the warm rebuild runs no step; dropped frames are zero |
| **S** security invariant | holds an absence that *is* the security property, with the reason written | no private key in an image; no Git library in atomos's own code; no kernel module of a blocked protocol shipped |
| R rule scan (debt) | greps for a forbidden text | `check_identifier_words`' refused abbreviations |
| H historical (debt) | holds one incident's symptom or a former name | `check_stale_components` |

The classes refine measurement 0182's classification of the CI's checks
(positive, security, rule, historical, mixed), so that table is adopted,
not redone: 0182's positive checks fall into P and T, a rule check
replaced by its construction becomes C, and B is added; a mixed check is
split into its parts, each part of one class.
An R or H check exists only as a debt row with a conversion row (M0.155)
and an expiry; no new one is admitted. A one-off symptom is never
answered by a check: the brief that finds it names the construction. A
ban list is class S only where keeping the thing out *is* the security
decision; a ban that only remembers a removal is class H (0259 section
14; evening item 1.1, answered on 2026-12-22: the 05:29 rule replaces
M1.8's scan, D-20261222-2056).

### 3. Where a check runs

- **Stage 1** -- every rule that only reads the tree: conformance rules
  over the git index (Rust read by `syn`, TOML and YAML by their readers,
  `Cargo.lock` and the manifests from the index, never a `cargo metadata`
  of the working tree), the registry's contract, the debt rule. By 0200's
  Q1 these leave stage 2 as they are ported (the cirust slices).
- **Stage 2** -- what needs a build: clippy-held constructions,
  `compile_fail` tests, test-registry properties over the built test
  inventory, count and processor-time budgets of the reference projects
  (where their cost fits stage 2; measured first).
- **Stage 3** -- what needs artefacts or a machine: ELF and package checks
  of the shipped programs, image checks, claims on a running machine, A/B
  regressions of wall time (benchgate's `bench`), the synthetic project.
- **Not taken:** rustdoc's JSON and dylint, both nightly-only against
  §2's stable toolchain; the public-path rules read the module graph by
  `syn` instead.

### 4. Budgets

One table, `ci/budgets.tsv`: id · quantity · unit · scope (crate,
program, app, image, project, stage) · class · bound · noise model ·
instrument · measurement record · rule · breaker test. Its own
conformance rule (a base-comparing one) fails: a row without a
measurement record, a wall-clock unit with a gate class, a missing
breaker, and a bound looser than at the merge base without its
justification -- for a count that follows from configuration (packages
per image, programs) the reason cited in the change; for a
processor-time bound the owner's grant. **Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it): the scope "image kind" became
"image" -- an image of the example library (M0.46), by its name --, here,
in the table below and in question 12.4.

| Class (§5d rule 45) | Admitted quantities | Verdict |
| --- | --- | --- |
| **count gate** | steps run, bytes fetched, packages per image, binary bytes, PSS bytes, dropped frames, system calls, allocations, the depth of the step graph | exact bound or moving level, fails |
| **cpu gate** | processor time of a process or of a stage's jobs, the build's critical path (below) | the judge's moving level (`atomos_ci::judge`) or a bound, fails |
| **A/B regression** | wall time of a build, a test, a start | benchgate's alternating rounds on one host, Hodges-Lehmann shift with its confidence interval; it fails above +2 % with its 95 % interval excluding 0 (question 12.1, answered; not built yet, roadmap M0.471) |
| **measurement** | absolute wall latency (a person's wait) | a quiet reserved machine, recorded, never a gate |

**Build time, positively and largely independent of load** (the owner:
build time "sacred", never to grow; "times must be excellent for their
projects as well, not just ours"):

- **The warm rebuild runs nothing and fetches nothing** (count gate;
  M0.12 holds it for one project today; every reference project and the
  synthetic one from now on).
- **A change reruns exactly its dependents** (count gate). The oracle is
  the closure of the changed input in the dependency model's step graph,
  an independent model, not the engine's own scheduler. A rerun outside
  the closure is a cache-key defect; a missing one is a correctness
  defect.
- **The critical path.** From benchgate's step timeline (M15.49)
  and per-thread accounting (taskstats at each task's
  exit, or the step cgroup's threads), the driver computes `T1`, the sum
  of the steps' processor time, and `L`, the longest path through the
  step graph where each step weighs the largest processor time of any
  single one of its threads. A step cannot end before its busiest thread
  has run, and a path's steps run one after another, so on `p` unloaded
  cores the build's processor-bound wall time is at least
  `max(T1/p, L)`; `L` is the floor that no number of cores lowers, read
  from processor times. It is the quantity the 2026-12-17 research found
  wrong (155 s cold, 6 of 64 threads busy). `T1/L`, the attainable
  parallelism, is reported beside it, and the path's depth in steps is a
  count. Waits that are no processor work (fetching, disk) are held apart,
  as bytes fetched and as the fetch phase's A/B time. Processor time
  still moves a little with SMT siblings, caches and frequency; the
  judge's moving level absorbs that, as it does for the stage times today.
- **Scaling.** A synthetic heavy user project, generated by a pure
  function `synthetic::project(scale)` (no random generator; the
  generated tree's hash golden-tested), runs at scales 1, 2, 4 and 8.
  - At scale 1 it has sixteen machines in four kinds, about 1,500 real
    Debian packages from the pinned lock list, 2,000 file and template
    operations, 300 units, 20 container images, two source recipes of
    OpenZFS's size, every module once, and ten opaque commands.
  - The payload is real Debian; only the configuration is synthetic. The
    2026-09-20 rule "a real Debian tree, never a synthetic one" holds.
  - The fitted exponent of work (steps, resolver iterations, processor
    time) over scale is a budget. A superlinear algorithm, such as the
    resolver's unmeasured O(k³ r) for desktop images, fails as an
    exponent before any one machine is slow enough to notice.
- **Wall time** is held as an A/B regression in stage 3 and recorded as a
  measurement; its threshold is question 12.1's answer.

**Amended 2026-12-28** by [decision 0427](0427-quality-assurance-and-integration-as-one-whole.md), its
points 1, 3, 10 (a) and 11: the count gate is the default performance gate
before the landing, its instructions counted by callgrind -- exact on a
shared build VM, where no hardware counter is and the clocks spread 4 to
9 % under load -- per scenario of the budgets table, against the base's
count of the same key; wall time is measured as a performance measurement
on the one test laptop alone, as an A/B comparison and a trend: no wall
time measured on a build VM, `atomos-build4` included, is a measurement of
performance or a performance gate. The block countedsuite builds it and writes its form here
and in §5d rule 45.

### 5. Exception lists expire; data lists do not

The ~1,000 rows of `ci/*.tsv` and the script's arrays are of two kinds,
and each list says which it is.

- **Classification data** -- a row states a fact the rule needs, not a
  breach of it: a foreign word and its language (`foreign-words.tsv`), a
  test's legitimate literal duration, a secret-shaped fixture. A row
  carries its reason; the list may grow with a reason cited in the change.
- **Exceptions** -- a row admits a breach of a rule: an uncovered line
  (`coverage-gaps.tsv`), a check without a breaker, a surviving mutant,
  an allowed skip, an R or H check. A row is either a **debt** or a
  **standing grant** of the owner (§15's exceptions, with the grant's
  Q-id and a removal condition instead of a date).

**A debt row's identity is its subject** -- its declared columns but the
reason and the figure -- so that no second key can disagree with what
the row excepts; the list's header names its rule. A debt has
`until: <YYYY-MM-DD>` and `row: M<m>.<n>` in columns of their own, and no
separate id and no "decision or question" column (the coordinator's
ruling on standardsdebt's review, finding 8, 2026-12-22). Dates are read
as one calendar, `jiff::civil::Date`.

One rule, generalising `check_temporary_exceptions`, holds both kinds of
list. It fails:

- a data row without its reason;
- a debt row past its `until`, a debt row whose roadmap row is at 90 %
  or more,
  and a debt row missing a field. The threshold is 90 %, not 100 %: a
  roadmap row built and landed waits at 90 % until stage 3, so at 90 %
  the work that ends the debt is on develop;
- an exception list longer than at the merge base, unless the added row
  cites the owner's grant;
- an `until` later than the base's, without his grant.

The owner's rule of 2026-12-22 ("exceptions expire and cannot be
forgotten") is held by it. Only he extends a date or grants a standing
exception (§15: no self-granted exception).

**Grants are read from the base** (the coordinator, 2026-12-22 15:25).
Until 31-exceptiontable's table of grants lands, a grant is a
`granted: Q-<n>` column citing a question settled in the merge base's
`docs/QUESTIONS.md`, never in the change's own, so that no block can
grant itself an exception. Two tests hold this:
- a change that adds its own settled question and cites it is refused;
- a grant already on the base is honoured.

**A standing grant for the quarantine** (the coordinator, 2026-12-22
23:24; added 2026-12-23 by M0.134): a row of `ci/quarantine.tsv` may cite
`granted: Q-643` only where the check itself proves every condition from
the row and its evidence -- measured failures and runs, a named owner and
a mending roadmap row, an expiry at most seven days after entry, no test
of security (0259 §9's list, the firewall included), and no second entry
for the same cause; a row that cites Q-643 without them is refused, naming
the condition. Exceptions for `unsafe`, coverage and external commands
still need the owner's own grant each time.

When 31-exceptiontable lands, its table names the grant. A list's own
"only shrinks" check that is no debt row of this rule is itself recorded
as debt until it is converted; the cryptography dependents' list is
one, on M0.86.

### 6. Every new check starts on develop

A new check is run against develop in its own block. Each violation it
finds is fixed in that block or becomes a debt row with a roadmap row and
an `until`; the block's report lists them. No check lands with a silent
ceiling, and no check lands with a breaker that only deletes its input.

### 7. What a machine cannot hold

53 standards are review-only: "no patchwork, a complete solution", "best
in class, researched against prior art", "documentation explains the
principles", "professional terminology" beyond a dictionary, "a design
question goes to the owner". Each is a registry row with its reason, and
their count only falls as checks replace them. How they are held beyond
that is question 12.6's answer: a checklist generated from the registry
that the coordinator's intake works through for every block (roadmap
M0.468), and no language model as a gate: a gate's verdict must
be reproducible and rest on an oracle, and a model's opinion is neither.
The intake review already uses one, outside the gates.

The agents' working rules (claim numbers, "Decisions consulted" in every
report, never check out develop) are not the product's CI: the
coordinator's pipeline can hold the checkable ones at intake.

### 8. The owner's six additions (2026-12-22 07:50-07:55)

Each becomes registry rows whose checks the owning design lanes specify;
this record fixes their class and shape.

| Standard | Check (class) | Depends on |
| --- | --- | --- |
| Every atomos module is composed of the primitives; no direct file, unit or command write outside them | only the primitives' realisers mint the token that writes the image tree (C, `compile_fail`); a module's footprint equals the union of its resources' claims (P, golden per module) | the primitives lane, the one-unit builder lane |
| Every primitive declares its footprint, idempotence and cache key, and has its result check | a trait with these as required items over an exhaustive kind enum (C); per kind its property suite: idempotence, determinism, footprint honesty (T) | the primitives lane and its questions |
| Every conflict kind has a test | conflict kinds an exhaustive enum with one catalogue entry each (C); per kind a positive and a negative real case, in QEMU where behaviour matters (T) | the conflict-detection lane |
| The YAML language rules | the schema registry (M3.59) as the engine: per field its class, kind, glossary word and home; properties "said at most once", "absence means nothing", one spelling, one home (P, T) | M3.54, M3.56, M3.57, M3.59 |
| Build-time budgets on the reference projects and a synthetic heavy user project | section 4 (B) | benchgate (M15.49), the dependency model's step graph |
| People's project tests run through the same runner as atomos's | atomos's own acceptance of its reference projects written as a project's `tests:` and run by `atomos test`; every check kind has a YAML spelling atomos's acceptance uses (C, T) | the project-tests lanes |

### 9. The slices

The work is briefed as the `standards*` lanes (standardsgate's report
lists them with sizes, dependencies and holds). Every slice declares
rule ids and classes in the form above, so none waits for the registry
to land: its contract verifies them when it does.

## Alternatives not taken

| | Why not |
| --- | --- |
| A second registry beside M0.2, or the standards in prose only | The owner's rule: one registry; prose counts as non-existent |
| Keys by CONTRIBUTING heading (the 2026-12-06 prototype) or by paragraph number (`Rule.paragraph` today) | Headings cannot address the numbered rules, and numbers collide and move |
| Ids with a book's prefix (`CONTRIBUTING:C-LISTS-1`) | Two spellings of one id; bare ids unique across the registry say it once (the coordinator, 14:30) |
| A hand-kept rule-to-check table | It drifts; the check's own definition says what it holds |
| Every mined standard normative at once | 162 rested on transcribed speech and memory alone; each is first checked against its source (question 12.8 (c), amended 2026-12-26) |
| Absence greps for each standard (deny patterns) | What the owner rejected; the classes admit them only as debt |
| Wall-clock budgets on the shared VMs | §5d rule 45 ([measurement 0170](../measurements/0170-the-third-flake-round.md): 90 of 216 runs failed a 3 ms bound under load) |
| A critical path weighted by each step's total processor time | For a step that runs many threads that is work, not span, and the bound it gives is false; hence the busiest thread |
| An expiry on every list row | A foreign word or a test's literal duration is data, not debt |
| A separate id and a "decision or question" column on a debt row | A second key can disagree with what the row excepts; the subject is the identity (section 5) |
| Grants read from the change's own `docs/QUESTIONS.md` | A block could grant itself an exception, against §15 |
| A language model as a gate | Not reproducible, no oracle (section 7) |
| Nightly tooling (rustdoc JSON, dylint, `cargo public-api`) | §2's stable toolchain |

## Consequences

- M0.2 is built by the standards registry slice, which supersedes the
  queued rule-registry brief (the same row) and agrees its row form with
  31-exceptiontable. It starts once recordsreconcile, which renumbers
  §5d, has landed.
- Every check written from now on declares its rule ids and class; the
  cirust ports (M0.82 to M0.89) carry them as they move each check into
  Rust.
- CONTRIBUTING's numbered rules gain stable ids beside their numbers,
  which ends the collisions of rule numbers between lanes.
- Each list in `ci/` says whether it is data or exceptions; exception
  rows gain an `until` and a roadmap row, or cite a standing grant read
  from the base.
- The standards that rest on the owner's spoken lines alone are checked
  by the coordinator against their sources, and only contradictions go to
  the owner (question 12.8 (c); amended 2026-12-26).

## The owner's questions and their answers

These were open on the owner's list of 2026-12-22. They were cluster 12,
whose item 12.10 is cirust3's question of a non-security fingerprint in
the CI's tooling, CONTRIBUTING §4, and two items of other clusters. The
coordinator answered them all under the owner's delegation on 2026-12-22
at 20:56: cluster 12 by D-20261222-2056-11, item 1.1 by D-20261222-2056,
item 2.3 by D-20261222-2056-2. Every answer is the recommendation except
12.8, answered (c) and changed: the coordinator checks the standards
against their sources, and only contradictions go to the owner, who asked
not to be asked for confirmations. Later rulings narrowed three answers, and
the table says which. No item is open. **Amended 2026-12-26** (block
standardsanswers, roadmap M0.340): until then this table named each
recommendation; it now gives each answer and what carries it, and the
amendment at the end says what follows from 12.8 (c).

| Item | Question | Answer | Carried by |
| --- | --- | --- | --- |
| 12.1 | What makes a wall-clock slowdown of the build fail? | As recommended: stage 3 fails when benchgate's A/B comparison shows a slowdown over 2 % whose 95 % interval excludes 0, unless a measurement in the same change justifies it; also shown | not built yet: being built by standardsbudgetgates (F1; roadmap M0.471, on its branch), section 4 |
| 12.2 | The stage-1 limit: the owner said one minute | As recommended: a gate on the stage-1 jobs' summed processor time at 60 s, the wall clock shown (§5d rule 45); the owner's grant of 2026-12-23 sets the bound at today's value first (below) | built: roadmap M0.212; M0.213 steps it down to 60 s |
| 12.3 | Build time against runtime performance and energy | As recommended (a): the running machine's speed and energy before build time, both beneath security and correctness; every build-time increase justified by a measured runtime gain in the same change | not built yet: being built by standardsbudgetgates, which amends CONTRIBUTING §11a (roadmap M0.471, on its branch) |
| 12.4 | What of image size is gated | As recommended (b): a count gate per example image that moves with each addition's reason from the dependency model, no grant needed; bytes shown, never gated. Narrowed 2026-12-23 by [decision 0300](0300-the-exit-from-debian.md): the count is of the image's components in the composition record (M15.60), the Debian package count the interim's until M24.29 | not built yet: being built by standardsbudgetgates (F4; roadmap M0.471, on its branch), rows of `ci/budgets.tsv` |
| 12.5 | One positive vocabulary for all names | As recommended (a), one dictionary (British English, the glossary, the admitted abbreviations). Narrowed by archreview-r20 (R20-4, 2026-12-22 23:38) on the owner's "no exemption because it came that way": adopted code follows the dictionary as all code does, and only a name an external specification fixes (a manual page, a UAPI header, a protocol) is an exception, a glossary row | not built yet: standardslanguage, queued (roadmap M0.492) |
| 12.6 | What the machine cannot check | As recommended (a): a checklist generated from the registry, which the coordinator's intake works through for every block; no language model as a gate. The question asked the owner to confirm that the residual risk is his; the register records the coordinator's choice of (a), not his confirmation | not built yet, no lane: roadmap M0.468; the checklist's generation needs standardsregistry2's table (M0.2), and the intake's use of it is the coordinator's pipeline (section 7) |
| 12.7 | The structure read-backs (an app's help in its own folder; the new tree's groups and names), with "every tool in the CI folder" against 0200's CI crates (archreview-r1 item 9) | As recommended: all accepted | not built yet: standardsstructure (M3.79), held for the move map |
| 12.8 | How to read the 162 unconfirmed standards | (c), changed: the coordinator checks each against its source; only contradictions go to the owner | built: the check, standardsanswers (M0.340), the amendment at the end; its states in standardsregistry2's standards' table (M0.2), the same train |
| 12.9 | CONTRIBUTING as rules with ids and reasons only | As recommended: yes, sliced after the registry's first slice | not built yet, no lane: roadmap M0.467, seven slices after standardsregistry2 gives every normative rule its id |
| 12.10 | A non-security fingerprint in the CI's tooling, against CONTRIBUTING §4 | (b): a content name protects nothing, so it is no cryptographic choice, and every security use stays where it is. The owner's ruling of 2026-12-27 15:26 (D-20261227-1526-10; [decision 0200](0200-the-ci-in-rust.md), amended 2026-12-29) settled how: the CI's driver takes every checksum, a content name among them, in its own process through atomos's one SHA-256, `atomos-cryptography`'s, and starts no foreign program for it, so that no crate of its own, `sha2` or another, is taken in | built: `atomos-ci`'s `digest`, by which the secrets stage names its findings and the runner of the test steps keys its programs (decision 0200's amendment of 2026-12-29) |
| 1.1 | That the 05:29 rule replaces M1.8's scan of removed components | As recommended: confirmed; the rows are converted to positive proofs | built: M1.8 (the guard deleted, 2026-12-23) and M0.155; the positive proofs standardsformats' (M0.316) |
| 2.3 | TLS 1.2 for consumed services through the one exception interface | (b): only for a named external service that cannot do 1.3, as an acknowledged exception with its reason; none is granted. Narrowed by archreview-r18 on the same day, its premise found false: TLS 1.2 is today's floor of every client (`policy::TLS_CLIENT`'s oldest version), so (b) applies once the cryptography standard's phase-2 item 10 lifts that floor to 1.3 | not built yet: the cryptography standard's phase 2, item 10 (M4.14); standardscrypto (handed) holds the policy |

**Amended 2026-12-23** (block stage1cpugate, roadmap M0.212): 12.2 was
decided by the coordinator as recommended (2026-12-22, 20:56) and is built:
every job of a run is a program whose processor time the driver reads as
it reaps it (`wait4(2)`; the one `cpu.stat` reader, per test, is 01-cirust6's,
the coordinator's ruling of 2026-12-23), a stage's is its jobs' together,
kept beside its time on the clock and judged by the moving level of
section 4's cpu gate, and a whole commit tier's is held to a bound that
fails it.

- **The owner's grant of 2026-12-23** (D-20261223-0802-3, typed 08:02):
  "Yes, the bound first at today's value and then step by step to 60
  seconds, but mind the VMs' load. The aim is that everything is as fast
  as possible and thoroughly optimised." The bound is written in
  `ci/stage-one.tsv` and only ever lowers -- the lint stage's rules fail a
  bound above the one at the change's base, the base the rules over a
  change read (C-LISTS-2's), ahead of section 4's table, which takes the
  row over. It was set at the level
  measured on the build VMs, idle and with every sibling thread busy, with
  that spread ([measurement
  0220](../measurements/0220-the-processor-time-of-stage-1.md)), so that
  a red caused by load alone is excluded by the measurement, never by a
  retry. Roadmap M0.213 steps it down to 60 s.
- **A stage that compiles is said where it is slow, not failed**, for now
  (the coordinator's ruling of 2026-12-23): a cold build directory, not
  the change, decides its cost. It is provisional; roadmap M0.213 ends
  it. A stage that compiles nothing fails.

**Amended 2026-12-30** (block rulescost2, roadmap M0.524; the
coordinator's ruling 2 on its review, from the coordinator's rule of
2026-12-29): on a loaded machine the bound's measurement is one run once
more. A whole commit tier above its bound that started on a machine
loaded above one a core counts by its run once more, by the driver
itself, once the machine is quiet -- below 60 % of its processors' time
busy over a window of ten seconds, as the budgets stage measures it (the
coordinator's ruling 4) -- within twenty minutes
(`ATOMOS_CI_QUIET_WITHIN`). The first run's result is kept, and said
beside the second's. That is the measurement, not a retry until green:
one repeat, never a third, and where the machine is not quiet within the
wait, the first run's verdict stands. Its cost is up to twenty minutes
and a second tier where it happens ([measurement
0220](../measurements/0220-the-processor-time-of-stage-1.md), "One reading
of each file's tokens, and the packages a change touched").

**Amended 2026-12-24** (block obsoleterule, roadmap M0.292; the
coordinator's ruling on finding 2 of its review): `ci/obsolete.tsv`, the
tests of what is on its way out (CONTRIBUTING §9; the owner,
D-20261224-0210), is a list of exceptions as every other: each row it
gains cites the owner's own grant of it, which C-LISTS-2 holds against
the base, and section 5's grant is given once, for what it comes with.
Whether the owner grants such rows by his rule in advance is his open
question Q-657, not a reading of his words. The contract stage's job
`contract/obsolete` holds each row's conditions besides: the decision by
its own entry in the base's register and the removing row on the base's
paper, a last day at most 14 days after the row's first commit, and no
test of security, safety, a critical requirement or no known class
(section 1's registry).

**Amended 2026-12-24** (block standardsbudgets, roadmap M0.43; the
archreview-r13 addendum R13-6): section 4's table is built,
`ci/budgets.tsv`, read once by `atomos_conformance::budgets` for its rules
and for the programs that judge against it. Its rule over the tree is
C-BUDGETS-1 (class P) and its rule over a change C-BUDGETS-2 (class B),
written beside CONTRIBUTING §5d rule 45. The table took over the two lists
that held bounds beside it: stage 1's bound (`ci/stage-one.tsv`, its row
`stage-one`, which the driver reads; the lint stage's own comparison with
the base gave way to C-BUDGETS-2) and the bench's accepted slowdowns
(`ci/bench-accepted.tsv`): each scenario of the bench has its A/B
regression's row, whose shift is the least change its verdict counts, and
a slowdown on purpose is accepted for one release beside that shift, which
stands -- processor time, so by the owner's grant (`granted: Q-<n>`,
settled on the base, naming the table and the row) -- in a keyed column of
the lists' grammar, `accepted: +<n> % for <commit>`, the release before
named in full, which the bench refuses once `main` has moved on. A
loosening -- a looser bound, another unit or instrument, a gate made a
measurement, a shift accepted -- is judged by the base row's class: a
count that follows from the configuration (its row marked `follows:
configuration`, a count of what a project, an image, an app or a program
is configured to hold) by the reason the change cites in the row, any
other count and a processor time by the owner's grant (the coordinator's
ruling of 2026-12-24, the review of this block, item 2), a wall time by a
measurement record the change brings; a gate's row goes only once it is a
measurement (the last is the form question 12.1's answer, F1, names;
its threshold stays 01-standardsbudgetgates'). The count gates on the
reference projects begin with the warm rebuild's: ci, laptop-desktop,
lobby and office built again run no step (rows `warm-steps-<project>`,
M15.90's test the instrument), fetch no file a machine but the archive's
three signed indexes (rows `warm-fetches-<project>`, BT-1's fetch count),
and leave in the cache no entry of their steps that no record reaches
(rows `warm-store-<project>`, BT-6), [measurement
0357](../measurements/0357-the-warm-rebuilds-fetches-and-store.md). The
synthetic heavy user project (`cargo xtask bench --synthetic <scale>`)
holds a budget as a project grows: the exponent of its plan's steps is a
count gate, `<= 1`, held by a test that validates it at two scales, and
that of the processor time `atomos validate --plan` spends a
measurement, [measurement
0346](../measurements/0346-the-synthetic-heavy-user-project.md), whose
runs found `atomos validate` quadratic in a project's machines (roadmap
M15.118). Left: the critical path and BT-2's oracle (decision 0264, M0.322),
BT-5, the processor exponent as a gate (M0.323), and the budgets still
written elsewhere moved into the table (M0.391).
**Amended 2026-12-27** (train U, the coordinator's ruling on the desktop
kit's marked translations, roadmap M0.173): a debt whose columns go is
paid, and no breach made data, only where its list's own rule proves from
the step's tree that the breach is over -- for `ci/generated.tsv`, that
every file of the row carries the mark as C-GENERATED-1 reads it. The
proof is the rule's function, never a word a row writes; a list without
one holds a debt made data as section 5 says.

## Amended 2026-12-27 by [decision 0412](0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md)

Section 2's classes stand; what admits a check to one of them is now
written as one rule, CONTRIBUTING §7a rule 19 (0412 point 10; the owner's
D-20261227-1526-5: checks professional and covering classes of faults, no
gate for a single slip): a check names the fault class and the
requirement or decision it serves, is understandable and actionable, has
few false alarms, prefers construction to scanning, is generalised from
an incident before it is admitted or not added, and has breakers and
passers. **A rule's class is no longer only self-declared**: a
construction names the type, owners row or lint it tests; a rule that
reads literal text is a debt (class R) unless it names, for each spelling
it reads, why no construction reaches it -- data no type reaches; and no
rule is exempt by its name. Section 7's pipeline rules are held to the
same rule at the pipeline's intake. The registry's check of what a rule
says of its class is the block ruleclasses.

**Amended 2026-12-28** (block doubledebts, the coordinator's rulings of
2026-12-27 on the reviews of coveredonmachines and dependencyrecords):
the owner's grants of a whole kind of rows stay citable by that list's
rows while they are settled -- the doubles that stood on develop (Q-715,
`ci/dependencies.tsv` and `ci/owners.tsv`, a row added or its day
moved, none past 2027-03-26 as D-20261226-2249 bounds it), the stopgaps (Q-712, `ci/temporary-code.tsv`), the kept waits
(Q-713, `ci/pauses.tsv` and `ci/polls.tsv`) and the machines' lines
(Q-708, `ci/coverage-machines.tsv`), each a row added -- beside the
quarantine's (Q-643), never used up by the first change that cites them.
A row each grants is a debt, its day and its row written, but Q-708's,
whose row adds its whole figure; a day moved keeps it a debt -- no
standing grant drops a debt or makes it data, which only its paying ends,
and none raises the figure of a row before. The rule names each with its
list; every other grant is given once, for what it comes with. The ruling was not taken further, to every grant
that names its list: a grant of one row -- "each by a question of its
own" (Q-662), and the owner's own grant each time for an exception of
`unsafe`, coverage and external commands (section 5 above) -- would else
be cited again for another, and a list's kind or declaration would
change by a grant its rows already cite; neither changes but by a grant
the base's list cites on no row and that is no standing grant. And a row of `ci/dependencies.tsv` is
one crate's judgement, matched by its crate: what a person judged of it
-- the records cited, the recommendation, the reason -- changes and the
crate is the same, so a recommendation turned to `replace` keeps its
debt. Its debt is paid where C-DEPS-1 proves from the records on the
change's base -- never one the change writes or accepts -- that records
each naming the crate, one of them in force, decide it, where the row
before was decided by none of them, and neither row judges a double to be
replaced, whose debt only the crate's leaving pays.

**Amended 2026-12-29** (block listsresolve, roadmap M0.627; the owner's
answer to Q-657, 2026-12-24 14:13, D-20261224-1413-4: tests of what is to
be removed anyway are not kept up). The amendment of 2026-12-24 on
`ci/obsolete.tsv` is overtaken: the owner grants each row of the list by
his rule, so no row cites a grant of its own, and C-LISTS-2 takes a row
the list gains as granted by the decision the row names -- a question
settled on the base, or a registered decision -- while a last day moved
later stays his to grant, as on every list. `contract/obsolete` holds the
rule's conditions row by row, a test the quarantine's ledger holds among
them (Q-643). Section 5's lists gain a fourth line of their header,
`# subjects:`, and a rule over one tree, C-LISTS-3 (class P, stage 1):
every cell of a column whose kind the header declares names a thing the
tree has, so that the commit that takes a thing away takes its rows with
it (the owner's weekly sweep, D-20261225-0926-6, made a check).

**Amended 2026-12-30** (block doublesset, roadmap M3.378; the
coordinator's ruling on coretech-r71 batch 1 and his rulings on
coretech-r72 and r73, under D-20261226-2249 and his ruling of 2026-12-28
03:56): Q-715's standing grant lets a row added stand only where it is a
double that stood -- "no new double is granted" (Q-715).
`ci/doubles.tsv`, a list of exceptions taken once, never again and never
added to by hand, from `ci/dependencies.tsv` and `ci/owners.tsv` at
791a8dd49cb, holds them by kind and item, a double of the owner table
with the files it granted then as the most it may grant; C-LISTS-4
refuses a row citing Q-715 outside the set or beyond its files, and a
row of the set whose double's row is gone, so the set shrinks with its
doubles. C-LISTS-2 holds the set as every list of exceptions -- a row
added or a day moved later only by a grant that names it, which no
standing grant is -- and for it alone its files only narrow; its rows, as
those of `ci/hardening-unprofiled.tsv` (D-20270101-0213), are never
paired as renamed, so that a key renamed is a row added and no double
stands in for another under a gone one's debt, nor a unit without a
profile of its own for another. **Amended 2026-12-31** (block
unprofiledlist; the coordinator's ruling of 2026-12-31 09:12, which laid
`ci/hardening-unprofiled.tsv` under the same hold, and his word of 16:0x
on this sentence): the doubles' set no longer alone is never paired as
renamed; for it alone its files still only narrow.

**Amended 2026-12-26** (block standardsbudgetgates, roadmap M0.471):
questions 12.1, 12.3 and 12.4, decided by the coordinator as recommended
on 2026-12-22 (D-20261222-2056-11), are built.

- **12.1, the build's wall time.** Every scenario of the bench has a second
  row, its wall time's (`bench-<scenario>-wall`, the owner's 2 %), beside
  its processor time's, and each time is judged by its own row and
  criterion: the wall time is slower where the Hodges-Lehmann estimate is
  above the shift and its exact 95 % interval above no change, measured
  again before it fails, and failing only where the same time is slower in
  both passes. "Enough rounds that a 2 % shift is detectable on the host's
  noise" is a sample size re-estimated from the first rounds' own spread,
  after Stein (1945): where the interval is wider than the shift either
  side, the bench takes the rounds that spread asks for, the classical
  sample size of a two-sided test at 5 % with a power of 80 % to tell a 2 %
  shift from none, sized from the spread alone and never from where the
  estimate fell, up to fifty a version; where the first rounds ask for more
  than 200 no second stage is taken, as fifty could not resolve it, and an
  interval still wider than the shift is said not resolved, never a pass
  ([measurement
  0428](../measurements/0428-the-bench-s-wall-time-against-itself.md)). A
  slowdown a change means to make is accepted for one release beside the
  row's shift by a measurement record the change brings (C-BUDGETS-2's
  wall-time justification, unchanged), and resolved against the accepted
  shift. **The gate is off** (the coordinator, 2026-12-26): measurement 0428
  found one of five scenarios resolving the 2 % on a build VM, and a release
  held by default by the unresolved ones, or a standing consent to pass
  them, is not acceptable. The gate comes into force with 0428's table,
  taken on atomos-build4 as a release runs by the release lane, in a window
  its loop is idle, as a lane's slot cannot reach build4 (the coordinator,
  2026-12-30), where it shows the release machine resolves the scenarios;
  until then every wall row is a `measurement`: the bench counts each wall
  time against the owner's 2 % and says the shift, the runs' spread and the
  rounds a version that would resolve it, and fails nothing by it;
  C-BUDGETS-1 takes the measurement as the scenario's wall-time row. Where
  build4 cannot resolve a scenario, what makes it resolvable -- the bench on
  processors of its own, processor time or instructions compared in its
  place, a paired order -- is proposed with a figure for each before the
  gate comes into force. The synthetic project's wall time is not an A/B
  scenario yet: the version before may not read the candidate's project
  before 1.0, and each version would write its own -- roadmap M0.471 carries
  it.
- **12.3, the ranks.** CONTRIBUTING §11a sets the running machine's speed
  and energy on one level with correctness, stability, integrity and
  security, none beneath another, a true conflict among them put to the
  owner and decided singly (D-20261224-1329: performance, stability and
  security stand on one level, none beneath another; it overtakes Q-340's
  older rank of speed below security), and above build time; a longer build
  is justified by the runtime gain it buys, measured in the same change --
  the record that also lets the wall-time row accept the slowdown.
- **12.4, the image's size.** Every example image's components -- Debian's
  packages and what atomos laid itself, as the build's record names them,
  the interim count until the composition record (M15.60) is written into
  the image and M24.29 ends Debian's part (debianexit item 6, 2026-12-23)
  -- are a count gate, `components-<example>-<machine>`, marked `follows:
  configuration`, held at every example's first build by the effect
  stage's test of it ([measurement
  0429](../measurements/0429-the-components-of-every-example-image.md)); a
  component more stands only with the reason its change cites in the row,
  C-BUDGETS-2's rule for such a count, and needs no grant. Bytes are said
  beside the count and never gated. Each added component's reason drawn
  from the dependency model's why-chain, rather than a row's sentence,
  waits for that record (roadmap M0.471); until then the count holds the
  number and not the set, so that a component swapped for another stands
  without a reason.

**Amended 2026-12-25** (block standardsregistry, roadmap M0.2, its first
hand-over): section 1's one shape of a rule and a check is built. Laid on
cut 5's base on 2026-12-31, over every rule that base holds: 134 over one
tree and 9 over a change, their 1,475 breakers each with the findings it
must make.

- `atomos_conformance::Rule` is `{ id, statement, verifies, class, set,
  places, check, breakers, passers }`, and a rule over a change,
  `ChangeRule`, has the same shape, its check what it compares step by
  step and what it holds of the change's last tree (`compared`, `held`).
  `paragraph` is gone: a finding names its
  rule by its id alone, `(C-UNSAFE-1)`, and the book writes the id beside
  the paragraph that states it. `statement` is the rule as a sentence.
  `verifies` names what the check holds beside its own id, in a test's
  trace form: the specification's requirements it verifies (`REQ-CI-608`
  for C-RULES-1), and a rule of another book it is the check of; standards
  are no rules, and are named by the standards' table alone.
- **A breaker is required by the type, and its reason pinned** (cioneworld
  §4.3 item 13). A rule's cases are `Cases<T>`, built only by the `const`
  function `Cases::of`, which refuses an empty list -- its field private
  to a module of its own, so that no rule module, a sibling, writes it
  around the function; since every rule is a
  constant, a rule without a breaker, a passer, or a breaker without what
  it expects does not compile (a `compile_fail` doc test holds it). A
  breaker carries its `expects`: each finding the rule must make of it, by
  its file, its line and words of its message that name the reason,
  written from the rule's message format. The registry test matches the
  findings to the expectations one to one, so that a breaker found for
  another reason -- a parse failure, a missing list -- or at another place,
  or with a finding beside the expected, fails. `Cases` is public for the
  driver's jobs (03-jobbreakers, M0.299).
- **A check outside the crate declares what it holds** as
  `atomos_conformance::Held { id, class }` in its own definition: a job of
  the CI's driver names the rules it holds (`Job::holds`), and the failure
  of a job that does not name them itself, cargo's doc tests, ends with
  their ids; a job of the driver's own, whose findings each name their
  rule, fails as it said it. The doc tests' job holds C-DOCTEST-1 (class T), the
  replay's job C-FUZZ-11 (the pairing of targets and corpora, class P;
  C-FUZZ-1 is the one fixed stack's, measurement 0249) and
  C-FUZZ-12 (every committed input replayed, class T; C-FUZZ-2 is §7's
  outermost readers'); each finding of the replay names its own. These ids stand beside their paragraphs in
  CONTRIBUTING (§7's fuzzing, §10's `docbuild`), and the registry states
  them until the registry reads the books (01-standardsregistry2).
- **The one reader of the trace** is `atomos_conformance::trace`: the
  preconditions' rule (C-UNSAFE-2) and the quarantine's rule over tests of
  security, which read `Verifies:` lines with readers of their own, call
  it; 01-tracecheck (M0.131) builds on it. **Where the line stands is
  settled** (the coordinator's ruling on the block's review, finding 2):
  a paragraph of its own, anywhere in the doc comment, as the reader
  already takes it; a `Verifies:` line joined to the summary, or to any
  other paragraph, stays refused. Section 1's trace bullet above and
  REQ-CI-461 say so; the first line, which they said before, was never
  what a reader of the repository took. That the reader refuses every
  other form at its line comes with the conversion of the existing
  `// Requirement:` lines (1,029 at the block's base), in the second
  hand-over.
- **What a rule verifies is a requirement in force or a rule of the
  registry**: `atomos_conformance::unknown_verified` says each id of a
  rule's `verifies` that is neither a requirement in force on a page of
  `docs/specification/` nor `registered`, and a test of the crate holds
  it empty on the repository (REQ-CI-592). `atomos-cli`'s
  `Check::verifies`, which means the rule ids a check of `atomos
  standard` holds, is folded to this meaning -- what the check verifies
  beside its own id -- in the second hand-over, so that the word has one
  meaning across the registry.
- **What waits lands as its own block, 01-standardsregistry2** (the
  coordinator's ruling on the block's review, finding 1: this first
  hand-over lands now): the standards' table (seeded, 469 rows), ids for
  every normative rule of CONTRIBUTING, the registry's contract, the
  generated page, the legacy checks' table (seeded, 36 rows), every
  driver job's ids, the trace reader refusing every other form with the
  `// Requirement:` lines converted, the fold of `Check::verifies`, the
  three rules of adopted projects, the register construction rule, and
  the reconciled rows of every book. Roadmap M0.2's share says the same.

**Amended 2026-12-26** (block standardsregistry2, roadmap M0.2, its second
hand-over): section 1's registry is built whole.

- **The books define the ids, each in its own form**, and one reader,
  `atomos_conformance::registry::books`, reads them: CONTRIBUTING's
  `(C-<TOPIC>-<n>)` beside the sentence it names, in parentheses that hold
  only ids and stand outside code (a code span runs across the lines of
  its paragraph); the configuration's and the desktop's rulebooks by the
  bold lead of their bullets; the API, command-line and database books by
  the first cell of a row that begins with their prefix, so that a table
  keyed otherwise -- the API standard's conflicts, `C-01` -- defines
  nothing; `ci/rules/standards.tsv` by its first column. An id two places
  define, one out of the grammar and a rule of a numbering book without
  one are C-RULES-1's findings; the crate's own lists of ids are gone.
  CONTRIBUTING's rules all carry ids now: the 426 that had none were
  numbered (539 in all, C-REGISTER-1 the last), the roadmap's "rules
  60-62" among them (C-ADOPTED-1, C-ADOPTED-2, C-FUZZ-4), and the
  three rules learned from adopted projects stand in §5d, §7a and §12 as
  C-REFUSALS-2, C-PEERS-1 and C-HARDENING-12.
- **What holds a rule is read where the check is defined**
  (`registry::holders`): a rule of the crate by its id and `verifies`; a
  `Held { id, class }` anywhere in the Rust -- every job of the CI's driver
  names the rules it holds, 29 in all; a test's `Verifies:` paragraph, on a
  `#[test]`, on a test a `proptest!` block declares, on a function of a
  test target that runs its own harness (`harness = false`), and in a fuzz
  target's `//!`; a `reason` of `clippy.toml` and `deny.toml`, which
  `ci/owners.tsv` writes, every row now naming its rule; a trailing
  `# <id>` on a lint of `[workspace.lints]`; and a row of
  `ci/rules/legacy-checks.tsv` for the checks of the shell's script and of
  `ci/*.py`, which the registry's contract holds to the script: every row
  a check the script or `ci/` has, every `check_*` function the script
  defines a row (laid 2026-12-31 by standardstrain without the driver's
  hand-over of `ATOMOS_CI_CHECKS` the block first wrote, which grew the
  script C-LEGACY-1 holds only to shrink). What no check holds yet has its
  row in `ci/rules/reviews.tsv`, its reason, and for a check to be built
  the roadmap row that builds it (`until M0.486`); what a check holds in
  part keeps a row beside it, its reason `in part: <what review holds>`,
  and the page says the rule held in part, never whole.
- **The contract** is two rules of the lint stage. C-RULES-2 (class P)
  holds the tree: a rule nothing holds and no review explains; a review
  of a held rule that is no review in part, of an id no book defines, or
  a run across books; a review in part of a rule no check holds; a check
  naming an id no book defines, one withdrawn, or one with a prefix; a
  legacy check the script does not define, and a check the script defines
  that no row names, so that a row leaves only with its check's code; a setting whose reason names no rule; a standard
  whose state is none, a recorded one (or one to be replaced) whose
  sources name no record or name one the tree does not hold -- a decision
  of `docs/decisions/`, a settled question, a roadmap row, a section of
  CONTRIBUTING, a heading or former number of the configuration rulebook,
  a path, a rule; the coordinator's register and the owner's messages lie
  outside the tree and are held to their form -- one naming a rule no book
  defines. C-RULES-3 (class B) holds the change against its base: an id
  the base defined that is now defined nowhere and not withdrawn, a
  withdrawn id defined again or dropped from `ci/rules/withdrawn.tsv`,
  and more rules held by review, alone or beside a check, than the base
  held. Items 4 and 8
  of the list above are the lists' rules' (C-LISTS-1, C-LISTS-2) and the
  legacy table's, which the contract holds to the script.
- **The trace has one form.** C-TRACE-2 refuses a line of comment that
  opens with `Requirement:`, `Requirements:` or `Holds:`, a `Verifies:` in
  a plain comment, and one joined to another paragraph -- a test's in a
  `proptest!` block too. The `Requirement:`
  lines -- 1,257 at this block's base, 679 of documentation and 578 plain
  -- were converted by a tool, not by hand: an id list that opens one is a
  `Verifies:` paragraph of its own, the rest prose without the key; and a
  `Verifies:` whose first sentence held prose beside its ids (106) was
  split so that the paragraph names ids alone.
- **`atomos-cli`'s checks of its standard hold `Held`.** The command-line
  standard's `Check` had a `verifies` and a `Class` of its own; the fold
  chosen is the driver's jobs': `holds: &[Held]`, the registry's one
  `Class`, and the reason a security invariant gives beside it. Both
  fields are the tests' build's alone (`#[cfg(test)]`, as the checks'
  breakers were), so that `atomos-conformance` stays a dev-dependency of
  the program. The other choice, each check a `Rule` with an id of
  its own, was not taken: a check of the CLI book is no rule of any book,
  and an id for it would be one no book defines.
- **The standards' table** holds 469 rows: 457 recorded, each source a
  record (a decision, a settled question, a roadmap row, a book's rule or
  the owner's dated words); 1 to be replaced, a fourth state, recorded and
  replaced by a recorded decision: STD-DESK-04, whose R4.2 and R4.3
  (GObject ViewModels, GtkBuilder bindings) the own interface library
  replaces (D-20261226-1736); 2 unconfirmed, contradictions put to the
  owner, each with its two sources, Q-710 (STD-RUST-02) and Q-711
  (STD-SEC-69); 9 withdrawn. The states are the table's, by id, as
  standardsanswers checked them and the coordinator ruled on 2026-12-27;
  STD-REL-15 and STD-RUST-11 rest on the coordinator's D-20261226-1827 and
  D-20261226-1827-2. Its `rules`
  column is still the seed's prose for most rows: mapping each standard to
  the rules that serve it is a review of its own, not a reading.
- **`docs/standards.md` is generated** from the three levels and held by a
  golden test; CONTRIBUTING's preamble, its Enforcement paragraphs, §5d's
  preamble and the configuration rulebook's "Where each rule is held"
  point at it, and the hand-kept mappings are gone. It ends with the review
  checklist of question 12.6 (a): book by book, every rule review holds,
  alone or beside a check, with what the reviewer judges at intake.
- **A register is one construction** (C-REGISTER-1, §6a): a closed enum or
  one typed table, ids stable and withdrawn ones kept, its page generated
  and golden, a property test both ways; the warnings' catalogue the
  model, the keys' and the TPM's registers built so by their own blocks.

**Amended 2026-12-26** (block standardsanswers, roadmap M0.340; question
12.8 (c), D-20261222-2056-11): the standards that rested on the owner's
spoken lines alone are checked against their sources, and section 1's
`recorded` says what such a check makes of them.

- **Which.** The 153 rows the standards' table was seeded with as
  `unconfirmed` (standardsregistry's seed of the standardsgate lane's
  Appendix A), and the 12 rows the seed records that the lane had listed
  among its 162 unconfirmed. These 12 cite a paragraph of CONTRIBUTING or a
  rulebook rule, which the lane had not counted.
- **How.** Each statement was held clause by clause to its sources, in this
  order: the repository's records (decisions with their newest
  amendments, settled questions, the rulebooks, CONTRIBUTING, the
  roadmap's rows and its table of what was dropped), then the decision
  register, then the owner's own messages as the coordination's owner
  register keeps them, each found by its key and cited by its day and
  time. The research's transcribed quotes and the agents' memory files
  only led to a message; they are no source.
  - A statement that said more than its sources is narrowed to what they say.
  - A statement a later decision changed follows the newest form.
  - A clause about the state of the work is no standard and was dropped.
- **What came of it.** 154 are `recorded`, most with their statements
  narrowed or brought up to date. Two of them, STD-REL-15 (`atomos build`
  refuses to run as root) and STD-RUST-11 (errors told apart by their
  kind, never by their message text), had no record until the coordinator
  read the check and recorded both as decisions of his own
  (D-20261226-1827, D-20261226-1827-2). Five are withdrawn as superseded,
  each naming what replaced it: STD-SEC-24, -56, -70, STD-API-08,
  STD-REL-08. Three are withdrawn because no source states them, a
  withdrawal the coordinator has read and confirmed: STD-PROC-32, -35 and
  STD-SEC-84, the agents' working rules (section 7), no standards of the
  product. Three stay `unconfirmed`, as contradictions for the owner:
  - **STD-SEC-69:** whether a project that provides services must have the
    central CA. Q-485 makes a missing CA a warning to acknowledge; Q-511
    and Q-621 make the plane, and with it the CA, required; the owner's
    newest word of 2026-12-25 08:43 recommends the plane, which is open on
    his list.
  - **STD-DESK-04:** the apps' one architecture. R4.2 and R4.3 bind it to
    GObject view models and GtkBuilder templates, while the owner's
    2026-12-26 12:09 replaces GTK, libadwaita and GLib with a library of
    atomos's own.
  - **STD-RUST-02:** "no C code of its own" against [decision
    0086](0086-xdp-and-the-dhcp-limit.md)'s XDP program in C.
- **Where the states are.** In the standards' table, `ci/rules/standards.tsv`,
  which standardsregistry2 (roadmap M0.2) writes from this check. Its
  table holds every state named here, by id, besides the one row the seed
  had withdrawn already (STD-PROC-17), and it lands in the same train as
  this amendment, before it (the coordinator, 2026-12-26). The registry's
  contract (C-RULES-2) refuses a recorded standard without a record, with
  its breaker. The coordinator puts the three contradictions to the
  owner.

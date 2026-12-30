# 0059 -- The test strategy: three stages, and fuzzing and mutation on the server

**Date:** 2026-12-12 · **Status:** amended; accepted 2026-12-12, by voice:
the three stages, their triggers and scope, the roles, fuzzing and mutation
on the server, outside the stages (for mutation amended 2026-12-23,
below); the refinements marked as the builder's are his process
decisions; **targeted acceptance tests per block are a proposal, not
decided**; the pipeline not yet reworked to it (M0.20, M0.38) · **amended
2026-12-17** by voice (Q-516): where each stage runs -- the development
machine boots no virtual machine; a build VM runs every test that boots one,
a block's own QEMU tests before handover and stage 3's acceptance tests; the
test laptop makes the releases and the nightly builds alone · **amended
2026-12-18** by voice ([decision
0115](0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)):
the releases are built on `atomos-build4` (rebuilt on the router VM
until 2026-12-24, when the owner struck the second build, D-20261224-0010);
the test laptop signs them and tests hardware · **amended 2026-12-22**
by [decision 0259](0259-the-test-strategy-requirements-traced-designed-judged.md)
(its section 13): what each test must establish and how deep each part is
tested are added to these stages; sanitizer runs and bounded proofs would
join fuzzing and mutation outside them, on the owner's answer ·
**amended 2026-12-23** by voice (D-20261223-0803; roadmap M0.220): mutation
runs on a block's own diff in stage 2 for the core, over the whole core in
stage 3, and across every crate of atomos continuously, toward 100 % --
no longer "on the server alone" (section "Fuzzing and mutation" below) ·
**amended 2026-12-23** by voice (Nick, 02:29 and 06:52, D-20261223-0229,
D-20261223-0652-2): the release key is a file whose security the owner
looks after, and it signs every version, fix or large, by itself once all
tests and analyses are green -- no hardware token, no security module, no
button press; the test laptop's TPM keeps the test key, for tests, until
2026-12-31 (D-20261222-2202); where the release key is kept and how it
signs are decision 0115's, which the blocks releasedeploy and
releasesigner amend · **amended 2026-12-28** by the coordinator's ruling
(11:40, on the review of the block continuousjobs), the router's disk
measured: mutation leaves the router for the build machines' idle class,
and the router keeps fuzzing · **amended 2026-12-28** by
[decision 0427](0427-quality-assurance-and-integration-as-one-whole.md)
(the coordinator's, under D-20261227-1953-6, on the concept the owner
took, D-20261228-0320-5): each check placed where a change can fail it,
on a machine that measures it honestly -- performance gated before the
landing by a count, wall time measured on the one test laptop alone, the
laptop's daily and weekly sets of hardware claims beside the stages ·
**amended 2026-12-30** (block ownersigns;
D-20261227-1526-9, D-20261229-1147-8): *the signing by itself above is
superseded by D-20261229-1147-8:* the owner signs each version himself,
with the release key, a file on his own computer, by one command he
starts ([0115](0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
as amended 2026-12-30); the test laptop's test key signs only the test
laptop's images, never a release, and is in service until 2027-01-02,
retired in writing that day (D-20261222-2202, D-20261229-0241; the
coordinator's ruling 4 of 2026-12-29 16:17) ·
**Supersedes:** Q-326's tiers and Q-327's "development aid, no stage" ·
**Paragraphs:** §7, §9, §10 ·
**Amended by:** Q-516 (2026-12-17: where each stage runs); the owner,
voice, 2026-12-17 ~23:35 (stage 2, and compiling and the gates generally,
on the build VMs; noted 2026-12-24);
[0115](0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md);
[0200](0200-the-ci-in-rust.md);
[0259](0259-the-test-strategy-requirements-traced-designed-judged.md);
D-20261223-0803 (2026-12-23: mutation); D-20261223-0229 and
D-20261223-0652-2 (2026-12-23: the release key); [0424](0424-how-a-change-lands.md) (2026-12-28: the
tiers by what a change can affect; stage 2 run by the lane and by the
landing queue); the
coordinator's ruling of 2026-12-28 (mutation leaves the router);
[0414](0414-one-system-for-testing-measuring-and-debugging.md) (2026-12-28:
stage 3's lab job, the update from the newest published version);
[0427](0427-quality-assurance-and-integration-as-one-whole.md) (2026-12-28:
where each check runs, and on which machine);
[0438](0438-landing-until-1-0.md) (until 1.0, `develop` receives what
passed the landing's part before it, the rest proven on `develop` after)

> **Amended 2026-12-28** by [decision
> 0414](0414-one-system-for-testing-measuring-and-debugging.md) (the
> owner's D-20261227-1526-4: testing, measuring and debugging one system,
> for virtual machines and real hardware). **Stage 3 gains the lab job:**
> on QA's stage-3 runner, `atomos test`'s lab target drives the test
> laptop -- real hardware is
> that one machine, no pool of devices is planned (D-20261228-0320-5) --
> through atomos-testd's own door, after the image under test is
> installed on it by the update path; it is the one place where a figure
> bound to hardware is judged, while QEMU holds the same claims' order and
> liveness on every change. Stage 1 gains nothing, and stage 2 runs a
> block's own QEMU tests as before. Which claims the lab job runs, and how
> often, is the coordinator's, to whom the owner gave the test system
> whole (D-20261227-1953-6), within the quality concept the owner took
> with D-20261228-0320-5: the laptop keeps what only hardware proves, and its
> QEMU twin runs on every change. Until the block labagent lands, the laptop is
> reached as decision 0263 reaches it. The *Release* row's "the test
> laptop ... tests hardware" reads so. **Stage 3 gains the update from the
> newest published version** (0414 point 10): every version, before it is
> published, is updated from the newest published one, in QEMU and on the
> test laptop, with its fallback forced and proven reached -- the check
> stage 3's `outstanding` stage names today as not built (its one table
> of stage 3's requirements, `atomos_ci::outstanding`, since 2026-12-31;
> before, a row of `ci/skips-allowed.tsv`), which leaves that table for
> its job when it is built (05-lastrelease).

## Context

Q-326 had three tiers: a commit tier that ran the tests of every crate a
commit touched and of its dependents -- 538 s measured where a change
reaches every crate -- a merge tier per finished feature that booted the
images in QEMU and ran short fuzz campaigns, and a release tier on the
test laptop. Long fuzzing and the mutants of all the code ran on a virtual
machine on the owner's router, "a development aid", to go once the code was
well secured.

The owner wants far more output without one check fewer, and decided the
rule for good, also after 1.0: a commit costs about a minute -- the
conventions, the format, nothing heavy; the full quality assurance runs
when a feature is really finished; everything else -- virtual machines,
long fuzzing, mutation, other distributions -- runs at integration and
release, on the test laptop and the server. Not less checking: every check
at the moment it is most effective, and no correcting the same thing five
times.

## Decision

**Nothing is dropped; every check runs where it is most effective.** A
commit need not hold working code and costs at most two to three minutes,
under one the aim. A finished feature works and is checked in full. A
release checks everything. Fuzzing and mutation run in no stage, only on
the server, around the clock. (**Amended 2026-12-23**, D-20261223-0803:
mutation runs in stage 2 too, on a block's own diff for critical code,
and across all of atomos toward 100 %; fuzzing stays on the server.
**Amended 2026-12-28**, below: mutation runs on the build machines, not on
the server.)
(**Amended 2026-12-28**, [decision
0427](0427-quality-assurance-and-integration-as-one-whole.md), its points
1, 3, 8, 10, 11 and 14: a check runs where a change can fail it, on a
machine that measures it honestly -- counts on any build VM, wall time as
a measurement of performance on the one test laptop alone, physical
quantities on the laptop; performance is gated before the landing by a
count; the laptop carries a daily set of about 45 minutes and a weekly set
of hardware claims, the laptop's tier H, each with a QEMU twin on every
change; the whole
tree's documentation build, doctests and corpus replay run after the
landing, a block keeping them over the crates it reaches; once machines
are in use, the field's tier F: update waves that halt on a health
signal, and what the machines report, are finders too.)

### Stage 1 -- commit

Every commit, on the development machine; under a minute the aim, three
minutes the hard bound. It compiles nothing.
*Amended 2026-12-24* (recordsconform): where a block is gated with it,
stage 1 runs on a build VM through `vm-gate`, as stage 2 does (below,
after *Roles*).

**Amended 2026-12-23** (the coordinator's decision 12.2 of 2026-12-22 on the
owner's "one minute"; [decision
0279](0279-the-rules-and-checks-of-the-test-strategy.md), sections 4 and 5;
CONTRIBUTING §5d rule 45; roadmap M0.212): the bound is the processor's, not
the clock's -- stage 1's jobs spend at most their bound (since 2026-12-24
the row `stage-one` of `ci/budgets.tsv`, decision 0279's amendment of that
day) of the processor together, a bound that fails it, and what the clock took is
said beside it, for a loaded machine stretches the clock and not the work.
The minute aimed at and the three minutes above are superseded. The bound
rises only by the owner's grant (C-BUDGETS-2); it was set at the level stage 1 was measured at on the
build VMs, idle and loaded ([measurement
0220](../measurements/0220-the-processor-time-of-stage-1.md)), and roadmap
M0.213 steps it down to 60 s, the owner's grant of 2026-12-23.

- `commit`: the message by the convention, a subject of at most 72
  characters, no AI attribution;
- `format`, and `lint`: the order of imports, the project's rules for
  structure and names;
- `unsafe` only where it is allowed;
- `deps`: licences, advisories, what is unused, pinned versions;
- **a secrets scan** (new): no key, password or token in a commit, by
  pattern and by entropy; vault files only encrypted;
- `docs`, its structure: every link and every jump to a heading in every
  Markdown file resolves; every module has its page with the nine
  sections; every warning its page; every number -- Q-, M, decision --
  unique. The documentation check stays in every commit and is built out
  hard and comprehensively, so that no context, idea or plan is lost.

### Stage 2 -- feature end

A block of one to three days, finished, before it goes onto `develop`; on
the development machine, which boots no virtual machine (amended
2026-12-17). Its scope is everything the block changed, and every
crate that depends on what it changed.
*Amended 2026-12-24* (recordsconform): stage 2 runs on the build VMs,
through `vm-gate`, since the owner's word of 2026-12-17 ~23:35 (below,
after *Roles*); the development machine still boots no virtual machine.

- stage 1 again over the block, without `commit`;
- the changed code builds without a warning; `clippy`, pedantic, every
  feature; `contract`;
- the unit, integration and property tests of the changed crates and their
  dependents;
- **coverage**: new and changed code covered to 100 % by tests that assert,
  but for a list of lines only a virtual machine reaches, each named --
  which stage 3 measures and has to close;
- **testability in the image** (new): every new module feature brings its
  checks for `atomos test`, its claims and expectations;
- `docs`, built: rustdoc without a warning, every YAML example checked by
  atomos, every command output a page shows run again;
- every input fuzzing ever found to crash, replayed as an ordinary
  regression test -- a fixed test, not fuzzing.
- **the mutants of the core's lines the block changed** (amended
  2026-12-23, below): every mutant cargo-mutants makes of a line of
  `ci/core-paths.tsv` the block changed since its base, each given its
  crate's own tests; one that survives fails the block, named by its file,
  line, column and change.

No virtual machines, no fuzzing, and no mutation beyond the core's
changed lines (amended 2026-12-23). Commits on a feature branch
may be unfinished; `develop` receives only what passed stage 2 (until
1.0, what passed the part [decision 0438](0438-landing-until-1-0.md)
proves before a landing; the rest on `develop` after it).

**Amended 2026-12-28** ([decision 0424](0424-how-a-change-lands.md)
point 2): stage 2 is the feature tier, run twice on the same definition
-- by the lane on its tree when the block is done (C), and by the landing
queue on the candidate tree, beside the QEMU acceptance selected by its
key (L); develop moves only to a tree the landing's verdict proved,
`cargo xtask ci land-verdict` on git's name of the tree (roadmap
M0.539). What no single change decides -- the whole tree's coverage,
every crate's tests over the landed range, every corpus -- runs after
each move of develop (P); stage 3 is the release tier (R); long fuzzing,
mutation of the whole tree and the long run run nightly (N). Six tiers,
placed by what a change can affect.

**Amended 2026-12-22 -- the builder's deviation** (block stage2kinds,
archreview-r6 R-2; accepted by the coordinator as the review's option (a)):
two items of the list run over more than the block's scope. Every crate's
doc tests (`cargo test --locked --doc --workspace`, the `docbuild` stage's
`doctests` job) and the replay of every fuzz target over every input its
committed corpus holds -- the seeds as well as the inputs that once crashed
it (the `replay` stage) -- cover the whole workspace in every stage-2 gate,
not only the changed crates and their dependents: a stricter superset,
which finds no less than the scope and needs no second answer to which
crates a change touches beside the affected stage's. Measured on the gate
VMs on 2026-12-22, the doc tests took 2 min 20 s of the clock on a build
directory the block had not built before -- 1 min 46 s of it the test
profile's build of the workspace's libraries, which the affected tests
after it then find built -- and the replay 3 min 18 s from nothing, 34 s
built, both beside coverage's twelve minutes. Should either come to cost
the gate more than two minutes of its own, it is scoped by the reverse
dependencies of what the block changed, as this section first said.

**Proposed, not decided:** where a block changes behaviour in the image --
a module, init, the network, the installer -- the acceptance tests of
exactly those parts run one by one on the test laptop before the block goes
onto `develop`, chosen per block from a mapping of modules to tests. A
change of code with no effect in the image would not need them.
**Settled in part 2026-12-17** (Q-516): a block's own QEMU tests run, named
one at a time, on the build VM before the block is handed over, never on
the test laptop; the mapping that would choose further acceptance tests
stays a proposal.

### Stage 3 -- release

Continuously, against the newest state of `develop`: every green run is a
release candidate, and only a green run is published. **Amended
2026-12-17** (Q-516): every part that boots a virtual machine runs on the
build VM -- the acceptance tests in QEMU, the example library, `atomos
test`'s arsenal and the images' performance among them -- and the test
laptop made the signed release and the nightly builds, where time does not
matter, until the release VM took them on 2026-12-18 (below); before that
all of it ran on the test laptop.
Its scope is the whole code and every image; it may take one to two days.

- stages 1 and 2 again, over the whole code;
- the acceptance tests in QEMU: real images, real networks, real services;
- **image variety**: a large library of example projects -- from an
  embedded device through a router pair, a workshop and a desktop to a
  cluster over several sites -- every one built and started by every
  release;
- **`atomos test`'s full arsenal** against every image of that library:
  function, the security analysis, penetration tests, the migration from
  the release before, the restore from a backup -- exactly what a user
  would run;
- a walk through the new features as a user, by the release agent, who
  records what strikes it;
- **the command line end to end**: every option of every command, without
  a person, once in full;
- **the performance of atomos** -- build time cold and warm, by phase and
  by module, the cache's hit rate, the algorithms' benchmarks, atomos's own
  compile time -- and **of the images** -- start time, memory, size,
  databases, web services, input and output, network -- each against its
  baseline, measured as a comparison of the release before and the
  candidate, alternating within the same run, repeated, and reported only
  where the difference is significant; every measurement names the load of
  the machine it ran on;
- **reproducibility**: the same image built on two machines, the laptop
  and the development machine, compared byte for byte *(struck 2026-12-24
  by the owner's word D-20261224-0010, a release built once: nothing is
  built on a second machine to be compared; repeatability is tested by
  `package`'s second package of the same commit on the same machine,
  [0115](0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
  point 6)*;
- `distros`: atomos built and run on the supported host systems -- until
  1.0 Debian 13 alone, so in its place `package`: the release's Debian
  package made twice, installed and held to lintian
  ([0069](0069-a-debian-package-for-debian-13.md)); and, since
  2026-12-17, `readme`: atomos built from source, packaged and installed on
  a new Debian 13 exactly as the README says (CONTRIBUTING §8);
- **release artefacts**: binaries for every target, signed, with a bill
  of materials and a record of provenance (SLSA) -- until 1.0 the Debian 13
  amd64 package (0069);
- the coverage the QEMU runs reach, which closes stage 2's list of lines
  only a virtual machine reaches;
- `outstanding`: what a release does not check yet, named.

A red run is the next task. The release agent finds the cause itself:
it repeats only the failed test on halved ranges of history, to the block
and then to the commit, as far as that commit builds. A run tests what
changed since the last green run first and everything else after it, so
fresh work gets its answer in hours, and the run stays complete. A release
candidate gets a tag; a green run moves `main`.

### Fuzzing on the server alone; mutation everywhere

**Amended 2026-12-23** by the owner, by voice, about 08:05
(D-20261223-0803): "Mutations are important in general. We need them for
our own tests in atomos, rolled out everywhere, global. 100 %, that is very,
very important." -- mutation testing runs on a block's own diff in stage 2
for critical code, and across all of atomos, everywhere, toward 100 %.
What the text below, as first decided, says of mutation -- "on the server
alone", "in none of the three stages, not even briefly" -- holds of fuzzing
alone now; for the mutants, as the blocks mutationeverywhere and
mutationeverywhere2 built them (roadmap M0.220; docs/ci.md, "Mutation"):

- **Stage 2:** the mutants of the lines of the core (§7,
  `ci/core-paths.tsv`) the block changed since its base, each given its
  crate's own tests; a survivor fails the block, named by its file, line,
  column and change. Since the coordinator's ruling of 2026-12-24 (on
  foldq's note) the unit judged is the commit: each commit since the base,
  and the change not yet committed, at its own tree, each bounded to
  ninety minutes of the clock -- a unit whose mutants need more fails, to
  be cut into commits, and the stage's bound is two hours for each unit.
  A unit is taken as judged, its mutants not run again, only where the
  gate's own record holds its verdict at the key of what it judged -- its
  changed lines, the trees its crates build from, the files that decide
  the build, the tool and the arguments it is run with -- never from a
  trailer of its commit, which a hand could write, and no key is ever said
  (the coordinator's ruling of 2026-12-27 on the review of
  mutationeverywhere2). A verdict counts only where the runner wrote it,
  with the version of cargo-mutants, the key and the run's id; the driver
  hands the record's name to the mutation job alone, and every other job
  that runs tests starts without it (the coordinator's ruling of
  2026-12-28). The record guards against mistakes, not against a hostile
  test: the tests run as the same user as the runner and could still
  write it, and the run has no place its tests cannot write to. A mutant
  no test can tell from the code is recorded in `.cargo/mutants.toml` with the
  reasoning that proves it equivalent, never waved through. Measured on
  eight critical blocks of 2026-12-22: at most about 1 800 processor
  seconds a block, beside the some 11 150 of stage 2's tests, and twelve
  real gaps found that stage 2 had passed (measurement 0213, the
  diffmutants lane's, whose question to the owner this amendment answers).
- **Stage 3:** every mutant of the core.
- **Continuously, everywhere:** every crate's mutants, by risk -- the
  crates of the core, then those that use cryptography, then the readers of
  what comes from outside, then the rest -- in parts, each crate run again
  only where its content moved, recorded with its key; on every gate
  machine, at the least priority a machine has so that a gate always
  comes first, each a share of the plan of its own (the router's VM ran
  it too until the amendment of 2026-12-28: its disk does not hold the
  job beside fuzzing). The record the scores are read from is the job's
  own, written as the user its tests run as: it guards against mistakes,
  not against a hostile test.
- **The measure:** each crate's score, its mutants killed -- caught, or
  timed out -- over those caught, missed and timed out, the unviable ones,
  which do not compile, left out (M0.133), from its newest complete pass,
  only ever rising as coverage is held (`ci/mutation-scores.tsv`); a fall
  is a find, each survivor a task of its crate (`ci/mutants-survived.tsv`,
  M0.10). The target is 100 % for every crate.
- A job that tests no mutant is no good run, and the upstream watch's
  liveness item of the job says it (its newest result read from the job's
  own record where it runs, M0.762): the router's mutation had tested none from
  2026-12-13 to 2026-12-23 while its unit ran.

As first decided (2026-12-12):

**Amended 2026-12-28** (the coordinator's ruling, 11:40, on the review of
the block continuousjobs): the router's VM fuzzes and no longer runs
mutation; mutation's place across all of atomos is the build machines'
idle class, work that yields to every gate; what this section says of
mutation on the server no longer holds. The router's disk does not hold
both, as read on the router's VM on 2026-12-28 (`df`, `du`): 52.6 GB,
6.9 GB of it free; the fuzz programs' target directory about 19 GB built
with line tables only, 16 GB of it the programs ([measurement
0489](../measurements/0489-the-fuzz-programs-line-tables-only.md)); the
campaigns' `out/` 8.6 GB and growing; and mutation's tree 12 GB more.

A virtual machine on the owner's router (6 vCPUs, 44 GiB) runs both around
the clock, in none of the three stages, not even briefly. It is
**permanent**, no longer a development aid that goes.

- **Fuzzing**: every target, campaigns of two hours with a corpus carried
  forward; the targets rebuilt at a new state of `develop`, at most every
  six hours, the changed crates first. Every crash becomes a regression
  test (stage 2 above) and the next task.
- **Mutation**: the whole code in parts, round after round, the crates
  changed since the last round first. Surviving mutants are listed per
  crate and become tasks of the plan, closed in hardening blocks.
- Results are mirrored back continuously and shown in the dashboard; a new
  find counts as loudly as a red test.

### Roles

| Role | Where | What |
| --- | --- | --- |
| Development | the development machine | writes the code, runs stage 1 at every commit; never waits -- a block that hangs gives way to the next; leaves a short hand-over note per block in the repository |
| QA (stage 2) | the development machine | checks every finished block with stage 2 and brings it onto `develop` |
| Acceptance (stage 3, and a block's own QEMU tests) | the build VM | boots every virtual machine: a block's named QEMU tests before handover; stage 3's acceptance tests and everything else of it that boots an image, against the newest `develop` again and again, reporting what it finds as the next task |
| Release (stage 3) | the release VM, `atomos-build4`, and the test laptop | the release VM builds the release and the nightly builds, where time does not matter, once each ([decision 0115](0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md) as amended 2026-12-24, D-20261224-0010: no second build); the release key, a file, signs each version by itself once all tests and analyses are green (2026-12-23, D-20261223-0229, D-20261223-0652-2; interim until releasedeploy and releasesigner; *superseded 2026-12-30 by D-20261229-1147-8: the owner signs each version himself, by his command at his own computer*); the test laptop keeps the test key in its TPM, for tests, until 2026-12-31 (D-20261222-2202; *amended 2026-12-30: it signs only the test laptop's images, until 2027-01-02, D-20261229-0241*), signs no release, and tests hardware |
| Continuous runs | the server (the router's VM) for fuzzing, and the build machines' idle class for mutation | fuzzing on the server, around the clock; mutation in stage 2 on the core's lines a block changed and in stage 3 over the whole core, and across all of atomos toward 100 % (2026-12-23, D-20261223-0803) on the build machines' idle class, every gate machine at idle priority, no longer on the server (2026-12-28, the coordinator's ruling, above: its disk does not hold the job beside fuzzing); once a day, the releases upstream of adopted code, each a dated work item ([decision 0125](0125-atomos-syscall.md) §6, changed 2026-12-22) |

**Amended 2026-12-20** (reconciliation R-41; Q-586), the table's
*Release* row written to it on 2026-12-22. The owner, 2026-12-18 about 19:10: releases go simply to a new
Azure VM, its price approved, and the laptop is the coordinator's to use
on its own (translated from the German) -- this amends Q-516. `atomos-build4`, a Spot VM
addressed by name alone, builds the releases and the nightly builds, once
each ([decision
0115](0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md);
until 2026-12-24 the router's VM rebuilt each, D-20261224-0010);
the test laptop was to sign with a key sealed in its TPM -- since
2026-12-22 22:02 the test key, for tests, until 2026-12-31, signing no
release (D-20261222-2202), and since 2026-12-23 the release key is a file
that signs by itself (D-20261223-0229, D-20261223-0652-2, above), until
the blocks releasedeploy and releasesigner build it -- and runs the
hardware tests -- suspend, battery, power, GPU reset, dock, 60 Hz
fluidity. *(Amended 2026-12-30, block ownersigns: the signing by itself
is superseded by D-20261229-1147-8 -- the owner signs each version
himself, by his command at his own computer; the test key signs only the
test laptop's images, never a release, until 2027-01-02,
D-20261222-2202, D-20261229-0241.)*

**Amended 2026-12-17** (Q-516): the development machine boots no virtual
machine, ever; it runs stages 1 and 2. The build VM is a rented virtual
machine with KVM (32 cores, 125 GiB); its place replaces the earlier rule
that stage 2's tests move to the server when the development machine is
loaded, and that stage 3 runs on the laptop and at night on the
development machine.

**Amended 2026-12-24** (recordsconform), after the owner's word of
2026-12-17 ~23:35, by voice, the same day as Q-516: stage 2, and
compiling and the gates generally, move to the rented build VMs; the
agents stay on the development machine, which sends the heavy work to the
VMs over SSH. Since then a block's gate -- stage 2, and stage 1 where the
block is gated with it -- runs on a build VM through `vm-gate`, and the
development machine writes the code. The *Development* and *QA (stage 2)*
rows of the table above, and what the paragraph before this one says of
stages 1 and 2, are read so.

A flaky test is a defect with priority: repeated once only to classify it,
then the next task.

### Existing code

Every rule applies to the code that exists. Its deviations -- the coverage
gaps, the surviving mutants, the missing checks for `atomos test` -- are
hardening blocks of the plan.

## Alternatives

| | Why not |
| --- | --- |
| Q-326's tiers, the images in QEMU at every merge | Every finished block paid 40 to 50 minutes of acceptance tests, and every commit up to nine minutes of tests: the cost the owner refused, for checks a continuous release run does as well |
| Short fuzz campaigns in a stage | Minutes find nothing hours do not; what fuzzing found is kept as regression tests instead |
| Fuzzing and mutation as a development aid that goes | The code keeps changing after it is well secured; the server keeps up with it |
| Every commit tested | A commit costs a minute; a cause is found by bisecting a red release run, to the block and then to the commit |

## Consequences

- A commit is cheap and may be unfinished; a bisect lands on a block
  first, and on a commit only where that commit builds.
- Stage 2 sees only what a block changed and its dependents; interactions
  between blocks show in stage 3, which is why stage 3 runs continuously
  and a red run is always the next task.
- The laptop's time for stage 3 is not measured yet, and every restart of
  the laptop still needs the owner at the boot menu, until its default
  entry is fixed.
- The checks marked new are to be built, each a row of the plan; until
  then `ci/run-all.sh`'s tiers (§10) are what runs.

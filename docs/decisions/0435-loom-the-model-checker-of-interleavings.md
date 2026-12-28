# 0435 -- loom, the model checker of interleavings, for the lock-free protocols' tests

**Date:** 2026-12-28 · **Status:** accepted 2026-12-28, the implementation
details of the brief loompilot (study qualityconcept, its carrier L1),
decided by the block loompilot within §4 and §7a under the owner's
D-20261227-1953-7 (tools that are not shipped may use what large projects
use) · **Paragraphs:** §4, §5d rule 2, §7a rule 13, §10 · roadmap M0.568

## Context

CONTRIBUTING §7a rule 13's row `concurrency` asks for a loom model of each
critical lock-free protocol with an atomic ordering weaker than `SeqCst`.
Until this record loom was used nowhere: the study qualityconcept counted
302 such orderings in 116 files (its §6.2), and its review read the rule's
lack of findings as "never run", not "no faults" (finding 6). None of the
86 race findings it sorted was a memory-model race, but none had been
looked for.

The pilot read every line of `crates/*/src` that names `Relaxed`,
`Acquire`, `Release` or `AcqRel` on an atomic on 2026-12-28: 309 lines, of
which 75, in 29 files, lie in modules the specification's table of levels
makes critical. By what the ordering serves:

- **A protocol** -- a flag published with data, or a value read for a
  decision -- five, in 11 lines: `atomos-giac`'s one session a process (a seat taken
  with `AcqRel` and given back with `Release`, publishing Giac's
  process-wide context to the next session); `atomos-syscall`'s claim on
  the inherited descriptors (taken once, given back where marking fails);
  `atomos-scand`'s job told to stop (the first teller alone stops the
  scanner); `atomos-engine`'s shares of a project's downloads among eight
  threads (an index drawn by one addition, a failure told and seen); and
  `atomos-testkit`'s first
  failing case of a parallel exploration (a least index lowered by
  `fetch_min` and read to skip the cases past it). `atomos-syscall`'s
  claim has gone since: a process takes what it was handed once and on
  its one thread alone (`io::alone`), so that no second thread can race
  for it, and its model went with the claim; four protocols are
  modelled.
- **A flag whose only news is itself** -- stop and cancel flags read in a
  loop, `superseded` set and read under the fetch's lock, a flag told
  before any thread starts, a refusal said once, the sandbox's "the
  inside ended", whose data comes through the kernel's pipe -- 29 lines.
- **A number drawn**, unique by its addition alone -- 8 lines: seven for
  a name, and `atomos-manual-build`'s index of the next of the site's
  files to compress, whose one ordering is a `Relaxed` addition and whose
  failure travels through a `OnceLock`, which loom cannot see. It draws
  as `atomos-engine`'s shares do; roadmap M0.583 makes both one item.
- **A count read for a figure** -- 6 lines.
- **Test code** -- 21 lines.

Miri, which would check the same code for data races, needs nightly, which
the pin refuses (`rust-toolchain.toml`); Kani is roadmap M0.140's question.
atomos's own exhaustive models -- `atomos-replication`, `atomos-etcd`'s
turns, `atomos-ledger`'s anchor, `atomos-budget`'s concurrency -- and the
deterministic simulation of `atomos-testkit` explore a protocol's logical
steps; none of them lets a load read what the memory model lets a weak
load read.

## Decision

**loom 0.7, a development dependency under `cfg(loom)` alone**, of each
crate that holds a model, named once in the root's
`[workspace.dependencies]` (REQ-DEP-277):

- **The manifest's one table for a target.** `[target.'cfg(loom)'.dev-dependencies]`,
  after `[dev-dependencies]`, is the one table for a target that §5d rule 2
  and `atomos-cargo-workspace`'s reading of what a crate links admit: development
  dependencies link nothing into a program, and loom is compiled by no
  build without `--cfg loom`. Any other table for a target stays refused.
- **A model is of the protocol's own code** (§7a rule 13, "A loom model is
  of the protocol's own code"): the protocol's operations an item of
  their own that the product and the model both call -- `atomos-giac`'s
  `Seat`, `atomos-scand`'s `Told`, `atomos-engine`'s `Shares`,
  `atomos-testkit`'s `walked` and `joined` --
  its atomic types loom's under `#[cfg(all(test, loom))]`, the standard
  library's otherwise, a `static` of them a `loom::lazy_static!` there;
  the models a module `interleavings` in the file's `mod tests` under
  `#[cfg(loom)]`. What plain memory would hold is a relaxed atomic of
  loom's in the model, so that the protocol's own orderings alone order it.
- **Every interleaving, held in one place.** Each model is explored by
  `loom::model`, whose bounds on preemptions, permutations and time and
  whose checkpoint come from the environment's `LOOM_*` variables alone,
  none of them set meaning none; a bound on permutations or time ends an
  exploration as a pass. The loom job takes every `LOOM_*` variable out
  of its cargo's environment, so that whatever a machine holds, each
  model is explored whole; `loom::model::Builder`, the one way a model
  could bound itself, is a type refused by its row of `ci/owners.tsv` (`clippy.toml`), and the job's
  clippy is what compiles the models. loom's cap of 1,000 branches in one
  execution stays: an execution past it fails the model, never cuts it
  short. A model too large for its stage is made smaller.
- **Run in stages 2 and 3, by the driver's own program.** The job `loom`
  of `affected` and of `mechanism` (`atomos_ci::loom`) first holds the
  libraries' tests of the crates `atomos_ci::plan::LOOM_CRATES` names to
  clippy under `--cfg loom`, with the lints the clippy stage asks -- that
  stage compiles nothing under `cfg(loom)`, so the models, their fixtures
  and the loom side of each import are linted here alone, in 30 s from nothing on a build VM
  -- then builds them with `--cfg loom` and every warning an error, into
  `target/loom` (below the candidate's home in a run under a candidate),
  then runs each crate's modules `interleavings` alone. `RUSTFLAGS`,
  `CARGO_ENCODED_RUSTFLAGS` and `CARGO_BUILD_RUSTFLAGS` are taken out of
  cargo's environment: each would replace the configuration's flags, build
  no model, and a run of none passes. The job passes only where libtest's
  log of each crate names a model passed, as the lists' job of decision
  0270 holds its test run. The contract stage's suites job fails a crate
  that takes loom under `cfg(loom)` and is not named there, and one that
  takes loom any other way (REQ-CI-6142, REQ-DEP-277).
- **Its breaker.** `atomos-giac`'s model runs a seat whose giving back is
  weakened to `Relaxed`, the planted reordering, and holds that loom
  finds a session that lost the change of the one before it.

## Alternatives

- **shuttle** (awslabs): schedules drawn at random, or a bounded
  depth-first search, over sequentially consistent memory -- it would
  never read a stale value, which is what an ordering weaker than
  `SeqCst` allows; it finds a protocol's logical races, which the
  exhaustive models and the simulation above already reach.
- **Miri**: needs nightly (§2).
- **Kani**: brings its own toolchain, an unshipped tool D-20261227-1953-7
  allows, and checks bounded proofs of sequential code; its concurrency
  support is none; roadmap M0.140 decides it.
- **A checker of our own**: the C++11 memory model's reads-from and
  coherence, and the search that keeps it finite (loom's bounded
  partial-order reduction), weeks of work for what tokio's, bytes' and
  crossbeam's tests already run under.
- **`SeqCst` for every atomic, or a lock** -- the construction that leaves
  no weak ordering to model; it is the pilot's proposal to the
  coordinator for the protocols the models show need no weaker ordering,
  and is not decided here.

## Consequences

- Cargo.lock gains loom 0.7.3, generator 0.8.17, scoped-tls 1.0.1,
  matchers 0.2.0, nu-ansi-term 0.50.3, tracing-subscriber 0.3.23 with
  sharded-slab 0.1.7, thread_local 1.1.10 and lazy_static 1.5.1,
  tracing-log 0.2.0, valuable 0.1.1 and windows-link 0.101.0 (generator's,
  on Windows alone), all MIT or MIT/Apache-2.0; none is compiled by a
  build without `--cfg loom`, and the fuzz targets' lock does not change.
  tracing, its core and its subscriber, which atomos's own events replaced
  (decision 0023 as amended 2026-12-28), come with loom under `cfg(loom)`
  alone, which cargo-deny's graph is built without, so deny.toml's bans
  of them do not see loom's and name no wrapper for it: the contract
  stage's suites job holds loom to a development dependency under
  `cfg(loom)` (REQ-DEP-277), and ci/deny-shipped.toml refuses loom in
  every shipped program's graph, its breaker a program that takes loom
  plainly (`atomos-ci`'s tests of the shipped graphs).
- Measured on a build VM on 2026-12-28, `atomos-syscall`'s claim still
  among them: the job compiles the five crates' libraries for their tests
  in 76 s and runs the eight models in 49 s,
  110,610 interleavings among them (`atomos-scand`'s three threads
  102,330 of them). No model found a fault in the product's code. Weakened
  one by one on a copy, `atomos-giac`'s seat and `atomos-syscall`'s claim
  fail their models with either ordering made `Relaxed` -- their orderings
  carry what they publish; `atomos-scand`'s telling and `atomos-engine`'s
  shares pass made wholly `Relaxed` -- they publish nothing but
  themselves; `atomos-testkit`'s `fetch_min` passes made `SeqCst`. On
  x86-64, the one architecture of the pin, `SeqCst` compiles to the same
  instructions as the weaker orderings for every load and every
  read-modify-write; a store alone differs (an exchange for a move).
- A model sees what its threads do through loom's types alone: what flows
  through the kernel -- a pipe, a descriptor, a scanner's connection --
  and the standard library's own `Mutex`, `OnceLock` and scoped threads
  are outside it. A protocol written inline elsewhere is unmodelled until
  it calls the modelled item.
- Reversing it: the models and the four manifests' tables deleted, the
  two jobs and the suite taken out of the driver; the protocols' items
  stay, as the product calls them.

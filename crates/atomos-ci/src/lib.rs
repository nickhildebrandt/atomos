// SPDX-License-Identifier: Apache-2.0

//! The CI's driver: the pipeline of CONTRIBUTING.md §10 as a program of the
//! workspace, run as `cargo xtask validate`, `test` and `publish`, one verb
//! a tier (decision 0200, the owner's of 2026-12-20, superseding Q-005's
//! "one staged script"; the command-line standard's grammar, roadmap
//! M3.221).
//!
//! A run is planned before it starts ([`plan`]): the tier and the stages
//! named become jobs, each with what it needs of the machine. The machine
//! is measured, never assumed ([`machine`]): its cores, as tokens of one
//! GNU make jobserver every cargo of the run draws from, and its memory,
//! the limits of its control group included ([`allotment`]). Before any
//! job, every tool the jobs need is looked at, from the one list of the
//! host's tools ([`tools`]), and every program the oracle groups run
//! traced to a package the list brings ([`oracle_tools`]). The jobs then
//! run side by side, the cheapest first as they fit, each in a process
//! group of its own ([`process`], the one place a program is started) and
//! held to a deadline drawn from its stage's own runs ([`deadline`], the
//! CI's one rule), what each said relayed in the order of the plan and
//! written to the run's directory with its events ([`run`]), the failing cases its property tests kept named
//! among them ([`kept_cases`]); the process `cargo xtask validate` is reaps what
//! the driver leaves, so that no job outlives the run however the driver
//! ends ([`reaper`]). Every job's processor time is the kernel's account of
//! it as it is reaped, and every stage's time -- the clock's and the
//! processor's -- is kept outside the build directory, its processor time
//! judged against the machine's own history and stage 1's held to its bound
//! ([`history`], [`judge`], [`times`]). A stage runs a test program's tests
//! by their names, its ignored ones left out ([`listing`]). A run of
//! acceptance tests lays its control groups through the driver, its guests
//! weighed above its builds ([`control_groups`]). Its tests are run by the
//! driver, admitted by the memory their machines are given, each machine
//! started once its memory is reserved ([`admission`]); the fuzz stage's
//! runs of AFL are admitted alike, by the processors and the host's free
//! memory, each target given its share of the campaign ([`fuzzing`]). A
//! whole run starts by
//! sweeping the build directories of what no build reads any more, and
//! every run holds them against a sweep from its start to its end
//! ([`sweep`]). Every run opens its events with what it is -- the tree it
//! gates by Git's name for it, its tier, its part, its machine and its jobs
//! -- and closes them with its tree read again ([`evidence`]); one verdict
//! over a set of runs says whether they prove a tree for the landing's tier,
//! by that tier's own plan ([`landing`], decision 0424), and another
//! whether parts of a stage make the stage ([`partition`]).
//!
//! Stages not yet ported run as the shell script always ran them, a job
//! each: `bash ci/legacy.sh <stage>`; the driver's own jobs run beside them
//! -- the commit messages ([`commits`]), rustfmt, the repository's rules, a
//! stage's set each ([`rules`]; the allowed skips' reader, [`skips`]),
//! the secrets scan ([`secrets`]), the manual's style by Vale ([`style`]),
//! the doc tests and the `docbuild` stage's documentation built and every
//! example, transcript and revision it shows held ([`docbuild`]), the
//! fuzz targets' corpora replayed ([`replay`]) and fuzzed by AFL for a
//! campaign ([`fuzzing`]), the mutants of the commits' changes of the core
//! ([`mutation`]), the
//! formal models of the protocols proven by `ProVerif` with their breakers
//! ([`protocol_models`]), the
//! generated bindings to C libraries held to their generator ([`binding`]),
//! the `contract` stage's audit of the one crate that chooses cryptography
//! ([`cryptography`]), its job of the toolchain's currency ([`toolchain`])
//! and its judge of the tests of what is on its way out, which every run
//! leaves out by it ([`obsolete`]), the `affected` stage's word of each
//! app whose look the change touched while its picture stayed as it was
//! ([`looks`]), and in stage 3 the lists of compromised passwords built
//! again from their pinned sources ([`password_lists`]) and what the
//! release tier asks for and no job checks yet, from one table
//! ([`outstanding`]), and in stages 2 and 3 the loom models of the
//! lock-free protocols ([`loom`]),
//! each the driver's own program started again for it, `cargo xtask __job
//! <stage>/<name>` ([`task`]), so that every job is a program. Before the
//! tests that need them the stages ask the driver for the acceptance
//! tests' recipes ([`recipes`]). Every job
//! that compares the tree with the change's base has it from one resolver,
//! a commit and what it is or the reason there is none, which the driver
//! asks once, says, and hands to its jobs ([`base`]); every job that asks
//! what a crate is built from asks cargo's graph on the one engine of
//! graphs, `atomos-graph` ([`deps::closure`]). Every test target is
//! run by the stages of its suite, which the stages of the script ask the
//! driver for and the contract stage holds ([`suites`]), the network's
//! crates that read the pinned corpora -- the public test collections, the
//! PDF engine's corpus -- handed the one store the driver has laid for
//! them first, within a deadline of its own ([`corpora`]). The `deps`
//! stage is the driver's own whole ([`deps`]), judged against the local
//! snapshots of the advisories and of the toolchain ([`snapshot`]), which
//! the CI's scheduled jobs refresh ([`schedule`]). A stage moves into Rust
//! whole, its findings shown identical to the script's, and leaves the
//! script in the same commit (decision 0200's slices). The library is
//! linked by `atomos-xtask` alone, the workspace's tasks' one program, and
//! links no crate of the product but `atomos-cryptography`, the one SHA-256
//! of atomos's own code ([`digest`]; decision 0200, amended 2026-12-29): a
//! commit may hold code that does not build (decision 0059), and the
//! commit-msg hook builds the driver to commit it.
//!
//! Beside the pipeline, the release's own steps of decision 0115: a
//! release built once, the release key's signer, which signs only that
//! build's list checked against its statement and commit, and two builds'
//! lists compared byte for byte, a test of repeatability ([`release`],
//! `cargo xtask release`).
//!
//! A check that is new is written here from the start (decision 0200's
//! slices), and a legacy stage asks it as a task of the program the driver
//! hands it: adopted code's record and its advisories ([`adopted`]), which
//! the `deps` stage asks, the coverage stage's settlement of each
//! profile alone ([`conservation`], `cargo xtask __conservation`), its
//! reading of the measured machines' records ([`shares`], `cargo xtask
//! __shares`), and the effect stage's count of the claims its machine tests
//! judged, each held to what its machines said (the program
//! `atomos-claims`, `cargo xtask __claims counted`); and the per-test
//! function map the coverage build allows, with the choice of tests by it,
//! replayed before any stage uses it ([`selection`], `cargo xtask
//! __selection`).
//!
//! Beside the pipeline, the driver writes down what cargo resolves for the
//! cache epochs, which no build script may ask cargo for ([`features`]),
//! and derives every such file where a tree is put together ([`mod@derive`]);
//! and its fold's merges are Git's own merge drivers, which Git runs at
//! every merge, cherry-pick and rebase ([`fold`], decision 0252).
//!
//! Beside the pipeline, the program watches the upstreams the code follows
//! and the crates its locks pin for newer releases, each a dated work item
//! of the scheduled job `upstream-watch` (the program `atomos-watch`,
//! decision 0125 §6, roadmap M24.9).
//!
//! Beside the pipeline, the program brings the router's continuous
//! testing's finds back into the repository ([`continuous`], decision
//! 0059): crashes as regressions and tasks, seeds, surviving mutants and
//! the jobs' state as tracked tables.
//!
//! Beside the pipeline, the program measures atomos's own performance
//! ([`bench`](mod@bench), roadmap M15.49): its builds and `atomos test`, whole and by
//! phase, the version before and the candidate in turn on one machine --
//! the instrument every block that makes atomos faster is measured with,
//! and the release tier's `bench` stage -- and sums the timelines of every
//! build and test the effect stage ran by phase, said and never judged
//! ([`timelines`]). It also gives the desktop's
//! fluidity harness,
//! `atomos-frametrace`, its grammar ([`frametrace`], decision 0225): every
//! tool of the project lives in the CI folder. The harness is no crate of
//! the product either, and reads no repository, so that the same program
//! copied into a test guest records a trace there. And it drives the
//! hardware test harness on a machine under test over SSH ([`hardware`],
//! decision 0263): the harness's program links the product and is built by
//! cargo, never linked here.

#![forbid(unsafe_code)]

pub mod admission;
pub mod adopted;
pub mod affected;
pub mod after_landing;
pub mod allotment;
pub mod base;
pub mod bench;
pub mod binding;
pub mod bless;
pub mod budgets;
pub mod building;
pub mod candidate;
pub mod commits;
pub mod conservation;
pub mod continuous;
pub mod control_groups;
pub mod corpora;
pub mod counts;
pub mod coverage;
pub mod cryptography;
pub mod deadline;
pub mod deps;
pub mod derive;
pub mod development_machine;
pub mod digest;
pub mod docbuild;
pub mod evidence;
pub mod features;
pub mod first_answer;
pub mod fix;
pub mod flakes;
pub mod fold;
pub mod format;
pub mod frametrace;
pub mod fuzzing;
pub mod generate;
pub mod hardware;
pub mod history;
pub mod inputs;
pub mod job_places;
pub mod job_units;
pub mod json;
pub mod judge;
pub mod judging;
pub mod kept_cases;
pub mod landing;
pub mod listing;
pub mod liveness;
pub mod looks;
pub mod loom;
pub mod machine;
pub mod machine_tests;
pub mod model;
pub mod mutation;
pub mod obsolete;
pub mod oracle_tools;
pub mod orphans;
pub mod outstanding;
pub mod partition;
pub mod password_lists;
pub mod plan;
pub mod process;
pub mod programs;
pub mod protocol_models;
pub mod reaper;
pub mod recipes;
pub mod refusals;
pub mod release;
pub mod replay;
pub mod repository;
pub mod restructure;
pub mod rules;
pub mod run;
mod run_directory;
pub mod sanitizers;
pub mod schedule;
pub mod secrets;
pub mod selection;
pub mod shares;
pub mod skips;
pub mod snapshot;
pub mod stacks;
pub mod steps;
pub mod style;
pub mod suites;
pub mod sweep;
pub mod sysroot;
pub mod tablets;
pub mod task;
pub mod test_steps;
pub mod timelines;
pub mod times;
pub mod toolchain;
pub mod tools;
pub mod touched;
pub mod unicode;
pub mod unified;
pub mod verdict;

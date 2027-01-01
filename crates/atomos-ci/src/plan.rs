// SPDX-License-Identifier: Apache-2.0

//! The plan of a run: from the tier and the stages named, every job the run
//! takes, what each needs of the machine, and why it is in the run
//! (decision 0200).
//!
//! A stage is a set of jobs. Until a stage is ported, its job is the stage
//! of the shell script, `bash ci/legacy.sh <stage>`, which runs it as the
//! script always has. Beside it, or in its place, jobs of the driver's own
//! ([`Work`]): stage 1's -- the commit messages, rustfmt, the repository's
//! rules of the lint, unsafe and docs stages read from the index
//! (`atomos-conformance`), the secrets scan and the manual's style -- since
//! slice CI-3 of decision 0200; the docbuild stage's doc tests (a cargo the
//! driver starts itself, [`Work::Cargo`]); and the replay stage's fuzz
//! targets built and their corpora replayed ([`crate::replay`]). Every job
//! of a run is independent of the others but one that reads what another
//! job of its stage built ([`Job::after`]), so they run side by side as far
//! as the machine has room, the cheapest first.
//!
//! The plan is a pure function of what it is handed -- the same command
//! line and machine give the same plan, which `-n` (`--dry-run`) says in a
//! form a test holds to its golden file.

use std::fmt::Write as _;
use std::num::NonZeroUsize;

use atomos_conformance::Set;
use atomos_gettext::Message;
use atomos_quantity_notation::{Memory, Notation, Rounding};

use crate::building::{BUILT_ONLY, Building};
use crate::commits::Messages;
use crate::deps;
use crate::docbuild;
use crate::inputs::Inputs;
use crate::machine::Machine;
use crate::model::{Stage, Tier, kept_under, kept_word};
use crate::partition::Part;

/// A gibibyte, in bytes.
pub const GIB: u64 = 1 << 30;

/// The memory the rest of the machine keeps, never handed to a job: four
/// gigabytes, as the effect stage kept beside its tests until its machines'
/// room was read from the run's own control groups (Q-288; roadmap M0.493).
pub const RESERVE: u64 = 4 * GIB;

/// cargo's own target directory, where `CARGO_TARGET_DIR` puts it, as a
/// [`Need::build`]: the workspace's build, every stage's that builds with
/// no directory of its own.
pub const TARGET: &str = "target";

/// The test programs' build, from the repository's root, as a
/// [`Need::build`]: the stages that run the workspace's test programs
/// (affected, mechanism, and the release tier's flakes) build them here,
/// apart from the
/// checks' build in [`TARGET`] (the contract, clippy, docbuild), so that
/// the tests start as the run starts rather than once the checks have let
/// go of the target directory. The driver hands it to the job as
/// `CARGO_TARGET_DIR`.
pub const TESTS: &str = "target/tests";

/// The build of the test programs a change's flakes rounds repeat, in
/// stage 2 ([`crate::flakes`]), from the repository's root, as a
/// [`Need::build`]: a directory of its own, so that the rounds run beside
/// the affected tests rather than after them -- in [`TESTS`] the affected
/// stage's steps of a feature of their own build a crate's programs again
/// with it, which an integration test the rounds run beside them would
/// start (`CARGO_BIN_EXE_<name>`), and a build directory is held by one
/// job at a time. It builds the crates whose tests the change adds or
/// edits and what they link, not the workspace. The driver hands it to
/// the job as `CARGO_TARGET_DIR`.
pub const FLAKES: &str = "target/flakes";

/// clippy's pass over the product's code alone, with its own lints
/// (`-D clippy::unwrap_used -D clippy::expect_used`), as a directory of
/// [`Need::own`]: lints cargo writes into every crate's fingerprint, which
/// in [`TARGET`] made clippy's two passes check every crate again after
/// each other (163 and 175 crates, 2026-12-24).
pub const CLIPPY_PRODUCT: &str = "target/clippy-product";

/// clippy's pass over the fuzz workspace, configured as AFL builds it
/// (`--cfg fuzzing`), as a directory of [`Need::own`]: below the
/// workspace's target directory rather than in the replay's, which builds
/// the fuzz workspace without that flag.
pub const CLIPPY_FUZZ: &str = "target/clippy-fuzz";

/// clippy's pass over the compositor's protocol code ([`WAYLAND_PANICS`]),
/// with its own lints (`-D clippy::indexing_slicing -D clippy::panic`): a
/// job's own [`Need::build`], not one of [`Need::own`], as clippy's
/// arguments are part of cargo's fingerprint of every crate it checks
/// (`CLIPPY_ARGS`), which in [`TARGET`] made the workspace's pass check 302
/// crates again after it in every warm stage 2, 472 processor seconds with
/// nothing changed (buildspeed-r3, 2026-12-29). The driver hands it to the
/// job as `CARGO_TARGET_DIR`.
pub const CLIPPY_PANICS: &str = "target/clippy-panics";

/// The rustdoc stage's build ([`crate::docbuild`]'s `Job::Changed`), as a
/// job's own [`Need::build`]: the packages a change edits documented beside
/// the stages that build in [`TARGET`] rather than before them. On a block
/// of a line, whose base is develop's tip, a change edits most of the
/// workspace, and its documentation held the target directory 14 min 35 s
/// before the contract could start (block stage2split, 2027-01-01). The
/// driver hands it to the job as `CARGO_TARGET_DIR`.
pub const RUSTDOC_EDITED: &str = "target/rustdoc-edited";

/// Where the coverage stage builds, from the repository's root, whatever
/// `CARGO_TARGET_DIR` says: the directory `ci/legacy.sh`'s
/// `coverage_build_directory` names below it, long on purpose (§5d rule
/// 31).
pub const COVERAGE: &str = "target/llvm-cov-continuous";

/// What a run was asked for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Asked {
    /// `--strict`: a skip is a failure.
    pub strict: bool,
    /// `--keep-going`: a job's failure ends no other job; every job runs to
    /// its end, and the run still fails, every failure said.
    pub keep_going: bool,
    /// `--tier`, where it was given.
    pub tier: Option<Tier>,
    /// The stages named, in the order named; none for a whole run.
    pub stages: Vec<Stage>,
    /// What the commit stage, named first, is handed by its flag: a
    /// message's file or a range ([`Messages`]); the block where none is.
    pub messages: Messages,
    /// `--part <index>/<count>`: the effect stage, named alone, run as one
    /// part of it ([`crate::partition`]).
    pub part: Option<Part>,
    /// `--build-only`: each job of the stages named makes its builds and
    /// runs nothing it built ([`Building`]).
    pub built_only: bool,
}

/// What the coverage job of [`gaps_written`]'s plan is handed by the driver
/// itself: the writer's mode, which no job takes from the caller
/// ([`crate::inputs`]).
pub const GAPS_WRITTEN: &[(&str, &str)] = &[("ATOMOS_COVERAGE_GAPS", "write")];

/// What the coverage job of the `after-landing` tier is handed by the driver
/// itself: the gaps lowered from its whole measure into the run's
/// directory, never into the checkout ([`crate::coverage::LOWERED`],
/// decision 0358 point 2).
pub const GAPS_LOWERED: &[(&str, &str)] = &[("ATOMOS_COVERAGE_GAPS", "lower")];

/// What a job does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Work {
    /// A stage of the shell script, not yet ported: `bash ci/legacy.sh
    /// <stage> <arguments>`.
    Legacy {
        /// What the stage is handed.
        arguments: Vec<String>,
    },
    /// A stage's set of the repository's rules, read from the index by the
    /// driver's own program ([`crate::rules`]).
    Rules(Set),
    /// The affected stage's reading of the crates asked of the index with
    /// no change: each place that would refuse every selection, a crate's
    /// that names the repository's root, a failure
    /// ([`crate::affected::lint`]).
    Selection,
    /// The commit messages of the scope, and the languages each takes out
    /// of an app (§9, the desktop's rulebook R9.5), read with Git: a
    /// message's file or a range where one is handed, else the block's.
    Commits {
        /// What the stage is handed: a message's file, or a range.
        arguments: Vec<String>,
    },
    /// rustfmt over the workspace's packages, as `cargo fmt -- --check`
    /// runs it, by the driver's own program: in the commit tier those the
    /// change touched since develop ([`crate::format`], [`crate::touched`]).
    Format,
    /// No key, password or token in the files of the scope, nor in any
    /// version a commit of it wrote, and every vault sealed.
    Secrets,
    /// The manual's prose held to its style by Vale (§8a).
    Style,
    /// cargo, started by the driver with these arguments in the
    /// repository's root and handed the run's jobserver: it passes where
    /// cargo ends with status 0, and fails otherwise -- cargo knows no skip.
    Cargo {
        /// What cargo is handed.
        arguments: Vec<String>,
    },
    /// Every fuzz target built and run once over every committed input of
    /// its corpus, by the driver's own program ([`crate::replay`]).
    Replay,
    /// Every formal model run by `ProVerif` as written and without each of
    /// its guards, by the driver's own program ([`crate::protocol_models`]).
    Models,
    /// Every fuzz target built instrumented, its seeds measured, fuzzed by
    /// AFL for the campaign and its runs judged, by the driver's own
    /// program ([`crate::fuzzing`]).
    Fuzz,
    /// A job of the deps stage's own: the graph, cargo-deny, cargo-audit or
    /// cargo-machete, started by the driver's own program ([`crate::deps`]).
    Deps(crate::deps::Job),
    /// A job of the documentation's own: the docbuild stage's, the
    /// documentation built and everything it shows held to what the tree
    /// does, and the rustdoc stage's, the packages a change edits
    /// documented, by the driver's own program ([`crate::docbuild`]).
    Docbuild(crate::docbuild::Job),
    /// The generated bindings to C libraries written again by their
    /// generator and each held to the one committed, byte for byte, by the
    /// driver's own program ([`crate::binding`]).
    Binding,
    /// The mutants of what the tier holds -- the core's lines a block
    /// changed, or the whole core -- each given its crate's tests, by the
    /// driver itself ([`crate::mutation`]).
    Mutation,
    /// `atomos-cryptography` the one crate that chooses cryptography, on
    /// what Cargo resolved for both workspaces ([`crate::cryptography`]).
    Cryptography,
    /// The toolchain's pin against the current stable release, as the
    /// toolchain snapshot says it ([`crate::toolchain`]).
    Toolchain,
    /// Every test target in the stages of its suite, on what Cargo says of
    /// both workspaces' targets ([`crate::suites`]).
    Suites,
    /// The lists of compromised passwords built again from the sources
    /// their record pins, kept in a cache of the person's, by the driver's
    /// own program ([`crate::password_lists`]).
    PasswordLists,
    /// The loom models of the crates [`LOOM_CRATES`] names built with
    /// `--cfg loom` and run, each crate's run holding at least one model
    /// passed, by the driver's own program ([`crate::loom`]).
    Loom,
    /// The tests of what is on its way out, `ci/obsolete.tsv`, each row
    /// judged against the index, its base and the list's history
    /// ([`crate::obsolete`]).
    Obsolete,
    /// The workspace's tests of the affected or the mechanism stage: one
    /// build of every test program, the steps chosen from what was built
    /// and what each program lists, and every step's programs run side by
    /// side by the driver's runner ([`crate::test_steps`]).
    Tests {
        /// Whether it tests the crates the change since its base reaches
        /// alone, as the affected stage does, rather than every crate.
        affected: bool,
    },
    /// Stage 3's requirements from their one table, each not built yet
    /// named as a skip with its row and consent, and what the continuous
    /// jobs left open named as a finding ([`crate::outstanding`]).
    Outstanding,
    /// The apps of the Desktop whose look the change touched while their
    /// pictures stayed as they were, each told with the test that holds
    /// its window to its picture, against the change's base
    /// ([`crate::looks`]).
    Looks,
    /// The flakes stage's rounds over its scope's test programs, by the
    /// driver's own program ([`crate::flakes`]), started in a delegated
    /// scope of the user's service manager, whose processor controller
    /// its starved row needs.
    Flakes,
    /// Every absolute budget of `ci/budgets.tsv`, one program at a time on
    /// a quiet machine reserved for it, by the driver's own program
    /// ([`crate::budgets`]).
    Budgets,
    /// The candidate of Rust's next release installed in a toolchain home
    /// of its own, held to the toolchain snapshot's record of it, and the
    /// feature tier, or the one [`crate::candidate::TIER`] names, run under
    /// it ([`crate::candidate`]).
    Candidate,
    /// The tests and fuzz targets the sanitizer's decision table chooses,
    /// built for its target and run, their reports judged
    /// ([`crate::sanitizers`]).
    Sanitizer(crate::sanitizers::selection::Sanitizer),
    /// What each sanitizer's job builds checked for its target, where the
    /// change touches what such a build is made by
    /// ([`crate::sanitizers::checked`]).
    SanitizerTargets,
    /// Clippy over the product's code of each crate the owner table refuses
    /// a path of its own, with the configuration the table generates for it
    /// ([`crate::refusals`]).
    Refusals,
}

impl Work {
    /// Whether it is the driver's own work, which the driver's own program
    /// runs as a job of its own, `cargo xtask __job <id>` ([`own`]): all but
    /// a stage of the shell script and cargo.
    #[must_use]
    pub fn is_own(&self) -> bool {
        !matches!(self, Self::Legacy { .. } | Self::Cargo { .. })
    }

    /// What the driver's own program is handed beside the job's id: the
    /// commit messages' file or range, where the stage was handed one.
    #[must_use]
    pub fn handed(&self) -> &[String] {
        match self {
            Self::Commits { arguments } => arguments,
            _ => &[],
        }
    }
}

/// The driver's own work of the job `id` -- `<stage>/<name>`, as the plan
/// names it -- `handed` what the stage was handed: what the driver's own
/// program runs as that job; none where `id` names no job of the driver's
/// own.
#[must_use]
pub fn own(id: &str, handed: &[String]) -> Option<Work> {
    let (stage, name) = id.split_once('/')?;
    let stage: Stage = stage.parse().ok()?;
    // The work alone is read: what a job needs of the machine is the run's.
    let machine = Machine {
        cores: 1,
        memory: GIB,
        key: String::new(),
    };
    // A job of one tier alone -- the toolchain's currency, the release
    // tier's -- is found in the tier that plans it.
    // The commit stage is handed its messages by their flag, or nothing.
    if stage == Stage::Commit && Messages::of_words(handed).is_none() {
        return None;
    }
    Tier::ALL
        .into_iter()
        .flat_map(|tier| jobs_of(stage, tier, &machine, handed.to_vec(), ""))
        .find(|job| job.name == name && job.work.is_own())
        .map(|job| job.work)
}

/// What a job needs of the machine while it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Need {
    /// The cores it takes of the machine, as the allotment counts them; it
    /// holds one token of the jobserver, and the cargo it runs draws the
    /// rest from the same pool.
    pub cores: usize,
    /// The memory it may hold at once, in bytes.
    pub memory: u64,
    /// How the test programs it runs share the machine with the other
    /// jobs'.
    pub tests: Tests,
    /// The build directory its cargo writes, as `ci/legacy.sh` names it,
    /// which one job at a time holds: two builds into one directory wait
    /// for each other on cargo's lock and overwrite each other's programs
    /// -- `target/debug/atomos` built by one stage and run by another --
    /// so the second waits in the allotment, its cores free for another job,
    /// rather than holding them at cargo's lock. `target` is cargo's own
    /// target directory, wherever `CARGO_TARGET_DIR` puts it; a directory
    /// of a stage's own is named, though no other stage shares it, so that
    /// the plan says where each stage builds. A build has a directory of its
    /// own where it is a configuration of its own -- flags or lints cargo
    /// writes into every crate's fingerprint, so that two in one directory
    /// would each build everything again after the other -- or where it is
    /// the test programs' ([`TESTS`]), which no other stage reads and whose
    /// wait for the checks' directory held every test back; never only to
    /// spare a wait, which is a second build of everything.
    pub build: Option<&'static str>,
    /// Whether it runs alone on the machine: started once no other job of
    /// the run runs -- so after every job the plan names before it -- and
    /// none started beside it: the absolute budgets' stage, which judges
    /// processor time that whatever runs beside it adds to
    /// ([`crate::budgets`]).
    pub alone: bool,
    /// The build directories beside [`Need::build`] its cargo writes that
    /// no other job does -- each a configuration of its own, which no other
    /// job waits for -- named so that the plan says every directory a stage
    /// builds in: clippy's lints over the product's code and over the fuzz
    /// workspace ([`CLIPPY_PRODUCT`], [`CLIPPY_FUZZ`]), passes of the
    /// script's job; a job of its own has its directory as its
    /// [`Need::build`] ([`CLIPPY_PANICS`]).
    pub own: &'static [&'static str],
}

/// How a job's test programs share the machine with the other jobs'
/// (measurement 0133: the desktop's window tests lost their race with
/// their timeouts when the machine was asked more of than it has).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tests {
    /// It runs no test program.
    None,
    /// The driver's runner starts them (`cargo xtask __programs run`), each
    /// once the run's jobserver has handed it the cores the machine's
    /// history measured it to keep busy and the machine's runnable threads
    /// leave room for it ([`crate::programs::pool`]): beside any test job
    /// but one that runs alone.
    Admitted,
    /// Its harness runs them on threads of its own -- libtest's, rustdoc's
    /// -- as many as the job's cores (`RUST_TEST_THREADS`), on the one
    /// token of the run's jobserver every job holds, which the runner's
    /// floor of runnable threads counts: beside any test job but one that
    /// runs alone.
    Threaded,
    /// It admits its programs by the whole machine's load -- the
    /// acceptance tests' machines, a package's witness, the README's way --
    /// and runs beside no other test job.
    Whole,
}

impl Need {
    /// The same need, without the directories of its own ([`Need::own`]):
    /// its cargo writes [`Need::build`] alone.
    #[must_use]
    pub const fn without_own(self) -> Self {
        Self { own: &[], ..self }
    }

    /// The same need building in `build` alone, a directory of its own,
    /// without the directories of its own ([`Need::without_own`]).
    #[must_use]
    pub const fn building_in(self, build: &'static str) -> Self {
        Self {
            build: Some(build),
            ..self.without_own()
        }
    }

    /// Where it builds, as the plan says it: ", builds in" and every
    /// directory its cargo writes, [`Need::build`] first; nothing where it
    /// builds nowhere.
    #[must_use]
    pub fn builds(&self) -> String {
        let all: Vec<&str> = self.build.iter().chain(self.own).copied().collect();
        match all.split_last() {
            None => String::new(),
            Some((last, [])) => format!(", builds in {last}"),
            Some((last, rest)) => format!(", builds in {} and {last}", rest.join(", ")),
        }
    }
}

impl Tests {
    /// What the plan says of it after a job's memory; nothing for a job
    /// that runs no test program.
    #[must_use]
    pub fn said(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Admitted => ", its tests admitted from the jobserver",
            Self::Threaded => ", its tests on as many threads",
            Self::Whole => ", its tests beside no other job's",
        }
    }

    /// The word the run's events write it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Admitted => "admitted",
            Self::Threaded => "threaded",
            Self::Whole => "whole",
        }
    }
}

/// A job of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    /// The stage it is part of.
    pub stage: Stage,
    /// Its name within the stage.
    pub name: &'static str,
    /// What it does.
    pub work: Work,
    /// What it needs.
    pub need: Need,
    /// Why it is in the run.
    pub why: String,
    /// The variables the driver hands it itself, over the run's: a writer
    /// a person asked for by name ([`GAPS_WRITTEN`]); none for a judge.
    pub handed: &'static [(&'static str, &'static str)],
    /// The name of the job of its stage whose work it reads, where it reads
    /// another's: it starts only once that job passed, and never where that
    /// did not pass ([`crate::run`]) -- what it reads is then this run's,
    /// whatever an earlier run left. A job that reads no other's starts as
    /// the machine has room for it.
    pub after: Option<&'static str>,
}

/// What the mutation job does ([`Work::Mutation`]).
const MUTATION_DONE: &str = "cargo mutants over the core -- its lines each commit of the block \
                             changed in stage 2, two commits side by side, a verdict the gate's \
                             record holds taken while its key holds, all of it in stage 3 -- \
                             each mutant given its crate's tests";

/// What the candidate's job does ([`Work::Candidate`]).
const CANDIDATE_DONE: &str = "the candidate of Rust's next release installed in a toolchain \
                              home of its own and held to its record, and the feature tier, or \
                              the one ATOMOS_CANDIDATE_TIER names, run under it";

/// What the affected crates' tests do ([`Work::Tests`]).
const AFFECTED_DONE: &str = "the test programs of the crates the change reaches built once and \
                             run side by side, its steps by what each program lists";

/// What every test program's job does ([`Work::Tests`]).
const TESTS_DONE: &str =
    "every test program built once and run side by side, its steps by what each program lists";

/// What the outstanding job does ([`Work::Outstanding`]).
const OUTSTANDING_DONE: &str = "stage 3's requirements from their one table, and the \
                                continuous jobs' crashes, survivors and last good runs \
                                from the index";

impl Job {
    /// The job's name in the run: its stage and its own, `lint/rules`.
    #[must_use]
    pub fn id(&self) -> String {
        format!("{}/{}", self.stage, self.name)
    }

    /// Whether it compares the tree with the change's base
    /// ([`crate::base`]) in a run of `tier`: the rules over a change, and in
    /// the commit tier every set of rules one of which judges file by file,
    /// reading the files the change touched; the block's commit messages,
    /// the secrets scan, the generated bindings, the tests of what is on its
    /// way out, the affected tests, and the judging of the stages that run
    /// the workspace's tests, which honours the quarantine as the base holds
    /// it.
    #[must_use]
    pub fn compares(&self, tier: Tier) -> bool {
        match &self.work {
            Work::Rules(set) => {
                *set == Set::Lint
                    || (tier == Tier::Commit
                        && atomos_conformance::of(*set).iter().any(|rule| {
                            matches!(rule.reach, atomos_conformance::Reach::File { .. })
                        }))
            }
            Work::Commits { arguments } => arguments.is_empty(),
            Work::Secrets
            | Work::Binding
            | Work::Obsolete
            | Work::SanitizerTargets
            | Work::Tests { .. }
            | Work::Docbuild(docbuild::Job::Changed)
            | Work::Looks => true,
            Work::Legacy { .. } => self.stage == Stage::Coverage,
            _ => false,
        }
    }

    /// What the job does, as a person reads it in the plan: the variables
    /// the driver hands it itself before it.
    #[must_use]
    pub fn does(&self) -> String {
        let mut does = String::new();
        for (name, value) in self.handed {
            let _ = write!(does, "{name}={value} ");
        }
        does += &self.work_done();
        if self.handed == BUILT_ONLY {
            does += "; here built alone: nothing it built run";
        }
        does
    }

    /// What the fuzz stage's job does, as a person reads it: the
    /// driver's own program, in a scope delegated to it.
    fn fuzz_done(&self) -> String {
        format!(
            "every fuzz target built instrumented, its seeds measured, fuzzed by AFL for its \
             share of the campaign as the processors and the host's free memory admit it, and \
             each run judged, the driver's own program in a delegated scope: {} \
             --unit=atomos-fuzz-<driver>.scope -- cargo xtask {} {}",
            DELEGATED_SCOPE.join(" "),
            crate::task::JOB,
            self.id()
        )
    }

    /// What the flakes stage's job does, as a person reads it: the
    /// driver's own program, in a scope delegated to it.
    fn flakes_done(&self) -> String {
        format!(
            "the test programs of its scope run in rounds under the conditions, the driver's \
             own program in a delegated scope: {} -- cargo xtask {} {}",
            DELEGATED_SCOPE.join(" "),
            crate::task::JOB,
            self.id()
        )
    }

    /// What [`Job::work`] does, as a person reads it.
    fn work_done(&self) -> String {
        let what = match &self.work {
            Work::Legacy { arguments } if arguments.is_empty() => {
                return format!("bash ci/legacy.sh {}", self.stage);
            }
            Work::Legacy { arguments } => {
                return format!("bash ci/legacy.sh {} {}", self.stage, arguments.join(" "));
            }
            Work::Format => {
                "cargo fmt -- --check; the commit tier's over what a change touched".to_owned()
            }
            Work::Cargo { arguments } => {
                return format!(
                    "cargo --locked {}, started by the driver",
                    arguments.join(" ")
                );
            }
            Work::Rules(_) => "the repository's rules over the index".to_owned(),
            Work::Selection => "the affected stage's reading of the crates over the index: \
                                every place that names the repository's root"
                .to_owned(),
            Work::Commits { arguments } => match Messages::of_words(arguments) {
                Some(messages) => format!("{messages}, read with git"),
                None => format!(
                    "the commit messages of {}, read with git",
                    arguments.join(" ")
                ),
            },
            Work::Secrets => {
                "the scope's files and every version its commits wrote, read with git".to_owned()
            }
            Work::Style => "vale over manual/src, in manual/".to_owned(),
            Work::Replay => {
                "every fuzz target built, and run once over each committed input of its corpus"
                    .to_owned()
            }
            Work::Models => "every formal model proven by ProVerif as written and without each \
                             of its guards"
                .to_owned(),
            Work::Fuzz => return self.fuzz_done(),
            Work::Deps(job) => job.does().to_owned(),
            Work::Docbuild(job) => job.does().to_owned(),
            Work::Binding => {
                "the C libraries' bindings generated again and compared byte for byte".to_owned()
            }
            Work::Cryptography => "cargo metadata of both workspaces, and the cryptography \
                                   audit over it and the index"
                .to_owned(),
            Work::Mutation => MUTATION_DONE.to_owned(),
            Work::Toolchain => {
                "the index's toolchain pin against the toolchain snapshot".to_owned()
            }
            Work::Suites => {
                "cargo metadata of both workspaces, every test target in the stages of its suite"
                    .to_owned()
            }
            Work::PasswordLists => {
                "the lists of compromised passwords built again from their pinned sources"
                    .to_owned()
            }
            Work::Loom => loom_done(),
            Work::Obsolete => "the rows of ci/obsolete.tsv against the index, its base and the \
                               list's history"
                .to_owned(),
            Work::Outstanding => OUTSTANDING_DONE.to_owned(),
            Work::Looks => "the apps whose look the change touched while their pictures stayed \
                            as they were, against its base, read with git"
                .to_owned(),
            Work::Budgets => format!(
                "every absolute budget of {}, one program at a time, the machine quiet and \
                 reserved for it",
                crate::budgets::LIST
            ),
            Work::Tests { affected: true } => AFFECTED_DONE.to_owned(),
            Work::Tests { affected: false } => TESTS_DONE.to_owned(),
            Work::Flakes => return self.flakes_done(),
            Work::Candidate => CANDIDATE_DONE.to_owned(),
            Work::Sanitizer(sanitizer) => format!(
                "the tests and fuzz targets its decision table chooses, built for {} and run, \
                 their reports judged",
                sanitizer.target()
            ),
            Work::SanitizerTargets => format!(
                "where a manifest, a build script, a lock, Cargo's configuration or the \
                 toolchain's pin changed since the base, the crates each sanitizer's job tests \
                 and the fuzz targets checked for its target, {} and {}",
                crate::sanitizers::selection::Sanitizer::Address.target(),
                crate::sanitizers::selection::Sanitizer::Thread.target()
            ),
            Work::Refusals => "cargo clippy over the product's code of each crate ci/owners.tsv \
                               refuses a path of its own, with the configuration it generates \
                               for it"
                .to_owned(),
        };
        format!(
            "{what}, the driver's own program: cargo xtask {} {}",
            crate::task::JOB,
            self.id()
        )
    }
}

/// A run's plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The tier the run behaves as: the one named, or the commit tier.
    pub tier: Tier,
    /// The tier its times are kept and judged under.
    pub kept: Option<Tier>,
    /// Whether a skip is a failure.
    pub strict: bool,
    /// Whether it is a whole tier's run, named by no stage.
    pub whole: bool,
    /// The machine it was planned for.
    pub machine: Machine,
    /// Its jobs, in the order they are started where they fit.
    pub jobs: Vec<Job>,
    /// The stages a whole run of the tier does not run, each with the
    /// tiers that do.
    pub left_out: Vec<Stage>,
    /// The caller's variables of the project's own, as its jobs take them.
    pub inputs: Inputs,
    /// Whether the jobs not started yet still run once one has failed.
    pub keep_going: bool,
    /// The part of the effect stage it runs, where it runs one.
    pub part: Option<Part>,
    /// Where it builds alone (`--build-only`): the jobs of its stages it
    /// leaves out as building nothing, by their names; none for a run that
    /// runs what it builds.
    pub built_only: Option<Vec<String>>,
}

/// What a stage of the shell script needs of the machine in `tier`.
#[must_use]
pub fn need_of(stage: Stage, tier: Tier, machine: &Machine) -> Need {
    let light = Need {
        cores: 1,
        memory: GIB / 4,
        tests: Tests::None,
        build: None,
        alone: false,
        own: &[],
    };
    let tests = Need {
        memory: 16 * GIB,
        tests: Tests::Whole,
        build: Some(TARGET),
        ..light
    };
    let whole = Need {
        cores: machine.cores,
        memory: machine.memory,
        ..tests
    };
    match stage {
        // Nothing compiled: cargo deny, audit and machete read the sources
        // and the lock file, and build nothing; the stages ported to the
        // driver (`works`) need [`OWN`] instead, or the rules'
        // [`rules_need`], the docs stage's legacy part this.
        Stage::Commit
        | Stage::Format
        | Stage::Lint
        | Stage::Unsafe
        | Stage::Secrets
        | Stage::Docs
        | Stage::Outstanding => light,
        Stage::Deps => Need {
            memory: GIB,
            ..light
        },
        // The contract's checks run side by side (checks_side_by_side,
        // decision 0144) on a quarter of the machine, which the job is told
        // in ATOMOS_CI_JOB_CORES. Its
        // last builds the README's test of atomos-cli (check_readme).
        Stage::Contract => Need {
            cores: (machine.cores / 4).max(1),
            memory: 4 * GIB,
            build: Some(TARGET),
            ..light
        },
        // cargo clippy over the workspace, and its passes over the
        // product's code and over the fuzz workspace each in a directory of
        // its own, as each is a configuration of its own (stage_clippy).
        Stage::Clippy => Need {
            memory: 8 * GIB,
            build: Some(TARGET),
            own: &[CLIPPY_PRODUCT, CLIPPY_FUZZ],
            ..light
        },
        // cargo doc, the manual's task and atomos-cli's documented tests
        // (crate::docbuild), in the target directory alone.
        Stage::Docbuild => need_of(Stage::Clippy, tier, machine).without_own(),
        // The cargo doc of the packages a change edits, in a directory of
        // its own beside the stages that build in the target directory.
        Stage::Rustdoc => need_of(Stage::Clippy, tier, machine).building_in(RUSTDOC_EDITED),
        // The fuzz workspace built as cargo builds it, into a directory of
        // its own (crate::replay), the size of a workspace's build; its
        // targets then run one at a time.
        Stage::Replay => Need {
            memory: 8 * GIB,
            build: Some(crate::replay::BUILD),
            ..light
        },
        // ProVerif, one model at a time, each run bounded by the kernel
        // (crate::protocol_models): nothing compiled.
        Stage::Models => Need {
            memory: 8 * GIB,
            ..light
        },
        // The flakes' rounds in the release tier, every program on the
        // mechanism stage's build, the machine's.
        Stage::Flakes if tier == Tier::Release => Need {
            build: Some(TESTS),
            ..whole
        },
        // The workspace's tests, built where the driver hands them their
        // directory and run by the driver's runner, which admits each
        // program from the jobserver every other job's cargo draws from; a
        // change's flakes rounds alike (FLAKES, crate::flakes::rounds).
        Stage::Affected | Stage::Mechanism => Need {
            tests: Tests::Admitted,
            build: Some(TESTS),
            ..tests
        },
        // Stage 2's rounds of the tests a change adds or edits, built in
        // FLAKES: the most its group held, measured on 2026-12-28 (block
        // stage2order, cold, warm and after a touch on one build VM), was
        // 9.03 GiB with the page cache its build wrote, 4.64 GiB of its
        // own; the rounds alone 0.35 GiB.
        Stage::Flakes => Need {
            memory: 10 * GIB,
            build: Some(FLAKES),
            ..need_of(Stage::Affected, tier, machine)
        },
        // Built for coverage into a directory of its own (stage_coverage);
        // its test programs one after another, each on as many threads as
        // the job has cores, a quarter of the machine's: 17.8 kept busy in
        // the feature tier's median of 2026-12-24, 26 at the 90th
        // percentile; two at the least. In the release tier it boots the
        // machines of ci/coverage-machines.tsv as well (M0.101), which take
        // the machine as the acceptance tests do.
        Stage::Coverage if tier == Tier::Release => Need {
            build: Some(COVERAGE),
            ..whole
        },
        Stage::Coverage => Need {
            cores: (machine.cores / 4).max(2).min(machine.cores),
            tests: Tests::Threaded,
            build: Some(COVERAGE),
            ..tests
        },
        // The package is made of the effect stage's programs, read from
        // the target directory, and its witness compiled in a checkout of
        // its own (ci/package-check.sh); the README's way builds on a
        // machine of its own (ci/readme-install.sh), and a gate host's
        // slots are made on another (ci/slots-install.sh).
        Stage::Package => Need {
            memory: 8 * GIB,
            ..tests
        },
        Stage::Readme => Need {
            memory: 8 * GIB,
            build: None,
            ..tests
        },
        // The acceptance tests admit themselves by the machine's memory
        // (Q-288), the programs a release ships built beside them, and the
        // measurements boot theirs alike (stage_measurements); the
        // flakes stage runs a quarter of the processors' test programs at
        // once, each with its threads, the machine loaded by the others
        // (crate::flakes), as the hunt ran them; fuzzing
        // takes what it is given, building in its own directory, the fuzz
        // workspace's, instrumented by AFL (crate::fuzzing).
        //
        // The bench's measurement takes the machine alone, as far as the
        // run is concerned: no job of its own beside it to move its times.
        // It builds the candidate's programs as the effect stage does, into
        // the same directory, and the version before's in a checkout of its
        // own beside the tree, on its disk -- not inside it, as cargo merges
        // every .cargo/config.toml above where it builds (stage_bench).
        Stage::Effect | Stage::Measurements | Stage::Bench => whole,
        // The absolute budgets, last and alone: the machine's, and no job of
        // the run beside them, their test programs built where the
        // stages before built them.
        Stage::Budgets => Need {
            alone: true,
            ..whole
        },
        Stage::Mutation => mutation_need(tier, machine),
        // The machine's, each into a directory of its own ([`whole_build`]).
        Stage::Fuzz => fuzz_need(whole),
        Stage::Candidate | Stage::Sanitizers => Need {
            build: whole_build(stage),
            ..whole
        },
    }
}

/// What the mutation stage needs in `tier` on `machine`: a copy of the
/// checkout for each three cores, eight a unit -- in the feature tier two
/// units side by side at most, in the release tier the whole core's one --
/// as far as the memory holds them, each a clone with its own build
/// directory under [`crate::mutation::COPIES`], which no other job writes,
/// never a build directory of the run's; their memory bounded by the
/// scope they run in ([`crate::mutation`]). Their tests admit themselves
/// by the copies cargo-mutants runs, beside no other test job.
fn mutation_need(tier: Tier, machine: &Machine) -> Need {
    let units = if tier == Tier::Release {
        1
    } else {
        crate::mutation::MOST_LANES
    };
    let copies = crate::mutation::copies(machine.cores)
        .min(crate::mutation::held(machine.memory))
        .min(units * crate::mutation::MOST_COPIES);
    Need {
        cores: (copies * crate::mutation::CORES_PER_COPY).min(machine.cores),
        memory: crate::mutation::MEMORY_PER_COPY * GIB * copies as u64,
        tests: Tests::Whole,
        build: None,
        alone: false,
        own: &[crate::mutation::COPIES],
    }
}

/// What the fuzz stage needs, of `whole`, the machine's ([`need_of`]): all
/// of it, building into its own directory ([`whole_build`]), and no place
/// of its own for a test program. AFL's runs are no test programs of the
/// workspace, and the fuzz stage admits them itself ([`crate::fuzzing`]):
/// the stage runs in the run's home, not in places of its own (run.rs's
/// `places`), as cargo-afl finds the runtime it built for the toolchain in
/// the home's data (`XDG_DATA_HOME/afl.rs`) -- in a home of the job's own,
/// every build of the stage failed, "AFL LLVM runtime was not built for
/// Rust" (atomos-build13, 2026-12-29).
fn fuzz_need(whole: Need) -> Need {
    Need {
        build: whole_build(Stage::Fuzz),
        tests: Tests::None,
        ..whole
    }
}

/// Where a stage that takes the whole machine builds into a directory of
/// its own ([`need_of`]): fuzzing, instrumented by AFL
/// ([`crate::fuzzing`]); the feature tier whole under another compiler
/// ([`crate::candidate`]), the machine's, as a whole run of the tier takes
/// it; both sanitizers' builds in one directory, so that what
/// the host runs is built once ([`crate::sanitizers`]), one job at a time.
/// None for any other stage.
const fn whole_build(stage: Stage) -> Option<&'static str> {
    match stage {
        Stage::Fuzz => Some(crate::fuzzing::BUILD),
        Stage::Candidate => Some(crate::candidate::HOME),
        Stage::Sanitizers => Some(crate::sanitizers::BUILD),
        _ => None,
    }
}

/// What the loom models' job does, as a person reads it.
fn loom_done() -> String {
    format!(
        "the loom models of {} built with --cfg loom into {LOOM_BUILD} and run, each crate's at \
         least one",
        LOOM_CRATES.join(", ")
    )
}

/// What the loom models' job needs: a core -- its cargo draws the rest
/// from the run's jobserver -- the memory of a test build, libtest's
/// threads for the models, as many as its core, and its own build
/// directory ([`crate::loom`]).
pub const LOOM: Need = Need {
    cores: 1,
    memory: 8 * GIB,
    tests: Tests::Threaded,
    build: Some(LOOM_BUILD),
    alone: false,
    own: &[],
};

/// What the job that builds the lists of compromised passwords again
/// needs: four cores for its build, the memory its test holds the sources
/// in, and the machine's load to itself among the test jobs, which its
/// test admits itself by.
pub const PASSWORD_LISTS: Need = Need {
    cores: 4,
    memory: 4 * GIB,
    tests: Tests::Whole,
    build: Some(TARGET),
    alone: false,
    own: &[],
};

/// What clippy's pass over the compositor's protocol code
/// ([`WAYLAND_PANICS`]) needs: one core, its own build directory
/// ([`CLIPPY_PANICS`]), and a gibibyte -- the most its group held in two
/// checks in a new directory was 0.75 GiB with the page cache its build
/// wrote, its largest process 431 MiB, and 68 MiB checked again with
/// nothing changed (atomos-build21, 2026-12-30, block clippypanicsdir), not
/// the 8 GiB of the clippy stage's workspace passes, which would hold back
/// the jobs planned after it while it runs beside the contract's build.
pub const WAYLAND_PANICS_NEED: Need = Need {
    cores: 1,
    memory: GIB,
    tests: Tests::None,
    build: Some(CLIPPY_PANICS),
    alone: false,
    own: &[],
};

/// What the manual's check in a browser needs ([`docbuild::Job::ManualBrowser`]):
/// one core, and two gibibytes for Chromium's processes beside the
/// check's, whose group peaked at 909 MiB over three looks at the manual
/// (measurement 0598); no build directory, as it reads the manual the
/// manual's job built and builds nothing.
pub const MANUAL_BROWSER: Need = Need {
    memory: 2 * GIB,
    ..OWN
};

/// What a job of the driver's own needs but the rules' ([`rules_need`]):
/// one core, and half a gibibyte -- the commit messages, the scan for
/// secrets, the dependencies' tools, rustfmt and Vale, which read what they
/// judge a file or a graph at a time.
pub const OWN: Need = Need {
    cores: 1,
    memory: GIB / 2,
    tests: Tests::None,
    build: None,
    alone: false,
    own: &[],
};

/// The threads the job of the rules of `set` runs them on, each a core
/// of the machine's ([`rules_need`]): the lint set's two -- its rules that
/// read Rust on the first, each file lexed and parsed once, and those that
/// read their files as text, Rust's too, on whichever is free
/// (`atomos_conformance::check_costed`) -- for a further thread that lexed
/// the files again would cost the processor more than its rules
/// (measurement 0220, "The rules on several threads"); every other set's
/// one, whose rules end well within the lint set's. The change the lint
/// set's rules over a change read is judged beside them, on the job's own
/// thread, mostly Git's reading of its objects, which no core is allotted
/// for.
#[must_use]
pub const fn rules_threads(set: Set) -> NonZeroUsize {
    match set {
        Set::Lint => NonZeroUsize::MIN.saturating_add(1),
        Set::Unsafe | Set::Docs | Set::Deps => NonZeroUsize::MIN,
    }
}

/// What the job of the rules of `set` needs: a core for each of its
/// threads ([`rules_threads`]), and the most its process held -- the
/// largest resident set of three runs a set, over the whole tree and over
/// a small change's and a train's of 3,012 paths (measurement 0220, "The
/// reading's cost") -- to the quarter gibibyte above: a run of the rules
/// keeps every file's tokens and syntax tree it read to its end, as each
/// is read once for all the rules of a thread
/// (`atomos_conformance::check_costed`). The lint set held 7.05 GiB, the
/// unsafe and docs sets 1.88 and 1.90 GiB, the deps set 0.45 GiB.
#[must_use]
pub const fn rules_need(set: Set) -> Need {
    let memory = match set {
        Set::Lint => GIB * 29 / 4,
        Set::Unsafe | Set::Docs => 2 * GIB,
        Set::Deps => GIB / 2,
    };
    Need {
        cores: rules_threads(set).get(),
        memory,
        ..OWN
    }
}

/// How the driver starts a program in a delegated scope of its own -- the
/// flakes stage's job, the fuzz stage's ([`crate::fuzzing::unit`]), and an
/// acceptance run ([`crate::control_groups::scope_asked`]):
/// in a transient scope of the user's service manager, its controllers
/// handed to the program (`Delegate=yes`), which the flakes' starved row's
/// groups ([`crate::flakes::groups`]) and an acceptance run's tree
/// ([`crate::control_groups`]) are laid in. `systemd-run --scope` becomes
/// the program it starts, so that the job is the process the run started,
/// in the group the run ends. The scope lies in the slice the driver runs
/// in (`--slice-inherit`): the bounds of the
/// run's slices hold the job too, and a scope of its own lies where the
/// manager lays one by default, the slice the person's apps run in
/// (`app.slice`), whose processes the programs under test that tell an app
/// by its unit refuse as no app's ([`crate::flakes::groups::apart`]) --
/// where the run is started there, its reaper starts the driver apart
/// ([`crate::reaper::APART`]).
pub const DELEGATED_SCOPE: [&str; 7] = [
    "systemd-run",
    "--user",
    "--scope",
    "--slice-inherit",
    "--quiet",
    "--collect",
    "--property=Delegate=yes",
];

/// What cargo is asked for the doc tests: those of every crate of the
/// workspace, its lock held as it is -- a gate never writes it.
///
/// Its rule, as the job's failure says it (decision 0279's draft of
/// classes, until the registry of rules lands): the owner's test kinds of
/// 2026-12-06, every kind of test for every change, and §7 -- a doc test,
/// and a `compile_fail` block's proof that a type is not `Send`, are tests
/// a gate runs; class T, the examples run as tests.
pub const DOC_TESTS: [&str; 3] = ["test", "--doc", "--workspace"];

/// The build directory of the loom models, their own: compiled with
/// `--cfg loom`, every crate of their build differs from the workspace's.
pub const LOOM_BUILD: &str = "target/loom";

/// The crates that hold loom models: each takes `loom` as a development
/// dependency under `cfg(loom)` (CONTRIBUTING §7a rule 13), and the
/// contract stage's suites job fails a crate that does and is not named
/// here ([`crate::suites::Inventory::held_to`]).
pub const LOOM_CRATES: [&str; 4] = [
    "atomos-engine",
    "atomos-giac",
    "atomos-scand",
    "atomos-testkit",
];

/// What cargo is asked for the compositor's protocol code's panics: the
/// lints that refuse an index or a slice that may panic, and `panic!`, on
/// `atomos-wayland`'s own code and on the server's side of the wire,
/// `atomos-wayland-server` (roadmap M22.5), alone -- a client's request
/// reaches all of it, and though a panic there ends only that client (the porting
/// record's F-15), it is a defect a hostile client may reach. The
/// `harness` feature's reference compositor and wire client are left out:
/// they serve the fuzz targets alone, under which any panic is a crash.
///
/// Its rule, as the job's failure says it (decision 0279's draft of
/// classes, until the registry of rules lands): the desktop's rulebook's
/// R22.32 -- the compositor validates what a client sends before it acts
/// on it -- with CONTRIBUTING §6's "no `panic!` outside tests", as roadmap
/// M22.8 and archreview-r21 R21-11 item 6 apply them to the protocol's
/// code: what a client sends is read with `get` and iterators, never an
/// index the protocol does not bound; class C, the compiler's lints the
/// construction that leaves no such index written. A crate root sets no
/// lint level of its own (decision 0286), so the gate asks it, as the
/// clippy stage asks the product's code for `unwrap` and `expect`.
pub const WAYLAND_PANICS: [&str; 12] = [
    "clippy",
    "-p",
    "atomos-wayland",
    "-p",
    "atomos-wayland-server",
    "--no-deps",
    "--lib",
    "--",
    "-D",
    "clippy::indexing_slicing",
    "-D",
    "clippy::panic",
];

/// The driver's own jobs of the deps stage, beside the script's: the
/// rules of dependencies, the graph, what is shipped, cargo-deny over the
/// workspace and over the fuzz targets, the advisories, the unused
/// dependencies, the features, and the generated bindings held to their
/// generator. Returns each job's name with its work; every one needs
/// [`OWN`].
fn deps_own() -> [(&'static str, Work); 8] {
    [
        ("graph", Work::Deps(deps::Job::Graph)),
        ("shipped", Work::Deps(deps::Job::Shipped)),
        ("deny", Work::Deps(deps::Job::Deny { fuzz: false })),
        ("deny-fuzz", Work::Deps(deps::Job::Deny { fuzz: true })),
        ("audit", Work::Deps(deps::Job::Audit)),
        ("machete", Work::Deps(deps::Job::Machete)),
        ("derived", Work::Deps(deps::Job::Derived)),
        ("binding", Work::Binding),
    ]
}

/// The jobs of `stage` in `tier` on `machine`, each in the run for `why`:
/// the stage of the shell script, handed `arguments`, until the stage is
/// ported, and the driver's own jobs beside it or in its place. A run that
/// builds alone reads every stage's jobs through it too
/// ([`crate::building::unseparated`]).
pub(crate) fn jobs_of(
    stage: Stage,
    tier: Tier,
    machine: &Machine,
    arguments: Vec<String>,
    why: &str,
) -> Vec<Job> {
    let job = |name, work, need| Job {
        stage,
        name,
        work,
        need,
        why: why.to_owned(),
        handed: &[],
        after: None,
    };
    let needed = need_of(stage, tier, machine);
    let legacy = |arguments| job("legacy", Work::Legacy { arguments }, needed);
    let rules = |set| job("rules", Work::Rules(set), rules_need(set));
    match stage {
        // Stage 1, the driver's own since CI-3 (decision 0200).
        Stage::Commit => vec![job("messages", Work::Commits { arguments }, OWN)],
        Stage::Format => vec![job("rustfmt", Work::Format, OWN)],
        // And the affected stage's reading of the crates asked of the
        // index, which refuses every selection where one crate names the
        // repository's root: in the stage 1 of the change that brings such
        // a read, never first after its landing (M0.27, M0.767).
        Stage::Lint => vec![rules(Set::Lint), job("selection", Work::Selection, OWN)],
        Stage::Unsafe => vec![rules(Set::Unsafe)],
        Stage::Secrets => vec![job("scan", Work::Secrets, OWN)],
        // Adopted code's checks are asked by the script (its record and
        // advisories, the driver's own `adopted` job, decision 0125 §6);
        // the rest is the driver's, its tools started by it (CI-4), and with
        // them the generated bindings held to their generator (decision
        // 0261), which runs bindgen over the headers in seconds where a
        // binding's inputs or its library's headers installed moved, and
        // reads two files elsewhere. cargo-machete where the whole tree is
        // judged: in the commit tier C-DEPS-4 judges what it would find
        // (deps::machete_planned).
        Stage::Deps => {
            let mut jobs = vec![legacy(arguments), rules(Set::Deps)];
            jobs.extend(
                deps_own()
                    .into_iter()
                    .filter(|(_, work)| {
                        *work != Work::Deps(deps::Job::Machete) || deps::machete_planned(tier)
                    })
                    .map(|(name, work)| job(name, work, OWN)),
            );
            jobs
        }
        Stage::Docs => vec![rules(Set::Docs), job("style", Work::Style, OWN)],
        // The driver's alone: the packages a change edits documented in a
        // directory of its own (RUSTDOC_EDITED), beside the stages that
        // build in the target directory; it shares no build with docbuild's
        // cargo doc, so that it never holds the directory they wait for.
        Stage::Rustdoc => vec![job(
            docbuild::Job::Changed.word(),
            Work::Docbuild(docbuild::Job::Changed),
            needed,
        )],
        Stage::Docbuild => docbuild_jobs(&job, needed, machine),
        // The driver's alone: every target built and every corpus
        // replayed, in either tier -- 3 min 18 s on a loaded build VM from
        // nothing, 2 min 37 s of it the build (29 s on a quiet one) and
        // 41 s the 965 inputs of 201 targets (2026-12-22), beside stage 2's
        // coverage of many minutes; a scope would spare part of the build's
        // links alone.
        Stage::Replay => vec![job("corpus", Work::Replay, needed)],
        // The driver's alone: every model and each of its breakers, one
        // run of ProVerif at a time (crate::protocol_models).
        Stage::Models => vec![job("proverif", Work::Models, needed)],
        // The driver's alone: every target built instrumented, fuzzed side
        // by side for the campaign, and judged (crate::fuzzing).
        Stage::Fuzz => vec![job("campaign", Work::Fuzz, needed)],
        // The router's VM's alone, a job a sanitizer, one after the other
        // in the one build directory (crate::sanitizers).
        Stage::Sanitizers => crate::sanitizers::selection::Sanitizer::ALL
            .into_iter()
            .map(|sanitizer| job(sanitizer.word(), Work::Sanitizer(sanitizer), needed))
            .collect(),
        // The script's checks beside the driver's own: its audit of
        // cryptography (slice CI-5c), which reads what Cargo resolved and
        // builds nothing, every test target in the stages of its suite,
        // which reads what Cargo says and builds nothing, and, where a
        // release is made, its job of the toolchain's currency, which reads
        // the pin and the snapshot: whether the toolchain is current is
        // judged where something is released, never in a block's stages,
        // whose verdict the world's releases must not change (the
        // coordinator's ruling of 2026-12-23 22:09 on archreview-r41
        // R41-7). There the pin is a concrete stable release, held by the
        // deps stage before any job starts a program. And the rows of
        // ci/obsolete.tsv, which reads Git and the source alone.
        Stage::Contract => {
            let mut jobs = vec![
                legacy(arguments),
                job("cryptography", Work::Cryptography, OWN),
            ];
            if tier == Tier::Release {
                jobs.push(job("toolchain", Work::Toolchain, OWN));
            }
            jobs.push(job("suites", Work::Suites, OWN));
            jobs.push(job("obsolete", Work::Obsolete, OWN));
            jobs
        }
        // Beside the script's tests, the lists of compromised passwords
        // built again from their sources (decision 0270): the crate's test
        // built in release and run once, holding the ten million sources'
        // passwords at once -- 1.5 GiB at its peak on a build VM
        // (measurement 0239); and the loom models, as the feature tier's
        // `affected` runs them.
        Stage::Mechanism => vec![
            job("tests", Work::Tests { affected: false }, needed),
            job("password-lists", Work::PasswordLists, PASSWORD_LISTS),
            job("loom", Work::Loom, LOOM),
        ],
        // The driver's alone since slice CI-6's piece 6b: the tests of the
        // crates the change reaches; before them, which draw no window of a
        // booted machine (L1 and L2), the apps whose look the change touched
        // while their pictures stayed as they were, each told with the QEMU
        // test that holds its window to its picture: it reads Git alone, in
        // a second, and its lines come first in the stage's log; and, in the
        // tiers that run the stage -- the feature tier and the one after
        // landing, not the stage named alone -- the loom models of every
        // crate that holds one, in a build of their own under `--cfg loom`
        // (CONTRIBUTING §7a rule 13): a model's protocol is used by crates the
        // change may reach without changing the model's crate, and the
        // models' build and run took 76 s and 49 s on a build VM on
        // 2026-12-28 (decision 0435).
        Stage::Affected => {
            let mut jobs = vec![
                job("looks", Work::Looks, OWN),
                job("tests", Work::Tests { affected: true }, needed),
            ];
            if tier != Tier::Commit {
                jobs.push(job("loom", Work::Loom, LOOM));
            }
            jobs
        }
        // The compositor's protocol code held to no panic a client may
        // reach (WAYLAND_PANICS), two crates checked in a directory of their
        // own (WAYLAND_PANICS_NEED), its lints a configuration of its own,
        // and the script's lints of the workspace. Holding no lock on the
        // target directory, it starts as the stage starts, beside the
        // contract's build there and the script's passes, wherever the
        // allotment finds its core and its gibibyte free beside them. The
        // crates first, so that the allotment starts them first: built, they
        // are checked in half a second, before the script's first pass can
        // fail (7 s at the least, buildspeed-r3, 2026-12-29), and where the
        // contract is planned before it, as in the tiers, the script's
        // passes wait minutes for its build in the target directory. Only a
        // run without --keep-going whose script starts at once and fails
        // while the crates' first check in a new directory runs (13.7 s and
        // 39.7 s on two build VMs, 2026-12-30) ends that check: the stage is
        // then kept in no history, as a stage is kept only once each of its
        // jobs ended, and the crates are checked again in the next run.
        // Beside them, the sanitizers' targets checked where the change
        // touches what their builds are made by, in the sanitizers' own
        // directory, a configuration of its own (crate::sanitizers::checked);
        // and the product's code of each crate the owner table refuses a path
        // of its own, in a directory of its own (crate::refusals, "A place of
        // its own"): Clippy takes the configuration it is pointed at as an
        // input of every crate it compiles, so in the workspace's directory
        // each pass would find the other's crates changed and build them
        // again in every run.
        Stage::Clippy => {
            let panics = WAYLAND_PANICS.map(str::to_owned).to_vec();
            vec![
                job(
                    "wayland-panics",
                    Work::Cargo { arguments: panics },
                    WAYLAND_PANICS_NEED,
                ),
                job(
                    "sanitizer-targets",
                    Work::SanitizerTargets,
                    needed.building_in(crate::sanitizers::BUILD),
                ),
                job(
                    "refusals",
                    Work::Refusals,
                    needed.building_in(crate::refusals::BUILD),
                ),
                legacy(arguments),
            ]
        }
        // The driver's alone since the block flakesbase, rounds of its own.
        Stage::Flakes => vec![job("rounds", Work::Flakes, needed)],
        // The driver's alone: the absolute budgets on a machine reserved
        // for them.
        Stage::Budgets => vec![job("reserved", Work::Budgets, needed)],
        // The driver's alone: the candidate installed and held to its
        // record, and the tier run under it.
        Stage::Candidate => vec![job("tree", Work::Candidate, needed)],
        // The driver's alone (decision 0200): the mutants of the core's
        // lines the block changed in stage 2, of the whole core in stage 3.
        Stage::Mutation => vec![job("mutants", Work::Mutation, needed)],
        // The driver's alone since CI-7: stage 3's requirements from their
        // one table and the continuous jobs' tables, read from the index.
        Stage::Outstanding => vec![job("requirements", Work::Outstanding, OWN)],
        _ => vec![legacy(arguments)],
    }
}

/// The docbuild stage's jobs, each made by `job`: the documentation's own
/// jobs, the driver's (`crate::docbuild`): each that builds in the target
/// directory alone, as the script's stage did, those that run a test
/// program on threads of their own as the doc tests do; the revision's
/// cases, which build nothing, beside; the manual seen in a browser and its
/// generated pages read by Vale, which build nothing either, beside the
/// builds once the manual's job passed -- with them the website, which
/// builds -- each after it ([`Job::after`]). Then every crate's doc tests, the
/// whole workspace in either tier: 50 s on a build VM from nothing, 10 s
/// built (2026-12-22), so that a scope would spare less than a minute.
/// rustdoc runs them, outside the runner of test programs (decision 0144),
/// on as many threads as the job has cores, an eighth of the machine's: it
/// kept 7.3 busy in the median of the feature tier's runs of 2026-12-24;
/// two at the least, which a small machine's eighth would be below.
fn docbuild_jobs(
    job: &dyn Fn(&'static str, Work, Need) -> Job,
    needed: Need,
    machine: &Machine,
) -> Vec<Job> {
    docbuild::Job::ALL
        .into_iter()
        .map(|built| {
            let need = if built.runs_tests() {
                Need {
                    cores: (machine.cores / 8).max(2).min(machine.cores),
                    tests: Tests::Threaded,
                    ..needed
                }
            } else if built.builds() {
                needed
            } else if built == docbuild::Job::ManualBrowser {
                MANUAL_BROWSER
            } else {
                OWN
            };
            Job {
                after: built.after().map(docbuild::Job::word),
                ..job(built.word(), Work::Docbuild(built), need)
            }
        })
        .chain([job(
            "doctests",
            Work::Cargo {
                arguments: DOC_TESTS.iter().map(|word| (*word).to_owned()).collect(),
            },
            Need {
                cores: (machine.cores / 8).max(2).min(machine.cores),
                memory: 8 * GIB,
                tests: Tests::Threaded,
                build: Some(TARGET),
                alone: false,
                own: &[],
            },
        )])
        .collect()
}

/// The plan of what was `asked`, on `machine`, its jobs handed `inputs`.
#[must_use]
pub fn plan(asked: &Asked, machine: &Machine, inputs: Inputs) -> Plan {
    let tier = asked.tier.unwrap_or(Tier::Commit);
    let whole = asked.stages.is_empty();
    let (stages, left_out): (Vec<Stage>, Vec<Stage>) = if whole {
        Stage::ALL
            .into_iter()
            .partition(|stage| stage.runs_in(tier))
    } else {
        // A stage named twice runs once, where it was first named.
        let mut named: Vec<Stage> = Vec::new();
        for stage in &asked.stages {
            if !named.contains(stage) {
                named.push(*stage);
            }
        }
        (named, Vec::new())
    };
    let mut jobs = Vec::new();
    for (index, stage) in stages.iter().enumerate() {
        let why = if whole {
            format!("the {} tier runs it", tier.word())
        } else {
            "named".to_owned()
        };
        let arguments = if index == 0 {
            asked.messages.words()
        } else {
            Vec::new()
        };
        let mut planned = jobs_of(*stage, tier, machine, arguments, &why);
        // After a landing the whole tree's coverage lowers the gaps from
        // its measure, into the run's directory (decision 0358 point 2).
        if tier == Tier::AfterLanding && *stage == Stage::Coverage {
            for job in &mut planned {
                job.handed = GAPS_LOWERED;
            }
        }
        jobs.extend(planned);
    }
    // A run that builds alone keeps each job that builds, told to end after
    // its builds, its times kept under no tier: they are no run's of theirs.
    let built_only = asked.built_only.then(|| {
        let (building, left): (Vec<Job>, Vec<Job>) = std::mem::take(&mut jobs)
            .into_iter()
            .partition(|job| matches!(job.building(), Building::Whole | Building::Stopped));
        jobs = building.into_iter().map(Job::built_only).collect();
        left.iter().map(Job::id).collect()
    });
    Plan {
        tier,
        kept: if asked.built_only {
            None
        } else {
            kept_under(asked.tier, &asked.stages)
        },
        strict: asked.strict,
        whole,
        machine: machine.clone(),
        jobs,
        left_out,
        inputs,
        keep_going: asked.keep_going,
        part: asked.part,
        built_only,
    }
}

/// The plan of `cargo xtask build coverage-gaps`, on `machine`: the
/// coverage stage alone, in no tier, its one job handed the writer's mode
/// of the list of gaps it judges by ([`GAPS_WRITTEN`]) -- a person's
/// command. The only plan whose job the driver hands a writer: [`plan`],
/// which plans every gate, hands none.
#[must_use]
pub fn gaps_written(strict: bool, machine: &Machine, inputs: Inputs) -> Plan {
    let mut written = plan(
        &Asked {
            strict,
            stages: vec![Stage::Coverage],
            ..Asked::default()
        },
        machine,
        inputs,
    );
    for job in &mut written.jobs {
        job.handed = GAPS_WRITTEN;
        "named, to write the list of gaps it judges by (build coverage-gaps)"
            .clone_into(&mut job.why);
    }
    written
}

impl Plan {
    /// Whether a job of the plan reads atomos's sysroot, which the run lays
    /// before its first job where it is not its pins ([`crate::sysroot`]):
    /// a job of a stage that compiles, which compiles against it, or the
    /// generated bindings' where `binding_reads` -- the job's own question
    /// over the run's tree and base, [`crate::binding::reads_the_sysroot`],
    /// asked only where the plan holds that job -- says it generates a
    /// binding of a component of it. So no job lays it, and a laying's
    /// build is never a job's time, which would make a stage that compiles
    /// nothing slow enough to be run again (decision 0358).
    #[must_use]
    pub fn reads_the_sysroot(&self, binding_reads: impl FnOnce() -> bool) -> bool {
        self.jobs.iter().any(|job| job.stage.compiles())
            || (self.jobs.iter().any(|job| job.work == Work::Binding) && binding_reads())
    }

    /// The name `stage`'s times are kept and judged under in this run's
    /// history: its word, and a part's after it where the run is a part of
    /// the stage (`effect 1/2`), whose time is the part's and never the
    /// whole stage's.
    #[must_use]
    pub fn timed_as(&self, stage: Stage) -> String {
        match self.part {
            Some(part) => format!("{} {part}", stage.word()),
            None => stage.word().to_owned(),
        }
    }

    /// The plan as `--dry-run` says it: the machine, each job with what it
    /// does, needs and why it runs, and what is left out -- the same text
    /// for the same plan, whatever the order anything was found in.
    #[must_use]
    pub fn said(&self) -> String {
        let mut said = String::new();
        let _ = writeln!(
            said,
            "{} run of the {} tier{}, its times kept under {}",
            if self.whole { "a whole" } else { "a named" },
            self.tier.word(),
            if self.strict { ", strict" } else { "" },
            kept_word(self.kept),
        );
        if self.built_only.is_some() {
            let _ = writeln!(
                said,
                "building alone: each job makes its builds and runs nothing it built, told so by \
                 {}=1 or by its arguments",
                crate::inputs::BUILD_ONLY
            );
        }
        if let Some(part) = self.part {
            let _ = writeln!(
                said,
                "part {} of {} of the effect stage's tests, divided by {}",
                part.index(),
                part.count(),
                crate::partition::TIMES
            );
        }
        let _ = writeln!(
            said,
            "on {} and {} of memory, {} kept for the machine",
            CORES.english_counted(self.machine.cores as u64),
            Memory(self.machine.memory).written_rounded(Rounding::Down, &Notation::ENGLISH),
            needed(RESERVE.min(self.machine.memory)),
        );
        let _ = writeln!(
            said,
            "\n{}, started in this order as they fit:",
            JOBS.english_counted(self.jobs.len() as u64)
        );
        let wide = self
            .jobs
            .iter()
            .map(|job| job.id().len())
            .max()
            .unwrap_or(0);
        for (index, job) in self.jobs.iter().enumerate() {
            let _ = writeln!(
                said,
                "  {:>2}  {:wide$}  {}, {}{}{}{}{}; {}",
                index + 1,
                job.id(),
                CORES.english_counted(job.need.cores as u64),
                needed(job.need.memory),
                job.need.tests.said(),
                job.need.builds(),
                if job.need.alone {
                    ", alone, after every job before it"
                } else {
                    ""
                },
                job.after.map_or_else(String::new, |after| format!(
                    ", once {}/{after} passed",
                    job.stage
                )),
                job.why,
            );
            let _ = writeln!(said, "      {:wide$}  {}", "", job.does());
        }
        if let Some(left) = self.built_only.as_ref().filter(|left| !left.is_empty()) {
            let _ = writeln!(said, "\nleft out, building nothing:");
            for id in left {
                let _ = writeln!(said, "  {id}");
            }
        }
        if !self.left_out.is_empty() {
            let _ = writeln!(said, "\nleft out, not in the {} tier:", self.tier.word());
            for stage in &self.left_out {
                let tiers: Vec<&str> = stage.tiers().iter().map(|tier| tier.word()).collect();
                let _ = writeln!(
                    said,
                    "  {:wide$}  {}",
                    stage.word(),
                    stage.named_by().map_or_else(
                        || format!("run in: {}", tiers.join(", ")),
                        |named| format!(
                            "in no tier: {}",
                            run_by(*stage).unwrap_or_else(|| named.to_owned())
                        )
                    ),
                );
            }
        }
        said.push_str(&self.inputs.said());
        said
    }
}

/// A count of processors' cores.
pub(crate) const CORES: Message = Message::counted("%s core", "%s cores");

/// A count of a plan's jobs.
const JOBS: Message = Message::counted("%s job", "%s jobs");

/// Memory a job or the machine needs, as a person reads it: in binary
/// units, rounded up, never said below what is held for it (§5d rule 55).
fn needed(bytes: u64) -> String {
    Memory(bytes).written_rounded(Rounding::Up, &Notation::ENGLISH)
}

/// Who runs `stage`, which no tier runs, where a scheduled job runs it:
/// that job's place (`cargo xtask schedule`), by the stage's name -- the
/// one schedule's word over the stage's own ([`Stage::named_by`]).
fn run_by(stage: Stage) -> Option<String> {
    crate::schedule::JOBS
        .iter()
        .find(|job| job.work == crate::schedule::Work::Stage(stage))
        .map(|job| format!("{} runs it, by its name", job.place.said()))
}

/// What `--list` says: every stage in the order it runs, and the tiers that
/// run it.
#[must_use]
pub fn listed() -> String {
    let mut said = String::from("stages, in execution order, and the tiers that run them:\n");
    for stage in Stage::ALL {
        let tiers: Vec<&str> = stage.tiers().iter().map(|tier| tier.word()).collect();
        let _ = writeln!(
            said,
            "  {:<12} {}",
            stage.word(),
            stage.named_by().map_or_else(
                || tiers.join(" "),
                |named| {
                    format!(
                        "none: {}",
                        run_by(stage).unwrap_or_else(|| named.to_owned())
                    )
                }
            )
        );
    }
    said
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        Asked, CLIPPY_FUZZ, CLIPPY_PANICS, CLIPPY_PRODUCT, CORES, COVERAGE, FLAKES, GIB, Job,
        MANUAL_BROWSER, Need, OWN, RUSTDOC_EDITED, Set, TARGET, TESTS, Tests, Work, deps,
        gaps_written, jobs_of, listed, need_of, needed, own, plan, rules_need, rules_threads,
    };
    use crate::allotment::Allotment;
    use crate::commits::Messages;
    use crate::inputs::Inputs;
    use crate::machine::Machine;
    use crate::model::{Stage, Tier};

    fn machine(cores: usize, gibibytes: u64) -> Machine {
        Machine {
            cores,
            memory: gibibytes * GIB,
            key: "0123456789ab".to_owned(),
        }
    }

    #[test]
    fn a_whole_run_plans_its_tier_s_stages_and_names_the_rest() {
        let planned = plan(&Asked::default(), &machine(16, 64), Inputs::default());
        let ids: Vec<String> = planned.jobs.iter().map(super::Job::id).collect();
        assert_eq!(
            ids,
            [
                "commit/messages",
                "format/rustfmt",
                "lint/rules",
                "lint/selection",
                "unsafe/rules",
                "deps/legacy",
                "deps/rules",
                "deps/graph",
                "deps/shipped",
                "deps/deny",
                "deps/deny-fuzz",
                "deps/audit",
                "deps/derived",
                "deps/binding",
                "secrets/scan",
                "docs/rules",
                "docs/style"
            ]
        );
        assert!(planned.whole && !planned.strict);
        assert_eq!(planned.kept, Some(Tier::Commit));
        assert_eq!(planned.left_out.len(), 21);
        assert_eq!(planned.left_out.last(), Some(&Stage::Sanitizers));
    }

    /// Verifies: REQ-CI-6198. Technique: equivalence partitioning by tier --
    /// stage 1, the feature tier, the release tier. Oracle: specification
    /// (assurance-a1-2) -- stages 2 and 3 check the sanitizers' targets in
    /// the clippy stage, in their jobs' directory, judging the change since
    /// its base, by the driver's own program; stage 1 does not.
    #[test]
    fn stages_2_and_3_check_the_sanitizers_targets_where_the_change_could_break_them() {
        let large = machine(64, 128);
        for tier in [Tier::Commit, Tier::Feature, Tier::Release] {
            let planned = plan(
                &Asked {
                    tier: Some(tier),
                    ..Asked::default()
                },
                &large,
                Inputs::default(),
            );
            let targets = planned
                .jobs
                .iter()
                .find(|job| job.id() == "clippy/sanitizer-targets");
            let Some(targets) = targets else {
                assert_eq!(tier, Tier::Commit, "planned in {tier:?}");
                continue;
            };
            assert_eq!(targets.work, Work::SanitizerTargets);
            assert_eq!(
                targets.does(),
                "where a manifest, a build script, a lock, Cargo's configuration or the \
                 toolchain's pin changed since the base, the crates each sanitizer's job tests \
                 and the fuzz targets checked for its target, x86_64-unknown-linux-gnuasan and \
                 x86_64-unknown-linux-gnutsan, the driver's own program: cargo xtask __job \
                 clippy/sanitizer-targets"
            );
            assert_eq!(targets.need.build, Some(crate::sanitizers::BUILD));
            assert_eq!(targets.need.tests, Tests::None);
            assert!(targets.work.is_own() && targets.compares(tier));
        }
        assert_eq!(
            own("clippy/sanitizer-targets", &[]),
            Some(Work::SanitizerTargets)
        );
        assert_eq!(own("clippy/refusals", &[]), Some(Work::Refusals));
    }

    /// Verifies: REQ-CI-6264. Technique: exhaustive over the tiers and
    /// stages. Oracle: specification (decision 0200 as amended
    /// 2027-01-01): every job that reads another's work names a job of its
    /// own stage the plan holds before it, so that the run can start it --
    /// a name no job has would leave it waiting for ever; the manual's
    /// browser, style and website are docbuild's three, each after the
    /// manual's build, the plan saying so; the browser and the style build
    /// nothing and hold no build directory, the website builds in the
    /// target directory.
    #[test]
    fn a_job_that_reads_another_s_work_is_planned_after_it() {
        let large = machine(64, 128);
        for tier in Tier::ALL {
            let planned = plan(
                &Asked {
                    tier: Some(tier),
                    ..Asked::default()
                },
                &large,
                Inputs::default(),
            );
            let mut reading: Vec<(String, String)> = Vec::new();
            for (index, job) in planned.jobs.iter().enumerate() {
                let Some(after) = job.after else {
                    continue;
                };
                assert!(
                    planned.jobs[..index]
                        .iter()
                        .any(|before| before.stage == job.stage && before.name == after),
                    "{} after {after} in {tier:?}",
                    job.id()
                );
                reading.push((job.id(), format!("{}/{after}", job.stage)));
            }
            let expected: Vec<(String, String)> = if Stage::Docbuild.runs_in(tier) {
                ["manual-browser", "manual-style", "website"]
                    .map(|name| (format!("docbuild/{name}"), "docbuild/manual".to_owned()))
                    .to_vec()
            } else {
                Vec::new()
            };
            assert_eq!(reading, expected, "{tier:?}");
        }
        let jobs = jobs_of(Stage::Docbuild, Tier::Feature, &large, Vec::new(), "named");
        let of = |name: &str| {
            jobs.iter()
                .find(|job| job.name == name)
                .unwrap_or_else(|| panic!("docbuild/{name}"))
        };
        assert_eq!(of("manual-browser").need, MANUAL_BROWSER);
        assert_eq!(of("manual-style").need, OWN);
        assert_eq!(of("website").need.build, Some(TARGET));
        assert_eq!(of("manual").need.build, Some(TARGET));
        assert_eq!(MANUAL_BROWSER.build, None);
        let said = plan(
            &Asked {
                stages: vec![Stage::Docbuild],
                ..Asked::default()
            },
            &large,
            Inputs::default(),
        )
        .said();
        assert!(
            said.contains(
                "docbuild/manual-browser   1 core, 2\u{a0}GiB, once docbuild/manual passed; named"
            ),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-6265. Technique: partition over the tiers.
    /// Oracle: specification (docs/ci.md, "rustdoc"): the rustdoc stage's
    /// one job, the packages a change edits documented, is the feature
    /// tier's, planned before every other stage that builds, in a directory
    /// of its own, so that it runs beside them, compares the tree with
    /// the change's base, and is the driver's own program, found by its
    /// id; no other tier plans it.
    #[test]
    fn the_packages_a_change_edits_are_planned_first_in_a_directory_of_their_own() {
        let large = machine(64, 128);
        for tier in Tier::ALL {
            let planned = plan(
                &Asked {
                    tier: Some(tier),
                    ..Asked::default()
                },
                &large,
                Inputs::default(),
            );
            let position = |id: &str| planned.jobs.iter().position(|job| job.id() == id);
            let changed = position("rustdoc/changed");
            assert_eq!(changed.is_some(), tier == Tier::Feature, "{tier:?}");
            if let Some(changed) = changed {
                let job = &planned.jobs[changed];
                assert_eq!(job.need.build, Some(RUSTDOC_EDITED));
                assert_eq!(job.need.builds(), ", builds in target/rustdoc-edited");
                assert!(job.compares(tier) && job.work.is_own());
                assert!(
                    planned.jobs[..changed]
                        .iter()
                        .all(|before| before.need.build.is_none()),
                    "nothing builds before it"
                );
                assert_eq!(
                    job.does(),
                    "cargo doc --no-deps over each package a path the change made differ from \
                     its base lies in, every warning of rustdoc's an error, the driver's own \
                     program: cargo xtask __job rustdoc/changed"
                );
            }
        }
        assert_eq!(
            own("rustdoc/changed", &[]),
            Some(Work::Docbuild(crate::docbuild::Job::Changed))
        );
    }

    /// Verifies: REQ-CI-8, REQ-CI-9. Technique: equivalence partitioning by
    /// tier. Oracle: the stage table of CONTRIBUTING §10 -- stages 2 and 3 run
    /// the doc tests and replay the fuzz targets' corpora, stage 1 neither, and
    /// the replay is the driver's own, never a stage of the shell script.
    #[test]
    fn stages_2_and_3_run_the_doc_tests_and_replay_the_corpora() {
        let large = machine(64, 128);
        for tier in [Tier::Feature, Tier::Release] {
            let planned = plan(
                &Asked {
                    tier: Some(tier),
                    ..Asked::default()
                },
                &large,
                Inputs::default(),
            );
            let job = |id: &str| {
                planned
                    .jobs
                    .iter()
                    .find(|job| job.id() == id)
                    .unwrap_or_else(|| panic!("{id} planned in {tier:?}"))
            };
            let doctests = job("docbuild/doctests");
            assert_eq!(
                doctests.does(),
                "cargo --locked test --doc --workspace, started by the driver"
            );
            assert_eq!(
                doctests.work,
                Work::Cargo {
                    arguments: ["test", "--doc", "--workspace"].map(str::to_owned).to_vec()
                }
            );
            assert_eq!(
                (doctests.need.tests, doctests.need.cores),
                (Tests::Threaded, 8),
                "rustdoc's tests on an eighth of the machine's cores"
            );
            assert_eq!(doctests.need.build, Some(TARGET));
            // The compositor's protocol code held to no reachable panic, its
            // own crates alone, in a directory of its own.
            let panics = job("clippy/wayland-panics");
            assert_eq!(
                panics.does(),
                "cargo --locked clippy -p atomos-wayland -p atomos-wayland-server --no-deps --lib \
                 -- -D clippy::indexing_slicing -D clippy::panic, started by the driver"
            );
            assert_eq!(panics.need.build, Some(CLIPPY_PANICS));
            assert_eq!(panics.need.builds(), ", builds in target/clippy-panics");
            // Its own measured gibibyte, not the workspace passes' 8.
            assert_eq!(
                (panics.need.cores, panics.need.memory),
                (1, GIB),
                "{tier:?}"
            );
            assert_eq!(panics.need.tests, Tests::None);
            let replay = job("replay/corpus");
            assert_eq!(replay.work, Work::Replay);
            assert_eq!(
                replay.does(),
                "every fuzz target built, and run once over each committed input of its corpus, \
                 the driver's own program: cargo xtask __job replay/corpus"
            );
            assert_eq!(replay.need.build, Some("fuzz/target"));
            assert_eq!(
                replay.need.tests,
                Tests::None,
                "its targets run one at a time"
            );
            // The replay's one job is the driver's.
            let replays: Vec<String> = planned
                .jobs
                .iter()
                .filter(|job| job.stage == Stage::Replay)
                .map(super::Job::id)
                .collect();
            assert_eq!(replays, ["replay/corpus"]);
        }
        let commit = plan(&Asked::default(), &large, Inputs::default());
        assert!(commit.left_out.contains(&Stage::Replay));
        // The candidate's one job, named alone: the driver's own, in a
        // target directory of its own, and a program of its own.
        let candidate = plan(
            &Asked {
                stages: vec![Stage::Candidate],
                ..Asked::default()
            },
            &large,
            Inputs::default(),
        );
        let [tree] = candidate.jobs.as_slice() else {
            panic!("{:?}", candidate.jobs);
        };
        assert_eq!(
            (tree.id(), &tree.work),
            ("candidate/tree".to_owned(), &Work::Candidate)
        );
        assert_eq!(
            tree.does(),
            "the candidate of Rust's next release installed in a toolchain home of its own and \
             held to its record, and the feature tier, or the one ATOMOS_CANDIDATE_TIER names, run \
             under it, the driver's own program: cargo xtask __job candidate/tree"
        );
        // Run as a job of its own by the driver's own program.
        assert!(tree.work.is_own());
        assert_eq!(own("candidate/tree", &[]), Some(Work::Candidate));
        assert_eq!(tree.need.build, Some(crate::candidate::HOME));
    }

    #[test]
    fn a_stage_named_twice_runs_once_where_it_was_first_named() {
        let asked = Asked {
            stages: vec![Stage::Docs, Stage::Format, Stage::Docs],
            ..Asked::default()
        };
        let ids: Vec<String> = plan(&asked, &machine(8, 16), Inputs::default())
            .jobs
            .iter()
            .map(super::Job::id)
            .collect();
        assert_eq!(ids, ["docs/rules", "docs/style", "format/rustfmt"]);
    }

    /// Verifies: REQ-CI-6186. Technique: partition -- each tier whole, and a
    /// stage named alone that compiles, that holds the generated bindings,
    /// and that does neither. Oracle: specification -- the sysroot is laid
    /// before a job that compiles against it, and before the bindings' job
    /// only where that job says it reads it; its question is asked only of
    /// a plan that holds that job, and only where no job compiles.
    #[test]
    fn a_plan_reads_the_sysroot_where_a_job_compiles_or_the_bindings_read_it() {
        let planned = |tier, stages: &[Stage]| {
            let asked = Asked {
                tier: Some(tier),
                stages: stages.to_vec(),
                ..Asked::default()
            };
            plan(&asked, &machine(8, 16), Inputs::default())
        };
        for (plan, compiles, binding) in [
            (planned(Tier::Commit, &[]), false, true),
            (planned(Tier::Feature, &[]), true, true),
            (planned(Tier::Release, &[]), true, true),
            (planned(Tier::Commit, &[Stage::Deps]), false, true),
            (planned(Tier::Commit, &[Stage::Clippy]), true, false),
            (
                planned(Tier::Commit, &[Stage::Format, Stage::Lint]),
                false,
                false,
            ),
        ] {
            for reads in [false, true] {
                let asked = std::cell::Cell::new(false);
                let said = plan.reads_the_sysroot(|| {
                    asked.set(true);
                    reads
                });
                let ids: Vec<String> = plan.jobs.iter().map(super::Job::id).collect();
                assert_eq!(said, compiles || (binding && reads), "{ids:?}");
                assert_eq!(asked.get(), !compiles && binding, "{ids:?}");
            }
        }
    }

    /// Verifies: REQ-CI-601. Technique: partition (strict or not).
    /// Oracle: specification (the list of gaps is written by the coverage
    /// stage alone, in no tier, its job handed the writer's mode by the
    /// driver itself).
    #[test]
    fn the_plan_that_writes_the_gaps_is_the_coverage_stage_alone_handed_the_writer_s_mode() {
        for strict in [false, true] {
            let writing = gaps_written(strict, &machine(16, 64), Inputs::default());
            assert_eq!(writing.tier, Tier::Commit);
            assert_eq!((writing.strict, writing.whole), (strict, false));
            assert_eq!(writing.jobs.len(), 1);
            assert_eq!(writing.jobs[0].stage, Stage::Coverage);
            assert_eq!(writing.jobs[0].handed, [("ATOMOS_COVERAGE_GAPS", "write")]);
            assert_eq!(
                writing.jobs[0].does(),
                "ATOMOS_COVERAGE_GAPS=write bash ci/legacy.sh coverage"
            );
            assert!(
                writing.said().contains(
                    "named, to write the list of gaps it judges by (build coverage-gaps)"
                ),
                "{}",
                writing.said()
            );
        }
    }

    #[test]
    fn named_stages_run_in_the_order_named_and_only_the_first_takes_arguments() {
        let asked = Asked {
            strict: true,
            keep_going: false,
            tier: None,
            stages: vec![Stage::Commit, Stage::Deps],
            messages: Messages::File("message".into()),
            part: None,
            built_only: false,
        };
        let planned = plan(&asked, &machine(8, 16), Inputs::default());
        assert_eq!(
            planned.jobs[0].work,
            Work::Commits {
                arguments: Messages::File("message".into()).words()
            }
        );
        assert_eq!(
            planned.jobs[0].does(),
            "the commit message in message, read with git, the driver's own program: cargo \
             xtask __job commit/messages"
        );
        assert_eq!(planned.jobs[1].does(), "bash ci/legacy.sh deps");
        // Words of neither form, which no plan hands, are said as they are.
        let mut odd = planned.jobs[0].clone();
        odd.work = Work::Commits {
            arguments: vec!["HEAD~2..HEAD".to_owned()],
        };
        assert!(
            odd.does()
                .starts_with("the commit messages of HEAD~2..HEAD, read with git"),
            "{}",
            odd.does()
        );
        assert!(planned.left_out.is_empty() && !planned.whole && planned.strict);
        assert_eq!(planned.tier, Tier::Commit);
    }

    /// Verifies: REQ-CI-6245. Technique: partition by tier. Oracle:
    /// specification -- the lint stage asks the affected stage's reading
    /// of the crates in every tier that runs it, stage 1's among them,
    /// beside its rules, as the driver's own job, which compares with no
    /// base.
    #[test]
    fn the_lint_stage_asks_the_selection_s_reading_in_every_tier() {
        let linting: Vec<Tier> = Tier::ALL
            .into_iter()
            .filter(|tier| Stage::Lint.runs_in(*tier))
            .collect();
        assert!(linting.contains(&Tier::Commit), "{linting:?}");
        for tier in linting {
            let planned = plan(
                &Asked {
                    tier: Some(tier),
                    ..Asked::default()
                },
                &machine(8, 16),
                Inputs::default(),
            );
            let ids: Vec<String> = planned.jobs.iter().map(super::Job::id).collect();
            let at = ids.iter().position(|id| id == "lint/selection");
            assert!(at.is_some(), "{tier:?}: {ids:?}");
            let selection = &planned.jobs[at.unwrap_or_default()];
            assert_eq!(selection.work, Work::Selection);
            assert_eq!(selection.need, OWN);
            assert!(!selection.compares(tier));
            assert_eq!(
                selection.does(),
                "the affected stage's reading of the crates over the index: every place that \
                 names the repository's root, the driver's own program: cargo xtask __job \
                 lint/selection"
            );
            assert!(ids.iter().any(|id| id == "lint/rules"), "{tier:?}: {ids:?}");
        }
        assert_eq!(super::own("lint/selection", &[]), Some(Work::Selection));
    }

    /// Verifies: REQ-CI-587. Technique: partition by tier. Oracle:
    /// specification -- the contract stage of stages 2 and 3 holds every
    /// test target to the stages of its suite as the driver's own job, and
    /// stage 1, which compiles nothing and runs no contract, does not.
    #[test]
    fn the_contract_stage_holds_every_test_target_to_its_stages() {
        let large = machine(64, 128);
        for tier in Tier::ALL {
            let planned = plan(
                &Asked {
                    tier: Some(tier),
                    ..Asked::default()
                },
                &large,
                Inputs::default(),
            );
            let suites = planned
                .jobs
                .iter()
                .find(|job| job.id() == "contract/suites");
            if !Stage::Contract.runs_in(tier) {
                assert!(suites.is_none());
                continue;
            }
            let suites = suites.unwrap_or_else(|| panic!("contract/suites planned in {tier:?}"));
            assert_eq!(suites.work, Work::Suites);
            assert_eq!(suites.need, OWN);
            assert_eq!(
                suites.does(),
                "cargo metadata of both workspaces, every test target in the stages of its \
                 suite, the driver's own program: cargo xtask __job contract/suites"
            );
            assert!(planned.jobs.iter().any(|job| job.id() == "contract/legacy"));
            let obsolete = planned
                .jobs
                .iter()
                .find(|job| job.id() == "contract/obsolete")
                .unwrap_or_else(|| panic!("contract/obsolete planned in {tier:?}"));
            assert_eq!(obsolete.work, Work::Obsolete);
            assert_eq!(obsolete.need, OWN);
            assert_eq!(
                obsolete.does(),
                "the rows of ci/obsolete.tsv against the index, its base and the list's history, \
                 the driver's own program: cargo xtask __job contract/obsolete"
            );
        }
    }

    /// Verifies: REQ-CI-22. Technique: partition. Oracle: specification.
    /// Each set of the rules is run by its own stage's job, and by no other:
    /// a rule names its set, and the set its stage.
    #[test]
    fn each_set_of_the_rules_is_run_by_its_own_stage_alone() {
        for (stage, set) in [
            (Stage::Lint, Set::Lint),
            (Stage::Unsafe, Set::Unsafe),
            (Stage::Docs, Set::Docs),
            (Stage::Deps, Set::Deps),
        ] {
            let of = |stage| jobs_of(stage, Tier::Release, &machine(8, 16), Vec::new(), "named");
            let runs: Vec<Stage> = Stage::ALL
                .into_iter()
                .filter(|other| of(*other).iter().any(|job| job.work == Work::Rules(set)))
                .collect();
            assert_eq!(runs, [stage], "{set:?}");
            assert!(of(stage).iter().any(|job| job.name == "rules"));
        }
    }

    /// What the deps stage's graph job says it does.
    const GRAPH: &str = "what Cargo resolved for both workspaces: licences, sources, C libraries, \
                         the dependency tables' page";

    /// Verifies: REQ-CI-22. Technique: partition. Oracle: specification.
    /// Decision 0200, CI-3: stage 1's stages are the driver's own, one case for
    /// each kind of work, each job saying what it does.
    #[test]
    fn each_work_says_what_it_does_and_the_driver_s_own_need_little() {
        let job = |stage, work| Job {
            stage,
            name: "job",
            work,
            need: OWN,
            why: "named".to_owned(),
            handed: &[],
            after: None,
        };
        let said = [
            job(
                Stage::Commit,
                Work::Commits {
                    arguments: Vec::new(),
                },
            ),
            job(Stage::Format, Work::Format),
            job(Stage::Lint, Work::Rules(Set::Lint)),
            job(Stage::Secrets, Work::Secrets),
            job(Stage::Docs, Work::Style),
            job(
                Stage::Deps,
                Work::Legacy {
                    arguments: vec!["one".to_owned()],
                },
            ),
            job(Stage::Deps, Work::Deps(deps::Job::Graph)),
            job(Stage::Deps, Work::Deps(deps::Job::Shipped)),
            job(Stage::Deps, Work::Deps(deps::Job::Deny { fuzz: false })),
            job(Stage::Deps, Work::Deps(deps::Job::Deny { fuzz: true })),
            job(Stage::Deps, Work::Deps(deps::Job::Audit)),
            job(Stage::Deps, Work::Deps(deps::Job::Machete)),
            job(Stage::Deps, Work::Deps(deps::Job::Derived)),
            job(Stage::Deps, Work::Binding),
            job(Stage::Contract, Work::Cryptography),
            job(Stage::Contract, Work::Toolchain),
        ]
        .map(|job| job.does());
        // The driver's own work says the job of its own program that runs it.
        let own = |what: &str, stage: &str| {
            format!("{what}, the driver's own program: cargo xtask __job {stage}/job")
        };
        assert_eq!(
            said,
            [
                own("the block's commit messages, read with git", "commit"),
                own(
                    "cargo fmt -- --check; the commit tier's over what a change touched",
                    "format"
                ),
                own("the repository's rules over the index", "lint"),
                own(
                    "the scope's files and every version its commits wrote, read with git",
                    "secrets"
                ),
                own("vale over manual/src, in manual/", "docs"),
                "bash ci/legacy.sh deps one".to_owned(),
                own(GRAPH, "deps"),
                own(
                    "cargo deny over each shipped program's graph (ci/deny-shipped.toml)",
                    "deps"
                ),
                own("cargo deny over the workspace's graph", "deps"),
                own("cargo deny over the fuzz targets' graph", "deps"),
                own("cargo audit against the advisory snapshot", "deps"),
                own("cargo machete over the crates and the fuzz targets", "deps"),
                own(
                    "the files derived where a tree is put together held to their derivation, \
                     byte for byte",
                    "deps"
                ),
                own(
                    "the C libraries' bindings generated again and compared byte for byte",
                    "deps"
                ),
                own(
                    "cargo metadata of both workspaces, and the cryptography audit over it and \
                     the index",
                    "contract"
                ),
                own(
                    "the index's toolchain pin against the toolchain snapshot",
                    "contract"
                ),
            ]
        );
    }

    /// Verifies: REQ-CI-22. Technique: scenario. Oracle: specification.
    /// Decision 0200, CI-3: a stage of the shell takes the arguments a
    /// named run hands it.
    #[test]
    fn a_stage_of_the_shell_is_handed_its_arguments() {
        let deps = jobs_of(
            Stage::Deps,
            Tier::Commit,
            &machine(8, 16),
            vec!["one".to_owned()],
            "named",
        );
        assert_eq!(
            deps[0].work,
            Work::Legacy {
                arguments: vec!["one".to_owned()]
            }
        );
    }

    /// Verifies: REQ-CI-6148. Technique: example -- the affected stage's
    /// jobs in the feature tier. Oracle: specification -- its first job is
    /// the driver's own `looks`, which needs little, compares with the
    /// change's base and says what it does, and the workspace's tests after
    /// it.
    #[test]
    fn the_affected_stage_tells_the_apps_looks_before_its_tests() {
        let jobs = jobs_of(
            Stage::Affected,
            Tier::Feature,
            &machine(8, 16),
            Vec::new(),
            "named",
        );
        let [looks, tests] = jobs.as_slice() else {
            panic!("{jobs:?}");
        };
        assert_eq!(
            (looks.id(), tests.id()),
            ("affected/looks".to_owned(), "affected/tests".to_owned())
        );
        assert_eq!((&looks.work, looks.need), (&Work::Looks, OWN));
        assert!(looks.work.is_own() && looks.compares(Tier::Feature));
        assert_eq!(own("affected/looks", &[]), Some(Work::Looks));
        assert_eq!(
            looks.does(),
            "the apps whose look the change touched while their pictures stayed as they were, \
             against its base, read with git, the driver's own program: cargo xtask __job \
             affected/looks"
        );
    }

    /// Verifies: REQ-CI-654. Technique: exhaustive over every stage's
    /// jobs, in the release tier and the commit tier. Oracle: specification
    /// -- the jobs that compare the tree with the change's base are the
    /// ones `crate::base` names, in the commit tier with them every set of
    /// rules that reads the files a change touched, and the commit stage
    /// handed a message's file, the hook's, compares with none.
    #[test]
    fn the_jobs_that_compare_with_the_change_s_base_are_known() {
        let compares = |tier: Tier| {
            Stage::ALL
                .into_iter()
                .flat_map(|stage| jobs_of(stage, tier, &machine(8, 16), Vec::new(), "named"))
                .filter(|job| job.compares(tier))
                .map(|job| job.id())
                .collect::<std::collections::BTreeSet<String>>()
        };
        // Every stage's jobs as a tier would make them, the rustdoc
        // stage's among them, which the feature tier alone plans.
        let release = [
            "affected/looks",
            "affected/tests",
            "clippy/sanitizer-targets",
            "commit/messages",
            "contract/obsolete",
            "coverage/legacy",
            "deps/binding",
            "lint/rules",
            "mechanism/tests",
            "rustdoc/changed",
            "secrets/scan",
        ];
        assert_eq!(
            compares(Tier::Release)
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            release
        );
        let by_file: Vec<String> = [Set::Unsafe, Set::Docs]
            .into_iter()
            .filter(|set| {
                atomos_conformance::of(*set)
                    .iter()
                    .any(|rule| matches!(rule.reach, atomos_conformance::Reach::File { .. }))
            })
            .map(|set| format!("{set:?}").to_lowercase() + "/rules")
            .collect();
        assert!(by_file.contains(&"unsafe/rules".to_owned()), "{by_file:?}");
        let mut commit: std::collections::BTreeSet<String> =
            release.iter().map(|id| (*id).to_owned()).collect();
        commit.extend(by_file);
        assert_eq!(compares(Tier::Commit), commit);
        let hook = jobs_of(
            Stage::Commit,
            Tier::Commit,
            &machine(8, 16),
            vec!["message".to_owned()],
            "named",
        );
        assert!(!hook.is_empty() && hook.iter().all(|job| !job.compares(Tier::Commit)));
    }

    /// Verifies: REQ-CI-436. Technique: equivalence partitioning -- each
    /// sanitizer -- and the whole tier's run. Oracle: decision 0259 §10 and
    /// Q-642: a job a sanitizer, the driver's own, in no tier.
    #[test]
    fn the_sanitizers_stage_is_a_job_a_sanitizer_of_the_driver_s_own_in_no_tier() {
        let jobs = jobs_of(
            Stage::Sanitizers,
            Tier::Release,
            &machine(6, 44),
            Vec::new(),
            "named",
        );
        let ids: Vec<String> = jobs.iter().map(Job::id).collect();
        assert_eq!(ids, ["sanitizers/address", "sanitizers/thread"]);
        for (job, target) in jobs.iter().zip(["gnuasan", "gnutsan"]) {
            assert!(job.work.is_own());
            assert_eq!(super::own(&job.id(), &[]), Some(job.work.clone()));
            assert_eq!(job.need.build, Some("target/sanitizers"));
            assert_eq!(job.need.tests, Tests::Whole);
            assert!(
                job.does()
                    .contains(&format!("x86_64-unknown-linux-{target} and run"))
            );
        }
        for tier in Tier::ALL {
            let whole = Asked {
                tier: Some(tier),
                ..Asked::default()
            };
            assert!(
                plan(&whole, &machine(16, 64), Inputs::default())
                    .jobs
                    .iter()
                    .all(|job| job.stage != Stage::Sanitizers)
            );
        }
    }

    /// Verifies: REQ-CI-22. Technique: partition. Oracle: specification.
    /// Decision 0200, CI-3: each set of the rules is its own stage's, and
    /// the driver's own jobs of stage 1 need little.
    #[test]
    fn each_set_of_the_rules_is_its_stage_s_and_the_driver_s_own_need_little() {
        // Each set of the rules is run by its own stage's job, and by no
        // other: a rule names its set, and the set its stage.
        for (stage, set) in [
            (Stage::Lint, Set::Lint),
            (Stage::Unsafe, Set::Unsafe),
            (Stage::Docs, Set::Docs),
            (Stage::Deps, Set::Deps),
        ] {
            let of = |stage| jobs_of(stage, Tier::Release, &machine(8, 16), Vec::new(), "named");
            let runs: Vec<Stage> = Stage::ALL
                .into_iter()
                .filter(|other| of(*other).iter().any(|job| job.work == Work::Rules(set)))
                .collect();
            assert_eq!(runs, [stage], "{set:?}");
            assert!(of(stage).iter().any(|job| job.name == "rules"));
        }
        // The driver's own jobs over the tree need little -- stage 1's, the
        // deps stage's and the generated binding's -- but the rules', which
        // keep the whole run's reading; a cargo, the replay and the shell's
        // stages need what their stage needs.
        let asked = Asked {
            tier: Some(Tier::Release),
            ..Asked::default()
        };
        for job in &plan(&asked, &machine(16, 64), Inputs::default()).jobs {
            if let Work::Rules(set) = job.work {
                assert_eq!(job.need, rules_need(set), "{}", job.id());
                continue;
            }
            let light = matches!(
                job.work,
                Work::Commits { .. }
                    | Work::Format
                    | Work::Secrets
                    | Work::Style
                    | Work::Deps(_)
                    | Work::Binding
                    | Work::Cryptography
                    | Work::Toolchain
                    | Work::Suites
                    | Work::Obsolete
                    | Work::Selection
                    | Work::Docbuild(
                        crate::docbuild::Job::Revision | crate::docbuild::Job::ManualStyle
                    )
                    | Work::Outstanding
                    | Work::Looks
            );
            assert_eq!(light, job.need == OWN, "{}", job.id());
        }
    }

    /// Verifies: REQ-CI-22. Technique: partition over the sets of the
    /// rules. Oracle: measurement 0220, "The reading's cost": each set's
    /// job is allotted the most its process held -- 7.05 GiB the lint
    /// set's, 1.88 and 1.90 GiB the unsafe and docs sets', 0.45 GiB the
    /// deps set's -- so that the allotment never starts beside it more than
    /// the machine holds.
    #[test]
    fn a_set_of_the_rules_is_allotted_the_most_its_job_was_measured_to_hold() {
        let held = |gibibytes: f64| (gibibytes * 1024.0 * 1024.0 * 1024.0).ceil();
        for (set, most, said) in [
            (Set::Lint, 7.05, "7.3\u{a0}GiB"),
            (Set::Unsafe, 1.88, "2\u{a0}GiB"),
            (Set::Docs, 1.90, "2\u{a0}GiB"),
            (Set::Deps, 0.45, "512\u{a0}MiB"),
        ] {
            let need = rules_need(set);
            #[expect(
                clippy::cast_precision_loss,
                reason = "a few gibibytes, exact in a double"
            )]
            let allotted = need.memory as f64;
            assert!(allotted >= held(most), "{set:?}");
            assert_eq!(needed(need.memory), said, "{set:?}");
            // A core for each of the set's threads.
            assert_eq!(
                (need.cores, need.tests, need.build),
                (rules_threads(set).get(), Tests::None, None)
            );
        }
        assert!(rules_need(Set::Lint).memory > OWN.memory);
    }

    #[test]
    fn the_needs_follow_the_machine() {
        let small = machine(8, 16);
        let large = machine(64, 128);
        assert_eq!(need_of(Stage::Contract, Tier::Feature, &small).cores, 2);
        assert_eq!(need_of(Stage::Contract, Tier::Feature, &large).cores, 16);
        assert_eq!(
            need_of(Stage::Contract, Tier::Feature, &machine(2, 4)).cores,
            1
        );
        assert_eq!(
            need_of(Stage::Effect, Tier::Feature, &small).memory,
            16 * GIB
        );
        assert_eq!(need_of(Stage::Effect, Tier::Feature, &large).cores, 64);
        assert_eq!(
            need_of(Stage::Clippy, Tier::Feature, &large).tests,
            Tests::None
        );
        // The release tier's coverage boots machines, and takes the
        // machine as the acceptance tests do; the feature tier's runs its
        // tests on a quarter of the machine's cores.
        let measured = need_of(Stage::Coverage, Tier::Release, &large);
        assert_eq!(
            (measured.cores, measured.memory, measured.tests),
            (64, 128 * GIB, Tests::Whole)
        );
        assert_eq!(measured.build, Some(COVERAGE));
        let fixed = need_of(Stage::Coverage, Tier::Feature, &large);
        assert_eq!((fixed.cores, fixed.tests), (16, Tests::Threaded));
        // Two threads at the least, as many as the machine has at the most.
        assert_eq!(
            need_of(Stage::Coverage, Tier::Feature, &machine(2, 4)).cores,
            2
        );
        assert_eq!(
            need_of(Stage::Coverage, Tier::Feature, &machine(1, 4)).cores,
            1
        );
        // The workspace's tests are admitted program by program, and so
        // are a change's flakes rounds in stage 2.
        for stage in [Stage::Affected, Stage::Mechanism, Stage::Flakes] {
            let need = need_of(stage, Tier::Feature, &large);
            assert_eq!((need.cores, need.tests), (1, Tests::Admitted), "{stage}");
        }
        // The release tier's flakes stage runs a quarter of the processors'
        // programs at once, each with its threads: the machine's.
        let release = need_of(Stage::Flakes, Tier::Release, &large);
        assert_eq!((release.cores, release.tests), (64, Tests::Whole));
        for stage in Stage::ALL {
            let need = need_of(stage, Tier::Feature, &small);
            assert!(need.cores >= 1 && need.memory > 0, "{stage}");
        }
    }

    /// Verifies: REQ-CI-666, REQ-CI-357. Technique: partition of the stages by the
    /// directory they build in. Oracle: specification -- docs/ci.md, "The
    /// allotment": the checks build in cargo's target directory, the test
    /// programs and each configuration of their own in a directory of
    /// their own, so that the tests wait for no check's build.
    #[test]
    fn stages_that_build_into_one_directory_hold_it_as_legacy_sh_builds() {
        let large = machine(64, 128);
        let build = |stage| need_of(stage, Tier::Feature, &large).build;
        // cargo's own target directory: clippy, cargo doc and the manual,
        // the README's test of the contract, the release's programs and the
        // package made of them.
        for stage in [
            Stage::Contract,
            Stage::Clippy,
            Stage::Docbuild,
            Stage::Effect,
            Stage::Package,
            Stage::Bench,
        ] {
            assert_eq!(build(stage), Some(TARGET), "{stage}");
        }
        // Directories of their own: the test programs', and a change's
        // flakes rounds' in stage 2 -- in the release tier the test
        // programs' of the mechanism stage before them.
        for stage in [Stage::Affected, Stage::Mechanism] {
            assert_eq!(build(stage), Some(TESTS), "{stage}");
        }
        assert_eq!(build(Stage::Flakes), Some(FLAKES));
        assert_eq!(
            need_of(Stage::Flakes, Tier::Release, &large).build,
            Some(TESTS)
        );
        assert_eq!(build(Stage::Coverage), Some(COVERAGE));
        assert_eq!(build(Stage::Replay), Some("fuzz/target"));
        assert_eq!(build(Stage::Fuzz), Some(crate::fuzzing::BUILD));
        // AFL's runs, no test programs: the run's home, where cargo-afl's
        // runtime is, not places of the job's own.
        assert_eq!(
            need_of(Stage::Fuzz, Tier::Feature, &large).tests,
            Tests::None
        );
        // The mutants' copies, each its own clone with its own build under
        // the stage's own directory: no directory of the run's is held.
        assert_eq!(build(Stage::Mutation), None, "copies of their own");
        assert_eq!(build(Stage::Sanitizers), Some("target/sanitizers"));
        // Nothing compiled here.
        for stage in Stage::ALL.into_iter().filter(|stage| !stage.compiles()) {
            assert_eq!(build(stage), None, "{stage}");
        }
        assert_eq!(build(Stage::Readme), None, "built on a machine of its own");
        // So the affected tests start beside docbuild's build and
        // coverage's, and clippy waits for docbuild's.
        let mut allotment = Allotment::new(large.cores, large.memory);
        allotment.take(&need_of(Stage::Docbuild, Tier::Feature, &large));
        allotment.take(&need_of(Stage::Coverage, Tier::Feature, &large));
        assert!(allotment.fits(&need_of(Stage::Affected, Tier::Feature, &large)));
        assert!(!allotment.fits(&need_of(Stage::Clippy, Tier::Feature, &large)));
        let planned = plan(
            &Asked {
                tier: Some(Tier::Feature),
                ..Asked::default()
            },
            &large,
            Inputs::default(),
        )
        .said();
        assert!(
            planned.contains("8\u{a0}GiB, builds in target; the feature tier runs it"),
            "{planned}"
        );
        assert!(
            planned.contains(
                "16\u{a0}GiB, its tests admitted from the jobserver, builds in target/tests; the \
                 feature tier runs it"
            ),
            "{planned}"
        );
    }

    /// Verifies: REQ-CI-774. Technique: partition by how many directories a
    /// job builds in -- none, one, one and its own, its own alone. Oracle:
    /// specification -- the plan names every directory a stage's cargo
    /// writes: clippy's passes over the product's code, the fuzz workspace
    /// and the compositor's protocol code in directories of their own,
    /// each of clippy's four configurations in its own, which no other
    /// stage builds in.
    #[test]
    fn the_plan_names_every_directory_a_stage_builds_in() {
        let machine = machine(64, 128);
        assert_eq!(need_of(Stage::Lint, Tier::Feature, &machine).builds(), "");
        assert_eq!(
            need_of(Stage::Docbuild, Tier::Feature, &machine).builds(),
            ", builds in target"
        );
        assert_eq!(
            need_of(Stage::Clippy, Tier::Feature, &machine).builds(),
            ", builds in target, target/clippy-product and target/clippy-fuzz"
        );
        let own = Need {
            build: None,
            own: &[CLIPPY_FUZZ],
            ..need_of(Stage::Lint, Tier::Feature, &machine)
        };
        assert_eq!(own.builds(), ", builds in target/clippy-fuzz");
        assert_eq!(
            need_of(Stage::Mutation, Tier::Feature, &machine).builds(),
            ", builds in target/mutation-copies"
        );
        // Each of clippy's configurations -- the workspace's pass, the
        // product's, the fuzz workspace's and the protocol code's -- builds
        // in a directory no other of them writes, so that none checks a
        // crate again after another, the sanitizers' targets in theirs and
        // the products' refusals in theirs;
        // no other stage builds in clippy's, nor in the mutants' copies.
        let clippy_own = [CLIPPY_PRODUCT, CLIPPY_FUZZ, CLIPPY_PANICS];
        for tier in Tier::ALL {
            for stage in Stage::ALL {
                let need = need_of(stage, tier, &machine);
                let jobs = jobs_of(stage, tier, &machine, Vec::new(), "");
                let mut written: Vec<&str> = jobs
                    .iter()
                    .flat_map(|job| job.need.build.iter().chain(job.need.own))
                    .copied()
                    .collect();
                if stage == Stage::Clippy {
                    written.sort_unstable();
                    assert_eq!(
                        written,
                        [
                            "target",
                            "target/clippy-fuzz",
                            "target/clippy-panics",
                            "target/clippy-product",
                            "target/clippy-refusals",
                            "target/sanitizers"
                        ],
                        "{tier:?}: six directories, each another"
                    );
                } else {
                    if stage == Stage::Mutation {
                        assert_eq!(need.own, [crate::mutation::COPIES], "{stage}");
                    } else {
                        assert!(need.own.is_empty(), "{stage}");
                        assert!(
                            !written.contains(&crate::mutation::COPIES),
                            "{stage} in {tier:?}: {written:?}"
                        );
                    }
                    assert!(
                        written.iter().all(|build| !clippy_own.contains(build)),
                        "{stage} in {tier:?}: {written:?}"
                    );
                }
            }
        }
        let planned = plan(
            &Asked {
                tier: Some(Tier::Feature),
                stages: vec![Stage::Clippy],
                ..Asked::default()
            },
            &machine,
            Inputs::default(),
        )
        .said();
        let line = |id: &str| {
            planned
                .lines()
                .find(|line| line.split_whitespace().nth(1) == Some(id))
                .and_then(|line| line.split_once(id))
                .map_or("", |(_, said)| said.trim())
                .to_owned()
        };
        assert_eq!(
            line("clippy/legacy"),
            "1 core, 8\u{a0}GiB, builds in target, target/clippy-product and target/clippy-fuzz; named",
            "{planned}"
        );
        assert_eq!(
            line("clippy/wayland-panics"),
            "1 core, 1\u{a0}GiB, builds in target/clippy-panics; named",
            "{planned}"
        );
        assert_eq!(
            line("clippy/sanitizer-targets"),
            "1 core, 8\u{a0}GiB, builds in target/sanitizers; named",
            "{planned}"
        );
        assert_eq!(
            line("clippy/refusals"),
            "1 core, 8\u{a0}GiB, builds in target/clippy-refusals; named",
            "{planned}"
        );
    }

    /// Verifies: REQ-CI-351. Technique: partition by test kind. Oracle:
    /// specification -- the plan says of each job how its tests share the
    /// machine, nothing for one that runs none, and the events a word each.
    #[test]
    fn each_kind_of_test_job_is_said_in_the_plan_and_the_events() {
        let said: Vec<(&str, &str)> = [Tests::None, Tests::Admitted, Tests::Threaded, Tests::Whole]
            .iter()
            .map(|tests| (tests.said(), tests.word()))
            .collect();
        assert_eq!(
            said,
            [
                ("", "none"),
                (", its tests admitted from the jobserver", "admitted"),
                (", its tests on as many threads", "threaded"),
                (", its tests beside no other job's", "whole"),
            ]
        );
    }

    // Requirement: M0.306, a part's plan says which part it runs and what
    // divides it, and a plan of no part says none. Technique: partition,
    // a part and none. Oracle: the plan's text.
    #[test]
    fn a_part_s_plan_says_its_part_and_what_divides_it() {
        let machine = machine(48, 256);
        let part = crate::partition::Part::new(2, 3).expect("a part");
        let planned = plan(
            &Asked {
                stages: vec![Stage::Effect],
                part: Some(part),
                ..Asked::default()
            },
            &machine,
            Inputs::default(),
        );
        assert_eq!(planned.part, Some(part));
        assert!(
            planned.said().contains(
                "\npart 2 of 3 of the effect stage's tests, divided by ci/effect-times.tsv\n"
            ),
            "{}",
            planned.said()
        );
        let whole = plan(
            &Asked {
                stages: vec![Stage::Effect],
                ..Asked::default()
            },
            &machine,
            Inputs::default(),
        );
        assert_eq!(whole.part, None);
        // The machine's line follows the run's own at once.
        assert!(
            whole
                .said()
                .lines()
                .nth(1)
                .is_some_and(|line| line.starts_with("on 48 cores")),
            "{}",
            whole.said()
        );
    }

    /// Verifies: REQ-CI-676. Technique: equivalence partitioning by tier.
    /// Oracle: specification -- the models are stage 3's alone, one job of
    /// the driver's own that compiles nothing.
    #[test]
    fn the_models_job_is_stage_3_s_and_the_driver_s_own() {
        let models = jobs_of(
            Stage::Models,
            Tier::Release,
            &machine(8, 16),
            Vec::new(),
            "named",
        );
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].work, Work::Models);
        assert_eq!(
            models[0].does(),
            "every formal model proven by ProVerif as written and without each of its guards, \
             the driver's own program: cargo xtask __job models/proverif"
        );
        assert_eq!(models[0].need.memory, 8 * GIB);
        assert_eq!(models[0].need.build, None);
        let ids = |tier| -> Vec<String> {
            plan(
                &Asked {
                    tier: Some(tier),
                    ..Asked::default()
                },
                &machine(64, 128),
                Inputs::default(),
            )
            .jobs
            .iter()
            .map(super::Job::id)
            .collect()
        };
        assert!(ids(Tier::Release).contains(&"models/proverif".to_owned()));
        assert!(!ids(Tier::Feature).contains(&"models/proverif".to_owned()));
    }

    #[test]
    fn a_need_of_memory_is_said_in_binary_units_rounded_up_and_cores_counted() {
        assert_eq!(needed(16 * GIB), "16\u{a0}GiB");
        assert_eq!(needed(GIB / 4), "256\u{a0}MiB");
        assert_eq!(needed(GIB + 1), "1.1\u{a0}GiB");
        // A remainder past 0.99 of a gibibyte is the next tenth up, never
        // "N.100".
        assert_eq!(needed(2 * GIB - 1), "2.0\u{a0}GiB");
        assert_eq!(CORES.english_counted(1), "1 core");
        assert_eq!(CORES.english_counted(64), "64 cores");
    }

    #[test]
    fn the_list_names_every_stage_and_its_tiers() {
        let list = listed();
        assert!(
            list.contains("  commit       commit feature release\n"),
            "{list}"
        );
        assert!(
            list.contains("  affected     feature after-landing\n"),
            "{list}"
        );
        assert!(
            list.contains("  fuzz         none: the router's VM runs it, by its name\n"),
            "{list}"
        );
        assert!(
            list.contains("  flakes       feature after-landing release\n"),
            "{list}"
        );
        assert!(list.contains("  measurements release\n"), "{list}");
        assert!(
            list.contains("  replay       feature after-landing release\n"),
            "{list}"
        );
        assert!(list.contains("  models       release\n"), "{list}");
        assert!(list.contains("  bench        release\n"), "{list}");
        assert_eq!(list.lines().count(), 1 + Stage::ALL.len());
    }

    fn any_stages() -> impl Strategy<Value = Vec<Stage>> {
        proptest::collection::vec(proptest::sample::select(Stage::ALL.to_vec()), 0..6)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_plan_is_a_pure_function_of_what_it_is_handed(
            stages in any_stages(),
            strict in any::<bool>(),
            tier in proptest::option::of(proptest::sample::select(Tier::ALL.to_vec())),
            cores in 1usize..128,
            memory in 1u64..512,
        ) {
            let asked = Asked { strict, tier, stages: stages.clone(), ..Asked::default() };
            let first = plan(&asked, &machine(cores, memory), Inputs::default());
            let second = plan(&asked, &machine(cores, memory), Inputs::default());
            prop_assert_eq!(first.said(), second.said());
            prop_assert_eq!(&first, &second);
            // Every stage named, or every stage of the tier, has a job, in
            // order; nothing else does.
            let mut planned: Vec<Stage> = first.jobs.iter().map(|job| job.stage).collect();
            planned.dedup();
            if stages.is_empty() {
                let tier = tier.unwrap_or(Tier::Commit);
                let expected: Vec<Stage> = Stage::ALL.into_iter().filter(|stage| stage.runs_in(tier)).collect();
                prop_assert_eq!(planned, expected);
            } else {
                let mut named: Vec<Stage> = Vec::new();
                for stage in stages {
                    if !named.contains(&stage) {
                        named.push(stage);
                    }
                }
                prop_assert_eq!(planned, named);
            }
        }
    }

    // Requirement: the driver's own program finds the work of a job of the
    // driver's own by the id the plan names it with, and nothing else (every
    // job a program; decision 0200). Technique: equivalence partitions
    // (a job of its own, one handed arguments, one of the shell script, an
    // unknown stage, name or form). Oracle: the plan's jobs.
    #[test]
    fn a_job_of_the_driver_s_own_is_found_by_its_id_and_no_other() {
        assert_eq!(super::own("lint/rules", &[]), Some(Work::Rules(Set::Lint)));
        assert_eq!(
            super::own("deps/deny-fuzz", &[]),
            Some(Work::Deps(deps::Job::Deny { fuzz: true }))
        );
        assert_eq!(super::own("format/rustfmt", &[]), Some(Work::Format));
        assert_eq!(
            super::own("commit/messages", &Messages::File("message".into()).words()),
            Some(Work::Commits {
                arguments: Messages::File("message".into()).words()
            })
        );
        // Words the commit stage cannot be handed find no job.
        assert_eq!(super::own("commit/messages", &["message".to_owned()]), None);
        for id in ["deps/legacy", "lint/none", "nothing/rules", "lint"] {
            assert_eq!(super::own(id, &[]), None, "{id}");
        }
        // Every job of the driver's own of a whole release tier is found.
        let planned = plan(
            &Asked {
                tier: Some(Tier::Release),
                ..Asked::default()
            },
            &machine(8, 16),
            Inputs::default(),
        );
        for job in planned.jobs.iter().filter(|job| job.work.is_own()) {
            assert_eq!(
                super::own(&job.id(), job.work.handed()).as_ref(),
                Some(&job.work),
                "{}",
                job.id()
            );
        }
    }

    /// Verifies: REQ-CI-6111. Technique: partition of the feature tier's
    /// test jobs by what they hold. Oracle: specification -- archreview-r93
    /// R93-8: a change's flakes rounds start beside the affected tests and
    /// coverage, holding one core, the memory their group was measured to
    /// hold at the most (9.03 GiB, 2026-12-28) rounded up to whole GiB,
    /// and a directory no other job builds in, rather than the machine once
    /// the affected tests have ended; the release tier's still take the
    /// machine.
    #[test]
    fn stage_2_s_flakes_rounds_start_beside_the_affected_tests() {
        let large = machine(64, 128);
        let need = |stage| need_of(stage, Tier::Feature, &large);
        let mut allotment = crate::allotment::Allotment::new(64, 128 * GIB);
        allotment.take(&need(Stage::Affected));
        allotment.take(&need(Stage::Coverage));
        assert!(allotment.fits(&need(Stage::Flakes)));
        allotment.take(&need(Stage::Flakes));
        assert_eq!(need(Stage::Flakes).memory, 10 * GIB);
        assert!(
            ![
                Stage::Affected,
                Stage::Mechanism,
                Stage::Coverage,
                Stage::Docbuild
            ]
            .into_iter()
            .any(|stage| need(stage).build == Some(FLAKES)),
            "the change's flakes build in a directory of their own"
        );
        let mut whole = crate::allotment::Allotment::new(64, 128 * GIB);
        whole.take(&need(Stage::Affected));
        assert!(!whole.fits(&need_of(Stage::Flakes, Tier::Release, &large)));
    }
}

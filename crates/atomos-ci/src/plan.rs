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
//! of a run is independent of the others, so they run side by side as far
//! as the machine has room, the cheapest first.
//!
//! The plan is a pure function of what it is handed -- the same command
//! line and machine give the same plan, which `--plan` says in a form a
//! test holds to its golden file.

use std::fmt::Write as _;

use atomos_conformance::{Class, Held, Set};

use crate::deps;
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
    /// The arguments the one stage named was given: `commit <file>`.
    pub arguments: Vec<String>,
    /// `--part <index>/<count>`: the effect stage, named alone, run as one
    /// part of it ([`crate::partition`]).
    pub part: Option<Part>,
}

/// What the coverage job of [`gaps_written`]'s plan is handed by the driver
/// itself: the writer's mode, which no job takes from the caller
/// ([`crate::inputs`]).
pub const GAPS_WRITTEN: &[(&str, &str)] = &[("ATOMOS_COVERAGE_GAPS", "write")];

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
    /// The commit messages of the scope, and the languages each takes out
    /// of an app (§9, the desktop's rulebook R9.5), read with Git: a
    /// message's file or a range where one is handed, else the block's.
    Commits {
        /// What the stage is handed: a message's file, or a range.
        arguments: Vec<String>,
    },
    /// rustfmt over the workspace, as `cargo fmt --all -- --check` runs it.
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
    /// A job of the deps stage's own: the graph, cargo-deny, cargo-audit or
    /// cargo-machete, started by the driver's own program ([`crate::deps`]).
    Deps(crate::deps::Job),
    /// The generated bindings to C libraries written again by their
    /// generator and each held to the one committed, byte for byte, by the
    /// driver's own program ([`crate::binding`]).
    Binding,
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
    /// The tests of what is on its way out, `ci/obsolete.tsv`, each row
    /// judged against the index, its base and the list's history
    /// ([`crate::obsolete`]).
    Obsolete,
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
}

impl Work {
    /// Whether it is the driver's own work, which the driver's own program
    /// runs as a job of its own, `cargo xtask job <id>` ([`own`]): all but
    /// a stage of the shell script, cargo and rustfmt.
    #[must_use]
    pub fn is_own(&self) -> bool {
        !matches!(
            self,
            Self::Legacy { .. } | Self::Cargo { .. } | Self::Format
        )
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
    /// Whether it runs test programs, which only one job at a time does:
    /// each of the runners of today admits its programs by the whole
    /// machine's load, and two side by side would each take the machine
    /// for its own (measurement 0133: the desktop's window tests lost
    /// their race with their timeouts when the machine was asked more of
    /// than it has).
    pub tests: bool,
    /// The build directory its cargo writes, as `ci/legacy.sh` names it,
    /// which one job at a time holds: two builds into one directory wait
    /// for each other on cargo's lock and overwrite each other's programs
    /// -- `target/debug/atomos` built by one stage and run by another --
    /// so the second waits in the allotment, its cores free for another job,
    /// rather than holding them at cargo's lock. `target` is cargo's own
    /// target directory, wherever `CARGO_TARGET_DIR` puts it; a directory
    /// of a stage's own is named, though no other stage shares it, so that
    /// the plan says where each stage builds. Never a second directory to
    /// spare the wait: that is a second build of everything.
    pub build: Option<&'static str>,
    /// Whether it runs alone on the machine: started once no other job of
    /// the run runs -- so after every job the plan names before it -- and
    /// none started beside it: the absolute budgets' stage, which judges
    /// processor time that whatever runs beside it adds to
    /// ([`crate::budgets`]).
    pub alone: bool,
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
    /// The rules it holds, each by its id with the class of the check the
    /// job is of it (decision 0279, section 1: a check declares both in its
    /// own definition); its failure names them.
    pub holds: &'static [Held],
}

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
            Work::Secrets | Work::Binding | Work::Obsolete => true,
            Work::Legacy { .. } => matches!(
                self.stage,
                Stage::Affected | Stage::Mechanism | Stage::Coverage
            ),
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
        does + &self.work_done()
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
            Work::Format => return "cargo fmt --all -- --check".to_owned(),
            Work::Cargo { arguments } => {
                return format!("cargo {}, started by the driver", arguments.join(" "));
            }
            Work::Rules(_) => "the repository's rules over the index".to_owned(),
            Work::Commits { arguments } if arguments.is_empty() => {
                "the block's commit messages, read with git".to_owned()
            }
            Work::Commits { arguments } => format!(
                "the commit messages of {}, read with git",
                arguments.join(" ")
            ),
            Work::Secrets => {
                "the scope's files and every version its commits wrote, read with git".to_owned()
            }
            Work::Style => "vale over manual/src, in manual/".to_owned(),
            Work::Replay => {
                "every fuzz target built, and run once over each committed input of its corpus"
                    .to_owned()
            }
            Work::Deps(job) => job.does().to_owned(),
            Work::Binding => {
                "the C libraries' bindings generated again and compared byte for byte".to_owned()
            }
            Work::Cryptography => "cargo metadata of both workspaces, and the cryptography \
                                   audit over it and the index"
                .to_owned(),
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
            Work::Obsolete => "the rows of ci/obsolete.tsv against the index, its base and the \
                               list's history"
                .to_owned(),
            Work::Budgets => format!(
                "every absolute budget of {}, one program at a time, the machine quiet and \
                 reserved for it",
                crate::budgets::LIST
            ),
            Work::Flakes => {
                return format!(
                    "the test programs of its scope run in rounds under the conditions, the \
                     driver's own program in a delegated scope: {} -- cargo xtask {} {}",
                    FLAKES_SCOPE.join(" "),
                    crate::task::JOB,
                    self.id()
                );
            }
            Work::Candidate => "the candidate of Rust's next release installed in a toolchain \
                                home of its own and held to its record, and the feature tier, \
                                or the one ATOMOS_CANDIDATE_TIER names, run under it"
                .to_owned(),
            Work::Sanitizer(sanitizer) => format!(
                "the tests and fuzz targets its decision table chooses, built for {} and run, \
                 their reports judged",
                sanitizer.target()
            ),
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
}

/// What a stage of the shell script needs of the machine in `tier`.
#[must_use]
pub fn need_of(stage: Stage, tier: Tier, machine: &Machine) -> Need {
    let light = Need {
        cores: 1,
        memory: GIB / 4,
        tests: false,
        build: None,
        alone: false,
    };
    let tests = Need {
        cores: 1,
        memory: 16 * GIB,
        tests: true,
        build: Some(TARGET),
        alone: false,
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
        // cargo clippy; cargo doc, the manual's task and atomos-cli's
        // documented tests (stage_docbuild).
        Stage::Clippy | Stage::Docbuild => Need {
            memory: 8 * GIB,
            build: Some(TARGET),
            ..light
        },
        // The fuzz workspace built as cargo builds it, into a directory of
        // its own (crate::replay), the size of a workspace's build; its
        // targets then run one at a time.
        Stage::Replay => Need {
            memory: 8 * GIB,
            build: Some(crate::replay::BUILD),
            ..light
        },
        Stage::Affected | Stage::Mechanism => tests,
        // Built for coverage into a directory of its own, whatever
        // CARGO_TARGET_DIR says (stage_coverage), its breaker's fixture
        // below it. In the release tier it boots the machines of
        // ci/coverage-machines.tsv as well (coverage_machines, M0.101),
        // which take the machine as the acceptance tests do.
        Stage::Coverage => Need {
            build: Some("target/llvm-cov-target"),
            ..if tier == Tier::Release { whole } else { tests }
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
        // and the mutants take what they are given, each building in its
        // own directory: the fuzz workspace's, instrumented by AFL
        // (stage_fuzz), and the copies cargo-mutants makes under its TMPDIR
        // (stage_mutation).
        //
        // The bench's measurement takes the machine alone, as far as the
        // run is concerned: no job of its own beside it to move its times.
        // It builds the candidate's programs as the effect stage does, into
        // the same directory, and the version before's in a checkout of its
        // own beside the tree, on its disk -- not inside it, as cargo merges
        // every .cargo/config.toml above where it builds (stage_bench).
        Stage::Effect | Stage::Flakes | Stage::Measurements | Stage::Bench => whole,
        // The absolute budgets, last and alone: the machine's, and no job of
        // the run beside them, their test programs built where the
        // stages before built them.
        Stage::Budgets => Need {
            alone: true,
            ..whole
        },
        Stage::Fuzz => Need {
            build: Some("fuzz/target-afl"),
            ..whole
        },
        Stage::Mutation => Need {
            build: Some("target/mutants-tmp"),
            ..whole
        },
        // The feature tier whole, under another compiler, into a target
        // directory of its own (crate::candidate): the machine's, as a
        // whole run of the tier takes it.
        Stage::Candidate => Need {
            build: Some(crate::candidate::HOME),
            ..whole
        },
        // Both sanitizers' builds in one directory, so that what the host
        // runs is built once (crate::sanitizers): one job at a time.
        Stage::Sanitizers => Need {
            build: Some(crate::sanitizers::BUILD),
            ..whole
        },
    }
}

/// What the job that builds the lists of compromised passwords again
/// needs: four cores for its build, the memory its test holds the sources
/// in, and the test programs' turn.
pub const PASSWORD_LISTS: Need = Need {
    cores: 4,
    memory: 4 * GIB,
    tests: true,
    build: Some(TARGET),
    alone: false,
};

/// What a job of the driver's own needs but the rules' ([`rules_need`]):
/// one core, and half a gibibyte -- the commit messages, the scan for
/// secrets, the dependencies' tools, rustfmt and Vale, which read what they
/// judge a file or a graph at a time.
pub const OWN: Need = Need {
    cores: 1,
    memory: GIB / 2,
    tests: false,
    build: None,
    alone: false,
};

/// What the job of the rules of `set` needs: one core, and the most its
/// process held -- the largest resident set of three runs a set, over the
/// whole tree and over a small change's and a train's of 3,012 paths
/// (measurement 0220, "The reading's cost") -- to the quarter gibibyte
/// above: a run of the rules keeps every file's tokens and syntax tree it
/// read to its end, as each is read once for all its rules
/// (`atomos_conformance::check_costed`). The lint set held 7.05 GiB, the
/// unsafe and docs sets 1.88 and 1.90 GiB, the deps set 0.45 GiB.
#[must_use]
pub const fn rules_need(set: Set) -> Need {
    let memory = match set {
        Set::Lint => GIB * 29 / 4,
        Set::Unsafe | Set::Docs => 2 * GIB,
        Set::Deps => GIB / 2,
    };
    Need { memory, ..OWN }
}

/// How the driver starts the flakes stage's job: in a transient scope of
/// the user's service manager, its controllers handed to the job
/// (`Delegate=yes`), which its starved row's groups are laid in
/// ([`crate::flakes::groups`]) -- as the acceptance tests' runs are
/// ([`crate::control_groups`]). `systemd-run --scope` becomes the program
/// it starts, so that the job is the process the run started, in the
/// group the run ends. The scope lies in the slice the driver runs in
/// (`--slice-inherit`), as the stage shell's scopes do: the bounds of the
/// run's slices hold the job too, and a scope of its own lies where the
/// manager lays one by default, the slice the person's apps run in
/// (`app.slice`), whose processes the programs under test that tell an app
/// by its unit refuse as no app's ([`crate::flakes::groups::apart`]) --
/// where the run is started there, its reaper starts the driver apart
/// ([`crate::reaper::APART`]).
pub const FLAKES_SCOPE: [&str; 7] = [
    "systemd-run",
    "--user",
    "--scope",
    "--slice-inherit",
    "--quiet",
    "--collect",
    "--property=Delegate=yes",
];

/// What cargo is asked for the doc tests: those of every crate of the
/// workspace, its lock held as it is -- a gate never writes it. The job
/// holds [`DOC_TESTS_RULE`].
pub const DOC_TESTS: [&str; 4] = ["test", "--locked", "--doc", "--workspace"];

/// What cargo is asked for the compositor's protocol code's panics: the
/// lints that refuse an index or a slice that may panic, and `panic!`, on
/// `atomos-wayland`'s own code alone -- a client's request reaches all of
/// it, and though a panic there ends only that client (the porting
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
pub const WAYLAND_PANICS: [&str; 11] = [
    "clippy",
    "--locked",
    "-p",
    "atomos-wayland",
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

/// The rule the doc tests' job holds: every crate's doc tests, a
/// `compile_fail` block's proof that a type is not `Send` among them, are
/// tests a gate runs (CONTRIBUTING §10). Its class is the test registry's:
/// the examples run as tests.
pub const DOC_TESTS_RULE: Held = Held {
    id: "C-DOCTEST-1",
    class: Class::TestRegistry,
};

/// The rules the commit messages' job holds.
const MESSAGES_RULES: &[Held] = &[
    Held {
        id: "C-COMMIT-2",
        class: Class::Positive,
    },
    Held {
        id: "C-COMMIT-5",
        class: Class::Positive,
    },
    Held {
        id: "C-COMMIT-9",
        class: Class::Positive,
    },
    Held {
        id: "C-TOOLCHAIN-4",
        class: Class::Positive,
    },
];

/// The rule the secrets' scan holds.
const SECRETS_RULES: &[Held] = &[Held {
    id: "C-SECRET-3",
    class: Class::Security,
}];

/// The rules the resolved graph's job holds: the toolchain, the linking,
/// the replacements, the adopted code and the licences, each read over
/// what Cargo resolved.
const GRAPH_RULES: &[Held] = &[
    Held {
        id: "C-TOOLCHAIN-3",
        class: Class::Positive,
    },
    Held {
        id: "C-LINKING-2",
        class: Class::Positive,
    },
    Held {
        id: "C-REPLACEMENT-3",
        class: Class::Positive,
    },
    Held {
        id: "C-ADOPTED-1",
        class: Class::Positive,
    },
    Held {
        id: "C-LICENCE-3",
        class: Class::Positive,
    },
    Held {
        id: "C-LICENCE-5",
        class: Class::Positive,
    },
    Held {
        id: "C-LICENCE-6",
        class: Class::Positive,
    },
    Held {
        id: "C-LICENCE-7",
        class: Class::Positive,
    },
    Held {
        id: "C-LICENCE-8",
        class: Class::Positive,
    },
];

/// The rule the shipped programs' job holds.
const SHIPPED_RULES: &[Held] = &[Held {
    id: "C-OUTPUT-7",
    class: Class::Construction,
}];

/// The rule cargo-deny holds by `deny.toml`'s one list of licences, which
/// takes no reason to name it in.
const DENY_RULES: &[Held] = &[Held {
    id: "C-LICENCE-4",
    class: Class::Positive,
}];

/// The rule the advisories' audit holds.
const AUDIT_RULES: &[Held] = &[Held {
    id: "C-DEPS-6",
    class: Class::Security,
}];

/// The rules cargo-machete holds.
const MACHETE_RULES: &[Held] = &[
    Held {
        id: "C-DEPS-5",
        class: Class::Positive,
    },
    Held {
        id: "C-HYGIENE-1",
        class: Class::Positive,
    },
];

/// The rule the derived files' job holds over the resolved features.
const FEATURES_RULES: &[Held] = &[Held {
    id: "C-CACHE-2",
    class: Class::Positive,
}];

/// The rule the generated binding's job holds.
const BINDING_RULES: &[Held] = &[Held {
    id: "C-GENERATED-3",
    class: Class::Positive,
}];

/// The rule Vale's job holds over the manual.
const STYLE_RULES: &[Held] = &[Held {
    id: "C-MANUAL-5",
    class: Class::Positive,
}];

/// The rules the audit of cryptography holds.
const CRYPTOGRAPHY_RULES: &[Held] = &[
    Held {
        id: "C-CRYPTO-3",
        class: Class::Positive,
    },
    Held {
        id: "C-CRYPTO-9",
        class: Class::Positive,
    },
    Held {
        id: "C-CRYPTO-11",
        class: Class::Positive,
    },
];

/// The rules the toolchain's job holds.
const TOOLCHAIN_RULES: &[Held] = &[
    Held {
        id: "C-TOOLCHAIN-1",
        class: Class::Positive,
    },
    Held {
        id: "C-PIPELINE-6",
        class: Class::Positive,
    },
];

/// The rules the job of what is on its way out holds: each row of
/// `ci/obsolete.tsv` a fact on paper, within its days, and of no class the
/// list refuses.
const OBSOLETE_RULES: &[Held] = &[
    Held {
        id: "C-OBSOLETE-2",
        class: Class::Positive,
    },
    Held {
        id: "C-OBSOLETE-4",
        class: Class::Positive,
    },
    Held {
        id: "C-OBSOLETE-5",
        class: Class::Positive,
    },
];

/// The rules the suites' job holds.
const SUITES_RULES: &[Held] = &[
    Held {
        id: "C-TEST-69",
        class: Class::TestRegistry,
    },
    Held {
        id: "C-TEST-71",
        class: Class::TestRegistry,
    },
];

/// The rules the flakes' rounds hold: a test that passes only now and then
/// is found by the rounds under their conditions, before a gate meets it.
const FLAKES_RULES: &[Held] = &[
    Held {
        id: "C-WAITS-4",
        class: Class::Positive,
    },
    Held {
        id: "C-TEST-78",
        class: Class::Positive,
    },
    Held {
        id: "C-TEST-79",
        class: Class::Positive,
    },
];

/// The rules the job `name` of `stage` holds beside its findings', each
/// with its class (decision 0279, section 1): what the registry reads as
/// the job's, in its own definition. A job of the script holds the rules of
/// the checks its stage is handed (`ci/rules/legacy-checks.tsv`), a rules
/// job the rules it runs; they name none here.
fn holds_of(stage: Stage, name: &str) -> &'static [Held] {
    match (stage, name) {
        (Stage::Commit, "messages") => MESSAGES_RULES,
        (Stage::Secrets, "scan") => SECRETS_RULES,
        (Stage::Deps, "graph") => GRAPH_RULES,
        (Stage::Deps, "shipped") => SHIPPED_RULES,
        (Stage::Deps, "deny") => DENY_RULES,
        (Stage::Deps, "audit") => AUDIT_RULES,
        (Stage::Deps, "machete") => MACHETE_RULES,
        (Stage::Deps, "derived") => FEATURES_RULES,
        (Stage::Deps, "binding") => BINDING_RULES,
        (Stage::Docs, "style") => STYLE_RULES,
        (Stage::Docbuild, "doctests") => &[DOC_TESTS_RULE],
        (Stage::Replay, "corpus") => &crate::replay::RULES,
        (Stage::Contract, "cryptography") => CRYPTOGRAPHY_RULES,
        (Stage::Contract, "toolchain") => TOOLCHAIN_RULES,
        (Stage::Contract, "suites") => SUITES_RULES,
        (Stage::Contract, "obsolete") => OBSOLETE_RULES,
        (Stage::Flakes, "rounds") => FLAKES_RULES,
        _ => &[],
    }
}

/// The jobs of `stage` in `tier` on `machine`, each in the run for `why`:
/// the stage of the shell script, handed `arguments`, until the stage is
/// ported, and the driver's own jobs beside it or in its place.
fn jobs_of(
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
        holds: holds_of(stage, name),
    };
    let legacy = |arguments| {
        job(
            "legacy",
            Work::Legacy { arguments },
            need_of(stage, tier, machine),
        )
    };
    let rules = |set| job("rules", Work::Rules(set), rules_need(set));
    match stage {
        // Stage 1, the driver's own since CI-3 (decision 0200).
        Stage::Commit => vec![job("messages", Work::Commits { arguments }, OWN)],
        Stage::Format => vec![job("rustfmt", Work::Format, OWN)],
        Stage::Lint => vec![rules(Set::Lint)],
        Stage::Unsafe => vec![rules(Set::Unsafe)],
        Stage::Secrets => vec![job("scan", Work::Secrets, OWN)],
        // Adopted code's checks are asked by the script (its record and
        // advisories, the driver's own `adopted` job, decision 0125 §6);
        // the rest is the driver's, its tools started by it (CI-4), and with
        // them the generated bindings held to their generator (decision
        // 0261), which runs bindgen over the headers in seconds where a
        // binding's inputs or its library's headers installed moved, and
        // reads two files elsewhere.
        Stage::Deps => {
            let mut jobs = vec![legacy(arguments), rules(Set::Deps)];
            jobs.extend(deps_own().map(|(name, work)| job(name, work, OWN)));
            jobs
        }
        Stage::Docs => vec![rules(Set::Docs), job("style", Work::Style, OWN)],
        // Every crate's doc tests, the whole workspace in either tier: 50 s
        // on a build VM from nothing, 10 s built (2026-12-22), so that a
        // scope would spare less than a minute. rustdoc runs them, outside
        // the runner of test programs (decision 0144); its programs are
        // tests, and the tests' turn is one job's.
        Stage::Docbuild => vec![
            legacy(arguments),
            job(
                "doctests",
                Work::Cargo {
                    arguments: DOC_TESTS.iter().map(|word| (*word).to_owned()).collect(),
                },
                Need {
                    cores: 1,
                    memory: 8 * GIB,
                    tests: true,
                    build: Some(TARGET),
                    alone: false,
                },
            ),
        ],
        // The driver's alone: every target built and every corpus
        // replayed, in either tier -- 3 min 18 s on a loaded build VM from
        // nothing, 2 min 37 s of it the build (29 s on a quiet one) and
        // 41 s the 965 inputs of 201 targets (2026-12-22), beside stage 2's
        // coverage of many minutes; a scope would spare part of the build's
        // links alone.
        Stage::Replay => vec![job("corpus", Work::Replay, need_of(stage, tier, machine))],
        // The router's VM's alone, a job a sanitizer, one after the other
        // in the one build directory (crate::sanitizers).
        Stage::Sanitizers => crate::sanitizers::selection::Sanitizer::ALL
            .into_iter()
            .map(|sanitizer| {
                job(
                    sanitizer.word(),
                    Work::Sanitizer(sanitizer),
                    need_of(stage, tier, machine),
                )
            })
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
        // (measurement 0239).
        Stage::Mechanism => vec![
            legacy(arguments),
            job("password-lists", Work::PasswordLists, PASSWORD_LISTS),
        ],
        // The compositor's protocol code held to no panic a client may
        // reach (WAYLAND_PANICS), one crate checked, and the script's lints
        // of the workspace after it, in the same directory. The crate first:
        // it is done in seconds, so that a failure of the script's ends a
        // stage whose every job has ended, and its time is kept.
        Stage::Clippy => {
            let need = need_of(stage, tier, machine);
            let panics = WAYLAND_PANICS.map(str::to_owned).to_vec();
            vec![
                job("wayland-panics", Work::Cargo { arguments: panics }, need),
                job("legacy", Work::Legacy { arguments }, need),
            ]
        }
        // The driver's alone since the block flakesbase: the scope's test
        // programs run in rounds by its own program.
        Stage::Flakes => vec![job("rounds", Work::Flakes, need_of(stage, tier, machine))],
        // The driver's alone: the absolute budgets on a machine reserved
        // for them.
        Stage::Budgets => vec![job(
            "reserved",
            Work::Budgets,
            need_of(stage, tier, machine),
        )],
        // The driver's alone: the candidate installed and held to its
        // record, and the tier run under it.
        Stage::Candidate => vec![job("tree", Work::Candidate, need_of(stage, tier, machine))],
        _ => vec![legacy(arguments)],
    }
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
            asked.arguments.clone()
        } else {
            Vec::new()
        };
        jobs.extend(jobs_of(*stage, tier, machine, arguments, &why));
    }
    Plan {
        tier,
        kept: kept_under(asked.tier, &asked.stages),
        strict: asked.strict,
        whole,
        machine: machine.clone(),
        jobs,
        left_out,
        inputs,
        keep_going: asked.keep_going,
        part: asked.part,
    }
}

/// The plan of `cargo xtask ci coverage --write-gaps`, on `machine`: the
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
        "named, to write the list of gaps it judges by (--write-gaps)".clone_into(&mut job.why);
    }
    written
}

impl Plan {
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

    /// The plan as `--plan` says it: the machine, each job with what it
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
            "on {} cores and {} of memory, {} kept for the machine",
            self.machine.cores,
            gibibytes(self.machine.memory),
            gibibytes(RESERVE.min(self.machine.memory)),
        );
        let _ = writeln!(
            said,
            "\n{} jobs, started in this order as they fit:",
            self.jobs.len()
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
                "  {:>2}  {:wide$}  {} core{}, {}{}{}{}; {}",
                index + 1,
                job.id(),
                job.need.cores,
                if job.need.cores == 1 { "" } else { "s" },
                gibibytes(job.need.memory),
                if job.need.tests {
                    ", the tests' turn"
                } else {
                    ""
                },
                job.need
                    .build
                    .map_or_else(String::new, |build| format!(", builds in {build}")),
                if job.need.alone {
                    ", alone, after every job before it"
                } else {
                    ""
                },
                job.why,
            );
            let _ = writeln!(said, "      {:wide$}  {}", "", job.does());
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
                        |named| format!("in no tier: {named}")
                    ),
                );
            }
        }
        said.push_str(&self.inputs.said());
        said
    }
}

/// `bytes` in gibibytes, as a person reads them: `16 GiB`, `0.25 GiB`.
#[must_use]
pub fn gibibytes(bytes: u64) -> String {
    let whole = bytes / GIB;
    let rest = bytes % GIB;
    if rest == 0 {
        format!("{whole} GiB")
    } else {
        let hundredths = (rest * 100).div_ceil(GIB);
        format!("{whole}.{hundredths:02} GiB")
    }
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
            stage
                .named_by()
                .map_or_else(|| tiers.join(" "), |named| format!("none: {named}"))
        );
    }
    said
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        Asked, DOC_TESTS_RULE, GIB, Job, OWN, Set, TARGET, Work, deps, gaps_written, gibibytes,
        jobs_of, listed, need_of, own, plan, rules_need,
    };
    use crate::allotment::Allotment;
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
                "unsafe/rules",
                "deps/legacy",
                "deps/rules",
                "deps/graph",
                "deps/shipped",
                "deps/deny",
                "deps/deny-fuzz",
                "deps/audit",
                "deps/machete",
                "deps/derived",
                "deps/binding",
                "secrets/scan",
                "docs/rules",
                "docs/style"
            ]
        );
        assert!(planned.whole && !planned.strict);
        assert_eq!(planned.kept, Some(Tier::Commit));
        assert_eq!(planned.left_out.len(), 19);
        assert_eq!(planned.left_out.last(), Some(&Stage::Sanitizers));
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
                "cargo test --locked --doc --workspace, started by the driver"
            );
            assert_eq!(
                doctests.work,
                Work::Cargo {
                    arguments: ["test", "--locked", "--doc", "--workspace"]
                        .map(str::to_owned)
                        .to_vec()
                }
            );
            assert!(
                doctests.need.tests,
                "rustdoc's test programs take the tests' turn"
            );
            assert_eq!(doctests.need.build, Some(TARGET));
            // The compositor's protocol code held to no reachable panic, in
            // the clippy stage's directory, its own crate alone.
            let panics = job("clippy/wayland-panics");
            assert_eq!(
                panics.does(),
                "cargo clippy --locked -p atomos-wayland --no-deps --lib -- \
                 -D clippy::indexing_slicing -D clippy::panic, started by the driver"
            );
            assert_eq!(panics.need.build, Some(TARGET));
            assert!(!panics.need.tests);
            assert_eq!(doctests.holds, [DOC_TESTS_RULE]);
            let replay = job("replay/corpus");
            assert_eq!(replay.work, Work::Replay);
            assert_eq!(replay.holds, crate::replay::RULES);
            assert_eq!(
                replay.does(),
                "every fuzz target built, and run once over each committed input of its corpus, \
                 the driver's own program: cargo xtask job replay/corpus"
            );
            assert_eq!(replay.need.build, Some("fuzz/target"));
            assert!(!replay.need.tests, "its targets run one at a time");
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
             under it, the driver's own program: cargo xtask job candidate/tree"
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
                writing
                    .said()
                    .contains("named, to write the list of gaps it judges by (--write-gaps)"),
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
            arguments: vec!["message".to_owned()],
            part: None,
        };
        let planned = plan(&asked, &machine(8, 16), Inputs::default());
        assert_eq!(
            planned.jobs[0].work,
            Work::Commits {
                arguments: vec!["message".to_owned()]
            }
        );
        assert_eq!(
            planned.jobs[0].does(),
            "the commit messages of message, read with git, the driver's own program: cargo \
             xtask job commit/messages"
        );
        assert_eq!(planned.jobs[1].does(), "bash ci/legacy.sh deps");
        assert!(planned.left_out.is_empty() && !planned.whole && planned.strict);
        assert_eq!(planned.tier, Tier::Commit);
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
            if tier == Tier::Commit {
                assert!(suites.is_none());
                continue;
            }
            let suites = suites.unwrap_or_else(|| panic!("contract/suites planned in {tier:?}"));
            assert_eq!(suites.work, Work::Suites);
            assert_eq!(suites.need, OWN);
            assert_eq!(
                suites.does(),
                "cargo metadata of both workspaces, every test target in the stages of its \
                 suite, the driver's own program: cargo xtask job contract/suites"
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
                 the driver's own program: cargo xtask job contract/obsolete"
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

    /// Verifies: C-RULES-2.
    ///
    /// Technique: exhaustive over every job of the three tiers. Oracle:
    /// specification (decision 0279, section 1): a check declares the rules
    /// it holds in its own definition, and the jobs of the driver hold these
    /// and no other, the doc tests' of the test registry's class. That each
    /// id a job holds is one a book defines is the registry contract's,
    /// which reads every `Held` of the tree.
    #[test]
    fn the_jobs_declare_the_rules_they_hold() {
        let mut jobs = Vec::new();
        for tier in [Tier::Commit, Tier::Feature, Tier::Release] {
            let asked = Asked {
                tier: Some(tier),
                ..Asked::default()
            };
            jobs.extend(plan(&asked, &machine(64, 128), Inputs::default()).jobs);
        }
        let mut held: Vec<&str> = jobs
            .iter()
            .flat_map(|job| job.holds.iter().map(|rule| rule.id))
            .collect();
        held.sort_unstable();
        held.dedup();
        assert_eq!(
            held,
            [
                "C-ADOPTED-1",
                "C-CACHE-2",
                "C-COMMIT-2",
                "C-COMMIT-5",
                "C-COMMIT-9",
                "C-CRYPTO-11",
                "C-CRYPTO-3",
                "C-CRYPTO-9",
                "C-DEPS-5",
                "C-DEPS-6",
                "C-DOCTEST-1",
                "C-FUZZ-11",
                "C-FUZZ-2",
                "C-GENERATED-3",
                "C-HYGIENE-1",
                "C-LICENCE-3",
                "C-LICENCE-4",
                "C-LICENCE-5",
                "C-LICENCE-6",
                "C-LICENCE-7",
                "C-LICENCE-8",
                "C-LINKING-2",
                "C-MANUAL-5",
                "C-OBSOLETE-2",
                "C-OBSOLETE-4",
                "C-OBSOLETE-5",
                "C-OUTPUT-7",
                "C-PIPELINE-6",
                "C-REPLACEMENT-3",
                "C-SECRET-3",
                "C-TEST-69",
                "C-TEST-71",
                "C-TEST-78",
                "C-TEST-79",
                "C-TOOLCHAIN-1",
                "C-TOOLCHAIN-3",
                "C-TOOLCHAIN-4",
                "C-WAITS-4",
            ]
        );
        assert_eq!(DOC_TESTS_RULE.class.letter(), 'T');
    }

    /// Verifies: REQ-CI-22. Technique: partition. Oracle: specification.
    /// Decision 0200, CI-3: stage 1's stages are the driver's own, one case for
    /// each kind of work, each job saying what it does, and a stage of the
    /// shell takes the arguments a named run hands it.
    #[test]
    fn each_work_says_what_it_does_and_the_driver_s_own_need_little() {
        let job = |stage, work| Job {
            stage,
            name: "job",
            work,
            need: OWN,
            why: "named".to_owned(),
            handed: &[],
            holds: &[],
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
            format!("{what}, the driver's own program: cargo xtask job {stage}/job")
        };
        assert_eq!(
            said,
            [
                own("the block's commit messages, read with git", "commit"),
                "cargo fmt --all -- --check".to_owned(),
                own("the repository's rules over the index", "lint"),
                own(
                    "the scope's files and every version its commits wrote, read with git",
                    "secrets"
                ),
                own("vale over manual/src, in manual/", "docs"),
                "bash ci/legacy.sh deps one".to_owned(),
                own(
                    "what Cargo resolved for both workspaces: licences, sources, C libraries",
                    "deps"
                ),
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
        // A stage of the shell is handed its arguments.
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
        let release = [
            "affected/legacy",
            "commit/messages",
            "contract/obsolete",
            "coverage/legacy",
            "deps/binding",
            "lint/rules",
            "mechanism/legacy",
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
            assert!(job.need.tests);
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
            (Set::Lint, 7.05, "7.25 GiB"),
            (Set::Unsafe, 1.88, "2 GiB"),
            (Set::Docs, 1.90, "2 GiB"),
            (Set::Deps, 0.45, "0.50 GiB"),
        ] {
            let need = rules_need(set);
            #[expect(
                clippy::cast_precision_loss,
                reason = "a few gibibytes, exact in a double"
            )]
            let allotted = need.memory as f64;
            assert!(allotted >= held(most), "{set:?}");
            assert_eq!(gibibytes(need.memory), said, "{set:?}");
            assert_eq!((need.cores, need.tests, need.build), (1, false, None));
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
        assert!(
            need_of(Stage::Coverage, Tier::Feature, &large).tests
                && !need_of(Stage::Clippy, Tier::Feature, &large).tests
        );
        // The release tier's coverage boots machines, and takes the
        // machine as the acceptance tests do; the feature tier's does not.
        let measured = need_of(Stage::Coverage, Tier::Release, &large);
        assert_eq!((measured.cores, measured.memory), (64, 128 * GIB));
        assert_eq!(measured.build, Some("target/llvm-cov-target"));
        assert_eq!(need_of(Stage::Coverage, Tier::Feature, &large).cores, 1);
        // The flakes stage runs a quarter of the processors' programs at
        // once, each with its threads: the machine's.
        assert_eq!(need_of(Stage::Flakes, Tier::Release, &large).cores, 64);
        for stage in Stage::ALL {
            let need = need_of(stage, Tier::Feature, &small);
            assert!(need.cores >= 1 && need.memory > 0, "{stage}");
        }
    }

    #[test]
    fn stages_that_build_into_one_directory_hold_it_as_legacy_sh_builds() {
        let large = machine(64, 128);
        let build = |stage| need_of(stage, Tier::Feature, &large).build;
        // cargo's own target directory: clippy, cargo doc and the manual,
        // the affected and the L1-L2 tests and their rounds, the README's
        // test of the contract, the release's programs and the package made
        // of them.
        for stage in [
            Stage::Contract,
            Stage::Clippy,
            Stage::Docbuild,
            Stage::Affected,
            Stage::Mechanism,
            Stage::Flakes,
            Stage::Effect,
            Stage::Package,
            Stage::Bench,
        ] {
            assert_eq!(build(stage), Some(TARGET), "{stage}");
        }
        // Directories of their own.
        assert_eq!(build(Stage::Coverage), Some("target/llvm-cov-target"));
        assert_eq!(build(Stage::Replay), Some("fuzz/target"));
        assert_eq!(build(Stage::Fuzz), Some("fuzz/target-afl"));
        assert_eq!(build(Stage::Mutation), Some("target/mutants-tmp"));
        assert_eq!(build(Stage::Sanitizers), Some("target/sanitizers"));
        // Nothing compiled here.
        for stage in Stage::ALL.into_iter().filter(|stage| !stage.compiles()) {
            assert_eq!(build(stage), None, "{stage}");
        }
        assert_eq!(build(Stage::Readme), None, "built on a machine of its own");
        // So the affected tests wait for docbuild's build, and coverage's
        // build runs beside it.
        let mut allotment = Allotment::new(large.cores, large.memory);
        allotment.take(&need_of(Stage::Docbuild, Tier::Feature, &large));
        assert!(!allotment.fits(&need_of(Stage::Affected, Tier::Feature, &large)));
        assert!(!allotment.fits(&need_of(Stage::Clippy, Tier::Feature, &large)));
        assert!(allotment.fits(&need_of(Stage::Coverage, Tier::Feature, &large)));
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
            planned.contains("8 GiB, builds in target; the feature tier runs it"),
            "{planned}"
        );
    }

    // M0.306, a part's plan says which part it runs and what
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

    #[test]
    fn sizes_are_said_in_gibibytes() {
        assert_eq!(gibibytes(16 * GIB), "16 GiB");
        assert_eq!(gibibytes(GIB / 4), "0.25 GiB");
        assert_eq!(gibibytes(GIB + 1), "1.01 GiB");
    }

    #[test]
    fn the_list_names_every_stage_and_its_tiers() {
        let list = listed();
        assert!(
            list.contains("  commit       commit feature release\n"),
            "{list}"
        );
        assert!(list.contains("  affected     feature\n"), "{list}");
        assert!(
            list.contains("  fuzz         none: the router's VM runs it, by its name\n"),
            "{list}"
        );
        assert!(list.contains("  flakes       feature release\n"), "{list}");
        assert!(list.contains("  measurements release\n"), "{list}");
        assert!(list.contains("  replay       feature release\n"), "{list}");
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

    // The driver's own program finds the work of a job of the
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
        assert_eq!(
            super::own("commit/messages", &["message".to_owned()]),
            Some(Work::Commits {
                arguments: vec!["message".to_owned()]
            })
        );
        for id in [
            "deps/legacy",
            "format/rustfmt",
            "lint/none",
            "nothing/rules",
            "lint",
        ] {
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
}

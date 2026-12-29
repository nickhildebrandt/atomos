// SPDX-License-Identifier: Apache-2.0

//! The flakes stage's job (CONTRIBUTING §10, roadmap M0.100, measurement
//! 0154; ported from `ci/legacy.sh`'s `stage_flakes` and `ci/flakes.py`,
//! decision 0200): the L1-L2 test programs of its scope run again and
//! again, each round under another row of the conditions
//! ([`conditions`]), so that a test that passes only now and then fails
//! here, before it costs another block's gate.
//!
//! **The scope, by the tier** (archreview-r41 R41-4, the block flakesbase):
//!
//! - **Stage 2 (and a named run)**: only the tests the change adds or
//!   edits (archreview-r93 R93-8, REQ-CI-6110): they alone can become
//!   unsteady by this change; stage 3 repeats every test. The change is
//!   what changed since the base the driver gives every stage
//!   ([`crate::base::resolved`], `ATOMOS_AFFECTED_BASE`), or is not
//!   tracked yet; the crates it touches -- a file of `crates/<crate>/` --
//!   are read as the working tree holds them and as the base did
//!   ([`crate::repository::working`], [`crate::repository::commit`]), and
//!   their tests compared by their tokens
//!   ([`atomos_conformance::obsolete::inventory::edited`]): a test the base
//!   lacks, or holds with another body or other attributes -- not other
//!   documentation, whitespace or comments -- is repeated by its full name
//!   with `--exact`, and only the programs that hold one run. A program of
//!   `harness = false` whose trials are not all named by a string literal
//!   runs whole where its files changed. A test `#[ignore]`d is none of
//!   them, as no round runs one. The log says each program's tests, how
//!   many and which. [`CHANGE_ROUNDS`] rounds, one a row, within
//!   [`CHANGE_BUDGET`]. A change that adds or edits no test -- one no
//!   crate's own files hold (the lock, the toolchain, a file of `ci/`)
//!   among them -- repeats nothing here, said by name. So Fuchsia's commit
//!   queue repeats the tests a change edits before the change lands.
//! - **Stage 3**: every crate's test programs, [`deadline::FLAKES_ROUNDS`]
//!   rounds within [`RELEASE_BUDGET`]. A release run checks `develop` out
//!   as it is: the driver's base is then its last commit, nothing a
//!   release is about, and `main`, the last release, is a branch the
//!   release's checkout does not hold (the stage asked `git merge-base main
//!   HEAD` and failed in every release run, 0.0 s, from its first). What
//!   stage 3 is for is what stage 2 cannot see: a test made flaky by a
//!   change of what it calls -- the code it tests, a helper it shares --
//!   or by a change elsewhere -- the toolchain, the machine -- which no
//!   change's scope names. So it repeats them all, and the budget says how
//!   often.
//!
//! A change without a base is an error that says why and how to give one
//! ([`crate::base::Baseless`]). Nothing here asks a branch by its name.
//!
//! **What fails the stage**: a test that failed in any round, named once
//! with every round it failed in, that round's conditions, and the most
//! the processors' pressure stall information said while its program ran,
//! with the load -- and a program that ran past its bound (with the test
//! it was still running), was ended by a signal, failed naming no test, or
//! could not be started under its round's conditions. And a test the
//! machine-bound list names ([`bound`]) that its program does not list,
//! or a whole program it names that its crate does not build. The logs of
//! the last five runs are kept under the target directory's `flakes/`.
//!
//! **What does not**: a test `ci/quarantine.tsv` holds in force, as its
//! run's base holds it and the security rule admits it
//! ([`crate::verdict::program::entries`], the quarantine's one reader; a
//! row passed over is said), that failed in some of the rounds and not in
//! all, of its row's cause alone: the job comes out quarantined, and the
//! run exits 2, never 0 (REQ-CI-456). One that failed in every round is
//! broken, not flaky, and fails the stage.
//!
//! **A measurement of a stated size** ([`record`]; the coordinator's
//! ruling of 2026-12-25): no program starts once the budget is spent. A
//! program started before runs to its own bound, so the stage ends within
//! the budget, plus the build before it and one program's bound after it.
//!
//! - Only a program's whole runs count (the coordinator's ruling on the
//!   block review of 2026-12-28): a program handed a change's tests by
//!   name ran those alone, and its failure rate is no figure of theirs.
//! - Every run says how many rounds of how many programs it ran, how often
//!   each program run whole ran, and what failure rate runs without a
//!   failure rule out (the rule of three); and how often the change's
//!   tests ran, with no rate for their programs.
//! - It adds each program's whole runs under each row to the target
//!   directory's kept count, however its rounds ended.
//! - A run starts with the rows that count holds least run over the last
//!   seven days, and each round with the programs least run: over every
//!   row, then under the round's. So a program a spent budget left behind
//!   comes before those that ran.
//! - A run whose budget ended its rounds passes and says its numbers,
//!   unless a program is below the floor. In a run over every crate's
//!   programs (stage 3), a program run fewer than [`record::FLOOR`] times
//!   over the last seven days fails the stage, once the count spans them.
//!
//! **Run again**: `ATOMOS_FLAKES_SEED` gives the seed a run said. A run
//! of the failure's row alone (`ATOMOS_FLAKES_ROWS`, with
//! `ATOMOS_FLAKES_ROUNDS` as many as the row had come round) and its
//! program alone (`ATOMOS_FLAKES_PROGRAMS`, `<crate> <kind>/<name>` and a
//! comma between, as a failure names them) then draws its starved windows
//! as they were: by the round's row and that row's visit
//! ([`conditions::visit`]). A round's order follows the kept count first
//! and the seed among equals, and the count changes with every run, so
//! the others' order and load are not drawn again. More rounds than the
//! tier's are given its budget as many times over.
//!
//! **How a program is started**: by the driver's own program,
//! `cargo xtask flakes enter` ([`enter`]), which sets the round's
//! conditions on itself and becomes the test program; a starved round's
//! programs in groups of the scope the driver starts the job in
//! ([`groups`]). It is given what cargo gives a test program it runs and a
//! test reads: its crate's directory and name, and what the driver hands
//! every test program it starts itself ([`crate::admission::placed`]) --
//! what the stage and the driver placed for every test; the loader's path
//! of the directories the build's scripts named to the linker inside the
//! target directory, read from the build's messages
//! ([`crate::admission::linked`]), so that a program linked against the
//! sysroot's libraries -- and one it starts, a crate's own program among
//! them -- finds them as under `cargo test`; and the variables of cargo's
//! configuration, the sysroot among them, which a test that lays or pins
//! it reads as cargo's own test run hands it. The same is handed each
//! program asked to list its tests.
//!
//! **Left out, named**: the oracle groups (`ci/oracles.tsv`), which the
//! shell's stage repeated too. Their resolution -- which programs a group
//! needs, Debian's pinned packages laid out, the filters of a crate's
//! groups -- is the shell's `oracle_group_resolved`, which the mechanism
//! and affected stages run; a copy of it here would be a second rule
//! for one thing. They come back into the rounds with the port of those
//! stages (decision 0200's slice CI-6, roadmap M0.87), which makes the one
//! resolution the driver's, or with each oracle test naming its own needs
//! (roadmap M0.150), whichever lands first.

pub mod admission;
pub mod bound;
pub mod conditions;
pub mod enter;
pub mod groups;
pub mod record;
pub mod rounds;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_conformance::Tree;
use atomos_conformance::lists::identity::{Target, TestIdentity};
use atomos_conformance::obsolete::inventory::{Edited, Inventory, edited};
use atomos_conformance::quarantine::{Admitted, Entry};
use atomos_syscall_process::locked::{Locked, opened};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use self::bound::{Bound, Listed};
use self::rounds::{Failure, Setting, Unit};
use crate::deadline;
use crate::model::Tier;
use crate::process::Program;
use crate::run::Outcome;
use crate::task::Within;

/// The rounds of a change's repetition in stage 2: one a row, so that each
/// condition meets each test once: a test that fails every fifth run fails
/// here, and one that fails at random one run in five with a chance of
/// 1 - 0.8^7, 79 % -- a number named, until the shared history of the
/// tests' durations (01-durationhistory) can size it.
pub const CHANGE_ROUNDS: u32 = 7;

/// The most a change's repetition takes before no program starts: a
/// change's tests take seconds to minutes a round, and stage 2 is a gate
/// every block waits for. It bounds when programs start, not when they end:
/// a program started before it is spent runs to its own bound
/// ([`deadline::STEP`]), which the stage's bounds add
/// ([`deadline::bounds_of`]).
pub const CHANGE_BUDGET: Duration = Duration::from_mins(20);

/// The most stage 3's rounds take before no program starts: 42 rounds of
/// the whole workspace took about four and a half hours on a build VM's 64
/// processors (measurement 0154), so they end by their count there, and
/// the budget holds a slower machine within the stage's bound of the never
/// measured, eight hours ([`deadline::bounds_of`]), with the build and the
/// last programs.
pub const RELEASE_BUDGET: Duration = Duration::from_hours(5);

/// How many logs of runs are kept, this one's among them.
pub const KEPT: usize = 5;

/// How long a Git question or a program's listing may take.
const ASKED_WITHIN: Duration = Duration::from_mins(2);

/// How long the tests' build may take.
pub const BUILT_WITHIN: Duration = Duration::from_hours(2);

/// `cargo xtask flakes <task>`: the stage's own steps a run starts.
pub fn main(arguments: &[String], output: &atomos_output::Output) -> ExitCode {
    match arguments.split_first() {
        Some((task, rest)) if task == enter::ENTER => enter::main(rest, output),
        _ => {
            output.error("usage: cargo xtask flakes enter <conditions> -- <program> <argument>...");
            ExitCode::from(crate::task::USAGE)
        }
    }
}

/// Why the stage could not run.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The change has no base to compare with.
    #[error("the change has no base to compare with")]
    Baseless(#[from] crate::base::Baseless),
    /// What changed since the base could not be said.
    #[error("what changed since the base could not be said")]
    Changed(#[source] crate::repository::Error),
    /// The crates the change touches could not be read, as the working
    /// tree holds them or as the base did.
    #[error("the tests of the change and of its base could not be read")]
    Tests(#[source] crate::repository::Error),
    /// Git could not be asked.
    #[error("git {arguments} could not be asked")]
    Git {
        /// What it was asked.
        arguments: String,
        /// Why.
        #[source]
        source: crate::process::Error,
    },
    /// Git refused what it was asked.
    #[error("git {arguments} ended with status {status}: {said}")]
    Refused {
        /// What it was asked.
        arguments: String,
        /// Its status.
        status: i32,
        /// What it said on its errors.
        said: String,
    },
    /// A file or directory could not be read.
    #[error("{} could not be read", path.display())]
    Read {
        /// The file or directory.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The directory of the run's logs could not be made.
    #[error("{} could not be made", path.display())]
    Made {
        /// The directory.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A test program could not be asked for its tests.
    #[error("{} could not be asked for its tests", program.display())]
    Listing {
        /// The program.
        program: PathBuf,
        /// Why.
        #[source]
        source: crate::process::Error,
    },
    /// A test program asked for its tests failed.
    #[error("{} ended with status {status} asked for its tests", program.display())]
    Unlisted {
        /// The program.
        program: PathBuf,
        /// Its status.
        status: i32,
    },
    /// A word of `ATOMOS_FLAKES_ROWS` names no row.
    #[error(transparent)]
    Row(#[from] conditions::NoRow),
    /// `ATOMOS_FLAKES_ROUNDS` names no count.
    #[error("ATOMOS_FLAKES_ROUNDS is {asked:?}, no count of rounds")]
    Rounds {
        /// What it says.
        asked: String,
    },
    /// A word of `ATOMOS_FLAKES_PROGRAMS` names no program.
    #[error("ATOMOS_FLAKES_PROGRAMS names {word:?}, no program: <crate> <kind>/<name>")]
    Programs {
        /// The word.
        word: String,
    },
    /// A program `ATOMOS_FLAKES_PROGRAMS` names is not built in the scope.
    #[error("ATOMOS_FLAKES_PROGRAMS names {krate} {target}, which the scope does not build")]
    Unnamed {
        /// Its crate.
        krate: String,
        /// Its target.
        target: String,
    },
    /// What a test program is handed could not be said.
    #[error("what a test program is handed")]
    Unplaced(#[from] crate::admission::Unplaced),
    /// The kept count is out of its form.
    #[error(transparent)]
    Record(#[from] record::Unformed),
    /// The kept count could not be written.
    #[error("the flakes stage's kept count {} could not be written", path.display())]
    Kept {
        /// Its file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// cargo could not be started to build the tests.
    #[error("the tests could not be built")]
    Build(#[source] crate::process::Error),
    /// cargo failed to build the tests.
    #[error("the tests could not be built: cargo ended with status {status}")]
    Unbuilt {
        /// cargo's status.
        status: i32,
    },
    /// The machine-bound list is out of its form.
    #[error(transparent)]
    Bound(#[from] bound::Unformed),
    /// The starved row's groups could not be laid.
    #[error("the starved row's control groups could not be laid")]
    Groups(#[from] groups::Error),
    /// The driver's own program could not be found.
    #[error("the driver's own program could not be found")]
    Own(#[source] std::io::Error),
    /// The rounds could not go on.
    #[error("the rounds could not go on")]
    Ran(#[from] rounds::Error),
    /// The driver started the job to draw on the run's jobserver, and the
    /// environment names none.
    #[error(
        "started by the driver to draw on the run's jobserver, and none of {} names one",
        crate::programs::pool::VARIABLES.join(", ")
    )]
    Unpooled,
    /// What the driver handed in `ATOMOS_CI_JOBSERVER` is not its word.
    #[error("ATOMOS_CI_JOBSERVER is {0:?}, not environment")]
    Drawn(String),
}

/// What the stage repeats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// Every crate's test programs.
    Every,
    /// The test programs of these crates: what the judging of a failure
    /// against the base builds of the failure's crate
    /// ([`crate::verdict::base`]).
    Crates(Vec<String>),
    /// The tests a change adds or edits, by their programs -- each by its
    /// crate's directory and its target as cargo names it, `<kind>/<name>`
    /// -- each program's by their full names, or all of them
    /// ([`Edited`]).
    Tests(BTreeMap<(String, String), Edited>),
    /// None: the change adds or edits no test.
    Nothing,
}

/// The scope of a run in `tier` of the repository at `root`, with what it
/// was taken since said: stage 3's every crate, any other tier's the tests
/// a change since `named` -- or the driver's own base -- adds or edits.
///
/// # Errors
///
/// [`Error::Baseless`] where the change has no base, and what Git met
/// saying what changed or reading the crates it touches.
pub fn scope(root: &Path, tier: Tier, named: Option<&str>) -> Result<(Scope, String), Error> {
    if tier == Tier::Release {
        return Ok((
            Scope::Every,
            "the release tier repeats every crate's tests".to_owned(),
        ));
    }
    let base = crate::base::resolved(root, named)?;
    let changed = crate::repository::changed(root, base.compared()).map_err(Error::Changed)?;
    let crates: BTreeSet<String> = changed
        .iter()
        .filter_map(|path| path.strip_prefix("crates/")?.split_once('/'))
        .map(|(krate, _)| krate.to_owned())
        .filter(|krate| root.join("crates").join(krate).join("Cargo.toml").is_file())
        .collect();
    if crates.is_empty() {
        return Ok((
            Scope::Nothing,
            format!(
                "nothing changed since the base ({base}) is a crate's own: stage 3 repeats every \
                 test"
            ),
        ));
    }
    // Only a crate the change touches holds a test it adds or edits: those
    // crates are read, as the working tree holds them and as the base did.
    let places: Vec<String> = crates
        .iter()
        .map(|krate| format!("crates/{krate}/"))
        .collect();
    let places: Vec<&str> = places.iter().map(String::as_str).collect();
    let tree = crate::repository::working(root, &places).map_err(Error::Tests)?;
    let before = crate::repository::commit(root, base.compared(), &places)
        .map_err(Error::Tests)?
        .unwrap_or_else(Tree::new);
    let programs = repeated(&Inventory::read(&tree), &Inventory::read(&before));
    if programs.is_empty() {
        return Ok((
            Scope::Nothing,
            format!(
                "no test is added or edited since the base ({base}): stage 3 repeats every test"
            ),
        ));
    }
    let said = format!(
        "the tests added or edited since the base ({base}): {}",
        repeating(&programs)
    );
    Ok((Scope::Tests(programs), said))
}

/// What `programs` repeat, as the scope says it: the tests named, of how
/// many programs, and how many programs run whole.
fn repeating(programs: &BTreeMap<(String, String), Edited>) -> String {
    let by_name: usize = programs
        .values()
        .map(|what| match what {
            Edited::Tests(tests) => tests.len(),
            Edited::Whole => 0,
        })
        .sum();
    let whole = programs
        .values()
        .filter(|what| **what == Edited::Whole)
        .count();
    match (by_name, whole) {
        (by_name, 0) => format!("{by_name} test(s) of {} program(s)", programs.len()),
        (0, whole) => format!("every test of {whole} program(s) whose trials are not all named"),
        (by_name, whole) => format!(
            "{by_name} test(s) of {} program(s), and every test of {whole} program(s) whose trials are not all named",
            programs.len() - whole
        ),
    }
}

/// The tests of `tree` a change adds or edits since `base` ([`edited`]),
/// by their programs as cargo names them -- but those `#[ignore]`d,
/// `Test::ignored`'s among them, which no round runs: a program left none
/// is none of them.
fn repeated(tree: &Inventory, base: &Inventory) -> BTreeMap<(String, String), Edited> {
    edited(tree, base)
        .into_iter()
        .filter_map(|(program, what)| {
            let what = match what {
                Edited::Tests(names) => {
                    let run: BTreeSet<String> = names
                        .into_iter()
                        .filter(|name| tree.test(&program, name).is_none_or(|test| !test.ignored))
                        .collect();
                    if run.is_empty() {
                        return None;
                    }
                    Edited::Tests(run)
                }
                Edited::Whole => Edited::Whole,
            };
            let (krate, target) = program;
            Some(((krate, target.to_string()), what))
        })
        .collect()
}

/// The programs of `units` that `scope` runs, each with the tests it runs
/// ([`Unit::tests`]): for every crate's, or some crates', every program
/// and test; for a change's, the programs that hold the tests it adds or
/// edits, each handed them by name -- every test of one whose trials are
/// not all named -- each said to `say` with how many of its tests it
/// runs, and which. A program of a change's scope that cargo did not build
/// is said too, never passed over.
pub fn scoped(units: Vec<Unit>, scope: &Scope, say: &mut dyn FnMut(&str)) -> Vec<Unit> {
    let Scope::Tests(programs) = scope else {
        return units;
    };
    let mut kept: Vec<Unit> = Vec::new();
    for mut unit in units {
        let Some(what) = programs.get(&(unit.krate.clone(), unit.target.clone())) else {
            continue;
        };
        match what {
            Edited::Tests(names) => {
                let names: Vec<String> = names.iter().cloned().collect();
                say(&format!(
                    "flakes: {} {}: {} of its tests repeated: {}",
                    unit.krate,
                    unit.target,
                    names.len(),
                    names.join(" ")
                ));
                unit.tests = Some(names);
            }
            Edited::Whole => {
                say(&format!(
                    "flakes: {} {}: every test repeated: its trials are not all named by a literal, and its files changed",
                    unit.krate, unit.target
                ));
                unit.tests = None;
            }
        }
        kept.push(unit);
    }
    for ((krate, target), what) in programs {
        if !kept
            .iter()
            .any(|unit| &unit.krate == krate && &unit.target == target)
        {
            let changed = match what {
                Edited::Tests(names) => format!("{} test(s) added or edited", names.len()),
                Edited::Whole => "its files changed".to_owned(),
            };
            say(&format!(
                "flakes: {krate} {target}: {changed}, but cargo built no such program: not repeated"
            ));
        }
    }
    kept
}

/// Git asked `arguments` in `root`: what it said.
fn git(root: &Path, arguments: &[&str]) -> Result<String, Error> {
    let said = Program::new("git")
        .args(arguments)
        .current_dir(root)
        .output(ASKED_WITHIN)
        .map_err(|source| Error::Git {
            arguments: arguments.join(" "),
            source,
        })?;
    if !said.exit.success() {
        return Err(Error::Refused {
            arguments: arguments.join(" "),
            status: said.exit.status(),
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&said.output).into_owned())
}

/// What `cargo test` is asked to build the scope's L1-L2 tests with: the
/// workspace less the crates out of scope (for a change's, those that hold
/// none of its tests), as the affected stage asks, so that the features
/// cargo resolves are the workspace's and nothing is built again -- and
/// `--lib` only where a crate of the scope has one, as cargo refuses it
/// otherwise.
#[must_use]
pub fn selection(root: &Path, scope: &Scope, workspace: &[String]) -> Vec<String> {
    let mut words = vec!["--workspace".to_owned()];
    let crates: Option<BTreeSet<&str>> = match scope {
        Scope::Every | Scope::Nothing => None,
        Scope::Crates(crates) => Some(crates.iter().map(String::as_str).collect()),
        Scope::Tests(programs) => Some(programs.keys().map(|(krate, _)| krate.as_str()).collect()),
    };
    let library = crates.is_none_or(|crates| {
        for krate in workspace
            .iter()
            .filter(|krate| !crates.contains(krate.as_str()))
        {
            words.extend(["--exclude".to_owned(), krate.clone()]);
        }
        crates
            .iter()
            .any(|krate| root.join("crates").join(krate).join("src/lib.rs").is_file())
    });
    if library {
        words.push("--lib".to_owned());
    }
    words.extend(["--bins".to_owned(), "--tests".to_owned()]);
    words
}

/// The workspace's crates, by their directories under `crates/`, each with
/// its manifest.
///
/// # Errors
///
/// [`Error::Read`]: the directory could not be read.
pub fn workspace(root: &Path) -> Result<Vec<String>, Error> {
    let path = root.join("crates");
    let entries = std::fs::read_dir(&path).map_err(|source| Error::Read { path, source })?;
    let mut crates: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.path().join("Cargo.toml").is_file())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    crates.sort_unstable();
    Ok(crates)
}

/// The test programs cargo's messages say it built
/// (`--message-format=json-render-diagnostics` of a `cargo test
/// --no-run`), in a fixed order.
#[must_use]
pub fn units(messages: &str) -> Vec<Unit> {
    let mut units: BTreeSet<Unit> = BTreeSet::new();
    for line in messages.lines() {
        let Ok(message) = atomos_json::from_str::<atomos_json::Value>(line) else {
            continue;
        };
        if message["reason"] != "compiler-artifact" || message["profile"]["test"] != true {
            continue;
        }
        let (Some(program), Some(manifest), Some(kind), Some(name)) = (
            message["executable"].as_str(),
            message["manifest_path"].as_str(),
            message["target"]["kind"][0].as_str(),
            message["target"]["name"].as_str(),
        ) else {
            continue;
        };
        let directory = Path::new(manifest)
            .parent()
            .map_or_else(PathBuf::new, Path::to_path_buf);
        let krate = directory
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        units.insert(Unit {
            program: PathBuf::from(program),
            directory,
            krate,
            target: format!("{kind}/{name}"),
            tests: None,
        });
    }
    units.into_iter().collect()
}

/// A finding for each row of the machine-bound list `bound` that a crate
/// of `units` does not bear out: a whole program its crate does not build,
/// a test its program does not list -- each program asked by `listed`.
pub fn stale(
    units: &[Unit],
    bound: &Listed,
    listed: &mut dyn FnMut(&Unit) -> Result<BTreeSet<String>, String>,
) -> Vec<String> {
    let crates: BTreeSet<&str> = units.iter().map(|unit| unit.krate.as_str()).collect();
    let mut findings = Vec::new();
    for ((krate, target), what) in bound {
        if !crates.contains(krate.as_str()) {
            continue;
        }
        let Some(unit) = units
            .iter()
            .find(|unit| &unit.krate == krate && &unit.target == target)
        else {
            if *what == Bound::Whole {
                findings.push(format!(
                    "{} names {krate} {target}, which the crate does not build: take it off",
                    bound::LIST
                ));
            }
            continue;
        };
        let Bound::Tests(tests) = what else {
            continue;
        };
        match listed(unit) {
            Ok(names) => findings.extend(tests.iter().filter(|test| !names.contains(*test)).map(
                |test| {
                    format!(
                        "{} names {krate} {target} {test}, which the program does not list: take it off",
                        bound::LIST
                    )
                },
            )),
            Err(why) => findings.push(format!("{krate} {target} could not list its tests: {why}")),
        }
    }
    findings
}

/// The tests program `unit` lists, ignored ones among them, as libtest
/// lists them, handed what every test program the driver starts itself is
/// handed (`placed`, [`crate::admission::placed`]).
fn listed(
    unit: &Unit,
    placed: &[(&'static str, std::ffi::OsString)],
    told: &crate::admission::Told,
) -> Result<BTreeSet<String>, Error> {
    let said = crate::admission::as_cargo_runs(
        Program::new(&unit.program).args(["--list", "--include-ignored"]),
        &unit.directory,
        placed,
        told,
    )
    .output(ASKED_WITHIN)
    .map_err(|source| Error::Listing {
        program: unit.program.clone(),
        source,
    })?;
    if !said.exit.success() {
        return Err(Error::Unlisted {
            program: unit.program.clone(),
            status: said.exit.status(),
        });
    }
    Ok(String::from_utf8_lossy(&said.output)
        .lines()
        .filter_map(|line| line.strip_suffix(": test"))
        .map(str::to_owned)
        .collect())
}

/// The failures of the rounds, a line each: a test once with every round
/// it failed in and each cause it failed of, as a row of the quarantine
/// names it, a program's failure once a kind -- past its bound, ended by a
/// signal, failed naming no test -- whatever its numbers.
#[must_use]
pub fn said(units: &[Unit], failures: &[Failure], rounds: u32) -> Vec<String> {
    let mut found: BTreeMap<(usize, String, String), Vec<&Failure>> = BTreeMap::new();
    for failure in failures {
        let kind = failure.why.as_deref().map_or_else(String::new, |why| {
            why.split(", still running ")
                .next()
                .unwrap_or(why)
                .chars()
                .map(|character| {
                    if character.is_ascii_digit() {
                        'N'
                    } else {
                        character
                    }
                })
                .collect::<String>()
        });
        found
            .entry((failure.unit, failure.test.clone().unwrap_or_default(), kind))
            .or_default()
            .push(failure);
    }
    found
        .into_iter()
        .map(|((unit, test, _), each)| {
            let of = &units[unit];
            let what = if test.is_empty() {
                format!(
                    "{} {}: {}",
                    of.krate,
                    of.target,
                    each[0].why.as_deref().unwrap_or_default()
                )
            } else {
                format!("{} {} {test}", of.krate, of.target)
            };
            let rounds_said: Vec<String> = each
                .iter()
                .map(|failure| {
                    format!(
                        "{} ({}; {}{})",
                        failure.round,
                        conditions::ROWS[failure.row - 1].said,
                        failure.pressure.said(),
                        failure
                            .windows
                            .as_deref()
                            .map_or_else(String::new, |seed| format!(
                                "; its windows drawn from {seed:?}"
                            )),
                    )
                })
                .collect();
            // Each cause a test failed of, in the form a row of the
            // quarantine names it by.
            let causes: BTreeSet<&str> = each
                .iter()
                .filter_map(|failure| failure.cause.as_deref())
                .collect();
            let causes = if causes.is_empty() {
                String::new()
            } else {
                format!(
                    "\tits cause: {}",
                    causes.into_iter().collect::<Vec<_>>().join(" | ")
                )
            };
            format!(
                "flakes: {what}\tin {} of {rounds} rounds: {}{causes}\tits log: {}",
                each.len(),
                rounds_said.join("; "),
                each[0].log.display()
            )
        })
        .collect()
}

/// The failures of the rounds `ran` as `setting` asked that the
/// quarantine's rows `entries` hold on `today`, a line each, and every
/// other failure: a test failed in fewer of the runs of its program than
/// it ran in -- flaky, not broken; the runs of a network of its own that
/// left it out, where the machine-bound list names it, not counted -- each
/// time of its row's cause alone, the test the row's by the lists' one
/// identity, its target as cargo names it, by the verdict's one rule of
/// which test a row holds ([`crate::verdict::holds`]). A program's own failure is
/// never held.
#[must_use]
pub fn held(
    setting: &Setting<'_>,
    ran: &rounds::Ran,
    entries: &[Entry],
    today: atomos_conformance::Day,
) -> (Vec<String>, Vec<Failure>) {
    let (units, failures) = (setting.units, &ran.failures);
    let mut each: BTreeMap<(usize, &str), Vec<&Failure>> = BTreeMap::new();
    for failure in failures {
        if let Some(test) = &failure.test {
            each.entry((failure.unit, test.as_str()))
                .or_default()
                .push(failure);
        }
    }
    let mut lines = Vec::new();
    let mut holding: BTreeSet<(usize, &str)> = BTreeSet::new();
    for ((unit, test), failed) in &each {
        let of = &units[*unit];
        let identity = Target::of(&of.target).map(|target| TestIdentity {
            crate_name: of.krate.clone(),
            target,
            test: (*test).to_owned(),
        });
        let left_out = match setting.bound.get(&(of.krate.clone(), of.target.clone())) {
            Some(Bound::Tests(tests)) if tests.iter().any(|named| named == test) => {
                ran.without_bound.get(*unit).copied().unwrap_or(0)
            }
            _ => 0,
        };
        let runs = ran
            .runs
            .get(*unit)
            .copied()
            .unwrap_or(0)
            .saturating_sub(left_out);
        let flaky = u32::try_from(failed.len()).is_ok_and(|count| count < runs);
        let entry = entries.iter().find(|entry| {
            identity
                .as_ref()
                .is_some_and(|identity| crate::verdict::holds(entry, identity, today))
                && failed.iter().all(|failure| {
                    failure
                        .cause
                        .as_deref()
                        .is_some_and(|cause| crate::verdict::of_its_cause(entry, cause))
                })
        });
        if let Some(entry) = entry.filter(|_| flaky) {
            holding.insert((*unit, *test));
            lines.push(format!(
                "flakes: {} {} {test}: failed in {} of its {runs} runs; in quarantine until {}, mended by {} ({})",
                of.krate,
                of.target,
                failed.len(),
                entry.debt.until,
                entry.debt.row,
                entry.owner
            ));
        }
    }
    let others = failures
        .iter()
        .filter(|failure| {
            failure
                .test
                .as_deref()
                .is_none_or(|test| !holding.contains(&(failure.unit, test)))
        })
        .cloned()
        .collect();
    (lines, others)
}

/// The programs `ATOMOS_FLAKES_PROGRAMS` names, `<crate> <kind>/<name>`
/// and a comma between; none where it names none.
///
/// # Errors
///
/// [`Error::Programs`]: a word that is no crate and target.
fn programs(said: Option<&str>) -> Result<Option<Vec<(String, String)>>, Error> {
    let Some(said) = said.filter(|said| !said.trim().is_empty()) else {
        return Ok(None);
    };
    said.split(',')
        .map(|word| {
            let parts: Vec<&str> = word.split_whitespace().collect();
            match parts[..] {
                [krate, target] if target.contains('/') => {
                    Ok((krate.to_owned(), target.to_owned()))
                }
                _ => Err(Error::Programs {
                    word: word.trim().to_owned(),
                }),
            }
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// `units` narrowed to the programs `named`, where a run names some.
///
/// # Errors
///
/// [`Error::Unnamed`]: a program named that `units` does not hold.
fn narrowed(units: Vec<Unit>, named: Option<&[(String, String)]>) -> Result<Vec<Unit>, Error> {
    let Some(named) = named else {
        return Ok(units);
    };
    if let Some((krate, target)) = named.iter().find(|(krate, target)| {
        !units
            .iter()
            .any(|unit| &unit.krate == krate && &unit.target == target)
    }) {
        return Err(Error::Unnamed {
            krate: krate.clone(),
            target: target.clone(),
        });
    }
    Ok(units
        .into_iter()
        .filter(|unit| {
            named
                .iter()
                .any(|(krate, target)| &unit.krate == krate && &unit.target == target)
        })
        .collect())
}

/// The logs of runs under `logs` pruned to leave room for one more of
/// [`KEPT`].
fn pruned(logs: &Path) {
    let Ok(entries) = std::fs::read_dir(logs) else {
        return;
    };
    let mut runs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("20") && name.ends_with('Z'))
        })
        .collect();
    runs.sort();
    let excess = runs.len().saturating_sub(KEPT - 1);
    for run in runs.into_iter().take(excess) {
        // A run's logs that could not be removed stay: they cost room,
        // never a verdict.
        let _ = std::fs::remove_dir_all(run);
    }
}

/// The job: the stage run in the repository at `root`, as `within` says
/// its run, what it does written to `log`.
#[must_use]
pub fn run(root: &Path, mut log: File, within: &Within) -> Outcome {
    let mut say = |line: &str| {
        let _ = writeln!(log, "{line}");
    };
    let ran = ran(root, within, &mut say);
    concluded(ran, &mut say)
}

/// The job's outcome by what its work came to, a failure said to `say`:
/// cancelled where the run's end, a signal the job noted, ended the
/// rounds.
fn concluded(ran: Result<Outcome, Error>, say: &mut dyn FnMut(&str)) -> Outcome {
    match ran {
        Ok(outcome) => outcome,
        Err(Error::Ran(rounds::Error::Interrupted(_))) => Outcome::Cancelled,
        Err(error) => {
            let why = format!("flakes: {}", atomos_error::said(&error));
            say(&format!("  FAIL  {why}"));
            if let Error::Baseless(baseless) = &error {
                say(&format!("        \u{2192} {}", baseless.remedy()));
            }
            Outcome::Failed(why)
        }
    }
}

/// What a run asks of the stage ([`asked`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked {
    /// The rows, by number from one.
    rows: Vec<usize>,
    /// Whether the run named them, which takes them in its order; the
    /// stage's own are taken least run first ([`record::least_run_rows`]).
    rows_named: bool,
    /// How many rounds.
    rounds: u32,
    /// After how long no program starts.
    budget: Duration,
    /// The seed every draw is drawn from, where the run gives one.
    seed: Option<String>,
    /// The programs alone, where the run names some.
    programs: Option<Vec<(String, String)>>,
    /// What ci/obsolete.tsv leaves out, a word a line of
    /// [`crate::obsolete::VARIABLE`]: handed every program.
    left_out: Vec<String>,
}

/// What a run asks of the stage, by its tier and the variables: the rows,
/// the rounds, the budget, and the seed and programs where it gives them.
///
/// # Errors
///
/// [`Error::Row`], [`Error::Rounds`] or [`Error::Programs`]: a variable
/// names no row, no count of rounds or no program.
fn asked(tier: Tier, variable: &dyn Fn(&str) -> Option<String>) -> Result<Asked, Error> {
    let named_rows = variable("ATOMOS_FLAKES_ROWS");
    let rows = conditions::rows(named_rows.as_deref())?;
    let rows_named = named_rows.is_some_and(|named| !named.trim().is_empty());
    let release = tier == Tier::Release;
    let rounds = match variable("ATOMOS_FLAKES_ROUNDS") {
        Some(asked) => asked
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|rounds| *rounds > 0)
            .ok_or(Error::Rounds { asked })?,
        None if release => deadline::FLAKES_ROUNDS,
        None => CHANGE_ROUNDS,
    };
    // More rounds than the tier's default are given its budget as many
    // times as they hold the default, rounded up, as the stage's bounds
    // grow with them (`deadline::Work`).
    let (default, budget) = if release {
        (deadline::FLAKES_ROUNDS, RELEASE_BUDGET)
    } else {
        (CHANGE_ROUNDS, CHANGE_BUDGET)
    };
    let budget = budget.saturating_mul(rounds.div_ceil(default));
    Ok(Asked {
        rows,
        rows_named,
        rounds,
        budget,
        seed: variable("ATOMOS_FLAKES_SEED")
            .map(|seed| seed.trim().to_owned())
            .filter(|seed| !seed.is_empty()),
        programs: programs(variable("ATOMOS_FLAKES_PROGRAMS").as_deref())?,
        left_out: variable(crate::obsolete::VARIABLE).map_or_default(|words| {
            words
                .lines()
                .filter(|word| !word.is_empty())
                .map(str::to_owned)
                .collect()
        }),
    })
}

/// The target directory the driver's cargo builds the repository at
/// `root` into: `CARGO_TARGET_DIR` where the driver was given one, against
/// `root`, where cargo is started; `<root>/target` otherwise.
#[must_use]
pub fn target(root: &Path) -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .filter(|directory| !directory.is_empty())
        .map_or_else(|| root.join("target"), |directory| root.join(directory))
}

/// The directory beneath the target directory cargo lays a build of the
/// test profile in, the dev profile's it inherits (The Cargo Book, "Build
/// cache").
pub const PROFILE: &str = "debug";

/// What a build of a scope's test programs made ([`built`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    /// The test programs, in a fixed order ([`units`]).
    pub units: Vec<Unit>,
    /// The directories cargo puts on the loader's path of each, in its
    /// order ([`crate::admission::library_path`]): those the build's
    /// scripts named ([`crate::admission::linked`]), the profile's, the
    /// toolchain's.
    pub linked: Vec<PathBuf>,
    /// What cargo tells each program of its package, by its crate's
    /// directory ([`crate::admission::told`]), what its build script set
    /// among it ([`crate::admission::scripts`]).
    pub told: crate::admission::Told,
}

/// The test programs of `scope` built in the repository at `root` by
/// `cargo` -- the one that runs the driver, or one given the variables of
/// another's build ([`crate::verdict::base`]) -- into the target directory
/// `target`, within `within`, what each is, the directories cargo would
/// put on their loader's path and what it would tell each of its package:
/// the one selection of a scope's test programs.
///
/// # Errors
///
/// cargo failed, its errors said to `say`; the toolchain or the
/// workspace's packages could not be asked ([`Error::Unplaced`]).
pub fn built(
    cargo: &Program,
    (root, target): (&Path, &Path),
    scope: &Scope,
    within: Duration,
    say: &mut dyn FnMut(&str),
) -> Result<Built, Error> {
    let workspace = workspace(root)?;
    let built = cargo
        .clone()
        .arg("test")
        .arg("--locked")
        .args(selection(root, scope, &workspace))
        // The compiler's own diagnostics rendered on the errors, which a
        // failed build says; cargo's messages of what it built on the output.
        .args(["--no-run", "--message-format=json-render-diagnostics"])
        .current_dir(root)
        .output(within)
        .map_err(Error::Build)?;
    if !built.exit.success() {
        say(&String::from_utf8_lossy(&built.errors));
        return Err(Error::Unbuilt {
            status: built.exit.status(),
        });
    }
    let messages = String::from_utf8_lossy(&built.output);
    let profile = target.join(PROFILE);
    Ok(Built {
        units: units(&messages),
        linked: crate::admission::library_path(
            &crate::admission::linked(&messages, &profile),
            Some(&profile),
            &crate::admission::toolchain(root)?,
        ),
        told: crate::admission::told(root, cargo, &crate::admission::scripts(&messages))?,
    })
}

/// The starved row's groups laid in the scope of process `own`, the job,
/// in `hierarchy`, where one of `rows` starves; none otherwise. The job's
/// scope is held apart from a person's apps first, whatever the rows: the
/// test programs run where the job runs ([`groups::apart`]).
///
/// # Errors
///
/// [`groups::Error::AmongApps`] where the job runs among the apps, and
/// what laying the groups met ([`groups::Starving::laid`]).
fn starving(
    rows: &[usize],
    hierarchy: &crate::control_groups::Hierarchy,
    own: u32,
) -> Result<Option<groups::Starving>, groups::Error> {
    groups::apart(hierarchy, own)?;
    if rows.iter().any(|row| conditions::ROWS[row - 1].starved) {
        groups::Starving::laid(hierarchy, own).map(Some)
    } else {
        Ok(None)
    }
}

/// The programs of `scope` built at `root` by `cargo` ([`built`]), the build's time
/// in `target` said to `say`, as the cost of a directory of its own is
/// measured (decision 0200, 2026-12-28).
///
/// # Errors
///
/// [`built`]'s.
fn built_timed(
    cargo: &Program,
    root: &Path,
    scope: &Scope,
    target: &Path,
    say: &mut dyn FnMut(&str),
) -> Result<Built, Error> {
    let building = std::time::Instant::now();
    let every = built(cargo, (root, target), scope, BUILT_WITHIN, say)?;
    say(&format!(
        "flakes: the scope's programs built in {} s in {}",
        building.elapsed().as_secs(),
        target.display()
    ));
    Ok(every)
}

/// [`run`]'s work, each line said to `say`.
fn ran(root: &Path, within: &Within, say: &mut dyn FnMut(&str)) -> Result<Outcome, Error> {
    let Asked {
        rows,
        rows_named,
        rounds,
        budget,
        seed,
        programs,
        left_out,
    } = asked(within.tier, &|name| std::env::var(name).ok())?;
    let (scope, why) = scope(root, within.tier, within.base.as_deref())?;
    say(&format!("flakes: {why}"));
    if scope == Scope::Nothing {
        return Ok(Outcome::Passed);
    }
    let (cargo, target) = (Program::cargo(), target(root));
    let logs = target.join("flakes");
    pruned(&logs);
    let stamp = jiff::Timestamp::now()
        .strftime("%Y%m%dT%H%M%SZ")
        .to_string();
    let out = logs.join(&stamp);
    std::fs::create_dir_all(&out).map_err(|source| Error::Made {
        path: out.clone(),
        source,
    })?;
    let every = built_timed(&cargo, root, &scope, &target, say)?;
    // What every program the stage starts is handed, listed or run.
    let placed = crate::admission::placed(root, &every.linked, &|name| std::env::var_os(name))?;
    let list = root.join(bound::LIST);
    let text =
        std::fs::read_to_string(&list).map_err(|source| Error::Read { path: list, source })?;
    let machine_bound = bound::read(&text)?;
    // The list is held to every program of the crates built, before the
    // scope's programs, and a run's alone, are chosen from them.
    let findings = stale(&every.units, &machine_bound, &mut |unit| {
        listed(unit, &placed, &every.told).map_err(|error| atomos_error::said(&error))
    });
    if !findings.is_empty() {
        for finding in &findings {
            say(&format!("  FAIL  flakes: {finding}"));
        }
        return Ok(Outcome::Failed(format!(
            "flakes: {} row(s) of {} the programs do not bear out",
            findings.len(),
            bound::LIST
        )));
    }
    let units = narrowed(scoped(every.units, &scope, say), programs.as_deref())?;
    let today = crate::verdict::today();
    let kept_at = logs.join(record::FILE);
    let counts = kept_counts(&kept_at, &units, today, say)?;
    // The rows asked are taken as asked; otherwise those least run first.
    let rows = if rows_named {
        rows
    } else {
        record::least_run_rows(&rows, &counts)
    };
    // The starved row's groups, where a round of this run takes it.
    let starving = starving(
        &taken(&rows, rounds),
        &crate::control_groups::Hierarchy::system(),
        std::process::id(),
    )?;
    let processors = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let seed = seed.unwrap_or_else(|| {
        let commit = git(root, &["rev-parse", "HEAD"]).unwrap_or_default();
        format!("{}/{stamp}", commit.trim())
    });
    let setting = Setting {
        units: &units,
        rounds,
        rows,
        jobs: (processors / 4).max(1),
        unmeasured: deadline::STEP.unmeasured,
        floor: deadline::STEP.floor,
        budget,
        seed,
        out: out.clone(),
        bound: machine_bound,
        enter: std::env::current_exe().map_err(Error::Own)?,
        starving: starving.as_ref(),
        processors,
        kept: counts,
        left_out,
        placed,
        told: every.told,
    };
    let mut admission = admission::of(&setting, within.tier, say)?;
    // A spent budget is said in the line of the round it was spent in;
    // the runs made are counted however the rounds ended.
    let mut ran = rounds::Ran::begun(units.len());
    let ended = rounds::rounds_into(
        &setting,
        &mut |line| say(&format!("flakes: {line}")),
        &mut ran,
        &mut admission,
    );
    let kept = kept_added(&kept_at, &units, &whole_runs(&units, &ran.under), today)?;
    ended?;
    let weekly = Weekly::of(&kept, &units, today, scope == Scope::Every);
    Ok(judged(
        &ran,
        &setting,
        (&honoured(root, within.base.as_deref(), say), today),
        &weekly,
        say,
    ))
}

/// The quarantine's rows the run at `root`, its base `base`, honours: those
/// the security rule admits alone ([`crate::verdict::program::entries`]),
/// as [`honoured_of`] keeps them.
fn honoured(root: &Path, base: Option<&str>, say: &mut dyn FnMut(&str)) -> Vec<Entry> {
    honoured_of(crate::verdict::program::entries(root, base), say)
}

/// The rows the quarantine's one reader read (`read`), each row passed
/// over said by `say`, as the verdict says it; none where a reason kept
/// them all from it -- each failure then judged strictly -- and that reason
/// said, as the judging of a job's tests says it.
fn honoured_of(
    read: Result<(Vec<Admitted>, Vec<String>), crate::verdict::program::Unhonoured>,
    say: &mut dyn FnMut(&str),
) -> Vec<Entry> {
    match read {
        Ok((admitted, passed_over)) => {
            for why in &passed_over {
                say(&format!("flakes: {why}"));
            }
            admitted.iter().map(Admitted::entry).cloned().collect()
        }
        Err(unhonoured) => {
            say(&format!(
                "flakes: the quarantine honoured no row, each failure judged strictly: {}",
                unhonoured.reported()
            ));
            Vec::new()
        }
    }
}

/// What the rounds of `setting` are, as a run says them before they begin.
fn announced(setting: &Setting<'_>) -> String {
    format!(
        "flakes: {} programs, {} at a time, {} rounds within {} min under rows {} in turn, their orders drawn from {:?}; the logs of what fails in {}",
        setting.units.len(),
        setting.jobs,
        setting.rounds,
        setting.budget.as_secs() / 60,
        setting
            .rows
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" "),
        setting.seed,
        setting.out.display()
    )
}

/// The kept count at `path` as it is on `today`: begun today where there
/// is none.
///
/// # Errors
///
/// [`Error::Read`] or [`Error::Record`]: it could not be read, or is out of
/// its form.
fn kept_count(path: &Path, today: atomos_conformance::Day) -> Result<record::Record, Error> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(record::Record::read(&text, today)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(record::Record::begun(today))
        }
        Err(source) => Err(Error::Read {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// How often each of `units` ran under each row over the window that ends
/// `today`, as the kept count at `path` holds it; where there is none, one
/// begins today, said to `say`.
///
/// # Errors
///
/// [`kept_count`]'s.
fn kept_counts(
    path: &Path,
    units: &[Unit],
    today: atomos_conformance::Day,
    say: &mut dyn FnMut(&str),
) -> Result<Vec<Vec<u32>>, Error> {
    if !path.exists() {
        say(&format!(
            "flakes: no kept count in {}: one begins today, {today}",
            path.display()
        ));
    }
    Ok(kept_count(path, today)?.counts(units, today))
}

/// The kept count at `path` with the runs `under` of `units` added on
/// `today`. The count is read again and written whole while the run holds
/// an exclusive lock of the file beside it, so that runs side by side on
/// one target directory each add theirs. It is written to a file of the
/// run's own first, made durable, which then takes its place, so that a
/// run ended while writing leaves the count it found.
///
/// # Errors
///
/// [`Error::Kept`]: the lock, the file or its place could not be had;
/// [`kept_count`]'s.
fn kept_added(
    path: &Path,
    units: &[Unit],
    under: &[Vec<u32>],
    today: atomos_conformance::Day,
) -> Result<record::Record, Error> {
    let failed = |source: std::io::Error| Error::Kept {
        path: path.to_path_buf(),
        source,
    };
    let beside = |suffix: &str| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    };
    let held =
        Locked::exclusive(opened(&beside(".lock"), true).map_err(failed)?).map_err(failed)?;
    let kept = kept_count(path, today)?.added(units, under, today);
    replace(
        path,
        Attributes::masked(0o666),
        Existing::Replaced,
        |mut file| file.write_all(kept.written().as_bytes()),
    )
    .map_err(failed)?;
    drop(held);
    Ok(kept)
}

/// The runs `under` each row of each of `units` the kept count is given:
/// a program's whole runs alone. A program handed the tests a change adds
/// or edits by name ran those alone, which are no run of the program --
/// the floor and the failure rate it rules out are a whole program's --
/// so none of its runs is counted.
fn whole_runs(units: &[Unit], under: &[Vec<u32>]) -> Vec<Vec<u32>> {
    under
        .iter()
        .zip(units)
        .map(|(rows, unit)| {
            if unit.tests.is_some() {
                vec![0; rows.len()]
            } else {
                rows.clone()
            }
        })
        .collect()
}

/// What the kept count says after a run: each program's runs over the
/// last [`record::WINDOW`] days, this run's among them, and the day from
/// which the [`record::FLOOR`] is judged -- none in a change's run, whose
/// programs are not every crate's.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Weekly {
    /// The runs, by the program's index into the setting's units.
    runs: Vec<u32>,
    /// The first day the count spans the window, where the run is over
    /// every crate's programs.
    judged_from: Option<atomos_conformance::Day>,
}

impl Weekly {
    /// What `kept` holds of `units` on `today`, the floor judged where
    /// `every` crate's programs are the scope.
    fn of(
        kept: &record::Record,
        units: &[Unit],
        today: atomos_conformance::Day,
        every: bool,
    ) -> Self {
        Self {
            runs: kept
                .counts(units, today)
                .iter()
                .map(|rows| rows.iter().sum())
                .collect(),
            judged_from: every.then(|| kept.judged_from()),
        }
    }
}

/// The rows `rounds` rounds of `rows` take in turn.
fn taken(rows: &[usize], rounds: u32) -> Vec<usize> {
    (1..=rounds)
        .map(|round| conditions::row_of(rows, round))
        .collect()
}

/// The run's numbers, as the rounds `ran` as `setting` asked and the kept
/// count `weekly` hold them: the rounds and programs, the runs of each
/// and what runs without a failure rule out, over the run and over the
/// window, and from when the floor is judged where the count is younger.
/// The programs handed a change's tests by name are said apart: how often
/// those tests ran, which rules out no failure rate for their programs.
fn measured(
    setting: &Setting<'_>,
    ran: &rounds::Ran,
    weekly: &Weekly,
    today: atomos_conformance::Day,
) -> Vec<String> {
    let run = ran.whole + u32::from(ran.cut.is_some_and(|(_, started)| started > 0));
    let spent = match ran.cut {
        Some((round, 0)) => format!(", the budget spent before round {round} began"),
        Some((round, started)) => {
            format!(", the budget spent after {started} of round {round}'s programs")
        }
        None => String::new(),
    };
    let left = ran.runs.iter().filter(|runs| **runs == 0).count();
    let rule = |runs: u32| {
        record::ruled_out(runs).map_or_else(
            || "which rules out no failure rate".to_owned(),
            |rate| format!("which rules out a failure rate above {rate} for a program that never failed (the rule of three, 95 %)"),
        )
    };
    let span = |runs: &[u32]| {
        (
            runs.iter().copied().min().unwrap_or(0),
            runs.iter().copied().max().unwrap_or(0),
        )
    };
    let (named, whole): (Vec<_>, Vec<_>) = setting
        .units
        .iter()
        .zip(ran.runs.iter().copied())
        .partition(|(unit, _)| unit.tests.is_some());
    let mut parts = Vec::new();
    if named.is_empty() || !whole.is_empty() {
        let (least, most) = span(&whole.iter().map(|(_, runs)| *runs).collect::<Vec<_>>());
        let which = if named.is_empty() {
            "each program".to_owned()
        } else {
            format!("each of the {} program(s) run whole", whole.len())
        };
        parts.push(format!(
            "{which} ran {least} to {most} times, {}",
            rule(least)
        ));
    }
    if !named.is_empty() {
        let (least, most) = span(&named.iter().map(|(_, runs)| *runs).collect::<Vec<_>>());
        let tests: usize = named
            .iter()
            .map(|(unit, _)| unit.tests.as_ref().map_or(0, Vec::len))
            .sum();
        parts.push(format!(
            "the {tests} test(s) the change adds or edits, of {} program(s), each ran {least} to {most} times, alone: no run of their programs, which rules out no failure rate for one",
            named.len()
        ));
    }
    let mut lines = vec![format!(
        "{run} of {} round(s) of {} programs within {} min{spent}: {}{}",
        setting.rounds,
        setting.units.len(),
        setting.budget.as_secs() / 60,
        parts.join("; "),
        if left > 0 {
            format!("; {left} program(s) did not run, and start the next run")
        } else {
            String::new()
        },
    )];
    let weekly_least = weekly.runs.iter().copied().min().unwrap_or(0);
    lines.push(format!(
        "over the last {} days each program ran at least {weekly_least} times, {}{}",
        record::WINDOW,
        rule(weekly_least),
        match weekly.judged_from {
            None => format!(
                "; the floor of {} runs is judged in a run over every crate's programs",
                record::FLOOR
            ),
            Some(from) if today < from => format!(
                "; the floor of {} runs is judged from {from}, once the kept count spans the {} days",
                record::FLOOR,
                record::WINDOW
            ),
            Some(_) => String::new(),
        },
    ));
    lines
}

/// The programs of `units` that ran fewer than [`record::FLOOR`] times
/// over the window, as `weekly` holds them, once the kept count spans it
/// on `today`: a line each.
fn below_floor(units: &[Unit], weekly: &Weekly, today: atomos_conformance::Day) -> Vec<String> {
    if weekly.judged_from.is_none_or(|from| today < from) {
        return Vec::new();
    }
    units
        .iter()
        .zip(&weekly.runs)
        .filter(|(_, runs)| **runs < record::FLOOR)
        .map(|(unit, runs)| {
            format!(
                "flakes: {} {}: ran {runs} times over the last {} days, fewer than the floor of {}",
                unit.krate,
                unit.target,
                record::WINDOW,
                record::FLOOR
            )
        })
        .collect()
}

/// What the rounds `ran` as `setting` asked came to, each line said to
/// `say`: failed by a failure no row of the quarantine `entries` holds on
/// `today`, or by a program below the floor `weekly` holds; quarantined
/// where a row held a failure; passed otherwise, whether the rounds ran
/// whole or the budget ended them -- their numbers said either way.
fn judged(
    ran: &rounds::Ran,
    setting: &Setting<'_>,
    (entries, today): (&[Entry], atomos_conformance::Day),
    weekly: &Weekly,
    say: &mut dyn FnMut(&str),
) -> Outcome {
    // The rounds that ran, the one the budget ended among them where any
    // of its programs started.
    let run = ran.whole + u32::from(ran.cut.is_some_and(|(_, started)| started > 0));
    let (held, failures) = held(setting, ran, entries, today);
    for line in &held {
        say(&format!("  QUARANTINED  {line}"));
    }
    let lines = said(setting.units, &failures, run);
    for line in &lines {
        say(&format!("  FAIL  {line}"));
    }
    if !lines.is_empty() {
        say(
            "  -> each test named passes only under some conditions or in some order: run it again with the run's seed under the round's conditions (ATOMOS_FLAKES_SEED, ATOMOS_FLAKES_PROGRAMS, ATOMOS_FLAKES_ROWS, ATOMOS_FLAKES_ROUNDS), find what it depends on, and mend that -- never a retry or a longer wait",
        );
    }
    for line in measured(setting, ran, weekly, today) {
        say(&format!("flakes: {line}"));
    }
    let below = below_floor(setting.units, weekly, today);
    for line in &below {
        say(&format!("  FAIL  {line}"));
    }
    let mut why = Vec::new();
    if !lines.is_empty() {
        why.push(format!(
            "{} test(s) or program(s) failed in some rounds",
            lines.len()
        ));
    }
    if !below.is_empty() {
        why.push(format!(
            "{} program(s) ran fewer than {} times over the last {} days",
            below.len(),
            record::FLOOR,
            record::WINDOW
        ));
    }
    if !why.is_empty() {
        return Outcome::Failed(format!("flakes: {}", why.join(" and ")));
    }
    crate::verdict::outcome(Outcome::Passed, false, (!held.is_empty()).then_some(held))
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use atomos_conformance::lists::debt::Debt;
    use atomos_conformance::lists::identity::TestIdentity;
    use atomos_conformance::obsolete::inventory::{Edited, Inventory};
    use atomos_conformance::quarantine::{Captured, Entry, signature};
    use atomos_conformance::{Day, Tree};

    use super::bound::{Bound, Listed};
    use super::groups;
    use super::rounds::{self, Failure, Pressure, Unit};
    use super::{
        CHANGE_BUDGET, CHANGE_ROUNDS, Error, KEPT, RELEASE_BUDGET, Scope, Setting, Weekly, asked,
        below_floor, concluded, git, held, honoured, judged, kept_added, kept_count, listed,
        measured, narrowed, programs, pruned, repeated, repeating, scope, scoped, selection, stale,
        starving, units, whole_runs, workspace,
    };
    use crate::control_groups::Hierarchy;
    use crate::deadline::FLAKES_ROUNDS;
    use crate::model::Tier;
    use crate::run::Outcome;

    /// A unit of crate `krate`, target `target`.
    fn unit(krate: &str, target: &str) -> Unit {
        Unit {
            program: PathBuf::from(format!("/t/{krate}-{target}")),
            directory: PathBuf::from(format!("/w/crates/{krate}")),
            krate: krate.to_owned(),
            target: target.to_owned(),
            tests: None,
        }
    }

    /// Verifies: REQ-CI-655. Technique: equivalence partitioning over
    /// cargo's messages. Oracle: cargo's documented JSON messages -- a
    /// test profile's artifact with an executable is a program, named by
    /// its crate's directory and `<kind>/<name>`; anything else, a line
    /// that is no JSON among them, is passed over; each program once.
    #[test]
    fn the_programs_cargo_built_are_read_from_its_messages() {
        let artifact = |kind: &str, name: &str, test: bool, executable: &str| {
            format!(
                "{{\"reason\":\"compiler-artifact\",\"manifest_path\":\"/w/crates/atomos-a/Cargo.toml\",\
                 \"target\":{{\"kind\":[\"{kind}\"],\"name\":\"{name}\"}},\"profile\":{{\"test\":{test}}},\
                 \"executable\":{executable}}}\n"
            )
        };
        let messages = [
            artifact("lib", "atomos_a", true, "\"/t/atomos_a-1\""),
            artifact("test", "window", true, "\"/t/window-2\""),
            artifact("test", "window", true, "\"/t/window-2\""),
            artifact("lib", "atomos_a", false, "\"/t/libatomos_a.rlib\""),
            artifact("bin", "tool", true, "null"),
            "{\"reason\":\"build-finished\",\"success\":true}\n".to_owned(),
            "not JSON\n".to_owned(),
        ]
        .concat();
        assert_eq!(
            units(&messages),
            [
                Unit {
                    program: PathBuf::from("/t/atomos_a-1"),
                    directory: PathBuf::from("/w/crates/atomos-a"),
                    krate: "atomos-a".to_owned(),
                    target: "lib/atomos_a".to_owned(),
                    tests: None,
                },
                Unit {
                    program: PathBuf::from("/t/window-2"),
                    directory: PathBuf::from("/w/crates/atomos-a"),
                    krate: "atomos-a".to_owned(),
                    target: "test/window".to_owned(),
                    tests: None,
                },
            ]
        );
    }

    /// The scope of a change's tests: each program by its crate and its
    /// target, with what of it the change adds or edits.
    fn tests_of(programs: &[(&str, &str, Option<&[&str]>)]) -> Scope {
        Scope::Tests(edits_of(programs))
    }

    /// What a change edits of `programs`, each its crate, its target and
    /// the tests it names, or none where it runs whole.
    fn edits_of(programs: &[(&str, &str, Option<&[&str]>)]) -> BTreeMap<(String, String), Edited> {
        programs
            .iter()
            .map(|(krate, target, names)| {
                let what = names.map_or(Edited::Whole, |names| {
                    Edited::Tests(names.iter().map(|name| (*name).to_owned()).collect())
                });
                (((*krate).to_owned(), (*target).to_owned()), what)
            })
            .collect()
    }

    /// Verifies: REQ-CI-655, REQ-CI-6110. Technique: partition over the
    /// scopes. Oracle: the affected stage's selection -- the workspace
    /// less the crates out of scope, for a change's those that hold none
    /// of its tests, `--lib` only where a crate of the scope has a library.
    #[test]
    fn the_scope_is_selected_as_the_affected_stage_selects_it() {
        let root = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(root.path().join("crates/atomos-a/src")).expect("made");
        std::fs::write(root.path().join("crates/atomos-a/src/lib.rs"), "").expect("written");
        let all = [
            "atomos-a".to_owned(),
            "atomos-cli".to_owned(),
            "atomos-z".to_owned(),
        ];
        assert_eq!(
            selection(root.path(), &Scope::Every, &all),
            ["--workspace", "--lib", "--bins", "--tests"]
        );
        assert_eq!(
            selection(
                root.path(),
                &tests_of(&[
                    ("atomos-a", "lib/atomos_a", Some(&["tests::new"])),
                    ("atomos-a", "test/window", None)
                ]),
                &all
            ),
            [
                "--workspace",
                "--exclude",
                "atomos-cli",
                "--exclude",
                "atomos-z",
                "--lib",
                "--bins",
                "--tests"
            ]
        );
        assert_eq!(
            selection(
                root.path(),
                &Scope::Crates(vec!["atomos-a".to_owned()]),
                &all
            ),
            selection(
                root.path(),
                &tests_of(&[("atomos-a", "test/window", None)]),
                &all
            )
        );
        assert_eq!(
            selection(
                root.path(),
                &tests_of(&[("atomos-cli", "bin/atomos", Some(&["tests::new"]))]),
                &all
            ),
            [
                "--workspace",
                "--exclude",
                "atomos-a",
                "--exclude",
                "atomos-z",
                "--bins",
                "--tests"
            ]
        );
    }

    /// Verifies: REQ-CI-655. Technique: partition. Oracle: the crates are
    /// the directories of `crates/` with a manifest, in order; a missing
    /// directory is said.
    #[test]
    fn the_workspace_s_crates_are_its_directories_with_a_manifest() {
        let root = tempfile::tempdir().expect("a directory");
        assert!(matches!(
            workspace(root.path()),
            Err(super::Error::Read { .. })
        ));
        for (krate, manifest) in [("atomos-b", true), ("atomos-a", true), ("notes", false)] {
            let directory = root.path().join("crates").join(krate);
            std::fs::create_dir_all(&directory).expect("made");
            if manifest {
                std::fs::write(directory.join("Cargo.toml"), "").expect("written");
            }
        }
        assert_eq!(
            workspace(root.path()).ok(),
            Some(vec!["atomos-a".to_owned(), "atomos-b".to_owned()])
        );
    }

    /// Verifies: REQ-CI-659. Technique: partition over the list's rows.
    /// Oracle: specification -- a whole program its crate does not build,
    /// and a test its program does not list, are found; a crate out of
    /// the scope is not asked; a listing that fails is said.
    #[test]
    fn a_row_the_programs_do_not_bear_out_is_found() {
        let units = [
            unit("atomos-a", "lib/atomos_a"),
            unit("atomos-a", "test/whole"),
            unit("atomos-b", "test/grant"),
        ];
        let mut bound = Listed::new();
        bound.insert(
            ("atomos-a".to_owned(), "test/whole".to_owned()),
            Bound::Whole,
        );
        bound.insert(
            ("atomos-a".to_owned(), "test/gone".to_owned()),
            Bound::Whole,
        );
        bound.insert(
            ("atomos-a".to_owned(), "lib/atomos_a".to_owned()),
            Bound::Tests(vec!["kept".to_owned(), "gone".to_owned()]),
        );
        bound.insert(
            ("atomos-a".to_owned(), "test/unbuilt".to_owned()),
            Bound::Tests(vec!["one".to_owned()]),
        );
        bound.insert(
            ("atomos-b".to_owned(), "test/grant".to_owned()),
            Bound::Tests(vec!["x".to_owned()]),
        );
        bound.insert(
            ("atomos-c".to_owned(), "test/away".to_owned()),
            Bound::Whole,
        );
        let mut listing = |unit: &Unit| {
            if unit.krate == "atomos-b" {
                Err("it ended with status 101".to_owned())
            } else {
                Ok(BTreeSet::from(["kept".to_owned()]))
            }
        };
        assert_eq!(
            stale(&units, &bound, &mut listing),
            [
                "ci/machine-bound.tsv names atomos-a lib/atomos_a gone, which the program does not list: take it off",
                "ci/machine-bound.tsv names atomos-a test/gone, which the crate does not build: take it off",
                "atomos-b test/grant could not list its tests: it ended with status 101",
            ]
        );
    }

    /// Verifies: REQ-CI-566. Technique: boundary over the runs kept.
    /// Oracle: specification -- room is left for one more of the last
    /// five, the oldest go first, and nothing but a run's logs.
    #[test]
    fn the_logs_of_the_last_five_runs_are_kept() {
        let logs = tempfile::tempdir().expect("a directory");
        let names = [
            "20261220T000000Z",
            "20261221T000000Z",
            "20261222T000000Z",
            "20261223T000000Z",
            "20261224T000000Z",
            "20261225T000000Z",
            "notes",
        ];
        for name in names {
            std::fs::create_dir(logs.path().join(name)).expect("made");
        }
        pruned(logs.path());
        let mut left: Vec<String> = std::fs::read_dir(logs.path())
            .expect("read")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        left.sort();
        assert_eq!(left.len(), KEPT);
        assert_eq!(
            left,
            [
                "20261222T000000Z",
                "20261223T000000Z",
                "20261224T000000Z",
                "20261225T000000Z",
                "notes"
            ]
        );
        pruned(Path::new("/nonexistent/atomos-flakes"));
    }

    /// Verifies: REQ-CI-617. Technique: decision table over a row without
    /// and a row with a network of the program's own. Oracle:
    /// specification -- every program the rounds start is handed what
    /// ci/obsolete.tsv leaves out, as the driver hands it, after its own
    /// words: its thread count, and the tests only the machine's network
    /// serves skipped where the row gives it a network of its own.
    #[test]
    fn every_program_of_the_rounds_is_handed_what_ci_obsolete_leaves_out() {
        let handed = |name: &str| {
            (name == crate::obsolete::VARIABLE).then(|| "--skip\nplanted::old\n".to_owned())
        };
        let left_out = asked(Tier::Feature, &handed).expect("asked").left_out;
        assert_eq!(left_out, ["--skip", "planted::old"]);
        let units = window();
        let mut bound = Listed::new();
        bound.insert(
            ("atomos-a".to_owned(), "test/window".to_owned()),
            Bound::Tests(vec!["bound".to_owned()]),
        );
        let setting = Setting {
            left_out,
            ..judging_setting(&units, Path::new("/out"), bound)
        };
        let words = |row: usize| rounds::words(&setting, &units[0], &super::conditions::ROWS[row]);
        assert_eq!(
            words(1),
            (
                ["--test-threads=1", "--skip", "planted::old"]
                    .map(str::to_owned)
                    .to_vec(),
                false,
                false
            )
        );
        let (given, own_network, without_bound) = words(5);
        assert!(own_network && without_bound);
        assert!(
            given.ends_with(&["--skip", "bound", "--skip", "planted::old"].map(str::to_owned)),
            "{given:?}"
        );
    }

    /// Verifies: REQ-CI-655. Technique: decision table over the tier and
    /// the variables. Oracle: specification -- the release tier's 42
    /// rounds within five hours, any other's seven within twenty minutes,
    /// what a variable asks in their place, and a variable that asks
    /// nothing a count refused.
    #[test]
    fn a_run_s_rounds_and_budget_are_its_tier_s_unless_asked() {
        let none = |_: &str| None;
        let release = asked(Tier::Release, &none).expect("asked");
        assert_eq!(
            (release.rows.len(), release.rounds, release.budget),
            (7, FLAKES_ROUNDS, RELEASE_BUDGET)
        );
        assert_eq!((release.seed, release.programs), (None, None));
        assert!(!release.rows_named);
        let two = |name: &str| (name == "ATOMOS_FLAKES_ROWS").then(|| "7,2".to_owned());
        let named = asked(Tier::Release, &two).expect("asked");
        assert_eq!((named.rows, named.rows_named), (vec![7, 2], true));
        let change = asked(Tier::Feature, &none).expect("asked");
        assert_eq!(
            (change.rounds, change.budget),
            (CHANGE_ROUNDS, CHANGE_BUDGET)
        );
        let three = |name: &str| (name == "ATOMOS_FLAKES_ROUNDS").then(|| " 3 ".to_owned());
        assert_eq!(asked(Tier::Commit, &three).expect("asked").rounds, 3);
        let none_at_all = |name: &str| (name == "ATOMOS_FLAKES_ROUNDS").then(|| "0".to_owned());
        assert_eq!(
            asked(Tier::Feature, &none_at_all).map_err(|error| atomos_error::said(&error)),
            Err("ATOMOS_FLAKES_ROUNDS is \"0\", no count of rounds".to_owned())
        );
        let ninth = |name: &str| (name == "ATOMOS_FLAKES_ROWS").then(|| "9".to_owned());
        assert!(matches!(asked(Tier::Feature, &ninth), Err(Error::Row(_))));
    }

    /// Verifies: REQ-CI-657, REQ-CI-655. Technique: decision table over
    /// the variables a run gives. Oracle: specification -- the seed a run
    /// said is drawn from again, a blank one is none, and the programs
    /// named are each a crate and a target, a word that is none refused.
    #[test]
    fn a_failure_s_run_is_asked_again_by_its_seed_and_programs() {
        let given = |seed: &'static str, programs: &'static str| {
            move |name: &str| match name {
                "ATOMOS_FLAKES_SEED" => Some(seed.to_owned()),
                "ATOMOS_FLAKES_PROGRAMS" => Some(programs.to_owned()),
                _ => None,
            }
        };
        let again = asked(
            Tier::Release,
            &given(" c7294a49/20261224T150846Z\n", "atomos-camera test/window"),
        )
        .expect("asked");
        assert_eq!(again.seed.as_deref(), Some("c7294a49/20261224T150846Z"));
        assert_eq!(
            again.programs,
            Some(vec![("atomos-camera".to_owned(), "test/window".to_owned())])
        );
        let blank = asked(Tier::Release, &given(" ", "")).expect("asked");
        assert_eq!((blank.seed, blank.programs), (None, None));
        assert_eq!(
            programs(Some("atomos-a lib/atomos_a, atomos-b  test/x ")).ok(),
            Some(Some(vec![
                ("atomos-a".to_owned(), "lib/atomos_a".to_owned()),
                ("atomos-b".to_owned(), "test/x".to_owned())
            ]))
        );
        for wrong in [
            "atomos-a",
            "atomos-a window",
            "atomos-a test/x extra",
            "atomos-a lib/a,",
        ] {
            assert!(
                matches!(programs(Some(wrong)), Err(Error::Programs { .. })),
                "{wrong}"
            );
        }
        let units = vec![unit("atomos-a", "lib/atomos_a"), unit("atomos-b", "test/x")];
        let named = [("atomos-b".to_owned(), "test/x".to_owned())];
        assert_eq!(
            narrowed(units.clone(), Some(&named)).ok(),
            Some(vec![unit("atomos-b", "test/x")])
        );
        assert_eq!(narrowed(units.clone(), None).ok(), Some(units.clone()));
        let missing = [("atomos-c".to_owned(), "test/y".to_owned())];
        assert_eq!(
            narrowed(units, Some(&missing)).map_err(|error| atomos_error::said(&error)),
            Err(
                "ATOMOS_FLAKES_PROGRAMS names atomos-c test/y, which the scope does not build"
                    .to_owned()
            )
        );
    }

    /// The site and message of the cases' failure.
    const SITE: &str = "crates/atomos-a/tests/window.rs:10:5";

    /// A row of the quarantine holding `test` of atomos-a's `window` for
    /// `cause`, entered on the 23rd until the 30th.
    fn entry(test: &str, cause: &str) -> Entry {
        Entry {
            line: 3,
            test: TestIdentity::of(&format!("atomos-a/test/window/{test}")).expect("an identity"),
            signature: cause.to_owned(),
            failed: 3,
            runs: 42,
            condition: "the flakes stage's row 2".to_owned(),
            captured: Captured {
                commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
                failed: "a.log".to_owned(),
                passed: "b.log".to_owned(),
            },
            owner: "00-windowflakes".to_owned(),
            entered: Day::written("2026-12-23").expect("a day"),
            debt: Debt {
                until: Day::written("2026-12-30").expect("a day"),
                row: "M0.180".to_owned(),
                granted: None,
            },
        }
    }

    /// A failure of program 0 in `round`: of `test`, of `cause`, or the
    /// program's own where none is named.
    fn failure(test: Option<&str>, round: u32, cause: Option<&str>) -> Failure {
        Failure {
            unit: 0,
            test: test.map(str::to_owned),
            why: test.is_none().then(|| "ended by signal 9".to_owned()),
            cause: cause.map(str::to_owned),
            round,
            row: 1,
            pressure: Pressure::default(),
            log: PathBuf::from("/out/round-01/a.log"),
            windows: None,
        }
    }

    /// The one program of the cases, its file as cargo builds it, and the
    /// setting of rounds that ran it, `bound` its machine-bound rows.
    fn judging_setting<'a>(units: &'a [Unit], out: &Path, bound: Listed) -> Setting<'a> {
        Setting {
            units,
            rounds: 7,
            rows: vec![1, 2, 3, 4, 5, 6, 7],
            jobs: 1,
            unmeasured: Duration::from_hours(1),
            floor: Duration::from_hours(1),
            budget: CHANGE_BUDGET,
            seed: "judged".to_owned(),
            out: out.to_path_buf(),
            bound,
            enter: PathBuf::from("/bin/false"),
            starving: None,
            processors: 1,
            kept: Vec::new(),
            left_out: Vec::new(),
            placed: Vec::new(),
            told: crate::admission::Told::new(),
        }
    }

    /// The program of the cases: atomos-a's `window`, as cargo builds it.
    fn window() -> [Unit; 1] {
        [Unit {
            program: PathBuf::from("/t/window-0123abcd"),
            ..unit("atomos-a", "test/window")
        }]
    }

    /// Verifies: REQ-CI-781. Technique: partition -- a row whose proof ran
    /// on a commit of the base's history, and one whose proof ran beside
    /// it. Oracle: specification -- decision 0358: a run honours only the
    /// rows admitted, and says each it passes over.
    #[test]
    fn the_rows_a_run_honours_are_the_admitted_and_each_other_is_said() {
        let proven = tempfile::tempdir().expect("a directory of the test's own");
        crate::verdict::program::tests::held_with_proof(proven.path(), true);
        let mut said = Vec::new();
        let entries = honoured(proven.path(), Some("HEAD~1"), &mut |line| {
            said.push(line.to_owned());
        });
        assert_eq!(entries.len(), 1, "{said:?}");
        assert_eq!(entries[0].test.test, "closes");
        assert_eq!(said, Vec::<String>::new());
        let beside = tempfile::tempdir().expect("a directory of the test's own");
        crate::verdict::program::tests::held_with_proof(beside.path(), false);
        let entries = honoured(beside.path(), Some("HEAD~1"), &mut |line| {
            said.push(line.to_owned());
        });
        assert_eq!(entries, Vec::<Entry>::new());
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with("flakes: ")
                && said[0].contains("which is no commit of the base's history"),
            "{said:?}"
        );
    }

    /// Verifies: REQ-CI-456, REQ-CI-655. Technique: decision table over
    /// the runs failed, the cause, the row's day, a test the network's row
    /// left out and the program's own failure. Oracle: specification -- a
    /// test the quarantine holds in force that failed in some of its
    /// program's runs, of its row's cause alone, its line aside, is held
    /// and named with its row; one that failed in every run it ran in --
    /// the runs that left it out not counted -- of another cause, past its
    /// row's last day, a test no row names and a program's own failure stay
    /// failures.
    #[test]
    fn a_quarantined_test_failing_in_some_runs_is_held_and_no_other() {
        let units = window();
        let mut bound = Listed::new();
        bound.insert(
            ("atomos-a".to_owned(), "test/window".to_owned()),
            Bound::Tests(vec!["bound".to_owned()]),
        );
        let setting = judging_setting(&units, Path::new("/out"), bound);
        let cause = signature(SITE, "boom");
        let moved = signature("crates/atomos-a/tests/window.rs:12:5", "boom");
        let other = signature(SITE, "another");
        let rows = [
            entry("flaky", &cause),
            entry("broken", &cause),
            entry("caused", &cause),
            entry("bound", &cause),
        ];
        let failures = vec![
            failure(Some("flaky"), 2, Some(&cause)),
            failure(Some("flaky"), 9, Some(&moved)),
            failure(Some("broken"), 1, Some(&cause)),
            failure(Some("broken"), 2, Some(&cause)),
            failure(Some("broken"), 3, Some(&cause)),
            failure(Some("bound"), 1, Some(&cause)),
            failure(Some("bound"), 3, Some(&cause)),
            failure(Some("caused"), 3, Some(&other)),
            failure(Some("unlisted"), 4, Some(&cause)),
            failure(None, 5, None),
        ];
        let today = Day::written("2026-12-24").expect("a day");
        // Two runs: the flaky one failed in each.
        let twice = rounds::Ran {
            failures: failures.clone(),
            runs: vec![2],
            without_bound: vec![0],
            ..rounds::Ran::default()
        };
        let (lines, others) = held(&setting, &twice, &rows, today);
        assert_eq!(lines, Vec::<String>::new());
        assert_eq!(others, failures);
        // Three runs, the bound test left out of one: it failed in each
        // of the two it ran in.
        let thrice = rounds::Ran {
            runs: vec![3],
            without_bound: vec![1],
            ..twice
        };
        let (lines, others) = held(&setting, &thrice, &rows, today);
        assert_eq!(
            lines,
            [
                "flakes: atomos-a test/window flaky: failed in 2 of its 3 runs; in quarantine until 2026-12-30, mended by M0.180 (00-windowflakes)"
            ]
        );
        assert_eq!(others, failures[2..]);
        let past = Day::written("2026-12-31").expect("a day");
        assert_eq!(held(&setting, &thrice, &rows, past).1, failures);
        // A program that ran in no round holds nothing.
        let never = rounds::Ran {
            runs: Vec::new(),
            without_bound: Vec::new(),
            ..thrice
        };
        assert_eq!(held(&setting, &never, &rows, today).1, failures);
    }

    /// Verifies: REQ-CI-456, REQ-CI-677, REQ-CI-655. Technique: decision
    /// table over what the rounds came to. Oracle: specification -- a
    /// failure no row holds fails the job, a held one alone quarantines it
    /// (the run's exit 2), a budget that ended the rounds passes it and
    /// says the rounds and runs it made -- quarantined beside a held one,
    /// a failure in a round before still a failure -- and rounds run whole
    /// with nothing failed pass it; the numbers are said every time.
    #[test]
    fn the_job_is_judged_by_what_its_rounds_came_to() {
        let units = window();
        let setting = judging_setting(&units, Path::new("/out"), Listed::new());
        let cause = signature(SITE, "boom");
        let rows = [entry("flaky", &cause)];
        let today = Day::written("2026-12-24").expect("a day");
        let young = Weekly {
            runs: vec![7],
            judged_from: Some(today.plus(3)),
        };
        let judge = |ran: &rounds::Ran| {
            let mut lines = Vec::new();
            let outcome = judged(ran, &setting, (&rows, today), &young, &mut |line| {
                lines.push(line.to_owned());
            });
            (outcome, lines)
        };
        let whole = rounds::Ran {
            whole: 7,
            runs: vec![7],
            without_bound: vec![0],
            ..rounds::Ran::default()
        };
        let (outcome, lines) = judge(&whole);
        assert_eq!(outcome, Outcome::Passed);
        assert_eq!(
            lines,
            [
                "flakes: 7 of 7 round(s) of 1 programs within 20 min: each program ran 7 to 7 times, which rules out a failure rate above 43 % for a program that never failed (the rule of three, 95 %)",
                "flakes: over the last 7 days each program ran at least 7 times, which rules out a failure rate above 43 % for a program that never failed (the rule of three, 95 %); the floor of 7 runs is judged from 2026-12-27, once the kept count spans the 7 days",
            ]
        );
        let flaky = rounds::Ran {
            failures: vec![failure(Some("flaky"), 2, Some(&cause))],
            ..whole.clone()
        };
        let (outcome, lines) = judge(&flaky);
        let quarantined = "flakes: atomos-a test/window flaky: failed in 1 of its 7 runs; in quarantine until 2026-12-30, mended by M0.180 (00-windowflakes)";
        assert_eq!(
            outcome,
            Outcome::Quarantined {
                tests: vec![quarantined.to_owned()],
                skips: Vec::new(),
            }
        );
        assert_eq!(lines[0], format!("  QUARANTINED  {quarantined}"));
        let failed = rounds::Ran {
            failures: vec![
                failure(Some("flaky"), 2, Some(&cause)),
                // Starved under row 7: its windows' seed said with it.
                Failure {
                    row: 7,
                    windows: Some("judged/7.1".to_owned()),
                    ..failure(Some("other"), 3, Some(&cause))
                },
            ],
            ..whole.clone()
        };
        let (outcome, lines) = judge(&failed);
        assert_eq!(
            outcome,
            Outcome::Failed("flakes: 1 test(s) or program(s) failed in some rounds".to_owned())
        );
        assert!(
            lines[1]
                .starts_with("  FAIL  flakes: atomos-a test/window other\tin 1 of 7 rounds: 3 ("),
            "{lines:#?}"
        );
        assert!(
            lines[1].contains(&format!("\tits cause: {cause}\tits log: ")),
            "{lines:#?}"
        );
        assert!(
            lines[1].contains("; its windows drawn from \"judged/7.1\")"),
            "{lines:#?}"
        );
        // Ended by the budget in the fourth round, its program started:
        // four rounds ran, and the job passes but for the held test.
        let cut = rounds::Ran {
            whole: 3,
            cut: Some((4, 1)),
            runs: vec![4],
            ..flaky.clone()
        };
        let (outcome, lines) = judge(&cut);
        assert_eq!(
            outcome,
            Outcome::Quarantined {
                tests: vec![quarantined.replace("of its 7", "of its 4")],
                skips: Vec::new(),
            }
        );
        assert!(
            lines[1].starts_with(
                "flakes: 4 of 7 round(s) of 1 programs within 20 min, the budget spent after 1 of round 4's programs: each program ran 4 to 4 times, which rules out a failure rate above 75 %"
            ),
            "{lines:#?}"
        );
        let (outcome, _) = judge(&rounds::Ran {
            failures: Vec::new(),
            ..cut.clone()
        });
        assert_eq!(outcome, Outcome::Passed);
    }

    /// Verifies: REQ-CI-677, REQ-CI-6110. Technique: partition of the
    /// programs by whether a change's tests are handed them by name --
    /// all named, named beside whole. Oracle: specification -- only a
    /// program's whole runs are counted: the run's line names how often
    /// the change's tests ran and rules out no failure rate for their
    /// programs, a whole program's runs are said with the rate they rule
    /// out, and the kept count is given the whole programs' runs alone.
    #[test]
    fn only_a_program_s_whole_runs_count() {
        let named = Unit {
            tests: Some(vec!["tests::one".to_owned(), "tests::two".to_owned()]),
            ..window()[0].clone()
        };
        let whole = unit("atomos-b", "test/whole");
        let today = Day::written("2026-12-24").expect("a day");
        let weekly = Weekly {
            runs: vec![0, 7],
            judged_from: None,
        };
        let ran = rounds::Ran {
            whole: 7,
            runs: vec![7, 6],
            ..rounds::Ran::default()
        };
        let only_named = [named.clone()];
        let lines = measured(
            &judging_setting(&only_named, Path::new("/out"), Listed::new()),
            &ran,
            &weekly,
            today,
        );
        assert_eq!(
            lines[0],
            "7 of 7 round(s) of 1 programs within 20 min: the 2 test(s) the change adds or edits, of 1 program(s), each ran 7 to 7 times, alone: no run of their programs, which rules out no failure rate for one"
        );
        let both = [named, whole];
        let lines = measured(
            &judging_setting(&both, Path::new("/out"), Listed::new()),
            &ran,
            &weekly,
            today,
        );
        assert_eq!(
            lines[0],
            "7 of 7 round(s) of 2 programs within 20 min: each of the 1 program(s) run whole ran 6 to 6 times, which rules out a failure rate above 50 % for a program that never failed (the rule of three, 95 %); the 2 test(s) the change adds or edits, of 1 program(s), each ran 7 to 7 times, alone: no run of their programs, which rules out no failure rate for one"
        );
        assert_eq!(
            whole_runs(&both, &[vec![3, 4], vec![2, 4]]),
            [vec![0, 0], vec![2, 4]]
        );
    }

    /// Verifies: REQ-CI-677, REQ-CI-655. Technique: boundary over a budget
    /// spent before a round began. Oracle: specification -- the rounds
    /// that ran are counted and a failure in them still fails the job; a
    /// run that started no program passes, saying its programs start the
    /// next run.
    #[test]
    fn a_budget_spent_before_a_round_says_what_ran_and_what_waits() {
        let units = window();
        let setting = judging_setting(&units, Path::new("/out"), Listed::new());
        let cause = signature(SITE, "boom");
        let today = Day::written("2026-12-24").expect("a day");
        let young = Weekly {
            runs: vec![3],
            judged_from: Some(today.plus(3)),
        };
        let judge = |ran: &rounds::Ran| {
            let mut lines = Vec::new();
            let outcome = judged(ran, &setting, (&[], today), &young, &mut |line| {
                lines.push(line.to_owned());
            });
            (outcome, lines)
        };
        // Spent before the fourth round began: three ran, the program's
        // failure in the third said as of three; a program never run is
        // said to start the next run.
        let unbegun = rounds::Ran {
            whole: 3,
            cut: Some((4, 0)),
            runs: vec![3],
            failures: vec![failure(Some("other"), 3, Some(&cause))],
            ..rounds::Ran::default()
        };
        let (outcome, lines) = judge(&unbegun);
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert!(lines[0].contains("\tin 1 of 3 rounds: "), "{lines:#?}");
        assert!(
            lines[2].contains(
                ", the budget spent before round 4 began: each program ran 3 to 3 times, which rules out no failure rate"
            ),
            "{lines:#?}"
        );
        let none = rounds::Ran {
            cut: Some((1, 0)),
            runs: vec![0],
            ..rounds::Ran::default()
        };
        let (outcome, lines) = judge(&none);
        assert_eq!(outcome, Outcome::Passed);
        assert!(
            lines[0].ends_with("; 1 program(s) did not run, and start the next run"),
            "{lines:#?}"
        );
    }

    /// Verifies: REQ-CI-677. Technique: boundary over a program's runs of
    /// the week and the kept count's age. Oracle: specification -- once the
    /// count spans the seven days, a program run fewer than seven times
    /// over them fails the job, named with its runs; before, none is judged.
    #[test]
    fn a_program_below_the_floor_fails_once_the_count_spans_the_week() {
        let units = [unit("atomos-a", "test/a"), unit("atomos-b", "lib/b")];
        let today = Day::written("2026-12-24").expect("a day");
        let weekly = Weekly {
            runs: vec![7, 6],
            judged_from: Some(today),
        };
        // A change's run is not judged by the floor.
        assert_eq!(
            below_floor(
                &units,
                &Weekly {
                    judged_from: None,
                    ..weekly.clone()
                },
                today
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            below_floor(&units, &weekly, today),
            ["flakes: atomos-b lib/b: ran 6 times over the last 7 days, fewer than the floor of 7"]
        );
        assert_eq!(
            below_floor(&units, &weekly, today.plus(-1)),
            Vec::<String>::new()
        );
        let setting = judging_setting(&units, Path::new("/out"), Listed::new());
        let whole = rounds::Ran {
            whole: 7,
            runs: vec![7, 6],
            without_bound: vec![0, 0],
            ..rounds::Ran::default()
        };
        let mut lines = Vec::new();
        let outcome = judged(&whole, &setting, (&[], today), &weekly, &mut |line| {
            lines.push(line.to_owned());
        });
        assert_eq!(
            outcome,
            Outcome::Failed(
                "flakes: 1 program(s) ran fewer than 7 times over the last 7 days".to_owned()
            )
        );
        assert_eq!(
            lines.last().map(String::as_str),
            Some(
                "  FAIL  flakes: atomos-b lib/b: ran 6 times over the last 7 days, fewer than the floor of 7"
            )
        );
        assert!(
            !lines[1].contains("is judged "),
            "the floor judged today: {lines:#?}"
        );
        let mut lines = Vec::new();
        let change = Weekly {
            judged_from: None,
            ..weekly
        };
        let outcome = judged(&whole, &setting, (&[], today), &change, &mut |line| {
            lines.push(line.to_owned());
        });
        assert_eq!(outcome, Outcome::Passed);
        assert!(
            lines[1]
                .ends_with("; the floor of 7 runs is judged in a run over every crate's programs"),
            "{lines:#?}"
        );
    }

    /// Verifies: REQ-CI-677. Technique: fault injection over the kept
    /// count's file. Oracle: specification -- none is a count begun today,
    /// one written is read back, and one that cannot be read, is out of its
    /// form or cannot be written is an error that names it.
    #[test]
    fn the_kept_count_is_read_and_written_whole() {
        let root = tempfile::tempdir().expect("a directory");
        let today = Day::written("2026-12-25").expect("a day");
        let path = root.path().join(super::record::FILE);
        let begun = kept_count(&path, today).expect("begun");
        assert_eq!(begun, super::record::Record::begun(today));
        let units = [unit("atomos-a", "test/a")];
        let added = kept_added(&path, &units, &[vec![1; 7]], today).expect("added");
        assert_eq!(kept_count(&path, today).ok(), Some(added.clone()));
        // A second run adds to what the first wrote, read again.
        let again = kept_added(&path, &units, &[vec![1; 7]], today).expect("added");
        assert_eq!(again.counts(&units, today), [vec![2; 7]]);
        let mut left: Vec<String> = std::fs::read_dir(root.path())
            .expect("read")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, ["runs.tsv", "runs.tsv.lock"]);
        std::fs::write(&path, "a line\n").expect("written");
        assert!(matches!(kept_count(&path, today), Err(Error::Record(_))));
        assert!(matches!(
            kept_added(&path, &units, &[vec![1; 7]], today),
            Err(Error::Record(_))
        ));
        assert!(matches!(
            kept_count(root.path(), today),
            Err(Error::Read { .. })
        ));
        assert_eq!(
            kept_added(
                &root.path().join("none/runs.tsv"),
                &units,
                &[vec![1; 7]],
                today
            )
            .map_err(|error| atomos_error::said(&error))
            .err()
            .map(|said| said.starts_with("the flakes stage's kept count ")),
            Some(true)
        );
    }

    /// Verifies: REQ-CI-657. Technique: partition over the rows asked and
    /// where the job runs. Oracle: specification -- the starved row's
    /// groups are laid only where a row asked starves, and a job outside a
    /// delegated scope is refused then; a job among a person's apps is
    /// refused whatever the rows.
    #[test]
    fn the_groups_are_laid_only_where_a_row_starves() {
        let manager = "user.slice/user-1000.slice/user@1000.service";
        let placed = |slice: &str| {
            let root = tempfile::tempdir().expect("a directory");
            let hierarchy = Hierarchy {
                mount: root.path().join("cgroup"),
                processes: root.path().join("proc"),
            };
            let group = format!("{manager}/{slice}/run-p41-i42.scope");
            std::fs::create_dir_all(hierarchy.mount.join(&group)).expect("made");
            std::fs::write(
                hierarchy.mount.join(&group).join("cgroup.controllers"),
                "memory pids\n",
            )
            .expect("written");
            std::fs::create_dir_all(hierarchy.processes.join("41")).expect("made");
            std::fs::write(
                hierarchy.processes.join("41/cgroup"),
                format!("0::/{group}\n"),
            )
            .expect("written");
            (root, hierarchy)
        };
        let (_kept, run) = placed("atomos.slice/atomos-l.slice");
        assert_eq!(starving(&[1, 2, 6], &run, 41).ok(), Some(None));
        assert!(matches!(
            starving(&[1, 7], &run, 41),
            Err(groups::Error::Undelegated { .. })
        ));
        let (_kept, apps) = placed("app.slice");
        assert!(matches!(
            starving(&[1, 2, 6], &apps, 41),
            Err(groups::Error::AmongApps { .. })
        ));
    }

    /// Verifies: REQ-CI-655. Technique: decision table over what the work
    /// came to. Oracle: specification -- an outcome stands, the run's end
    /// cancels the job, and an error fails it, said whole.
    #[test]
    fn the_job_s_outcome_is_what_its_work_came_to() {
        let mut said = Vec::new();
        let mut say = |line: &str| said.push(line.to_owned());
        assert_eq!(concluded(Ok(Outcome::Passed), &mut say), Outcome::Passed);
        assert_eq!(
            concluded(Err(Error::Ran(rounds::Error::Interrupted(15))), &mut say),
            Outcome::Cancelled
        );
        let baseless = crate::base::Baseless::Unknown("main".to_owned());
        let remedy = baseless.remedy();
        let failed = concluded(Err(Error::Baseless(baseless)), &mut say);
        let why = "flakes: the change has no base to compare with: ATOMOS_AFFECTED_BASE names main, \
                   which is no commit of the repository";
        assert_eq!(failed, Outcome::Failed(why.to_owned()));
        assert_eq!(
            said,
            [
                format!("  FAIL  {why}"),
                format!("        \u{2192} {remedy}")
            ]
        );
    }

    /// Verifies: REQ-CI-654. Technique: partition over what the
    /// quarantine's reader answered. Oracle: specification -- the rows
    /// read are honoured; where a reason kept them all from the run, none
    /// is, and the reason is said.
    #[test]
    fn the_quarantine_honours_its_rows_or_says_why_it_honours_none() {
        let mut said = Vec::new();
        let read = super::honoured_of(Ok((Vec::new(), Vec::new())), &mut |line: &str| {
            said.push(line.to_owned());
        });
        assert!(read.is_empty() && said.is_empty());
        let baseless = crate::base::Baseless::Undeveloped;
        let why = baseless.reported();
        let read = super::honoured_of(Err(baseless.into()), &mut |line: &str| {
            said.push(line.to_owned());
        });
        assert_eq!(read, Vec::new());
        assert_eq!(
            said,
            [format!(
                "flakes: the quarantine honoured no row, each failure judged strictly: {why}"
            )]
        );
    }

    /// Verifies: REQ-CI-6121. Technique: partition -- a program asked to
    /// list its tests handed the loader's path, and handed none where its
    /// caller has one of its own. Oracle: specification -- the listing is
    /// handed what every program the stage starts is handed, and never the
    /// caller's path: a program that finds its libraries only on the path
    /// lists its tests, as under `cargo test`.
    #[test]
    fn a_program_asked_for_its_tests_is_handed_what_every_program_is() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let program = directory.path().join("lists");
        atomos_testkit::executable::write(
            &program,
            "#!/bin/sh
[ \"${LD_LIBRARY_PATH-}\" = /t/linked ] && echo 'found: test'
exit 0
",
            0o755,
        );
        let unit = Unit {
            program,
            directory: directory.path().to_owned(),
            krate: "atomos-a".to_owned(),
            target: "test/a".to_owned(),
            tests: None,
        };
        let handed = [(
            crate::admission::LIBRARY_PATH,
            std::ffi::OsString::from("/t/linked"),
        )];
        assert_eq!(
            listed(&unit, &handed, &crate::admission::Told::new()).expect("listed"),
            BTreeSet::from(["found".to_owned()])
        );
        assert_eq!(
            listed(&unit, &[], &crate::admission::Told::new()).expect("listed"),
            BTreeSet::new()
        );
    }

    /// Verifies: REQ-CI-656, REQ-CI-659. Technique: fault injection, a
    /// program that cannot start and one that refuses. Oracle: the error
    /// names what was asked and why it could not answer.
    #[test]
    fn a_question_that_cannot_be_answered_is_named() {
        assert!(matches!(
            git(Path::new("/nonexistent/atomos"), &["status"]),
            Err(Error::Git { .. })
        ));
        // Git started, and refused what it was asked: a command it has not.
        let refused = git(Path::new("/"), &["atomos-no-such-command"]);
        assert!(
            matches!(
                &refused,
                Err(Error::Refused { arguments, status: 1, said })
                    if arguments == "atomos-no-such-command" && !said.is_empty()
            ),
            "{refused:?}"
        );
        let missing = Unit {
            program: PathBuf::from("/nonexistent/atomos-test"),
            directory: PathBuf::from("/"),
            krate: "atomos-a".to_owned(),
            target: "test/a".to_owned(),
            tests: None,
        };
        assert!(matches!(
            listed(&missing, &[], &crate::admission::Told::new()),
            Err(Error::Listing { .. })
        ));
        let refusing = Unit {
            program: PathBuf::from("/bin/false"),
            ..missing
        };
        assert_eq!(
            listed(&refusing, &[], &crate::admission::Told::new())
                .map_err(|error| atomos_error::said(&error)),
            Err("/bin/false ended with status 1 asked for its tests".to_owned())
        );
    }

    /// Verifies: REQ-CI-6110. Technique: equivalence partitioning over a
    /// program cargo built -- of a change's tests by name, of a change
    /// whose trials are not all named, of none of them -- a program of
    /// the scope cargo did not build, and every crate's scope. Oracle:
    /// specification -- a change's scope runs only the programs that hold
    /// its tests, each handed them by name or run whole, each said with how
    /// many; one not built is said, never passed over; every crate's scope
    /// runs every program whole.
    #[test]
    fn a_change_s_scope_runs_the_programs_of_its_tests_handing_them_their_names() {
        let built = vec![
            unit("atomos-a", "lib/atomos_a"),
            unit("atomos-a", "test/window"),
            unit("atomos-a", "test/other"),
            unit("atomos-b", "test/x"),
        ];
        let scope = tests_of(&[
            (
                "atomos-a",
                "lib/atomos_a",
                Some(&["tests::one", "tests::two"]),
            ),
            ("atomos-a", "test/window", None),
            ("atomos-c", "test/gone", Some(&["z"])),
            ("atomos-c", "test/table", None),
        ]);
        let heard = |scope: &Scope| {
            let mut said = Vec::new();
            let kept = scoped(built.clone(), scope, &mut |line| said.push(line.to_owned()));
            (kept, said)
        };
        let (kept, said) = heard(&scope);
        assert_eq!(
            kept,
            [
                Unit {
                    tests: Some(vec!["tests::one".to_owned(), "tests::two".to_owned()]),
                    ..unit("atomos-a", "lib/atomos_a")
                },
                unit("atomos-a", "test/window"),
            ]
        );
        assert_eq!(
            said,
            [
                "flakes: atomos-a lib/atomos_a: 2 of its tests repeated: tests::one tests::two",
                "flakes: atomos-a test/window: every test repeated: its trials are not all named by a literal, and its files changed",
                "flakes: atomos-c test/gone: 1 test(s) added or edited, but cargo built no such program: not repeated",
                "flakes: atomos-c test/table: its files changed, but cargo built no such program: not repeated",
            ]
        );
        let (every, none) = heard(&Scope::Every);
        assert_eq!(every, built);
        assert_eq!(none, Vec::<String>::new());
    }

    /// Verifies: REQ-CI-6110. Technique: partition of a scope by the
    /// programs it hands tests by name and those it runs whole. Oracle:
    /// specification -- the scope's line says the tests named and of how
    /// many programs, and how many programs run whole, each where there
    /// are any.
    #[test]
    fn a_scope_says_what_it_repeats_by_name_and_whole() {
        let said = |programs: &[(&str, &str, Option<&[&str]>)]| repeating(&edits_of(programs));
        assert_eq!(
            said(&[("atomos-a", "lib/atomos_a", Some(&["one", "two"]))]),
            "2 test(s) of 1 program(s)"
        );
        assert_eq!(
            said(&[("atomos-a", "test/window", None)]),
            "every test of 1 program(s) whose trials are not all named"
        );
        assert_eq!(
            said(&[
                ("atomos-a", "lib/atomos_a", Some(&["one"])),
                ("atomos-a", "test/window", None),
            ]),
            "1 test(s) of 1 program(s), and every test of 1 program(s) whose trials are not all named"
        );
    }

    /// Verifies: REQ-CI-6110, REQ-CI-617. Technique: decision table over a
    /// program handed its tests by name or run whole, under a row without
    /// and a row with a network of its own. Oracle: specification --
    /// libtest's and the test harness's `--exact` and filters: a program
    /// of a change's tests is handed them by their full names after
    /// `--exact`, beside its thread count, the machine-bound tests skipped
    /// where its row gives it a network of its own, and what ci/obsolete.tsv
    /// leaves out; a program run whole is handed no name.
    #[test]
    fn a_program_of_a_change_s_tests_is_handed_them_by_name_with_exact() {
        let named = [Unit {
            tests: Some(vec!["tests::one".to_owned(), "bound".to_owned()]),
            ..window()[0].clone()
        }];
        let mut bound = Listed::new();
        bound.insert(
            ("atomos-a".to_owned(), "test/window".to_owned()),
            Bound::Tests(vec!["bound".to_owned()]),
        );
        let setting = Setting {
            left_out: vec!["--skip".to_owned(), "planted::old".to_owned()],
            ..judging_setting(&named, Path::new("/out"), bound)
        };
        let words =
            |of: &Unit, row: usize| rounds::words(&setting, of, &super::conditions::ROWS[row]).0;
        assert_eq!(
            words(&named[0], 1),
            [
                "--test-threads=1",
                "--exact",
                "tests::one",
                "bound",
                "--skip",
                "planted::old"
            ]
            .map(str::to_owned)
        );
        let networked = words(&named[0], 5);
        assert!(
            networked.ends_with(
                &[
                    "--exact",
                    "tests::one",
                    "bound",
                    "--skip",
                    "bound",
                    "--skip",
                    "planted::old"
                ]
                .map(str::to_owned)
            ),
            "{networked:?}"
        );
        assert_eq!(
            words(&window()[0], 1),
            ["--test-threads=1", "--skip", "planted::old"].map(str::to_owned)
        );
    }

    /// The inventory of the files `files`.
    fn inventory(files: &[(&str, &str)]) -> Inventory {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, *text);
        }
        Inventory::read(&tree)
    }

    /// Verifies: REQ-CI-6110. Technique: equivalence partitioning over a
    /// test a change adds -- run by default, `#[ignore]`d, a trial of
    /// `Test::ignored` -- and a program left none. Oracle: specification
    /// -- the tests repeated are those added or edited that a round runs,
    /// by their programs as cargo names them; one `#[ignore]`d is none of
    /// them, nor is a program left none.
    #[test]
    fn the_tests_repeated_are_those_added_or_edited_that_a_round_runs() {
        let base = inventory(&[("crates/atomos-a/src/lib.rs", "#[test]\nfn kept() {}\n")]);
        let tree = inventory(&[
            (
                "crates/atomos-a/src/lib.rs",
                "#[test]\nfn kept() {}\n#[test]\nfn added() {}\n\
                 #[test]\n#[ignore = \"an oracle\"]\nfn consulted() {}\n",
            ),
            (
                "crates/atomos-a/tests/oracle.rs",
                "#[test]\n#[ignore]\nfn only_ignored() {}\n",
            ),
            (
                "crates/atomos-a/tests/window.rs",
                "fn main() {\n    run(vec![\n        Test::new(\"drawn\", drawn),\n        \
                 Test::ignored(\"measured\", \"a measurement\", measured),\n    ]);\n}\n\
                 fn drawn() {}\nfn measured() {}\n",
            ),
        ]);
        let tests =
            |names: &[&str]| Edited::Tests(names.iter().map(|name| (*name).to_owned()).collect());
        assert_eq!(
            repeated(&tree, &base),
            BTreeMap::from([
                (
                    ("atomos-a".to_owned(), "lib/atomos_a".to_owned()),
                    tests(&["added"])
                ),
                (
                    ("atomos-a".to_owned(), "test/window".to_owned()),
                    tests(&["drawn"])
                ),
            ])
        );
        assert_eq!(repeated(&tree, &tree), BTreeMap::new());
    }

    /// Verifies: REQ-CI-6110, REQ-CI-655. Technique: scenario over a
    /// repository of the test's own -- a test edited in a commit since the
    /// base, one added in a file not tracked yet, one edited in its
    /// documentation alone, a crate changed in a comment alone, and no
    /// change. Oracle: specification -- stage 2's scope is the tests the
    /// change adds or edits, read from the working tree against the base;
    /// a change of no test repeats nothing, said by name; the release
    /// tier's scope is every crate's.
    #[test]
    fn a_change_s_scope_is_the_tests_it_adds_or_edits() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let git = |arguments: &[&str]| {
            let said = atomos_testkit::run::Run::new("git")
                .args([
                    "-c",
                    "user.name=tests",
                    "-c",
                    "user.email=",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(arguments)
                .current_dir(root)
                .env_remove("GIT_DIR")
                .env_remove("GIT_INDEX_FILE")
                .timeout(atomos_testkit::timeout::Timeout::Start)
                .output()
                .expect("git ran");
            assert!(said.status.success(), "git {arguments:?}: {said:?}");
        };
        let write = |path: &str, text: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, text).expect("written");
        };
        write("crates/atomos-a/Cargo.toml", "");
        write("crates/atomos-b/Cargo.toml", "");
        write(
            "crates/atomos-a/src/lib.rs",
            "mod fresh;\n/// Old.\n#[test]\nfn documented() {}\n#[test]\nfn edited() { assert!(true); }\n",
        );
        write("crates/atomos-b/src/lib.rs", "#[test]\nfn untouched() {}\n");
        git(&["init", "-q", "-b", "work"]);
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", "the base"]);
        write(
            "crates/atomos-a/src/lib.rs",
            "mod fresh;\n/// New.\n#[test]\nfn documented() {}\n#[test]\nfn edited() { assert!(false); }\n",
        );
        git(&["commit", "-q", "-a", "-m", "an edit"]);
        write("crates/atomos-a/src/fresh.rs", "#[test]\nfn added() {}\n");
        let program = ("atomos-a".to_owned(), "lib/atomos_a".to_owned());
        let tests =
            |names: &[&str]| Edited::Tests(names.iter().map(|name| (*name).to_owned()).collect());
        let commit = |name: &str| super::git(root, &["rev-parse", name]).expect("a commit");
        assert_eq!(
            scope(root, Tier::Feature, Some("HEAD~1")).map_err(|error| atomos_error::said(&error)),
            Ok((
                Scope::Tests(BTreeMap::from([(
                    program.clone(),
                    tests(&["edited", "fresh::added"])
                )])),
                format!(
                    "the tests added or edited since the base ({}, HEAD~1 as ATOMOS_AFFECTED_BASE \
                     names it): 2 test(s) of 1 program(s)",
                    commit("HEAD~1").trim()
                )
            ))
        );
        assert_eq!(
            scope(root, Tier::Commit, Some("HEAD"))
                .ok()
                .map(|(scope, _)| scope),
            Some(Scope::Tests(BTreeMap::from([(
                program,
                tests(&["fresh::added"])
            )])))
        );
        assert_eq!(
            scope(root, Tier::Release, Some("HEAD"))
                .ok()
                .map(|(scope, _)| scope),
            Some(Scope::Every)
        );
        std::fs::remove_file(root.join("crates/atomos-a/src/fresh.rs")).expect("removed");
        write(
            "crates/atomos-b/src/lib.rs",
            "// A note.\n#[test]\nfn untouched() {}\n",
        );
        assert_eq!(
            scope(root, Tier::Feature, Some("HEAD")).map_err(|error| atomos_error::said(&error)),
            Ok((
                Scope::Nothing,
                format!(
                    "no test is added or edited since the base ({}, HEAD as ATOMOS_AFFECTED_BASE \
                     names it): stage 3 repeats every test",
                    commit("HEAD").trim()
                )
            ))
        );
    }
}

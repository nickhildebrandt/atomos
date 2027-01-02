// SPDX-License-Identifier: Apache-2.0

//! The flakes stage's job (CONTRIBUTING §10, roadmap M0.100, measurement
//! 0154; ported from `ci/legacy.sh`'s `stage_flakes` and `ci/flakes.py`,
//! decision 0200): the L1-L2 test programs of its scope run again and
//! again, each round under another row of the conditions
//! ([`conditions`]), so that a test that passes only now and then fails
//! here, before it costs another block's gate.
//!
//! **The scope, by the tier** (archreview-r41 R41-4, the block flakesbase;
//! widened by the block raceclasses2, roadmap M0.100):
//!
//! - **Stage 2 (and a named run)**: only the tests the change adds or
//!   edits (archreview-r93 R93-8, REQ-CI-6110): they alone can become
//!   unsteady by this change; stage 3 repeats every test. The change is
//!   what changed since the base the driver gives every stage
//!   ([`crate::base::resolved`], `ATOMOS_AFFECTED_BASE`), or is not
//!   tracked yet; the crates it touches -- a file of a member's directory,
//!   as the workspace's manifests lay it ([`crate::touched::members`]) --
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
//!   Not the tests of the crates that depend on a changed one: the scope
//!   stays the tests the change adds or edits (the coordinator, 2026-12-30,
//!   on the block raceclasses2's widening) -- R93-8's narrow scope is the
//!   later ruling and made for speed, and what a changed product file does
//!   to unchanged tests the flakes stage finds after the landing, under the
//!   same rows.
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
//!   and how many of its rows had no round and which ([`cut_said`]), as
//!   its note in the summary and the run's events
//!   ([`crate::inputs::NOTE`]): twelve rows that do not fit a change's
//!   budget are named, never answered by a raised bound. In
//!   a run over every crate's programs (stage 3), a program run fewer than
//!   [`record::FLOOR`] times over the last seven days fails the stage, once
//!   the count spans them.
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
//! `cargo xtask __flakes enter` ([`enter`]), which sets the round's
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
pub mod places;
pub mod record;
pub mod rounds;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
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
use crate::touched::{self, Package};

/// The rounds of a change's repetition in stage 2: one a row, so that each
/// condition meets each test once: a test that fails every fifth run fails
/// here, and one that fails at random one run in five with a chance of
/// 1 - 0.8^12, 93 % -- a number named, until the shared history of the
/// tests' durations (01-durationhistory) can size it.
pub const CHANGE_ROUNDS: u32 = 12;

const _: () = assert!(CHANGE_ROUNDS as usize == conditions::ROWS.len());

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

atomos_error::error! {
    /// Why the stage could not run.
    #[derive(Debug)]
    pub enum Error {
        /// What a pass its budget cut did not reach could not be said as its
        /// note ([`crate::inputs::NOTE`]).
        #[error("what the rounds did not reach could not be said as the job's note")]
        Unnoted(#[source] std::io::Error),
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
            source: atomos_syscall_process::supervision::Error,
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
        /// The workspace's crates could not be read from its manifests.
        #[error("the workspace's manifests could not be read")]
        Members(#[source] touched::Error),
        /// The directory of the run's logs, or a file of the run's, could not
        /// be made.
        #[error("{} could not be made", path.display())]
        Made {
            /// The directory or file.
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
            source: atomos_syscall_process::supervision::Error,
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
        Build(#[source] atomos_syscall_process::supervision::Error),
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
            atomos_syscall_process::jobserver::VARIABLES.join(", ")
        )]
        Unpooled,
        /// What the driver handed in `ATOMOS_CI_JOBSERVER` is not its word.
        #[error("ATOMOS_CI_JOBSERVER is {0:?}, not environment")]
        Drawn(String),
        /// A place a row's temporary directory lies on is not there, or is no
        /// file system of its kind.
        #[error(
            "{} is {found}, not {}: the flakes stage's rows take a temporary directory on it \
             (lay it with: sudo bash ci/host-setup.sh xfsprogs flakes-file-systems)",
            directory.display(),
            place.word()
        )]
        Place {
            /// The place.
            place: conditions::Place,
            /// Where it was looked for.
            directory: PathBuf,
            /// What it is instead.
            found: String,
        },
        /// The run's temporary directory on a place could not be made.
        #[error("a temporary directory of the run's own could not be made in {}", directory.display())]
        Temporary {
            /// The place.
            place: conditions::Place,
            /// Where.
            directory: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
    }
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
/// [`Error::Baseless`] where the change has no base, [`Error::Members`]
/// where the workspace's manifests could not be read, and what Git met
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
    let workspace = workspace(root)?;
    // Each crate of the workspace the change touched, wherever the
    // manifests lay it, in the order of their directories.
    let crates: BTreeSet<&str> = changed
        .iter()
        .filter_map(|path| touched::home(&workspace, path))
        .map(|package| package.directory.as_str())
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
        .map(|directory| format!("{directory}/"))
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

/// The machine-bound list of the repository at `root` ([`bound::LIST`]).
///
/// # Errors
///
/// [`Error::Read`] or the list's own: it could not be read, or a row is
/// out of its form.
pub fn machine_bound(root: &Path) -> Result<Listed, Error> {
    let list = root.join(bound::LIST);
    let text =
        std::fs::read_to_string(&list).map_err(|source| Error::Read { path: list, source })?;
    Ok(bound::read(&text)?)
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
pub fn selection(root: &Path, scope: &Scope, workspace: &[Package]) -> Vec<String> {
    let mut words = vec!["--workspace".to_owned()];
    let crates: Option<BTreeSet<&str>> = match scope {
        Scope::Every | Scope::Nothing => None,
        Scope::Crates(crates) => Some(crates.iter().map(String::as_str).collect()),
        Scope::Tests(programs) => Some(programs.keys().map(|(krate, _)| krate.as_str()).collect()),
    };
    let library = crates.is_none_or(|crates| {
        let mut library = false;
        for package in workspace {
            if crates.contains(package.name.as_str()) {
                library |= root.join(&package.directory).join("src/lib.rs").is_file();
            } else {
                words.extend(["--exclude".to_owned(), package.name.clone()]);
            }
        }
        library
    });
    if library {
        words.push("--lib".to_owned());
    }
    words.extend(["--bins".to_owned(), "--tests".to_owned()]);
    words
}

/// The workspace's crates, each by its package's name and its directory,
/// as its manifests lay them ([`touched::members`]): flat or in its place
/// after the move (roadmap M3.82), in the order of their names.
///
/// # Errors
///
/// [`Error::Members`]: the workspace's manifests could not be read.
pub fn workspace(root: &Path) -> Result<Vec<Package>, Error> {
    let mut crates = touched::members(root).map_err(Error::Members)?;
    crates.sort_unstable_by(|one, other| one.name.cmp(&other.name));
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
                    let condition = conditions::ROWS[failure.row - 1];
                    let what = if condition.starved {
                        "its windows"
                    } else {
                        "its buses' delays"
                    };
                    format!(
                        "{} (row {}: {}; {}{})",
                        failure.round,
                        failure.row,
                        condition.said,
                        failure.pressure.said(),
                        failure
                            .drawn
                            .as_deref()
                            .map_or_else(String::new, |seed| format!(
                                "; {what} drawn from {seed:?}"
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

/// How each test of `failures` in rounds of `setting` is run again under
/// the condition of the first round it failed in, a line a test; a
/// program's own failure names no test to run. As `cargo xtask test
/// --record` takes it ([`crate::verdict::rerun`]): the run at `run`, the test, its
/// program's target, the round's row and, where the row draws, the seed
/// it drew from. The starved row's windows need the delegated group of
/// the stage's job, which a rerun is not given: its failure is run again
/// as the stage's rounds of that row and program alone, from the run's
/// seed, as many as the row had come round, so the last draws the
/// failed round's windows ([`conditions::visit`]).
#[must_use]
pub fn again(setting: &Setting<'_>, failures: &[Failure], run: &Path) -> Vec<String> {
    let mut first: BTreeMap<(usize, &str), &Failure> = BTreeMap::new();
    for failure in failures {
        if let Some(test) = failure.test.as_deref() {
            first.entry((failure.unit, test)).or_insert(failure);
        }
    }
    first
        .into_iter()
        .map(|((unit, test), failure)| {
            let of = &setting.units[unit];
            if conditions::ROWS[failure.row - 1].starved {
                let each = u32::try_from(setting.rows.len().max(1)).unwrap_or(u32::MAX);
                return format!(
                    "ATOMOS_FLAKES_SEED='{}' ATOMOS_FLAKES_ROWS={} ATOMOS_FLAKES_ROUNDS={} ATOMOS_FLAKES_PROGRAMS='{} {}' cargo xtask test flakes",
                    setting.seed,
                    failure.row,
                    failure.round.saturating_sub(1) / each + 1,
                    of.krate,
                    of.target
                );
            }
            let seed = failure
                .drawn
                .as_deref()
                .map_or_else(String::new, |seed| format!(" --seed '{seed}'"));
            format!(
                "cargo xtask test --record {} --only {test} --program {} --condition {}{seed}",
                run.display(),
                of.target,
                failure.row
            )
        })
        .collect()
}

/// The failures of the rounds `ran` as `setting` asked that the
/// quarantine's rows `entries` hold, a line each, its term said as on
/// `today` ([`crate::verdict::its_term`]), and every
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
                .is_some_and(|identity| crate::verdict::holds(entry, identity))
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
                "flakes: {} {} {test}: failed in {} of its {runs} runs; {}, mended by {} ({})",
                of.krate,
                of.target,
                failed.len(),
                crate::verdict::its_term(entry, today),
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
/// workspace's packages could not be asked ([`Error::Unplaced`]), or its
/// manifests read ([`Error::Members`]).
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
    hierarchy: &atomos_syscall_process::control_group::Hierarchy,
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

/// The seed a run not asked for one draws by: the commit it runs at and
/// the moment it began, so that two runs of one commit draw apart.
fn seed_of(root: &Path, stamp: &str) -> String {
    let commit = git(root, &["rev-parse", "HEAD"]).unwrap_or_default();
    format!("{}/{stamp}", commit.trim())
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
    let (stamp, out) = run_directory(&logs)?;
    let every = built_timed(&cargo, root, &scope, &target, say)?;
    // What every program the stage starts is handed, listed or run.
    let placed = crate::admission::placed(root, &every.linked, &|name| std::env::var_os(name))?;
    let machine_bound = machine_bound(root)?;
    // The list is held to every program of the crates built, before the
    // scope's programs, and a run's alone, are chosen from them.
    if let Some(failed) = unborne(&every, &placed, &machine_bound, say) {
        return Ok(failed);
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
        &atomos_syscall_process::control_group::Hierarchy::system(),
        std::process::id(),
    )?;
    // The run's temporary directories, one on each place its rounds take,
    // removed when the rounds are over.
    let made = places::on_the_places(&taken(&rows, rounds))?;
    let processors = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let seed = seed.unwrap_or_else(|| seed_of(root, &stamp));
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
        temporaries: made
            .iter()
            .map(|(place, directory)| (*place, directory.path().to_path_buf()))
            .collect(),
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
    kept_for_rerun(&within.run, &setting, &ran.failures)?;
    let weekly = Weekly::of(&kept, &units, today, scope == Scope::Every);
    let entries = honoured(root, within.base.as_deref(), say);
    let outcome = judged(
        &ran,
        &setting,
        (&entries, today),
        (&weekly, &within.run),
        say,
    );
    noted_if_cut(&ran, &setting, outcome)
}

/// The run's stamp, now, and the directory under `logs` its records are
/// kept in, made.
fn run_directory(logs: &Path) -> Result<(String, PathBuf), Error> {
    let stamp = jiff::Timestamp::now()
        .strftime("%Y%m%dT%H%M%SZ")
        .to_string();
    let out = logs.join(&stamp);
    std::fs::create_dir_all(&out).map_err(|source| Error::Made {
        path: out.clone(),
        source,
    })?;
    Ok((stamp, out))
}

/// The stage failed, where a row of the list the machine bounds
/// ([`bound::LIST`], `machine_bound`) is one the programs `every` built, handed
/// what `placed` hands them, do not bear out ([`stale`]): each said to
/// `say`. None where every row is borne out.
fn unborne(
    every: &Built,
    placed: &[(&'static str, std::ffi::OsString)],
    machine_bound: &Listed,
    say: &mut dyn FnMut(&str),
) -> Option<Outcome> {
    let findings = stale(&every.units, machine_bound, &mut |unit| {
        listed(unit, placed, &every.told).map_err(|error| atomos_error::said(&error))
    });
    if findings.is_empty() {
        return None;
    }
    for finding in &findings {
        say(&format!("  FAIL  flakes: {finding}"));
    }
    Some(Outcome::Failed(format!(
        "flakes: {} row(s) of {} the programs do not bear out",
        findings.len(),
        bound::LIST
    )))
}

/// `outcome`, the rounds `ran` as `setting` asked came to, its budget's cut
/// said as the job's note where it passed ([`cut_said`],
/// [`crate::inputs::NOTE`]): never read as a pass over every row.
///
/// # Errors
///
/// Where the note could not be said.
fn noted_if_cut(
    ran: &rounds::Ran,
    setting: &Setting<'_>,
    outcome: Outcome,
) -> Result<Outcome, Error> {
    if ran.cut.is_some() && outcome.succeeded() {
        crate::inputs::note_said(&cut_said(setting, rounds_run(ran))).map_err(Error::Unnoted)?;
    }
    Ok(outcome)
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

/// The directory below a run's own where the stage keeps what a rerun
/// under one of its rows reads, each failed test's start and log: apart
/// from the runner's starts and the jobs' logs, which the run's other
/// judging reads and which a start of the rounds' must never replace.
pub const KEPT_FOR_RERUN: &str = "flakes-rerun";

/// What `cargo xtask test --record --condition` reads of a run
/// ([`crate::verdict::rerun`]), kept in [`KEPT_FOR_RERUN`] below the run's
/// directory `run` for each program of `setting` a failure of `failures`
/// names a test of: its start as the rounds made it -- its file, the words
/// every program is handed, its directory and the job's environment with
/// what the rounds handed it -- as the runner keeps its own
/// (`programs/flakes.recorded`), and the log of the first round that
/// failed it, below the line the runner starts a program's with, as a
/// job's log (`failed.log`). So the rerun each failure names ([`again`])
/// meets the test where its round failed it in a run of the stage alone
/// too, and no other judging of the run takes the rounds' start for the
/// runner's.
///
/// # Errors
///
/// [`Error::Made`] or [`Error::Read`]: a file could not be written, or a
/// failed round's log read.
fn kept_for_rerun(run: &Path, setting: &Setting<'_>, failures: &[Failure]) -> Result<(), Error> {
    let mut first: BTreeMap<usize, &Failure> = BTreeMap::new();
    for failure in failures.iter().filter(|failure| failure.test.is_some()) {
        first.entry(failure.unit).or_insert(failure);
    }
    if first.is_empty() {
        return Ok(());
    }
    let environment: BTreeMap<String, String> = std::env::vars().collect();
    let (mut starts, mut logs) = (String::new(), String::new());
    for (unit, failure) in first {
        let of = &setting.units[unit];
        // What the rounds handed it, as the runner hands what it starts
        // (`crate::admission::as_cargo_runs`): its crate's directory and
        // name, what was placed, then what cargo tells a program of its
        // package.
        let mut set = environment.clone();
        set.insert(
            "CARGO_MANIFEST_DIR".to_owned(),
            of.directory.display().to_string(),
        );
        set.insert("CARGO_PKG_NAME".to_owned(), of.krate.clone());
        let package = std::path::absolute(&of.directory)
            .ok()
            .and_then(|directory| setting.told.get(&directory));
        let handed = setting
            .placed
            .iter()
            .map(|(name, value)| (std::ffi::OsStr::new(name), value.as_os_str()))
            .chain(
                package
                    .into_iter()
                    .flatten()
                    .map(|(name, value)| (name.as_os_str(), value.as_os_str())),
            );
        for (name, value) in handed {
            set.insert(
                name.to_string_lossy().into_owned(),
                value.to_string_lossy().into_owned(),
            );
        }
        let start = crate::programs::recorded::Recorded {
            program: of.program.display().to_string(),
            arguments: setting.left_out.clone(),
            directory: of.directory.display().to_string(),
            environment: set,
            built: BTreeMap::new(),
            target: Target::of(&of.target),
            features: Vec::new(),
        };
        starts.push_str(&start.line());
        starts.push('\n');
        let log = std::fs::read(&failure.log).map_err(|source| Error::Read {
            path: failure.log.clone(),
            source,
        })?;
        for said in [
            "     Running ",
            &start.program,
            "\n",
            &String::from_utf8_lossy(&log),
            "\n",
        ] {
            logs.push_str(said);
        }
    }
    let kept = run.join(KEPT_FOR_RERUN);
    let programs = kept.join(crate::verdict::STARTS);
    for (path, text) in [
        (programs.join("flakes.recorded"), starts),
        (kept.join("failed.log"), logs),
    ] {
        std::fs::create_dir_all(&programs)
            .and_then(|()| std::fs::write(&path, text))
            .map_err(|source| Error::Made { path, source })?;
    }
    Ok(())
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

/// The rows of `setting` no round of the first `run` took: a run its
/// budget cut says them, so that nobody reads it as one over every row.
#[must_use]
pub fn rows_without_round(setting: &Setting<'_>, run: u32) -> Vec<usize> {
    setting
        .rows
        .iter()
        .copied()
        .filter(|row| !(1..=run).any(|round| conditions::row_of(&setting.rows, round) == *row))
        .collect()
}

/// What a run of `setting` its budget cut after `run` rounds says: how
/// many of its rows had no round, and which ([`rows_without_round`]) --
/// the figure a change's twelve rows over its budget are named by, never
/// a raised bound (the coordinator, 2026-12-30) -- and that the rounds did
/// not fit the budget. The run passes all the same (the coordinator's
/// ruling of 2026-12-25 on a spent budget), and its line of the summary
/// and its end in the run's events carry this as its note
/// ([`crate::inputs::NOTE`]), so that nobody reads it as every row's
/// round passed.
#[must_use]
pub fn cut_said(setting: &Setting<'_>, run: u32) -> String {
    let unrun: Vec<String> = rows_without_round(setting, run)
        .iter()
        .map(ToString::to_string)
        .collect();
    let budget = setting.budget.as_secs() / 60;
    if unrun.is_empty() {
        format!("the rounds did not fit the budget of {budget} min, every row had its round")
    } else {
        format!(
            "{} of {} rows had no round: rows {}; the rounds did not fit the budget of {budget} min",
            unrun.len(),
            setting.rows.len(),
            unrun.join(" ")
        )
    }
}

/// The rounds `ran` took, the one the budget ended among them where any of
/// its programs started.
fn rounds_run(ran: &rounds::Ran) -> u32 {
    ran.whole + u32::from(ran.cut.is_some_and(|(_, started)| started > 0))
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
    (weekly, directory): (&Weekly, &Path),
    say: &mut dyn FnMut(&str),
) -> Outcome {
    let run = rounds_run(ran);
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
            "  -> each test named passes only under some conditions or in some order: run it again under its round's condition, as each line below says (cargo xtask test --record --condition), or the rounds with the run's seed (ATOMOS_FLAKES_SEED, ATOMOS_FLAKES_PROGRAMS, ATOMOS_FLAKES_ROWS, ATOMOS_FLAKES_ROUNDS), find what it depends on, and mend that -- never a retry or a longer wait",
        );
        for line in again(setting, &failures, directory) {
            say(&format!("  -> {line}"));
        }
    }
    for line in measured(setting, ran, weekly, today) {
        say(&format!("flakes: {line}"));
    }
    if ran.cut.is_some() {
        say(&format!("flakes: {}", cut_said(setting, run)));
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
mod tests;

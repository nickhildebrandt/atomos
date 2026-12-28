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
//! - **Stage 2 (and a named run)**: the test programs of the crates the
//!   change affects, as the `affected` stage takes them -- `ci/affected.py`
//!   asked with every file changed since the base the driver gives every
//!   stage ([`crate::repository::base`], `ATOMOS_AFFECTED_BASE`), or not
//!   tracked yet: the crates it changes, those that depend on them, and
//!   those that read what it changes outside a crate ([`affected`]) -- each
//!   round under the next row, [`CHANGE_ROUNDS`] rounds, one a row, within
//!   [`CHANGE_BUDGET`]. The study qualityconcept (§6, strand D) found the
//!   rounds the strongest finder of the class that escapes most -- races,
//!   41 of 53 found only after landing, and the host's assumptions, 15 of
//!   23 -- and a race a change makes is as often in a test of a crate that
//!   depends on the changed one as in its own: so every candidate's
//!   affected programs are repeated, as Fuchsia's commit queue repeats the
//!   tests a change reaches before it lands. A change `ci/affected.py`
//!   gives no crate (prose, `ci/`) repeats nothing here, said by name; one
//!   it gives every crate (the lock, the toolchain) repeats them all.
//!   Where the rounds do not fit the budget, the run says how many parts
//!   would hold them ([`parts_needed`]), and a run of a part (`cargo xtask
//!   ci --part <i>/<n> flakes`, [`crate::partition`]) takes its share of
//!   the programs ([`parted`]): the budget is never raised.
//! - **Stage 3**: every crate's test programs, [`deadline::FLAKES_ROUNDS`]
//!   rounds within [`RELEASE_BUDGET`]. A release run checks `develop` out
//!   as it is: the driver's base is then its last commit, nothing a
//!   release is about, and `main`, the last release, is a branch the
//!   release's checkout does not hold (the stage asked `git merge-base main
//!   HEAD` and failed in every release run, 0.0 s, from its first). What
//!   stage 3 is for is what stage 2 cannot see: a test made flaky by a
//!   change elsewhere -- a helper it shares, the toolchain, the machine --
//!   which no change's scope names. So it repeats them all, and the budget
//!   says how often.
//!
//! A base that names no commit is an error that names it. Nothing here
//! asks a branch by its name.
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
//! - Every run says how many rounds of how many programs it ran, how often
//!   each ran, and what failure rate runs without a failure rule out (the
//!   rule of three).
//! - It adds each program's runs under each row to the target directory's
//!   kept count, however its rounds ended.
//! - A run starts with the rows that count holds least run over the last
//!   seven days, and each round with the programs least run: over every
//!   row, then under the round's. So a program a spent budget left behind
//!   comes before those that ran.
//! - A run whose budget ended its rounds passes and says its numbers,
//!   unless a program is below the floor. In the release tier's run over
//!   every crate's programs (stage 3), a program run fewer than
//!   [`record::FLOOR`] times over the last seven days fails the stage, once
//!   the count spans them; a change's run is never held to the floor, even
//!   where what it changed affects every crate ([`floor_held`]).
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
//! ([`groups`]).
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

pub mod bound;
pub mod conditions;
pub mod enter;
pub mod groups;
mod parts;
mod places;
pub mod record;
pub mod rounds;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_conformance::lists::identity::{Target, TestIdentity};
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

pub use self::parts::{DIVIDED, division_of, parted, parts_needed, ran_of};
pub use self::places::{PLACES, on_the_places, place_at, place_checked, temporaries};

/// The rounds of a change's repetition in stage 2: one a row, so that each
/// condition meets each test once: a test that fails every fifth run fails
/// here, and one that fails at random one run in five with a chance of
/// 1 - 0.8^11, 91 % -- a number named, until the shared history of the
/// tests' durations (01-durationhistory) can size it.
pub const CHANGE_ROUNDS: u32 = 11;

const _: () = assert!(CHANGE_ROUNDS as usize == conditions::ROWS.len());

/// The most a change's repetition takes before no program starts: the
/// landing run's part beside its QEMU stage, below that stage's 52 minutes
/// (the study qualityconcept, §7.2: "perturbation <= 40 min"; the landing
/// run's addendum, 01-landqueue). It bounds when programs start, not when
/// they end: a program started before it is spent runs to its own bound
/// ([`deadline::STEP`]), which the stage's bounds add
/// ([`deadline::bounds_of`]).
pub const CHANGE_BUDGET: Duration = Duration::from_mins(40);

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
pub fn main(arguments: &[String]) -> ExitCode {
    match arguments.split_first() {
        Some((task, rest)) if task == enter::ENTER => enter::main(rest),
        _ => {
            atomos_output::Output::new(false)
                .error("usage: cargo xtask flakes enter <conditions> -- <program> <argument>...");
            ExitCode::from(crate::task::USAGE)
        }
    }
}

/// Why the stage could not run.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The driver's base could not be worked out.
    #[error("the base the change is measured from could not be worked out")]
    Base(#[source] crate::repository::Error),
    /// What changed since the base could not be said.
    #[error("what changed since the base could not be said")]
    Changed(#[source] crate::repository::Error),
    /// The base names no commit of the checkout.
    #[error(
        "the base {base} names no commit in this checkout: name one that exists in {}",
        crate::repository::BASE
    )]
    NoCommit {
        /// The base.
        base: String,
    },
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
    /// `ci/affected.py` could not be asked, or did not answer.
    #[error("ci/affected.py could not say which crates the change affects: {why}")]
    Affected {
        /// What it said, or why it could not be asked.
        why: String,
    },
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
    /// `ATOMOS_CI_PART` names no part.
    #[error(transparent)]
    Part(#[from] crate::partition::Unparted),
    /// A part's division, or the programs it ran, could not be noted.
    #[error("the part's division of the programs could not be noted for the run's events")]
    Divided(#[source] std::io::Error),
}

/// What the stage repeats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// Every crate's test programs.
    Every,
    /// The test programs of these crates.
    Crates(Vec<String>),
    /// None: what changed is no crate's own.
    Nothing,
}

/// The scope of a run in `tier` of the repository at `root`, with what it
/// was taken since said: stage 3's every crate, any other tier's the
/// crates a change since `named` -- or the driver's own base -- affects,
/// as the affected stage's script answers ([`AFFECTED`]).
///
/// # Errors
///
/// [`Error::NoCommit`] where the base names no commit, what Git met
/// saying what changed, and [`Error::Affected`] where the script could not
/// say what it affects.
pub fn scope(root: &Path, tier: Tier, named: Option<&str>) -> Result<(Scope, String), Error> {
    if tier == Tier::Release {
        return Ok((
            Scope::Every,
            "the release tier repeats every crate's tests".to_owned(),
        ));
    }
    let base = crate::repository::base(root, named).map_err(Error::Base)?;
    if crate::repository::named_commit(root, &base).is_none() {
        return Err(Error::NoCommit { base });
    }
    let changed = crate::repository::changed(root, &base).map_err(Error::Changed)?;
    affected(&answered(root, &changed, "python3")?, &base)
}

/// What [`AFFECTED`] in the repository at `root`, run by `interpreter`,
/// answers for the paths `changed`, a line each.
///
/// # Errors
///
/// [`Error::Affected`]: it could not be run, or it failed.
fn answered(root: &Path, changed: &[String], interpreter: &str) -> Result<String, Error> {
    let answer = Program::new(interpreter)
        .arg("-I")
        .arg(root.join(AFFECTED))
        .arg(root)
        .current_dir(root)
        .input(changed.iter().fold(String::new(), |mut paths, path| {
            paths.push_str(path);
            paths.push('\n');
            paths
        }))
        .output(ASKED_WITHIN)
        .map_err(|source| Error::Affected {
            why: atomos_error::said(&source),
        })?;
    if !answer.exit.success() {
        return Err(Error::Affected {
            why: format!(
                "it ended with status {}: {}",
                answer.exit.status(),
                String::from_utf8_lossy(&answer.errors).trim()
            ),
        });
    }
    Ok(String::from_utf8_lossy(&answer.output).into_owned())
}

/// The script that says which crates a change affects, the `affected`
/// stage's own.
pub const AFFECTED: &str = "ci/affected.py";

/// The scope `ci/affected.py`'s answer `said` names for a change since
/// `base`, with what it was taken since said: `*` alone every crate, no
/// line none, a crate a line those crates.
///
/// # Errors
///
/// [`Error::Affected`]: a line that says the script's own cases failed
/// (`FAIL\t...`), its first said.
pub fn affected(said: &str, base: &str) -> Result<(Scope, String), Error> {
    let lines: Vec<&str> = said.lines().filter(|line| !line.is_empty()).collect();
    if let Some(failed) = lines.iter().find_map(|line| line.strip_prefix("FAIL\t")) {
        return Err(Error::Affected {
            why: failed.to_owned(),
        });
    }
    Ok(match lines.as_slice() {
        [] => (
            Scope::Nothing,
            format!(
                "nothing changed since {base} is any crate's tests' to read: stage 3 repeats every test"
            ),
        ),
        ["*"] => (
            Scope::Every,
            format!("what changed since {base} affects every crate"),
        ),
        named => {
            let crates: BTreeSet<String> = named.iter().map(|krate| (*krate).to_owned()).collect();
            let named: Vec<String> = crates.into_iter().collect();
            let said = format!(
                "the crates the change since {base} affects: {}",
                named.join(" ")
            );
            (Scope::Crates(named), said)
        }
    })
}

/// The machine-bound list of the repository at `root`, held to every
/// program `every` of the scope before a run's programs alone are chosen
/// from them: the list, or the stage failed with each row the programs do
/// not bear out said to `say`.
///
/// # Errors
///
/// [`Error::Read`] or [`Error::Bound`]: the list could not be read, or is
/// out of its form.
fn borne_out(
    root: &Path,
    every: &[Unit],
    say: &mut dyn FnMut(&str),
) -> Result<Result<Listed, Outcome>, Error> {
    let machine_bound = machine_bound(root)?;
    let findings = stale(every, &machine_bound, &mut |unit| {
        listed(unit).map_err(|error| atomos_error::said(&error))
    });
    if findings.is_empty() {
        return Ok(Ok(machine_bound));
    }
    for finding in &findings {
        say(&format!("  FAIL  flakes: {finding}"));
    }
    Ok(Err(Outcome::Failed(format!(
        "flakes: {} row(s) of {} the programs do not bear out",
        findings.len(),
        bound::LIST
    ))))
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
/// workspace less the crates out of scope, as the affected stage asks, so
/// that the features cargo resolves are the workspace's and nothing is
/// built again -- and `--lib` only where a crate of the scope has one,
/// as cargo refuses it otherwise.
#[must_use]
pub fn selection(root: &Path, scope: &Scope, workspace: &[String]) -> Vec<String> {
    let mut words = vec!["--workspace".to_owned()];
    let library = match scope {
        Scope::Every | Scope::Nothing => true,
        Scope::Crates(crates) => {
            for krate in workspace.iter().filter(|krate| !crates.contains(krate)) {
                words.extend(["--exclude".to_owned(), krate.clone()]);
            }
            crates
                .iter()
                .any(|krate| root.join("crates").join(krate).join("src/lib.rs").is_file())
        }
    };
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
/// lists them.
fn listed(unit: &Unit) -> Result<BTreeSet<String>, Error> {
    let said = Program::new(&unit.program)
        .args(["--list", "--include-ignored"])
        .current_dir(&unit.directory)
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
/// program's own failure names no test to run. As `cargo xtask rerun`
/// takes it ([`crate::verdict::rerun`]): the run at `run`, the test, its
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
                    "ATOMOS_FLAKES_SEED='{}' ATOMOS_FLAKES_ROWS={} ATOMOS_FLAKES_ROUNDS={} ATOMOS_FLAKES_PROGRAMS='{} {}' cargo xtask ci flakes",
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
                "cargo xtask rerun {} {test} --program {} --condition {}{seed}",
                run.display(),
                of.target,
                failure.row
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

/// The test programs of `scope` built in the repository at `root` by
/// `cargo` -- the one that runs the driver, or one given the variables of
/// another's build ([`crate::verdict::base`]) -- within `within`, and what
/// each is: the one selection of a scope's test programs.
///
/// # Errors
///
/// cargo failed, its errors said to `say`.
pub fn built(
    cargo: Program,
    root: &Path,
    scope: &Scope,
    within: Duration,
    say: &mut dyn FnMut(&str),
) -> Result<Vec<Unit>, Error> {
    let workspace = workspace(root)?;
    let built = cargo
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
    Ok(units(&String::from_utf8_lossy(&built.output)))
}

/// The starved row's groups laid in the scope of process `own`, the job,
/// in `hierarchy`, where one of `rows` starves; none otherwise.
///
/// # Errors
///
/// What laying them met ([`groups::Starving::laid`]).
fn starving(
    rows: &[usize],
    hierarchy: &crate::control_groups::Hierarchy,
    own: u32,
) -> Result<Option<groups::Starving>, groups::Error> {
    if rows.iter().any(|row| conditions::ROWS[row - 1].starved) {
        groups::Starving::laid(hierarchy, own).map(Some)
    } else {
        Ok(None)
    }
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
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|directory| !directory.is_empty())
        .map_or_else(|| root.join("target"), PathBuf::from);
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
    let every = built(Program::cargo(), root, &scope, BUILT_WITHIN, say)?;
    let machine_bound = match borne_out(root, &every, say)? {
        Ok(machine_bound) => machine_bound,
        Err(failed) => return Ok(failed),
    };
    let part = parts::part_of(std::env::var("ATOMOS_CI_PART").ok().as_deref())?;
    let division = std::env::var_os(crate::partition::DIVISION);
    let narrowed = narrowed(every, programs.as_deref())?;
    let units = parts::shared(narrowed, part, division.as_deref())?;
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
    // The run's temporary directories, one on each place its rounds take,
    // removed when the rounds are over.
    let made = on_the_places(&taken(&rows, rounds))?;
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
        temporaries: made
            .iter()
            .map(|(place, directory)| (*place, directory.path().to_path_buf()))
            .collect(),
    };
    say(&announced(&setting));
    // A spent budget is said in the line of the round it was spent in;
    // the runs made are counted however the rounds ended.
    let mut ran = rounds::Ran::begun(units.len());
    let ended = rounds::rounds_into(
        &setting,
        &mut |line| say(&format!("flakes: {line}")),
        &mut ran,
    );
    let kept = kept_added(&kept_at, &units, &ran.under, today)?;
    ended?;
    // A part says which of its programs it ran, which its share is held to.
    parts::ran_noted(part, division.as_deref(), (&units, &ran.runs))?;
    kept_for_rerun(&within.run, &setting, &ran.failures)?;
    let weekly = Weekly::of(&kept, &units, today, floor_held(within.tier, &scope));
    let entries = honoured(root, within.base.as_deref(), say);
    Ok(judged(
        &ran,
        &setting,
        (entries.as_slice(), today),
        (&weekly, &within.run),
        say,
    ))
}

/// The quarantine's rows the run at `root`, its base `base`, honours: those
/// the security rule admits alone ([`crate::verdict::program::entries`]),
/// each row passed over said by `say`, as the verdict says it.
fn honoured(root: &Path, base: Option<&str>, say: &mut dyn FnMut(&str)) -> Vec<Entry> {
    let (admitted, passed_over) = crate::verdict::program::entries(root, base);
    for why in &passed_over {
        say(&format!("flakes: {why}"));
    }
    admitted.iter().map(Admitted::entry).cloned().collect()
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

/// Whether a run in `tier` over `scope` is held to the [`record::FLOOR`]:
/// the release tier's over every crate's programs alone. A change's run
/// over every crate -- one that changed the lock or the toolchain -- runs
/// what its budget holds, which leaves a program rarely in a change's
/// scope below the floor however often stage 3 ran it.
#[must_use]
pub fn floor_held(tier: Tier, scope: &Scope) -> bool {
    tier == Tier::Release && *scope == Scope::Every
}

/// The directory below a run's own where the stage keeps what a rerun
/// under one of its rows reads, each failed test's start and log: apart
/// from the runner's starts and the jobs' logs, which the run's other
/// judging reads and which a start of the rounds' must never replace.
pub const KEPT_FOR_RERUN: &str = "flakes-rerun";

/// What `cargo xtask rerun --condition` reads of a run
/// ([`crate::verdict::rerun`]), kept in [`KEPT_FOR_RERUN`] below the run's
/// directory `run` for each program of `setting` a failure of `failures`
/// names a test of: its start as the rounds made it -- its file, the words
/// every program is handed, its directory and the job's environment with
/// what the rounds set -- as the runner keeps its own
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
        let mut set = environment.clone();
        set.insert(
            "CARGO_MANIFEST_DIR".to_owned(),
            of.directory.display().to_string(),
        );
        set.insert("CARGO_PKG_NAME".to_owned(), of.krate.clone());
        let start = crate::programs::recorded::Recorded {
            program: of.program.display().to_string(),
            arguments: setting.left_out.clone(),
            directory: of.directory.display().to_string(),
            environment: set,
            built: BTreeMap::new(),
            target: Target::of(&of.target),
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
/// which the [`record::FLOOR`] is judged -- none in a change's run
/// ([`floor_held`]).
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
    let least = ran.runs.iter().copied().min().unwrap_or(0);
    let most = ran.runs.iter().copied().max().unwrap_or(0);
    let left = ran.runs.iter().filter(|runs| **runs == 0).count();
    let rule = |runs: u32| {
        record::ruled_out(runs).map_or_else(
            || "which rules out no failure rate".to_owned(),
            |rate| format!("which rules out a failure rate above {rate} for a program that never failed (the rule of three, 95 %)"),
        )
    };
    let mut lines = vec![format!(
        "{run} of {} round(s) of {} programs within {} min{spent}: each program ran {least} to {most} times, {}{}",
        setting.rounds,
        setting.units.len(),
        setting.budget.as_secs() / 60,
        rule(least),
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

/// What a run of `setting` its budget cut after `run` rounds says: that
/// they did not fit, the rows that had no round ([`rows_without_round`]),
/// and as how many parts they would fit, where `parts` says it
/// ([`parts_needed`]). The run passes all the same (the coordinator's
/// ruling of 2026-12-25 on a spent budget); the pipeline is to start the
/// parts (01-landqueue).
#[must_use]
pub fn cut_said(setting: &Setting<'_>, run: u32, parts: Option<usize>) -> String {
    let unrun: Vec<String> = rows_without_round(setting, run)
        .iter()
        .map(ToString::to_string)
        .collect();
    [
        format!(
            "flakes: the rounds did not fit the budget of {} min",
            setting.budget.as_secs() / 60
        ),
        if unrun.is_empty() {
            String::new()
        } else {
            format!(": rows {} had no round", unrun.join(" "))
        },
        parts.map_or_default(|parts| {
            format!(
                "; as {parts} parts, each a share of the programs on a machine of its own (cargo xtask ci --part <i>/{parts} flakes), they would fit"
            )
        }),
    ]
    .concat()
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
            "  -> each test named passes only under some conditions or in some order: run it again under its round's condition, as each line below says (cargo xtask rerun --condition), or the rounds with the run's seed (ATOMOS_FLAKES_SEED, ATOMOS_FLAKES_PROGRAMS, ATOMOS_FLAKES_ROWS, ATOMOS_FLAKES_ROUNDS), find what it depends on, and mend that -- never a retry or a longer wait",
        );
        for line in again(setting, &failures, directory) {
            say(&format!("  -> {line}"));
        }
    }
    for line in measured(setting, ran, weekly, today) {
        say(&format!("flakes: {line}"));
    }
    if ran.cut.is_some() {
        say(&cut_said(setting, run, parts_needed(setting, ran)));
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
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use atomos_conformance::Day;
    use atomos_conformance::lists::debt::Debt;
    use atomos_conformance::lists::identity::TestIdentity;
    use atomos_conformance::quarantine::{Captured, Entry, signature};

    use super::bound::{Bound, Listed};
    use super::rounds::{self, Failure, Pressure, Unit};
    use super::{
        CHANGE_BUDGET, CHANGE_ROUNDS, Error, KEPT, RELEASE_BUDGET, Scope, Setting, Weekly, asked,
        below_floor, concluded, git, held, honoured, judged, kept_added, kept_count, listed,
        narrowed, programs, pruned, said, selection, stale, starving, units, workspace,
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
                },
                Unit {
                    program: PathBuf::from("/t/window-2"),
                    directory: PathBuf::from("/w/crates/atomos-a"),
                    krate: "atomos-a".to_owned(),
                    target: "test/window".to_owned(),
                },
            ]
        );
    }

    /// Verifies: REQ-CI-655. Technique: partition over the scopes.
    /// Oracle: the affected stage's selection -- the workspace less the
    /// crates out of scope, `--lib` only where a crate of the scope has a
    /// library.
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
                &Scope::Crates(vec!["atomos-a".to_owned()]),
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
                &Scope::Crates(vec!["atomos-cli".to_owned()]),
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
            (11, FLAKES_ROUNDS, RELEASE_BUDGET)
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
        let twelfth = |name: &str| (name == "ATOMOS_FLAKES_ROWS").then(|| "12".to_owned());
        assert!(matches!(asked(Tier::Feature, &twelfth), Err(Error::Row(_))));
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
            drawn: None,
        }
    }

    /// The one program of the cases, its file as cargo builds it, and the
    /// setting of rounds that ran it, `bound` its machine-bound rows.
    fn judging_setting<'a>(units: &'a [Unit], out: &Path, bound: Listed) -> Setting<'a> {
        Setting {
            units,
            rounds: 7,
            rows: (1..=11).collect(),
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
            temporaries: std::collections::BTreeMap::new(),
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
            let outcome = judged(
                ran,
                &setting,
                (&rows, today),
                (&young, Path::new("target/ci/r1")),
                &mut |line| {
                    lines.push(line.to_owned());
                },
            );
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
                "flakes: 7 of 7 round(s) of 1 programs within 40 min: each program ran 7 to 7 times, which rules out a failure rate above 43 % for a program that never failed (the rule of three, 95 %)",
                "flakes: over the last 7 days each program ran at least 7 times, which rules out a failure rate above 43 % for a program that never failed (the rule of three, 95 %); the floor of 7 runs is judged from 2026-12-27, once the kept count spans the 7 days",
            ]
        );
        let flaky = rounds::Ran {
            failures: vec![failure(Some("flaky"), 2, Some(&cause))],
            ..whole.clone()
        };
        let (outcome, lines) = judge(&flaky);
        let quarantined = "flakes: atomos-a test/window flaky: failed in 1 of its 7 runs; in quarantine until 2026-12-30, mended by M0.180 (00-windowflakes)";
        assert_eq!(outcome, Outcome::Quarantined(vec![quarantined.to_owned()]));
        assert_eq!(lines[0], format!("  QUARANTINED  {quarantined}"));
        let failed = rounds::Ran {
            failures: vec![
                failure(Some("flaky"), 2, Some(&cause)),
                // Starved under row 7: its windows' seed said with it.
                Failure {
                    row: 7,
                    drawn: Some("judged/7.1".to_owned()),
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
            Outcome::Quarantined(vec![quarantined.replace("of its 7", "of its 4")])
        );
        assert!(
            lines[1].starts_with(
                "flakes: 4 of 7 round(s) of 1 programs within 40 min, the budget spent after 1 of round 4's programs: each program ran 4 to 4 times, which rules out a failure rate above 75 %"
            ),
            "{lines:#?}"
        );
        let (outcome, _) = judge(&rounds::Ran {
            failures: Vec::new(),
            ..cut.clone()
        });
        assert_eq!(outcome, Outcome::Passed);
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
            let outcome = judged(
                ran,
                &setting,
                (&[], today),
                (&young, Path::new("target/ci/r1")),
                &mut |line| {
                    lines.push(line.to_owned());
                },
            );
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
        assert_eq!(
            lines[2],
            "  -> cargo xtask rerun target/ci/r1 other --program test/window --condition 1"
        );
        assert!(
            lines[3].contains(
                ", the budget spent before round 4 began: each program ran 3 to 3 times, which rules out no failure rate"
            ),
            "{lines:#?}"
        );
        // The budget ended them: the rows that had no round, and the parts
        // that would have held the seven rounds' runs, three made, are said.
        assert_eq!(
            lines.last().map(String::as_str),
            Some(
                "flakes: the rounds did not fit the budget of 40 min: rows 4 5 6 7 8 9 10 11 had no round; as 3 parts, each a share of the programs on a machine of its own (cargo xtask ci --part <i>/3 flakes), they would fit"
            )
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
        // No program ran: no row had a round, and no count of parts is
        // known.
        assert_eq!(
            lines.last().map(String::as_str),
            Some(
                "flakes: the rounds did not fit the budget of 40 min: rows 1 2 3 4 5 6 7 8 9 10 11 had no round"
            )
        );
        // Every row had its round before the budget ended the next: none
        // is said, the parts are.
        assert_eq!(
            super::cut_said(&setting, 11, Some(2)),
            "flakes: the rounds did not fit the budget of 40 min; as 2 parts, each a share of the programs on a machine of its own (cargo xtask ci --part <i>/2 flakes), they would fit"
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
        let outcome = judged(
            &whole,
            &setting,
            (&[], today),
            (&weekly, Path::new("target/ci/r1")),
            &mut |line| {
                lines.push(line.to_owned());
            },
        );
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
        let outcome = judged(
            &whole,
            &setting,
            (&[], today),
            (&change, Path::new("target/ci/r1")),
            &mut |line| {
                lines.push(line.to_owned());
            },
        );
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
        let added = kept_added(&path, &units, &[vec![1; 11]], today).expect("added");
        assert_eq!(kept_count(&path, today).ok(), Some(added.clone()));
        // A second run adds to what the first wrote, read again.
        let again = kept_added(&path, &units, &[vec![1; 11]], today).expect("added");
        assert_eq!(again.counts(&units, today), [vec![2; 11]]);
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
            kept_added(&path, &units, &[vec![1; 11]], today),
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
                &[vec![1; 11]],
                today
            )
            .map_err(|error| atomos_error::said(&error))
            .err()
            .map(|said| said.starts_with("the flakes stage's kept count ")),
            Some(true)
        );
    }

    /// Verifies: REQ-CI-657. Technique: partition over the rows asked.
    /// Oracle: specification -- the starved row's groups are laid only
    /// where a row asked starves, and a job outside a delegated scope is
    /// refused then.
    #[test]
    fn the_groups_are_laid_only_where_a_row_starves() {
        let root = tempfile::tempdir().expect("a directory");
        let nowhere = Hierarchy {
            mount: root.path().join("none"),
            processes: root.path().join("none"),
        };
        assert_eq!(starving(&[1, 2, 6], &nowhere, 41).ok(), Some(None));
        assert!(starving(&[1, 7], &nowhere, 41).is_err());
    }

    /// Verifies: REQ-CI-655. Technique: partition over the script's
    /// answers. Oracle: `ci/affected.py`'s own form -- `*` alone every
    /// crate, no line none, a crate a line those, sorted and each once, and
    /// a line of its own cases' failure refused, naming it.
    #[test]
    fn the_scope_is_what_the_affected_stage_s_script_answers() {
        let scope =
            |said: &str| super::affected(said, "B").map_err(|error| atomos_error::said(&error));
        assert_eq!(
            scope("*\n"),
            Ok((
                Scope::Every,
                "what changed since B affects every crate".to_owned()
            ))
        );
        assert_eq!(
            scope(""),
            Ok((
                Scope::Nothing,
                "nothing changed since B is any crate's tests' to read: stage 3 repeats every test"
                    .to_owned()
            ))
        );
        assert_eq!(
            scope("atomos-b\natomos-a\n\natomos-b\n"),
            Ok((
                Scope::Crates(vec!["atomos-a".to_owned(), "atomos-b".to_owned()]),
                "the crates the change since B affects: atomos-a atomos-b".to_owned()
            ))
        );
        assert_eq!(
            scope("atomos-a\nFAIL\ta case answered wrong\n"),
            Err("ci/affected.py could not say which crates the change affects: a case answered wrong".to_owned())
        );
    }

    /// Verifies: REQ-CI-655. Technique: property over every count of parts
    /// and programs, and boundaries. Oracle: a division -- each program in
    /// exactly one part, the parts' counts at most one apart, the same
    /// whatever order the programs came in; the division a part notes is
    /// the parts', its own among them, and what it ran its programs that
    /// ran.
    #[test]
    fn the_programs_are_divided_into_parts_each_in_exactly_one() {
        let units: Vec<Unit> = (0..23)
            .map(|index| unit(&format!("atomos-{}", index % 5), &format!("test/t{index}")))
            .collect();
        assert_eq!(super::parted(units.clone(), None), units);
        for count in 1..=crate::partition::MOST_PARTS {
            let shares: Vec<Vec<Unit>> = (1..=count)
                .map(|index| {
                    let part = crate::partition::Part::new(index, count).expect("a part");
                    super::parted(units.clone(), Some(part))
                })
                .collect();
            let mut all: Vec<Unit> = shares.iter().flatten().cloned().collect();
            all.sort();
            let mut whole = units.clone();
            whole.sort();
            assert_eq!(all, whole, "{count}");
            let sizes: Vec<usize> = shares.iter().map(Vec::len).collect();
            assert!(
                sizes.iter().max().unwrap_or(&0) - sizes.iter().min().unwrap_or(&0) <= 1,
                "{sizes:?}"
            );
            let mut reversed = units.clone();
            reversed.reverse();
            let part = crate::partition::Part::new(1, count).expect("a part");
            assert_eq!(super::parted(reversed, Some(part)), shares[0]);
        }
        let part = crate::partition::Part::new(2, 3).expect("a part");
        let divided = super::division_of(&units[..4], part);
        assert_eq!((divided.part, divided.of), (2, 3));
        assert_eq!(divided.division.target, "flakes/rounds");
        assert_eq!(
            divided.division.parts,
            [
                vec!["atomos-0 test/t0".to_owned(), "atomos-3 test/t3".to_owned()],
                vec!["atomos-1 test/t1".to_owned()],
                vec!["atomos-2 test/t2".to_owned()],
            ]
        );
        let ran = super::ran_of(&units[..3], &[2, 0, 1]);
        assert_eq!(ran.tests, ["atomos-0 test/t0", "atomos-2 test/t2"]);
        assert_eq!(super::parts::part_of(None).ok(), Some(None));
        assert_eq!(super::parts::part_of(Some(" ")).ok(), Some(None));
        assert_eq!(super::parts::part_of(Some("2/3")).ok(), Some(Some(part)));
        assert!(matches!(
            super::parts::part_of(Some("4/3")),
            Err(Error::Part(_))
        ));
    }

    /// Verifies: REQ-CI-677, REQ-CI-655. Technique: boundary over the
    /// runs a budget let the rounds make. Oracle: specification -- rounds
    /// run whole need no part; rounds the budget ended need the runs asked
    /// over those made, rounded up, as many parts; none started, no number.
    #[test]
    fn the_parts_the_rounds_need_are_the_runs_asked_over_those_made() {
        let units = [unit("atomos-a", "test/a"), unit("atomos-b", "test/b")];
        let setting = Setting {
            rounds: 11,
            ..judging_setting(&units, Path::new("/out"), Listed::new())
        };
        let ran = |cut, runs: Vec<u32>| rounds::Ran {
            cut,
            runs,
            ..rounds::Ran::default()
        };
        assert_eq!(
            super::parts_needed(&setting, &ran(None, vec![11, 11])),
            None
        );
        assert_eq!(
            super::parts_needed(&setting, &ran(Some((6, 1)), vec![6, 5])),
            Some(2)
        );
        assert_eq!(
            super::parts_needed(&setting, &ran(Some((4, 0)), vec![3, 3])),
            Some(4)
        );
        assert_eq!(
            super::parts_needed(&setting, &ran(Some((11, 1)), vec![11, 10])),
            Some(2)
        );
        assert_eq!(
            super::parts_needed(&setting, &ran(Some((1, 0)), vec![0, 0])),
            None
        );
    }

    /// Verifies: REQ-CI-655. Technique: fault injection, an interpreter
    /// that is not there. Oracle: specification -- what kept the affected
    /// stage's script from answering is said, as its failure is.
    #[test]
    fn a_script_that_cannot_be_run_is_said() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let refused = super::answered(root.path(), &[], "/nonexistent/atomos-python3")
            .map_err(|error| atomos_error::said(&error));
        assert_eq!(
            refused.err().map(|said| said
                .starts_with("ci/affected.py could not say which crates the change affects: ")),
            Some(true)
        );
    }

    /// Verifies: REQ-CI-605. Technique: decision table over the tier and
    /// the scope. Oracle: specification -- decision 0154's floor holds the
    /// release tier's run over every crate alone; a change's run over
    /// every crate runs what its budget holds.
    #[test]
    fn only_the_release_tier_s_run_over_every_crate_is_held_to_the_floor() {
        assert!(super::floor_held(Tier::Release, &Scope::Every));
        assert!(!super::floor_held(Tier::Feature, &Scope::Every));
        assert!(!super::floor_held(
            Tier::Release,
            &Scope::Crates(vec!["atomos-a".to_owned()])
        ));
    }

    /// Verifies: REQ-CI-605, REQ-CI-655. Technique: scenario -- the rounds
    /// failed a test, and the run is read as `cargo xtask rerun` reads it.
    /// Oracle: specification -- the run keeps the program's start as the
    /// rounds made it and the failed round's log apart from the runner's,
    /// so the rerun under a row finds the test in its program and no other
    /// judging of the run takes that start for the runner's; a run without
    /// a failed test keeps nothing, and a failed round's log gone is said.
    #[test]
    fn a_failed_test_s_program_is_kept_for_its_rerun() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let run = root.path().join("target/ci/r1");
        std::fs::create_dir_all(&run).expect("made");
        let units = window();
        let mut setting = judging_setting(&units, root.path(), Listed::new());
        setting.left_out = vec!["--skip".to_owned(), "gone".to_owned()];
        super::kept_for_rerun(&run, &setting, &[failure(None, 1, None)]).expect("kept");
        assert!(!run.join(super::KEPT_FOR_RERUN).exists());
        let log = root.path().join("round-02.log");
        std::fs::write(
            &log,
            "running 2 tests\ntest first ... FAILED\ntest second ... ok\n",
        )
        .expect("written");
        let failures = [
            Failure {
                log: log.clone(),
                ..failure(Some("first"), 2, None)
            },
            Failure {
                log: root.path().join("round-05.log"),
                ..failure(Some("first"), 5, None)
            },
        ];
        super::kept_for_rerun(&run, &setting, &failures).expect("kept");
        // Apart from what the run's other judging reads: the runner's
        // starts and the jobs' logs know nothing of the rounds' start.
        assert!(crate::verdict::starts(&run).is_empty());
        assert!(matches!(
            crate::verdict::rerun::start_of(&run, root.path(), "first", (None, None)),
            Err(crate::verdict::rerun::Unfound::NoTest { .. })
        ));
        let kept = run.join(super::KEPT_FOR_RERUN);
        let start = crate::verdict::rerun::start_of(
            &run,
            root.path(),
            "first",
            (Some("test/window"), Some(&kept)),
        )
        .map_err(|error| atomos_error::said(&error))
        .expect("found");
        assert_eq!(start.program, "/t/window-0123abcd");
        assert_eq!(start.arguments, ["--skip", "gone"]);
        assert_eq!(start.directory, "/w/crates/atomos-a");
        assert_eq!(
            start.environment.get("CARGO_PKG_NAME").map(String::as_str),
            Some("atomos-a")
        );
        assert_eq!(
            start
                .environment
                .get("CARGO_MANIFEST_DIR")
                .map(String::as_str),
            Some("/w/crates/atomos-a")
        );
        // The first failed round's log alone, which is there.
        assert!(matches!(
            super::kept_for_rerun(&run, &setting, &[failures[1].clone()]),
            Err(Error::Read { .. })
        ));
        // A run's directory that cannot be written to is said.
        assert!(matches!(
            super::kept_for_rerun(&log, &setting, &failures),
            Err(Error::Made { .. })
        ));
    }

    /// Verifies: REQ-CI-605, REQ-CI-655. Technique: decision table over a
    /// failure's row and test. Oracle: specification -- each failed test
    /// is named with its round's row and conditions, and once with the
    /// rerun of its first failure under that row, with the seed the row
    /// drew from where it draws; a program's own failure names no rerun.
    #[test]
    fn a_failure_names_its_row_and_its_rerun_under_it() {
        let units = window();
        let failures = [
            Failure {
                row: 11,
                drawn: Some("s/11.1/atomos-a test/window".to_owned()),
                ..failure(Some("other"), 11, None)
            },
            Failure {
                row: 10,
                ..failure(Some("other"), 21, None)
            },
            Failure {
                row: 8,
                ..failure(Some("first"), 8, None)
            },
            // Starved in its eighteenth round, the seventh row's second
            // visit: run again as the stage's rounds of that row alone.
            Failure {
                row: 7,
                drawn: Some("judged/7.2/atomos-a test/window".to_owned()),
                ..failure(Some("starved"), 18, None)
            },
            failure(None, 3, None),
        ];
        let out = tempfile::tempdir().expect("a directory of the test's own");
        let setting = judging_setting(&units, out.path(), Listed::new());
        assert_eq!(
            super::again(&setting, &failures, Path::new("target/ci/r1")),
            [
                "cargo xtask rerun target/ci/r1 first --program test/window --condition 8",
                "cargo xtask rerun target/ci/r1 other --program test/window --condition 11 --seed 's/11.1/atomos-a test/window'",
                "ATOMOS_FLAKES_SEED='judged' ATOMOS_FLAKES_ROWS=7 ATOMOS_FLAKES_ROUNDS=2 ATOMOS_FLAKES_PROGRAMS='atomos-a test/window' cargo xtask ci flakes",
            ]
        );
        let lines = said(&units, &failures, 21);
        let other = lines
            .iter()
            .find(|line| line.starts_with("flakes: atomos-a test/window other\t"))
            .expect("its line");
        assert!(
            other.contains("in 2 of 21 rounds: 11 (row 11: threads as processors, UTC, umask 022, the buses of its own")
                && other.contains("; its buses' delays drawn from \"s/11.1/atomos-a test/window\")")
                && other.contains("; 21 (row 10: threads as processors, UTC, umask 022, a soft limit of 1,024 open files;"),
            "{other}"
        );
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
        let failed = concluded(
            Err(Error::NoCommit {
                base: "main".to_owned(),
            }),
            &mut say,
        );
        let why = "flakes: the base main names no commit in this checkout: name one that exists in ATOMOS_AFFECTED_BASE";
        assert_eq!(failed, Outcome::Failed(why.to_owned()));
        assert_eq!(said, [format!("  FAIL  {why}")]);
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
        };
        assert!(matches!(listed(&missing), Err(Error::Listing { .. })));
        let refusing = Unit {
            program: PathBuf::from("/bin/false"),
            ..missing
        };
        assert_eq!(
            listed(&refusing).map_err(|error| atomos_error::said(&error)),
            Err("/bin/false ended with status 1 asked for its tests".to_owned())
        );
    }
}

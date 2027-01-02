// SPDX-License-Identifier: Apache-2.0

//! A red of the base told from a red of the change, by evidence
//! (archreview-r27 point 3; the coordinator's ruling on quarantine's
//! review, 2026-12-24 01:35, 2; decision 0259 §9): a test that failed in a
//! job, broken or flaky by its repetitions ([`super::judged`]), is run again
//! on the base's own build, the commit the run compares with
//! ([`crate::base::resolved`]), [`super::REPETITIONS`] times, alone, under
//! the start cargo gave it in the stage, as the test programs' runner
//! recorded it ([`Recorded`]), its program on the base the one of the same
//! crate and target ([`counterpart`]). Two pieces of
//! evidence decide, and both are said beside the verdict:
//!
//! - **What the change reaches of the test's crate** ([`Reach`]): a file of
//!   the crate itself, of a member of the workspace it is built from -- its
//!   dependencies, normal and of its build script, and for the crate itself
//!   its development ones too, as `cargo metadata` resolves them with every
//!   feature on --, a file its test program is compiled from wherever it
//!   lies (cargo's dependency file beside the program: `include_str!` and
//!   its kin), an input of every build (the lock, the workspace's
//!   manifest), or none of these; a file moved counts at both its paths. A
//!   file outside the crates that the program reads by name as it runs is
//!   counted and said, never judged: no graph says which test reads it, and
//!   were each such file to reach every test, every block -- each changes
//!   the roadmap -- would reach them all and no flaky red could be shown
//!   the base's. The base's run reads the base's own files, so such a reach
//!   shows there.
//! - **How the test came out on the base** ([`Based`]): how many of its
//!   runs there failed, libtest naming the test failed, of a cause it
//!   failed of in the change, the cause's line aside
//!   ([`atomos_conformance::quarantine::unlined`]); and every cause of the
//!   change's runs that no run on the base failed of. Each run's output is
//!   kept as the second capture beside the job's log. A cause that names
//!   no site -- a test that did not panic as it should, one cut short --
//!   matches nothing, and is not judged.
//!
//! **The red is the base's** ([`of_the_base`]) only where the base fails of
//! the change's causes, every one of them, and that failure accounts for
//! the change's: the base failed every one of its runs -- it is broken
//! there, whatever the change touches --, or it failed some, the change's
//! test failed only some of its runs too, and the change reaches nothing of
//! the crate. A test the change
//! makes fail every time where the base fails it now and then stays the
//! change's, and so does a flaky failure in a crate the change reaches:
//! the change may have made a flaky test flakier, and no count of five runs
//! tells. Where the base cannot be laid out, built or run, or the time is
//! spent, nothing is judged: the red stays the change's, the reason said.
//!
//! **What it changes**: nothing but what is said. A red of the base is
//! counted and said, the job stays failed, and the run with it (§7: a red
//! is never made green). Its use is the reader's: a lane's red that the
//! driver proves the base's needs no argument of the lane's.
//!
//! **The base's own build.** The base's tree is laid out by Git beside the
//! run, under the target directory's [`PLACE`] -- one place a job, the
//! change's index never touched, only files that differ written again, so
//! that cargo builds the base again only where it changed -- and built by
//! the flakes stage's one selection of a crate's test programs
//! ([`crate::flakes::built`]), in a target directory of its own, with the
//! variables cargo gave the stage's program but those it sets for each
//! program itself. The toolchain is the one that runs the driver: where the
//! change moves the toolchain's pin or Cargo's own configuration, the base
//! built so would not be the base's own build, and nothing is judged.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_conformance::lists::identity::Target;
use atomos_conformance::quarantine;
use atomos_conformance::quarantine::unlined;
use atomos_syscall_process::locked::{Locked, opened};
use atomos_syscall_process::supervision::Stop;

use super::{REPETITION_WITHIN, REPETITIONS};
use crate::deps::metadata::Metadata;
use crate::flakes::Scope;
use crate::flakes::rounds::Unit;
use crate::process::Program;
use crate::programs::recorded::Recorded;

/// The directory under the target directory the base's trees and builds
/// are kept in, one a job: `<job>/` itself the base's target directory,
/// whose profiles (`<job>/debug`) lie three levels below the change's, where
/// the sweep of cargo's build directories reaches them
/// ([`crate::sweep::profiles`]); `<job>/tree`, `<job>/index`,
/// `<job>/lock` and `<job>/profiles` beside them.
pub const PLACE: &str = "ci-base";

/// The files every crate's build reads: the lock and the workspace's
/// manifest. A change of them reaches every crate.
pub const BUILD_INPUTS: &[&str] = &["Cargo.lock", "Cargo.toml"];

/// The files that say how a build is made rather than what it builds: the
/// toolchain's pin and Cargo's own configuration, which Cargo reads from
/// every directory above the one it builds in. Where a change moves one,
/// the base built by the driver's toolchain, below the change's tree,
/// would not be the base's own build.
pub const BUILD_MAKERS: &[&str] = &["rust-toolchain.toml", ".cargo/"];

/// The variables cargo sets for each program it builds or runs (The Cargo
/// Book, "Environment variables Cargo sets for crates"), and the make
/// jobserver's, which name the stage's own: left out of the base's build,
/// whose cargo sets its own, and whose jobserver is the run's, which the
/// judging was handed as it started and its cargo inherits (decision
/// 0200, [`crate::allotment`]).
const SET_BY_CARGO: &[&str] = &[
    "CARGO",
    "CARGO_MANIFEST_DIR",
    "CARGO_MANIFEST_PATH",
    "CARGO_MANIFEST_LINKS",
    "CARGO_CRATE_NAME",
    "CARGO_BIN_NAME",
    "CARGO_PRIMARY_PACKAGE",
    "CARGO_TARGET_TMPDIR",
    "CARGO_RUSTC_CURRENT_DIR",
    "CARGO_TARGET_DIR",
    "CARGO_MAKEFLAGS",
    "MAKEFLAGS",
    "MFLAGS",
    "OUT_DIR",
    "LD_LIBRARY_PATH",
    "LLVM_PROFILE_FILE",
];

/// The prefixes of the variables cargo sets for each program.
const SET_BY_CARGO_PREFIXES: &[&str] = &["CARGO_PKG_", "CARGO_BIN_EXE_"];

/// What a change reaches of a failing test's crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    /// A file of the crate itself.
    Own,
    /// A file of a member of the workspace the crate is built from, by its
    /// directory.
    Beneath(String),
    /// A file outside the crates' directories the test program is
    /// compiled from, by its path.
    Compiled(String),
    /// An input of every build, by its path.
    Build(String),
    /// Nothing of the crate: as many files outside the crates as said.
    Untouched {
        /// The change's files outside `crates/`, which a test may read by
        /// name.
        elsewhere: usize,
    },
}

impl Reach {
    /// Whether the change reaches the crate's build.
    #[must_use]
    pub fn touches(&self) -> bool {
        !matches!(self, Self::Untouched { .. })
    }

    /// What it says of the crate in `directory`.
    #[must_use]
    pub fn said(&self, directory: &str) -> String {
        match self {
            Self::Own => format!("the change touches {directory} itself"),
            Self::Beneath(below) => {
                format!("the change touches {below}, which {directory} is built from")
            }
            Self::Compiled(file) => {
                format!("the change touches {file}, which the test program is compiled from")
            }
            Self::Build(input) => format!("the change touches {input}, which every build reads"),
            Self::Untouched { elsewhere: 0 } => {
                format!("the change touches nothing {directory} is built from")
            }
            Self::Untouched { elsewhere } => format!(
                "the change touches nothing {directory} is built from, and {elsewhere} file(s) \
                 outside the crates"
            ),
        }
    }
}

/// What the change of `changed`, paths from the root, reaches of the crate
/// in `directory` (`crates/<name>`), `beneath` the directories of the
/// members it is built from, `compiled` the files its test program is
/// compiled from.
#[must_use]
pub fn reach(
    changed: &[String],
    directory: &str,
    (beneath, compiled): (&BTreeSet<String>, &BTreeSet<String>),
) -> Reach {
    let under = |path: &str, directory: &str| {
        path.strip_prefix(directory)
            .is_some_and(|rest| rest.starts_with('/'))
    };
    if changed.iter().any(|path| under(path, directory)) {
        return Reach::Own;
    }
    if let Some(below) = beneath
        .iter()
        .find(|below| changed.iter().any(|path| under(path, below)))
    {
        return Reach::Beneath(below.clone());
    }
    if let Some(file) = changed.iter().find(|path| compiled.contains(*path)) {
        return Reach::Compiled(file.clone());
    }
    if let Some(input) = changed
        .iter()
        .find(|path| BUILD_INPUTS.contains(&path.as_str()))
    {
        return Reach::Build(input.clone());
    }
    Reach::Untouched {
        elsewhere: changed
            .iter()
            .filter(|path| !path.starts_with("crates/"))
            .count(),
    }
}

/// The change's file of `changed` that says how a build is made
/// ([`BUILD_MAKERS`]), where one does.
#[must_use]
pub fn moved_maker(changed: &[String]) -> Option<&String> {
    changed.iter().find(|path| {
        BUILD_MAKERS.iter().any(|maker| {
            maker
                .strip_suffix('/')
                .map_or(path.as_str() == *maker, |directory| {
                    path.starts_with(maker) || path.as_str() == directory
                })
        })
    })
}

/// The directories, from `root`, of the members of `metadata`'s workspace
/// the package `package`'s test build is built from, by cargo's graph
/// ([`crate::deps::closure::of`]): every dependency of it -- of development too,
/// which its test programs link -- and theirs that are built in, normal or
/// of a build script, followed down; none where the workspace has no such
/// member.
#[must_use]
pub fn beneath(metadata: &Metadata, package: &str, root: &Path) -> Option<BTreeSet<String>> {
    let start = metadata.workspace_members.iter().find(|id| {
        metadata
            .package(id)
            .is_some_and(|found| found.name == package)
    })?;
    Some(
        crate::deps::closure::of(&crate::deps::closure::graph(metadata), start)
            .iter()
            .filter(|id| metadata.is_member(id))
            .filter_map(|id| metadata.package(id))
            .filter_map(|found| {
                Path::new(&found.manifest_path)
                    .parent()?
                    .strip_prefix(root)
                    .ok()
                    .map(|directory| directory.display().to_string())
            })
            .collect(),
    )
}

/// The files, from `root`, a test program's compilation read as cargo's
/// dependency file beside it says them (`<program>.d`, rustc's
/// `--emit=dep-info`): its crate's sources and every file it takes in by
/// name (`include_str!`, `include_bytes!`), wherever it lies; none where
/// the program has no such file beside it.
#[must_use]
pub fn compiled_from(program: &Path, root: &Path) -> Option<BTreeSet<String>> {
    let mut file = program.as_os_str().to_owned();
    file.push(".d");
    let text = std::fs::read_to_string(file).ok()?;
    Some(dependencies(&text, root))
}

/// The files of a dependency file's first rule, `<target>: <file> ...`,
/// a space within a name escaped by a backslash, each under `root` said
/// from it. rustc writes each name as it was handed it: a member's sources
/// from the workspace's root, where cargo runs it, and a file taken in by
/// name as the source names it, `..` and all
/// (`crates/a/src/../../../data/b`); a name is read from `root` where it is
/// relative, its `.` and `..` resolved in its own words.
#[must_use]
pub fn dependencies(text: &str, root: &Path) -> BTreeSet<String> {
    let rule = text.lines().next().unwrap_or_default();
    let files = rule.split_once(": ").map_or("", |(_, files)| files);
    let mut found = BTreeSet::new();
    let mut name = String::new();
    let mut escaped = false;
    for character in files.chars().chain([' ']) {
        match (escaped, character) {
            (false, '\\') => escaped = true,
            (false, ' ') => {
                if let Some(below) = resolved(&root.join(&name))
                    .as_deref()
                    .and_then(|path| path.strip_prefix(root).ok())
                    .map(|below| below.display().to_string())
                    .filter(|below| !below.is_empty())
                {
                    found.insert(below);
                }
                name.clear();
            }
            (_, character) => {
                escaped = false;
                name.push(character);
            }
        }
    }
    found
}

/// `path` with its `.` and `..` resolved by its words alone, as a dependency
/// file means them -- never through a link on the disk; none where a `..`
/// climbs above its root.
fn resolved(path: &Path) -> Option<PathBuf> {
    let mut resolved = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !resolved.pop() {
                    return None;
                }
            }
            other => resolved.push(other),
        }
    }
    Some(resolved)
}

/// How a failed test came out on the base's own build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Based {
    /// The base's commit.
    pub commit: String,
    /// How many times it ran there.
    pub runs: u32,
    /// How many of those it failed, libtest saying so, of a cause it failed
    /// of in the change, the cause's line aside.
    pub alike: u32,
    /// The causes the change's runs failed of that no run on the base
    /// failed of: a red of the change's own beside the base's.
    pub unexplained: Vec<String>,
    /// Where each run's output is kept: the second capture.
    pub capture: PathBuf,
}

/// What the base said of a failed test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnBase {
    /// It ran there.
    Ran(Based),
    /// It could not be run there: why.
    Unjudged(String),
}

/// Whether the red of a test that failed `failures` of its `runs` in the
/// change, the change reaching `reach` of its crate, is the base's, as it
/// came out `based` on the base: the base failed of the same cause every
/// one of [`REPETITIONS`] runs, or some runs while the change's test failed
/// only some of its own and the change reaches nothing of the crate. Runs
/// on the base fewer than asked -- the judging's share spent -- judge
/// nothing broken there, nor does a cause the change failed of that the
/// base never did.
#[must_use]
pub fn of_the_base(runs: u32, failures: u32, based: &Based, reach: &Reach) -> bool {
    let complete = based.runs == REPETITIONS && based.unexplained.is_empty();
    let broken_on_the_base = based.alike == based.runs;
    let sometimes_on_the_base = based.alike > 0 && based.alike < based.runs;
    let passed_here_too = failures < runs;
    complete
        && (broken_on_the_base || (sometimes_on_the_base && passed_here_too && !reach.touches()))
}

/// The variables of a program's start `environment` its base's build is
/// made with: all but those cargo sets for each program itself.
#[must_use]
pub fn for_the_build(environment: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    environment
        .iter()
        .filter(|(name, _)| {
            !SET_BY_CARGO.contains(&name.as_str())
                && !SET_BY_CARGO_PREFIXES
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

/// The directory a test program's build lies in: the one its `deps`
/// directory is in, where it lies in one, as cargo lays a test program;
/// its own directory otherwise.
fn profile_of(program: &Path) -> PathBuf {
    let directory = program.parent().unwrap_or(program);
    if directory.file_name().is_some_and(|name| name == "deps") {
        directory.parent().unwrap_or(directory).to_path_buf()
    } else {
        directory.to_path_buf()
    }
}

/// How paths of the change's run are said on the base's: a path of the
/// change's build, as its own program lies there, on the base's build; a
/// path of the change's tree outside its target directory on the base's
/// tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Moved {
    /// The change's build, as the program lies in it.
    pub build: (PathBuf, PathBuf),
    /// The change's tree and the base's.
    pub tree: (PathBuf, PathBuf),
    /// The change's target directory, whose paths stay.
    pub target: PathBuf,
}

impl Moved {
    /// The moves from the change's `program` to the base's `based`, the
    /// change's tree `root` to the base's `tree`, the paths below the
    /// change's target directory `target` but its program's build kept.
    #[must_use]
    pub fn of(program: &Path, based: &Path, (root, target): (&Path, &Path), tree: &Path) -> Self {
        Self {
            build: (profile_of(program), profile_of(based)),
            tree: (root.to_path_buf(), tree.to_path_buf()),
            target: target.to_path_buf(),
        }
    }

    /// `path` as it is said on the base: each of its parts between colons,
    /// a list of paths, moved on its own.
    #[must_use]
    pub fn path(&self, path: &str) -> String {
        path.split(':')
            .map(|part| self.part(part))
            .collect::<Vec<_>>()
            .join(":")
    }

    /// One path moved.
    fn part(&self, part: &str) -> String {
        let moved = |from: &Path, to: &Path| {
            Path::new(part).strip_prefix(from).ok().map(|rest| {
                if rest.as_os_str().is_empty() {
                    to.display().to_string()
                } else {
                    to.join(rest).display().to_string()
                }
            })
        };
        if let Some(moved) = moved(&self.build.0, &self.build.1) {
            return moved;
        }
        if Path::new(part).starts_with(&self.target) {
            return part.to_owned();
        }
        moved(&self.tree.0, &self.tree.1).unwrap_or_else(|| part.to_owned())
    }

    /// The start `start` of the change's program as the base's program
    /// `program` is started: its arguments, its directory and every value
    /// of its environment moved, its target the same. The base's binaries
    /// were built for the judging itself: none of them to have been
    /// replaced since, none is recorded.
    #[must_use]
    pub fn start(&self, start: &Recorded, program: &Path) -> Recorded {
        Recorded {
            program: program.display().to_string(),
            arguments: start.arguments.clone(),
            directory: self.path(&start.directory),
            environment: start
                .environment
                .iter()
                .map(|(name, value)| (name.clone(), self.path(value)))
                .collect(),
            built: BTreeMap::new(),
            target: start.target.clone(),
            features: start.features.clone(),
        }
    }
}

/// The program of `units`, the base's build, that stands for the change's
/// program of the target `target` of the crate in `directory`, a path from
/// the root: of the same crate, and of the same target, its kind read from
/// cargo's as the runner reads it (`programs::targets::target_of`)
/// -- never guessed from a file's name, which a crate's library and its
/// main binary share.
#[must_use]
pub fn counterpart<'a>(
    units: &'a [crate::flakes::rounds::Unit],
    directory: &str,
    target: &Target,
) -> Option<&'a crate::flakes::rounds::Unit> {
    let krate = Path::new(directory).file_name()?.to_string_lossy();
    units.iter().find(|unit| {
        unit.krate == krate
            && unit.target.split_once('/').is_some_and(|(kind, name)| {
                crate::programs::targets::target_of(&[kind.to_owned()], name).as_ref()
                    == Some(target)
            })
    })
}

/// The directory, from `root`, of the package a program's start `start`
/// names: cargo's `CARGO_MANIFEST_DIR`.
#[must_use]
pub fn package_directory(start: &Recorded, root: &Path) -> Option<String> {
    let directory = start.environment.get("CARGO_MANIFEST_DIR")?;
    Path::new(directory)
        .strip_prefix(root)
        .ok()
        .map(|directory| directory.display().to_string())
        .filter(|directory| !directory.is_empty())
}

/// The base's own tree of the job `job`, under `target`, the run's target
/// directory: where it is laid out, its Git index, and its build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// The job's own directory.
    pub directory: PathBuf,
}

impl Place {
    /// The place of the job `job` under the target directory `target`.
    #[must_use]
    pub fn of(target: &Path, job: &str) -> Self {
        Self {
            directory: target.join(PLACE).join(job.replace('/', "-")),
        }
    }

    /// The base's files.
    #[must_use]
    pub fn tree(&self) -> PathBuf {
        self.directory.join("tree")
    }

    /// Git's record of the files laid out, which lets it write again only
    /// those that differ.
    #[must_use]
    pub fn index(&self) -> PathBuf {
        self.directory.join("index")
    }

    /// The base's build: cargo's target directory, the place itself.
    #[must_use]
    pub fn build(&self) -> PathBuf {
        self.directory.clone()
    }

    /// The lock one run of the job holds while it uses the place.
    #[must_use]
    pub fn lock(&self) -> PathBuf {
        self.directory.join("lock")
    }

    /// Where the base's runs of a test write their profiles, never beside
    /// the stage's own.
    #[must_use]
    pub fn profiles(&self) -> PathBuf {
        self.directory.join("profiles")
    }
}

/// The target directory of the run whose directory is `run`: the one it
/// lies in (`<target>/ci/<run>`, [`crate::task`]); a run's directory laid
/// elsewhere is its own target directory.
#[must_use]
pub fn target_directory_of(run: &Path) -> PathBuf {
    run.parent()
        .filter(|runs| runs.file_name().is_some_and(|name| name == "ci"))
        .and_then(Path::parent)
        .unwrap_or(run)
        .to_path_buf()
}

/// How long the base's tree may take to be laid out: seconds on a build
/// machine's disk, the whole tree written once.
pub const LAID_WITHIN: Duration = Duration::from_mins(5);

/// What a failed test's red is judged by: what the change reaches of its
/// crate, and how it came out on the base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    /// The crate's directory, from the root, where its start names one.
    pub directory: Option<String>,
    /// What the change reaches of it, where that could be said.
    pub reach: Option<Reach>,
    /// How it came out on the base.
    pub base: OnBase,
}

impl Evidence {
    /// Whether the red of a test that failed `failures` of its `runs` is
    /// the base's ([`of_the_base`]): never where the reach or the base
    /// could not be said.
    #[must_use]
    pub fn of_the_base(&self, runs: u32, failures: u32) -> bool {
        match (&self.reach, &self.base) {
            (Some(reach), OnBase::Ran(based)) => of_the_base(runs, failures, based, reach),
            _ => false,
        }
    }

    /// What it says, in a line.
    #[must_use]
    pub fn said(&self) -> String {
        let reach = match (&self.reach, &self.directory) {
            (Some(reach), Some(directory)) => reach.said(directory),
            _ => "what the change reaches of the crate is not known".to_owned(),
        };
        let base = match &self.base {
            OnBase::Ran(based) => format!(
                "on the base {} it failed {} of {} runs of the same cause ({}){}",
                based.commit,
                based.alike,
                based.runs,
                based.capture.display(),
                match (based.runs < REPETITIONS, based.unexplained.as_slice()) {
                    (true, _) => ", the judging's share spent before its other runs".to_owned(),
                    (false, []) => String::new(),
                    (false, unexplained) => format!(
                        ", never of what it failed of here too: {}",
                        unexplained.join("; ")
                    ),
                }
            ),
            OnBase::Unjudged(why) => format!("not judged on the base: {why}"),
        };
        format!("{reach}; {base}")
    }
}

atomos_error::error! {
    /// Why the base gave no answer on a red -- it was not asked, or could not
    /// answer: the red stays the change's.
    #[derive(Debug, Clone)]
    pub enum Unanswered {
        /// The program's start names no package directory under the
        /// repository: neither what the change reaches of it nor its program on
        /// the base can be said.
        #[error("its start names no package directory under {}", root.display())]
        NoPackage {
            /// The repository.
            root: PathBuf,
        },
        /// A cause the change's runs failed of names no site: nothing to tell
        /// it from another failure by.
        #[error(
            "it failed of a cause that names no site, {cause:?}, which no run on the base can be matched with"
        )]
        Causeless {
            /// The cause.
            cause: String,
        },
        /// The program's start names no package the workspace has.
        #[error("its start names no package of the workspace: {package:?}")]
        Unknown {
            /// The package it names, empty where it names none.
            package: String,
        },
        /// The judging's share of the job's deadline was spent before the base
        /// was asked.
        #[error("the judging's share of the job's deadline was spent before the base was asked")]
        Spent,
        /// What changed since the base could not be said.
        #[error("what changed since the base could not be said")]
        Changed(#[source] Arc<crate::repository::Error>),
        /// The workspace's graph could not be read.
        #[error("the workspace's graph could not be read")]
        Graph(#[source] Arc<crate::deps::metadata::Error>),
        /// The change moves a file that says how a build is made
        /// ([`BUILD_MAKERS`]).
        #[error("the change moves {maker}, so the base built here would not be its own build")]
        Maker {
            /// The file.
            maker: String,
        },
        /// The job's place could not be made.
        #[error("the base's place {} could not be made", place.display())]
        Unmade {
            /// The place.
            place: PathBuf,
            /// Why.
            #[source]
            source: Arc<std::io::Error>,
        },
        /// The job's place could not be locked.
        #[error("the base's place {} could not be locked", place.display())]
        Unlocked {
            /// The place.
            place: PathBuf,
            /// Why.
            #[source]
            source: Arc<std::io::Error>,
        },
        /// Another run of the job holds its place.
        #[error("another run judges on the base's place {}", place.display())]
        Held {
            /// The place.
            place: PathBuf,
        },
        /// The base could not be laid out.
        #[error("the base {commit} could not be laid out")]
        Unlaid {
            /// The base's commit.
            commit: String,
            /// Why.
            #[source]
            source: Arc<crate::repository::Error>,
        },
        /// The crate's test programs could not be built on the base.
        #[error("the base's {krate} could not be built, cargo's first error {first:?}")]
        Unbuilt {
            /// The crate, by its directory's name.
            krate: String,
            /// The first line of cargo's errors that says one.
            first: String,
            /// Why.
            #[source]
            source: Arc<crate::flakes::Error>,
        },
        /// The program's start names no target of its crate, by which its
        /// program on the base is found.
        #[error("its start names no target of its crate, by which its program on the base is found")]
        Untargeted,
        /// The base builds no program that stands for the change's.
        #[error("the base builds no program of {directory} of the target {target}")]
        NoProgram {
            /// The crate's directory.
            directory: String,
            /// The program's target.
            target: Target,
        },
        /// The base's runs could not be kept.
        #[error("its runs on the base could not be kept in {}", capture.display())]
        Unkept {
            /// Where they were to be kept.
            capture: PathBuf,
            /// Why.
            #[source]
            source: Arc<std::io::Error>,
        },
    }
}

/// The base of one judging: laid out, built and asked as its failed tests
/// need it, each thing once.
#[derive(Debug)]
pub struct Base<'a> {
    /// The repository.
    root: &'a Path,
    /// The base's commit.
    commit: String,
    /// The run's target directory.
    target: PathBuf,
    /// Where it is laid out and built.
    place: Place,
    /// Where the base's runs are kept: the job's run directory's `base`.
    captures: PathBuf,
    /// The job's name, which the captures' files begin with.
    job: String,
    /// What asks the runs to end.
    stop: Arc<Stop>,
    /// When the judging's share is spent.
    until: Instant,
    /// What it has learnt, each once.
    learnt: RefCell<Learnt>,
}

/// What a [`Base`] has learnt, each thing once.
#[derive(Debug, Default)]
struct Learnt {
    /// The change's files since the base.
    changed: Option<Result<Vec<String>, Unanswered>>,
    /// The workspace's graph.
    metadata: Option<Result<Metadata, Unanswered>>,
    /// The place held and the tree laid out.
    laid: Option<Result<Locked, Unanswered>>,
    /// Each crate's test programs built on the base, by its directory.
    built: BTreeMap<String, Result<Vec<Unit>, Unanswered>>,
}

/// What a judging needs to ask the base.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    /// The repository.
    pub root: &'a Path,
    /// The base's commit.
    pub commit: String,
    /// The job, by its id.
    pub job: &'a str,
    /// The run's directory.
    pub run: &'a Path,
    /// What asks the runs to end.
    pub stop: Arc<Stop>,
    /// When the judging's share is spent.
    pub until: Instant,
}

impl<'a> Base<'a> {
    /// The base `asking` names, nothing of it done yet. The place is under
    /// the run's target directory ([`target_directory_of`]).
    #[must_use]
    pub fn of(asking: Request<'a>) -> Self {
        let target = target_directory_of(asking.run);
        Self {
            root: asking.root,
            commit: asking.commit,
            place: Place::of(&target, asking.job),
            target,
            captures: asking.run.join("base"),
            job: asking.job.replace('/', "-"),
            stop: asking.stop,
            until: asking.until,
            learnt: RefCell::new(Learnt::default()),
        }
    }

    /// The evidence on the test `name` of the program `start` started,
    /// which failed of `causes` in the change, a cause each failed run.
    pub fn evidence(&self, start: &Recorded, name: &str, causes: &[String]) -> Evidence {
        let directory = package_directory(start, self.root);
        let unjudged =
            |directory: Option<String>, reach: Option<Reach>, why: &Unanswered| Evidence {
                directory,
                reach,
                base: OnBase::Unjudged(atomos_error::said(why)),
            };
        let Some(directory) = directory else {
            return unjudged(
                None,
                None,
                &Unanswered::NoPackage {
                    root: self.root.to_path_buf(),
                },
            );
        };
        let (reach, moved) = match self.reached(start, &directory) {
            Ok(reached) => reached,
            Err(why) => return unjudged(Some(directory), None, &why),
        };
        if let Some(maker) = moved {
            return unjudged(Some(directory), Some(reach), &Unanswered::Maker { maker });
        }
        let causeless = quarantine::signature("-", "-");
        if let Some(cause) = causes.iter().find(|cause| **cause == causeless) {
            return unjudged(
                Some(directory),
                Some(reach),
                &Unanswered::Causeless {
                    cause: cause.clone(),
                },
            );
        }
        let base = self
            .ran(start, &directory, name, causes)
            .unwrap_or_else(|why| OnBase::Unjudged(atomos_error::said(&why)));
        Evidence {
            directory: Some(directory),
            reach: Some(reach),
            base,
        }
    }

    /// What the change reaches of the crate in `directory`, and the file
    /// it moves that says how a build is made, where it moves one.
    ///
    /// # Errors
    ///
    /// [`Unanswered::Changed`], [`Unanswered::Graph`].
    fn reached(
        &self,
        start: &Recorded,
        directory: &str,
    ) -> Result<(Reach, Option<String>), Unanswered> {
        let mut learnt = self.learnt.borrow_mut();
        let changed = learnt
            .changed
            .get_or_insert_with(|| {
                crate::repository::changed(self.root, &self.commit)
                    .map_err(|error| Unanswered::Changed(Arc::new(error)))
            })
            .clone()?;
        let package = start.package().unwrap_or_default().to_owned();
        let compiled = compiled_from(Path::new(&start.program), self.root).unwrap_or_default();
        let metadata = learnt
            .metadata
            .get_or_insert_with(|| {
                crate::deps::metadata::asked(self.root, "the workspace", &Program::cargo(), None)
                    .map_err(|error| Unanswered::Graph(Arc::new(error)))
            })
            .as_ref()
            .map_err(Clone::clone)?;
        let below =
            beneath(metadata, &package, self.root).ok_or(Unanswered::Unknown { package })?;
        Ok((
            reach(&changed, directory, (&below, &compiled)),
            moved_maker(&changed).cloned(),
        ))
    }

    /// The time left of the judging's share.
    fn left(&self) -> Duration {
        self.until.saturating_duration_since(Instant::now())
    }

    /// The test `name` of the program `start` started, of the crate in
    /// `directory`, run on the base: laid out and built first, where it is
    /// not yet.
    ///
    /// # Errors
    ///
    /// [`Unanswered::Spent`], [`Unanswered::Untargeted`], what laying out
    /// and building met ([`Base::built`]), [`Unanswered::NoProgram`],
    /// [`Unanswered::Unkept`].
    fn ran(
        &self,
        start: &Recorded,
        directory: &str,
        name: &str,
        causes: &[String],
    ) -> Result<OnBase, Unanswered> {
        if self.left().is_zero() {
            return Err(Unanswered::Spent);
        }
        let target = start.target.as_ref().ok_or(Unanswered::Untargeted)?;
        let units = self.built(start, directory)?;
        let unit = counterpart(&units, directory, target).ok_or_else(|| Unanswered::NoProgram {
            directory: directory.to_owned(),
            target: target.clone(),
        })?;
        let moved = Moved::of(
            Path::new(&start.program),
            &unit.program,
            (self.root, &self.target),
            &self.place.tree(),
        );
        let on_base = moved.start(start, &unit.program);
        let capture = self.captures.join(format!(
            "{}-{}-{}.log",
            self.job,
            target.to_string().replace('/', "-"),
            name.replace("::", "-")
        ));
        let profiles = self.place.profiles();
        // Each run while the judging's share lasts: one it does not reach
        // is not run, and the runs are fewer than asked.
        let runs: Vec<(Option<String>, String)> = (1..=REPETITIONS)
            .map_while(|run| {
                let left = Some(self.left()).filter(|left| !left.is_zero())?;
                let said = super::alone(&on_base, name, &profiles, None)
                    .until(Arc::clone(&self.stop))
                    .output(REPETITION_WITHIN.min(left));
                let (text, errors, ended_well) = said.as_ref().map_or_else(
                    |error| (String::new(), atomos_error::said(error), false),
                    |said| {
                        (
                            String::from_utf8_lossy(&said.output).into_owned(),
                            String::from_utf8_lossy(&said.errors).into_owned(),
                            said.exit.success(),
                        )
                    },
                );
                // A failure of the test's own, libtest saying so: never a
                // run that named no such test, or did not end.
                let cause = super::repetition(&text, name, ended_well).filter(|_| {
                    text.lines()
                        .any(|line| line == format!("test {name} ... FAILED"))
                });
                let kept = format!(
                    "== run {run} of {REPETITIONS} on the base {}: {}\n{text}{errors}\n",
                    self.commit,
                    cause.as_deref().unwrap_or("not failed")
                );
                Some((cause, kept))
            })
            .collect();
        let here: BTreeSet<String> = causes.iter().map(|cause| unlined(cause)).collect();
        let there: BTreeSet<String> = runs
            .iter()
            .filter_map(|(cause, _)| cause.as_deref().map(unlined))
            .collect();
        let alike = runs
            .iter()
            .filter(|(cause, _)| {
                cause
                    .as_deref()
                    .is_some_and(|cause| here.contains(&unlined(cause)))
            })
            .count();
        let unexplained: Vec<String> = here.difference(&there).cloned().collect();
        let kept: String = runs.iter().map(|(_, kept)| kept.as_str()).collect();
        std::fs::create_dir_all(&self.captures)
            .and_then(|()| std::fs::write(&capture, kept))
            .map_err(|source| Unanswered::Unkept {
                capture: capture.clone(),
                source: Arc::new(source),
            })?;
        Ok(OnBase::Ran(Based {
            commit: self.commit.clone(),
            runs: u32::try_from(runs.len()).unwrap_or(u32::MAX),
            alike: u32::try_from(alike).unwrap_or(u32::MAX),
            unexplained,
            capture,
        }))
    }

    /// The test programs of the crate in `directory` built on the base,
    /// with the variables `start` was given but those cargo sets: the
    /// place held and the base laid out first, where they are not yet.
    ///
    /// # Errors
    ///
    /// What laying out met ([`Base::laid`]), [`Unanswered::Unbuilt`].
    fn built(&self, start: &Recorded, directory: &str) -> Result<Vec<Unit>, Unanswered> {
        let mut learnt = self.learnt.borrow_mut();
        if learnt.laid.is_none() {
            learnt.laid = Some(self.laid());
        }
        if let Some(Err(why)) = &learnt.laid {
            return Err(why.clone());
        }
        let krate = Path::new(directory)
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        if let Some(built) = learnt.built.get(&krate) {
            return built.clone();
        }
        // The flags of the stage's build, its program's start's, and none
        // the judging inherited.
        let uninherited = atomos_cargo::environment::UNINHERITED
            .iter()
            .fold(Program::cargo(), Program::env_remove);
        let cargo = for_the_build(&start.environment)
            .iter()
            .fold(uninherited, |cargo, (name, value)| cargo.env(name, value))
            .env("CARGO_TARGET_DIR", self.place.build())
            .env(
                "LLVM_PROFILE_FILE",
                self.place.profiles().join("build-%p-%m.profraw"),
            )
            .until(Arc::clone(&self.stop));
        let mut said = String::new();
        // The base's programs are started with the environment cargo gave
        // the change's (`Moved::start`), the loader's path cargo gave it
        // among it: what the base's build's scripts named is not read.
        let built = crate::flakes::built(
            &cargo,
            (&self.place.tree(), &self.place.build()),
            &Scope::Crates(vec![krate.clone()]),
            self.left(),
            &mut |line| said.push_str(line),
        )
        .map(|built| built.units)
        .map_err(|source| Unanswered::Unbuilt {
            krate: krate.clone(),
            first: said
                .lines()
                .find(|line| line.starts_with("error"))
                .unwrap_or_default()
                .to_owned(),
            source: Arc::new(source),
        });
        learnt.built.insert(krate, built.clone());
        built
    }

    /// The place held for this run, and the base's tree laid out in it.
    ///
    /// # Errors
    ///
    /// [`Unanswered::Unmade`], [`Unanswered::Unlocked`], [`Unanswered::Held`],
    /// [`Unanswered::Unlaid`].
    fn laid(&self) -> Result<Locked, Unanswered> {
        let place = || self.place.directory.clone();
        std::fs::create_dir_all(&self.place.directory).map_err(|source| Unanswered::Unmade {
            place: place(),
            source: Arc::new(source),
        })?;
        let held = opened(&self.place.lock(), true)
            .and_then(|lock| crate::sweep::lock::tried(lock, crate::sweep::lock::Kind::Exclusive))
            .map_err(|source| Unanswered::Unlocked {
                place: place(),
                source: Arc::new(source),
            })?
            .ok_or_else(|| Unanswered::Held { place: place() })?;
        crate::repository::laid(
            self.root,
            &self.commit,
            (&self.place.tree(), &self.place.index()),
            LAID_WITHIN.min(self.left()),
        )
        .map_err(|source| Unanswered::Unlaid {
            commit: self.commit.clone(),
            source: Arc::new(source),
        })?;
        Ok(held)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};

    use atomos_conformance::lists::identity::Target;

    use super::{
        Based, Moved, Place, Reach, beneath, counterpart, for_the_build, moved_maker, of_the_base,
        package_directory, reach,
    };
    use crate::flakes::rounds::Unit;
    use crate::programs::recorded::Recorded;

    /// The source of the planted crate's one test, `seeded`: it counts its
    /// runs in the file `FIXTURE_COUNT` names, reads the planted
    /// repository's `data/mode` by its name, as a test reads a file
    /// outside the crates, and fails where the mode says -- `seeded` on the
    /// seed 42 of `FIXTURE_SEED`, `flaky` on every other run, `always`
    /// each time -- of one cause.
    const SEEDED: &str = r#"//! A crate whose one test fails as its repository's mode says.
#[cfg(test)]
mod tests {
    #[test]
    fn seeded() {
        let mode = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../data/mode"))
            .unwrap_or_default();
        let counted = std::env::var("FIXTURE_COUNT").unwrap_or_default();
        let count = std::fs::read(&counted).map(|ran| ran.len()).unwrap_or(0);
        let _ = std::fs::write(&counted, vec![b'.'; count + 1]);
        let fails = match mode.trim() {
            "seeded" => std::env::var("FIXTURE_SEED").as_deref() == Ok("42"),
            "flaky" => count % 2 == 0,
            "always" => true,
            _ => false,
        };
        assert!(!fails, "the seeded failure");
    }
}

/// A file outside the crates, taken in by name.
pub const INCLUDED: &str = include_str!("../../../data/included.txt");
"#;

    /// The cargo that built these tests, which builds the planted ones.
    const CARGO: &str = env!("CARGO");

    /// `git` asked in `root`, its own variables left out.
    fn git(root: &Path, arguments: &[&str]) -> String {
        let said = crate::process::Program::new("git")
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_WORK_TREE")
            .args(arguments)
            .current_dir(root)
            .output(atomos_testkit::timeout::Timeout::Start.duration())
            .expect("git ran");
        assert!(said.exit.success(), "git {arguments:?}: {said:?}");
        String::from_utf8_lossy(&said.output).trim().to_owned()
    }

    /// A repository planted at `root`: a workspace of one crate,
    /// `atomos-seeded`, whose test is [`SEEDED`], `data/mode` holding
    /// `base`, `data/included.txt` the file it takes in, its lock written
    /// by cargo, committed -- the base, whose
    /// commit is returned; then the tree changed by `change`.
    fn planted(root: &Path, base: &str, change: &dyn Fn(&Path)) -> String {
        for (path, text) in [
            (
                "Cargo.toml",
                "[workspace]\nresolver = \"3\"\nmembers = [\"crates/atomos-seeded\"]\n",
            ),
            (
                "crates/atomos-seeded/Cargo.toml",
                "[package]\nname = \"atomos-seeded\"\nedition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = false\nversion = \"0.1.0\"\n",
            ),
            ("crates/atomos-seeded/src/lib.rs", SEEDED),
            ("data/mode", base),
            ("data/included.txt", "included\n"),
            (".gitignore", "/target\n"),
        ] {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, text).expect("written");
        }
        let locked = crate::process::Program::new(CARGO)
            .args(["generate-lockfile", "--offline"])
            .current_dir(root)
            .output(atomos_testkit::timeout::Timeout::Build.duration())
            .expect("cargo ran");
        assert!(locked.exit.success(), "{locked:?}");
        atomos_testkit::repository::made(root, &["-b", "bundle"]);
        git(root, &["config", "user.email", "tests@atomos.invalid"]);
        git(root, &["config", "user.name", "tests"]);
        git(root, &["add", "-A"]);
        git(root, &["commit", "-q", "-m", "base"]);
        change(root);
        git(root, &["rev-parse", "HEAD"])
    }

    /// Cargo for the planted builds: the one that built these tests,
    /// handed none of the flags of the build that runs them -- the coverage
    /// stage's among them -- which a build a test starts never inherits
    /// ([`atomos_cargo::environment::UNINHERITED`]).
    fn cargo() -> crate::process::Program {
        atomos_cargo::environment::UNINHERITED.iter().fold(
            crate::process::Program::new(CARGO),
            crate::process::Program::env_remove,
        )
    }

    /// The cause the planted test fails of, as the stage's log says it.
    fn cause() -> String {
        atomos_conformance::quarantine::signature(
            "crates/atomos-seeded/src/lib.rs:17:9",
            "the seeded failure",
        )
    }

    /// What the job `job` of the run `run` asks of the base `commit` of the
    /// planted repository at `root`, with a build's time to do it in.
    fn request<'a>(
        root: &'a Path,
        run: &'a Path,
        job: &'a str,
        commit: &str,
    ) -> super::Request<'a> {
        super::Request {
            root,
            commit: commit.to_owned(),
            job,
            run,
            stop: std::sync::Arc::new(atomos_syscall_process::supervision::Stop::new()),
            until: std::time::Instant::now() + atomos_testkit::timeout::Timeout::Build.duration(),
        }
    }

    /// A start of a program of the planted crate at `root` that the change
    /// never built, with `environment`, as the runner records it: of the
    /// crate's library.
    fn started(root: &Path, environment: &[(&str, String)]) -> Recorded {
        Recorded {
            program: root
                .join("target/profile/deps/atomos_seeded-01")
                .display()
                .to_string(),
            arguments: Vec::new(),
            directory: root.display().to_string(),
            environment: environment
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.clone()))
                .collect(),
            built: BTreeMap::new(),
            target: Target::of("lib/atomos_seeded"),
            features: Vec::new(),
        }
    }

    /// The variables cargo gives a program of the planted crate at `root`,
    /// its package named `package`.
    fn package(root: &Path, package: &str) -> [(&'static str, String); 2] {
        [
            (
                "CARGO_MANIFEST_DIR",
                root.join("crates/atomos-seeded").display().to_string(),
            ),
            ("CARGO_PKG_NAME", package.to_owned()),
        ]
    }

    /// The planted repository at `root` judged as a run of its tests ends
    /// with `seeded` failed, its program started as cargo starts it with
    /// the variables `more`, against the base `commit`: the change's
    /// program built, the stage's log and its start kept in a run's
    /// directory, the job's tests judged.
    fn judged_planted(root: &Path, commit: &str, more: &[(&str, &str)]) -> crate::verdict::Verdict {
        let target = root.join("target");
        let units = crate::flakes::built(
            &cargo().env("CARGO_TARGET_DIR", &target),
            (root, &target),
            &crate::flakes::Scope::Crates(vec!["atomos-seeded".to_owned()]),
            atomos_testkit::timeout::Timeout::Build.duration(),
            &mut |_| {},
        )
        .expect("the change's tests built")
        .units;
        let program = units[0].program.display().to_string();
        let recorded_target = units[0]
            .target
            .split_once('/')
            .and_then(|(kind, name)| crate::programs::targets::target_of(&[kind.to_owned()], name));
        let run = target.join("ci/1");
        std::fs::create_dir_all(run.join(crate::verdict::STARTS)).expect("made");
        let mut environment: BTreeMap<String, String> = package(root, "atomos-seeded")
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect();
        environment.extend(
            more.iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        );
        let start = Recorded {
            program: program.clone(),
            arguments: Vec::new(),
            directory: root.join("crates/atomos-seeded").display().to_string(),
            environment,
            built: BTreeMap::new(),
            target: recorded_target,
            features: Vec::new(),
        };
        std::fs::write(run.join("programs/1-a-0.recorded"), start.line()).expect("written");
        let log = run.join("affected-legacy.log");
        std::fs::write(
            &log,
            format!(
                "     Running {program}\ntest tests::seeded ... FAILED\n---- tests::seeded stdout ----\nthread 'tests::seeded' (7) panicked at crates/atomos-seeded/src/lib.rs:17:9:\nthe seeded failure\nerror: test failed: {program} of atomos-seeded ended with status 101\n  FAIL  affected failed\n  1 finding(s) in stage affected\n"
            ),
        )
        .expect("written");
        crate::verdict::judged(&crate::verdict::Judging {
            log: &log,
            run: &run,
            root,
            today: crate::verdict::today(),
            stop: std::sync::Arc::new(atomos_syscall_process::supervision::Stop::new()),
            until: std::time::Instant::now() + atomos_testkit::timeout::Timeout::Build.duration(),
            entries: Vec::new(),
            job: "affected/legacy",
            base: Some(commit.to_owned()),
        })
    }

    /// Verifies: REQ-CI-799, REQ-CI-801. Technique: scenario, end to end,
    /// with a seeded fault -- a test that fails on the seed 42 on the base
    /// already, a change of a file outside the crates. Oracle: the module's
    /// rule -- run on the base's own build under the stage's start it fails
    /// each time of the same cause, so the red is the base's: classed
    /// foreign, said with its evidence and both captures, and the base's
    /// tree laid out where a second judging finds it laid.
    #[test]
    fn a_seeded_red_of_the_base_is_classified_foreign() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        let commit = planted(&root, "seeded\n", &|root| {
            std::fs::create_dir_all(root.join("docs")).expect("made");
            std::fs::write(root.join("docs/a.md"), "# A\n").expect("written");
        });
        let counted = directory.path().join("count").display().to_string();
        let more = [("FIXTURE_SEED", "42"), ("FIXTURE_COUNT", counted.as_str())];
        let verdict = judged_planted(&root, &commit, &more);
        let seeded = &verdict.tests[0];
        assert_eq!(
            (seeded.class, seeded.runs, seeded.failures),
            (Some(crate::verdict::Class::Foreign), 5, 5),
            "{verdict:?}"
        );
        let place = root.join("target/ci-base/affected-legacy");
        let capture = root.join("target/ci/1/base").join(format!(
            "affected-legacy-{}-tests-seeded.log",
            seeded
                .target
                .as_ref()
                .expect("the recorded target")
                .to_string()
                .replace('/', "-")
        ));
        assert_eq!(
            seeded.evidence.as_deref(),
            Some(
                format!(
                    "the change touches nothing crates/atomos-seeded is built from, and 1 file(s) \
                     outside the crates; on the base {commit} it failed 5 of 5 runs of the same \
                     cause ({})",
                    capture.display()
                )
                .as_str()
            )
        );
        assert_eq!(verdict.foreign.len(), 1);
        assert!(
            verdict.foreign[0].starts_with(&format!(
                "atomos-seeded {} tests::seeded: failed 5 of 5 runs here ({}); ",
                seeded.program(),
                root.join("target/ci/1/affected-legacy.log").display()
            )),
            "{:?}",
            verdict.foreign
        );
        // The second capture holds each run's output, failed of the cause;
        // the base's build is cargo's in the place itself.
        let kept = std::fs::read_to_string(&capture).expect("the base's capture");
        assert_eq!(kept.matches("panicked at").count(), 5, "{kept}");
        assert!(place.join("tree/data/mode").is_file());
        assert!(
            place.join("debug").is_dir(),
            "the base's profile in the place"
        );
        assert!(
            !place.join("tree/docs").exists(),
            "the base's tree, not the change's"
        );
        // A program the base does not build -- a test program the change
        // adds -- is the change's, the crate's build asked once of the base
        // for it and the next, and so is one whose start names no target;
        // and where the base's runs cannot start, nor be kept, nothing is
        // judged: the second capture is the proof.
        let run = root.join("target/ci/2");
        std::fs::create_dir_all(&run).expect("made");
        std::fs::write(run.join("base"), "no directory").expect("written");
        let starts = crate::verdict::starts(&root.join("target/ci/1"));
        let kept = starts.values().next().expect("the kept start");
        let base = super::Base::of(request(&root, &run, "affected/legacy", &commit));
        let added = root.join("target/profile/deps/added-0123");
        let added = Recorded {
            program: added.display().to_string(),
            target: Target::of("test/added"),
            ..kept.clone()
        };
        assert_eq!(
            base.evidence(&added, "tests::seeded", &seeded.causes).base,
            super::OnBase::Unjudged(
                "the base builds no program of crates/atomos-seeded of the target test/added"
                    .to_owned()
            )
        );
        let untargeted = Recorded {
            target: None,
            ..kept.clone()
        };
        assert_eq!(
            base.evidence(&untargeted, "tests::seeded", &seeded.causes)
                .base,
            super::OnBase::Unjudged(
                "its start names no target of its crate, by which its program on the base is found"
                    .to_owned()
            )
        );
        let unstarted = Recorded {
            directory: directory.path().join("nowhere").display().to_string(),
            ..kept.clone()
        };
        let unkept = base.evidence(&unstarted, "tests::seeded", &seeded.causes);
        assert!(
            matches!(&unkept.base, super::OnBase::Unjudged(why)
                if why.starts_with("its runs on the base could not be kept in")),
            "{unkept:?}"
        );
    }

    /// Verifies: REQ-CI-799. Technique: scenario, end to end, with a
    /// seeded fault -- a test flaky on the base, which the change, through
    /// a file outside the crates the test reads by its name, makes fail
    /// every time. Oracle: the module's rule -- the base fails it of the
    /// same cause only some of its runs, the change every run: the base's
    /// failure does not account for the change's, and the red stays the
    /// change's, broken, though the change reaches nothing of the crate.
    #[test]
    fn a_red_the_change_makes_of_a_test_flaky_on_the_base_stays_the_change_s() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        let commit = planted(&root, "flaky\n", &|root| {
            std::fs::write(root.join("data/mode"), "always\n").expect("written");
        });
        let counted = directory.path().join("count");
        let counted = counted.display().to_string();
        let verdict = judged_planted(&root, &commit, &[("FIXTURE_COUNT", counted.as_str())]);
        let seeded = &verdict.tests[0];
        assert_eq!(
            (seeded.class, seeded.runs, seeded.failures),
            (Some(crate::verdict::Class::Broken), 5, 5),
            "{verdict:?}"
        );
        let evidence = seeded.evidence.as_deref().expect("asked of the base");
        assert!(
            evidence.starts_with(
                "the change touches nothing crates/atomos-seeded is built from, and 1 file(s) \
                 outside the crates; on the base "
            ) && (evidence.contains("it failed 2 of 5 runs")
                || evidence.contains("it failed 3 of 5 runs")),
            "{evidence}"
        );
        assert_eq!(verdict.foreign, Vec::<String>::new());
    }

    /// Verifies: REQ-CI-799, REQ-CI-800. Technique: scenario, end to end,
    /// with a seeded fault -- a test flaky on the base and in the change,
    /// of one cause, and a change of a file outside the crates that its
    /// program takes in by name (`include_str!`), which rustc's dependency
    /// file names from the crate's source, `..` and all. Oracle: the
    /// module's rule -- a flaky red in a crate the change reaches stays the
    /// change's, and the change reaches the program compiled from the file.
    #[test]
    fn a_flaky_red_of_a_program_compiled_from_a_changed_file_stays_the_change_s() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        let commit = planted(&root, "flaky\n", &|root| {
            std::fs::write(root.join("data/included.txt"), "changed\n").expect("written");
        });
        let counted = directory.path().join("count");
        let counted = counted.display().to_string();
        let verdict = judged_planted(&root, &commit, &[("FIXTURE_COUNT", counted.as_str())]);
        let seeded = &verdict.tests[0];
        assert_eq!(
            (seeded.class, seeded.runs),
            (Some(crate::verdict::Class::Flaky), 5),
            "{verdict:?}"
        );
        let evidence = seeded.evidence.as_deref().expect("asked of the base");
        assert!(
            evidence.starts_with(
                "the change touches data/included.txt, which the test program is compiled from; \
                 on the base "
            ) && (evidence.contains("it failed 2 of 5 runs")
                || evidence.contains("it failed 3 of 5 runs")),
            "{evidence}"
        );
        assert_eq!(verdict.foreign, Vec::<String>::new());
    }

    /// Verifies: REQ-CI-799. Technique: fault injection over what keeps a
    /// red from being judged on the base -- a start that names no package
    /// directory, a change that moves the toolchain's pin, a cause that
    /// names no site, a package the workspace lacks, a base Git does not
    /// know, a graph cargo cannot say, a share spent, a base that does not
    /// build. Oracle: the module's rule that nothing is judged then, the
    /// reason said, and the red stays the change's.
    #[test]
    fn a_red_the_base_cannot_judge_stays_the_change_s_with_its_reason() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        let commit = planted(&root, "seeded\n", &|root| {
            std::fs::write(root.join("rust-toolchain.toml"), "[toolchain]\n").expect("written");
        });
        let run = root.join("target/ci/1");
        let asked = |commit: &str, job: &str, start: &Recorded, causes: &[String]| {
            super::Base::of(request(&root, &run, job, commit)).evidence(
                start,
                "tests::seeded",
                causes,
            )
        };
        let ours = package(&root, "atomos-seeded");
        let causes = [cause()];
        let unnamed = asked(&commit, "affected/legacy", &started(&root, &[]), &causes);
        assert_eq!(
            unnamed.said(),
            format!(
                "what the change reaches of the crate is not known; not judged on the base: its \
                 start names no package directory under {}",
                root.display()
            )
        );
        assert!(!unnamed.of_the_base(5, 5));
        let moved = asked(&commit, "affected/legacy", &started(&root, &ours), &causes);
        assert_eq!(
            moved.said(),
            "the change touches nothing crates/atomos-seeded is built from, and 1 file(s) outside \
             the crates; not judged on the base: the change moves rust-toolchain.toml, so the base \
             built here would not be its own build"
        );
        std::fs::remove_file(root.join("rust-toolchain.toml")).expect("removed");
        let causeless = [atomos_conformance::quarantine::signature("-", "-")];
        let siteless = asked(
            &commit,
            "affected/legacy",
            &started(&root, &ours),
            &causeless,
        );
        assert_eq!(
            siteless.base,
            super::OnBase::Unjudged(format!(
                "it failed of a cause that names no site, {:?}, which no run on the base can be \
                 matched with",
                causeless[0]
            ))
        );
        let other = package(&root, "atomos-other");
        let unknown = asked(&commit, "affected/legacy", &started(&root, &other), &causes);
        assert_eq!(
            unknown.base,
            super::OnBase::Unjudged(
                "its start names no package of the workspace: \"atomos-other\"".to_owned()
            )
        );
        // A base Git does not know: what changed since it cannot be said,
        // so neither the reach nor the base is judged.
        let unread = asked(
            &"0".repeat(40),
            "affected/legacy",
            &started(&root, &ours),
            &causes,
        );
        assert_eq!(unread.directory.as_deref(), Some("crates/atomos-seeded"));
        assert_eq!(unread.reach, None);
        assert!(
            unread.said().starts_with(
                "what the change reaches of the crate is not known; not judged on the base: what \
                 changed since the base could not be said: "
            ),
            "{}",
            unread.said()
        );
    }

    /// Verifies: REQ-CI-799. Technique: fault injection over the base's
    /// work -- a graph cargo cannot say, a share spent before the base is
    /// asked, a base that does not build. Oracle: the module's rule that
    /// nothing is judged then, the reason said, and the red stays the
    /// change's.
    #[test]
    fn a_base_that_cannot_be_read_built_or_reached_in_time_judges_nothing() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        let commit = planted(&root, "seeded\n", &|_| {});
        let run = root.join("target/ci/1");
        let asked = |commit: &str, job: &str, start: &Recorded, causes: &[String]| {
            super::Base::of(request(&root, &run, job, commit)).evidence(
                start,
                "tests::seeded",
                causes,
            )
        };
        let ours = package(&root, "atomos-seeded");
        let causes = [cause()];
        // A graph cargo cannot say from the lock: the lock taken away.
        std::fs::remove_file(root.join("Cargo.lock")).expect("removed");
        let graphless = asked(&commit, "affected/legacy", &started(&root, &ours), &causes);
        assert!(
            matches!(&graphless.base, super::OnBase::Unjudged(why)
                if why.starts_with("the workspace's graph could not be read: ")),
            "{graphless:?}"
        );
        git(&root, &["checkout", "--", "Cargo.lock"]);
        // The judging's share spent: nothing laid out or built.
        let spent = super::Base::of(super::Request {
            until: std::time::Instant::now(),
            ..request(&root, &run, "affected/legacy", &commit)
        })
        .evidence(&started(&root, &ours), "tests::seeded", &causes);
        assert_eq!(
            spent.base,
            super::OnBase::Unjudged(
                "the judging's share of the job's deadline was spent before the base was asked"
                    .to_owned()
            )
        );
        assert!(!root.join("target/ci-base").exists());
        // A base whose crate does not build: said, and nothing judged.
        std::fs::write(
            root.join("crates/atomos-seeded/src/lib.rs"),
            "compile_error!(\"the base does not build\");\n",
        )
        .expect("written");
        git(
            &root,
            &["commit", "-q", "-a", "-m", "a base that does not build"],
        );
        let unbuilt = git(&root, &["rev-parse", "HEAD"]);
        let broken = asked(&unbuilt, "coverage/legacy", &started(&root, &ours), &causes);
        assert!(
            matches!(&broken.base, super::OnBase::Unjudged(why)
                if why.starts_with("the base's atomos-seeded could not be built, cargo's first error")
                    && why.contains("the base does not build")),
            "{broken:?}"
        );
    }

    /// Verifies: REQ-CI-799. Technique: fault injection over the base's
    /// place -- held by another run of the job, a tree that cannot be laid
    /// out, a lock that cannot be opened, a place that cannot be made. Oracle: the module's rule that
    /// nothing is judged then, the reason said, and nothing laid out.
    #[test]
    fn a_base_whose_place_is_held_or_unmade_judges_nothing() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        let commit = planted(&root, "seeded\n", &|_| {});
        let run = root.join("target/ci/1");
        let start = started(&root, &package(&root, "atomos-seeded"));
        let asked = || {
            super::Base::of(request(&root, &run, "affected/legacy", &commit)).evidence(
                &start,
                "tests::seeded",
                &[cause()],
            )
        };
        // The place another run of the job holds: nothing laid out, and
        // the base's build left to it.
        let place = super::Place::of(&root.join("target"), "affected/legacy");
        std::fs::create_dir_all(&place.directory).expect("made");
        let held = atomos_syscall_process::locked::Locked::exclusive(
            atomos_syscall_process::locked::opened(&place.lock(), true).expect("opened"),
        )
        .expect("held");
        assert_eq!(
            asked().base,
            super::OnBase::Unjudged(format!(
                "another run judges on the base's place {}",
                place.directory.display()
            ))
        );
        assert!(!place.tree().exists());
        drop(held);
        // A place whose tree cannot be laid out: a file where its
        // directory goes, and nothing judged.
        std::fs::write(place.tree(), "no directory").expect("written");
        let unlaid = asked();
        assert!(
            matches!(&unlaid.base, super::OnBase::Unjudged(why)
                if why.starts_with(&format!("the base {commit} could not be laid out"))),
            "{unlaid:?}"
        );
        std::fs::remove_file(place.tree()).expect("removed");
        // A lock that cannot be opened: a directory in its place.
        std::fs::remove_file(place.lock()).expect("removed");
        std::fs::create_dir(place.lock()).expect("made");
        let unlocked = asked();
        assert!(
            matches!(&unlocked.base, super::OnBase::Unjudged(why)
                if why.starts_with(&format!("the base's place {} could not be locked: ", place.directory.display()))),
            "{unlocked:?}"
        );
        // A place that cannot be made: said, and nothing judged.
        std::fs::remove_dir_all(root.join("target/ci-base")).expect("removed");
        std::fs::write(root.join("target/ci-base"), "no directory").expect("written");
        let unmade = asked();
        assert!(
            matches!(&unmade.base, super::OnBase::Unjudged(why)
                if why.starts_with(&format!("the base's place {} could not be made", place.directory.display()))),
            "{unmade:?}"
        );
    }

    /// A base's runs: `runs` of them, `alike` failing of the change's cause,
    /// none of the change's causes unexplained.
    fn based(runs: u32, alike: u32) -> Based {
        Based {
            commit: "1fe225bebb".to_owned(),
            runs,
            alike,
            unexplained: Vec::new(),
            capture: PathBuf::from("/r/base.log"),
        }
    }

    /// Verifies: REQ-CI-799. Technique: decision table over the base's
    /// runs (every one failing of the cause, some, none), the change's
    /// (every one, some) and its reach (touching the crate, not). Oracle:
    /// the rule the module states -- the base's only where its failure
    /// accounts for the change's: broken there whatever the reach; flaky
    /// there only for a change flaky too that reaches nothing of the
    /// crate; a change that fails every run where the base fails some, or
    /// that reaches the crate, keeps its red.
    #[test]
    fn a_red_is_the_base_s_only_where_the_base_s_failure_accounts_for_it() {
        let own = Reach::Own;
        let none = Reach::Untouched { elsewhere: 3 };
        // Broken on the base: the base's, whatever the change reaches.
        for (runs, failures) in [(5, 5), (5, 2)] {
            for reach in [&own, &none] {
                assert!(of_the_base(runs, failures, &based(5, 5), reach));
            }
        }
        // Flaky on the base: the base's only for a flaky change that
        // reaches nothing.
        assert!(of_the_base(5, 2, &based(5, 1), &none));
        assert!(!of_the_base(5, 2, &based(5, 1), &own));
        assert!(!of_the_base(5, 5, &based(5, 1), &none));
        assert!(!of_the_base(5, 5, &based(5, 4), &none));
        // Passing on the base, or never run there: the change's.
        assert!(!of_the_base(5, 2, &based(5, 0), &none));
        assert!(!of_the_base(5, 5, &based(0, 0), &none));
        // Fewer runs on the base than asked, the share spent: nothing is
        // judged broken or flaky there, and the evidence says why.
        assert!(!of_the_base(5, 5, &based(2, 2), &own));
        assert!(!of_the_base(5, 2, &based(2, 1), &none));
        let partial = super::Evidence {
            directory: Some("crates/atomos-files".to_owned()),
            reach: Some(none.clone()),
            base: super::OnBase::Ran(based(2, 2)),
        };
        assert!(!partial.of_the_base(5, 5));
        // A cause the change failed of that the base never did: the
        // change's own red beside the base's.
        let unexplained = Based {
            unexplained: vec!["src/b.rs: another".to_owned()],
            ..based(5, 5)
        };
        assert!(!of_the_base(5, 5, &unexplained, &none));
        assert_eq!(
            super::Evidence {
                directory: Some("crates/atomos-files".to_owned()),
                reach: Some(none.clone()),
                base: super::OnBase::Ran(unexplained),
            }
            .said(),
            "the change touches nothing crates/atomos-files is built from, and 3 file(s) outside \
             the crates; on the base 1fe225bebb it failed 5 of 5 runs of the same cause \
             (/r/base.log), never of what it failed of here too: src/b.rs: another"
        );
        assert_eq!(
            partial.said(),
            "the change touches nothing crates/atomos-files is built from, and 3 file(s) outside \
             the crates; on the base 1fe225bebb it failed 2 of 2 runs of the same cause \
             (/r/base.log), the judging's share spent before its other runs"
        );
    }

    /// Verifies: REQ-CI-800. Technique: equivalence partitioning of a
    /// change's paths -- of the crate, of a member beneath it, a file its
    /// program is compiled from, of a crate whose name the crate's begins
    /// with, an input of every build, outside the crates -- and their order
    /// of precedence. Oracle: the crate's own files first, then those it is
    /// built from, then every build's.
    #[test]
    fn a_change_reaches_a_crate_by_its_own_files_its_members_or_every_build_s() {
        let paths = |paths: &[&str]| {
            paths
                .iter()
                .map(|path| (*path).to_owned())
                .collect::<Vec<_>>()
        };
        let below = BTreeSet::from(["crates/atomos-kit".to_owned()]);
        let crate_ = "crates/atomos-files";
        let compiled = BTreeSet::from(["data/words.txt".to_owned()]);
        assert_eq!(
            reach(
                &paths(&["crates/atomos-files/src/a.rs", "Cargo.lock"]),
                crate_,
                (&below, &compiled)
            ),
            Reach::Own
        );
        assert_eq!(
            reach(
                &paths(&["crates/atomos-kit/src/a.rs", "Cargo.lock"]),
                crate_,
                (&below, &compiled)
            ),
            Reach::Beneath("crates/atomos-kit".to_owned())
        );
        // A file outside the crates its program takes in by name.
        assert_eq!(
            reach(
                &paths(&["data/words.txt", "Cargo.lock"]),
                crate_,
                (&below, &compiled)
            ),
            Reach::Compiled("data/words.txt".to_owned())
        );
        // A crate whose directory begins with the crate's name is another.
        assert_eq!(
            reach(
                &paths(&["crates/atomos-files-model/src/a.rs", "Cargo.lock"]),
                crate_,
                (&below, &compiled)
            ),
            Reach::Build("Cargo.lock".to_owned())
        );
        assert_eq!(
            reach(
                &paths(&["crates/atomos-other/src/a.rs", "docs/a.md", "ci/b.tsv"]),
                crate_,
                (&below, &compiled)
            ),
            Reach::Untouched { elsewhere: 2 }
        );
        assert_eq!(
            reach(&[], crate_, (&below, &compiled)),
            Reach::Untouched { elsewhere: 0 }
        );
        assert!(Reach::Build("Cargo.toml".to_owned()).touches());
        assert!(!Reach::Untouched { elsewhere: 2 }.touches());
        assert_eq!(
            [
                Reach::Own.said(crate_),
                Reach::Beneath("crates/atomos-kit".to_owned()).said(crate_),
                Reach::Compiled("data/words.txt".to_owned()).said(crate_),
                Reach::Build("Cargo.lock".to_owned()).said(crate_),
                Reach::Untouched { elsewhere: 0 }.said(crate_),
                Reach::Untouched { elsewhere: 2 }.said(crate_),
            ],
            [
                "the change touches crates/atomos-files itself",
                "the change touches crates/atomos-kit, which crates/atomos-files is built from",
                "the change touches data/words.txt, which the test program is compiled from",
                "the change touches Cargo.lock, which every build reads",
                "the change touches nothing crates/atomos-files is built from",
                "the change touches nothing crates/atomos-files is built from, and 2 file(s) \
                 outside the crates",
            ]
        );
        // What says how a build is made, moved: the toolchain's pin or
        // Cargo's own configuration.
        assert_eq!(
            moved_maker(&paths(&["docs/a.md", "rust-toolchain.toml"])),
            Some(&"rust-toolchain.toml".to_owned())
        );
        assert_eq!(
            moved_maker(&paths(&[".cargo/config.toml"])),
            Some(&".cargo/config.toml".to_owned())
        );
        assert_eq!(
            moved_maker(&paths(&["crates/a/.cargo-ok", "Cargo.lock"])),
            None
        );
    }

    /// Verifies: REQ-CI-800. Technique: equivalence partitioning of a
    /// path's words -- a `.` that leads it, which `Path::components` keeps
    /// where it drops every later one, a `..` below the root and one that
    /// climbs past it. Oracle: the module's rule, a path's `.` and `..`
    /// resolved by its words alone, none past its root.
    #[test]
    fn a_path_is_resolved_by_its_words_and_none_past_its_root() {
        assert_eq!(
            super::resolved(Path::new("./a/./b/../c")),
            Some(std::path::PathBuf::from("a/c"))
        );
        assert_eq!(super::resolved(Path::new("a/../..")), None);
    }

    /// Verifies: REQ-CI-800. Technique: equivalence partitioning of a
    /// dependency file's names -- absolute under the root and outside it,
    /// holding an escaped space, relative from the workspace's root as
    /// rustc writes a member's, with `.` and `..` that stay below the root,
    /// climb out of it or name it -- and of a program without the file.
    /// Oracle: rustc's dep-info form, `<target>: <file> ...`, its names as
    /// cargo handed them from the workspace's root, a path's `..` the
    /// directory above.
    #[test]
    fn a_dependency_file_names_each_file_from_the_root_resolved() {
        assert_eq!(
            super::dependencies(
                "/w/target/d/deps/window-01: /w/crates/atomos-files/tests/window.rs /w/data/two\\ words.txt /elsewhere/x.rs\n\n/w/data/two\\ words.txt:\n",
                Path::new("/w")
            ),
            BTreeSet::from(
                ["crates/atomos-files/tests/window.rs", "data/two words.txt"].map(str::to_owned)
            )
        );
        // As rustc writes a member's names: from the workspace's root, a
        // file taken in by name with the source's `..`; and a name that
        // climbs out of the root, or is the root, names none of its files.
        assert_eq!(
            super::dependencies(
                "/w/target/d/deps/atomos_ci-01: crates/atomos-ci/src/lib.rs crates/atomos-ci/src/./../../../ci/jobs/job.in /w/crates/atomos-ci/src/../../../docs/a.md ../outside.rs /w/../w/x.rs . /..\n",
                Path::new("/w")
            ),
            BTreeSet::from(
                [
                    "crates/atomos-ci/src/lib.rs",
                    "ci/jobs/job.in",
                    "docs/a.md",
                    "x.rs"
                ]
                .map(str::to_owned)
            )
        );
        assert_eq!(
            super::compiled_from(Path::new("/nonexistent/window-01"), Path::new("/w")),
            None
        );
    }

    /// Verifies: REQ-CI-800. Technique: scenario over a resolved graph --
    /// a crate's normal, build and development dependencies, a member's own
    /// development one, a package of a registry, a member it does not
    /// reach. Oracle: what cargo links into a crate's test programs: every
    /// dependency of the crate, and of its dependencies those built in.
    #[test]
    fn a_crate_is_built_from_its_dependencies_and_theirs_built_in() {
        let package = |id: &str, name: &str, manifest: &str| {
            atomos_json::json!({
                "id": id, "name": name, "version": "0.1.0", "source": null,
                "manifest_path": manifest,
            })
        };
        let edge = |pkg: &str, kind: Option<&str>| atomos_json::json!({"pkg": pkg, "name": pkg, "dep_kinds": [{"kind": kind}]});
        let graph = atomos_json::json!({
            "packages": [
                package("files", "atomos-files", "/w/crates/atomos-files/Cargo.toml"),
                package("kit", "atomos-kit", "/w/crates/atomos-kit/Cargo.toml"),
                package("build", "atomos-build", "/w/crates/atomos-build/Cargo.toml"),
                package("testkit", "atomos-testkit", "/w/crates/atomos-testkit/Cargo.toml"),
                package("deep", "atomos-deep", "/w/crates/atomos-deep/Cargo.toml"),
                package("devonly", "atomos-devonly", "/w/crates/atomos-devonly/Cargo.toml"),
                package("apart", "atomos-apart", "/w/crates/atomos-apart/Cargo.toml"),
                {
                    "id": "serde", "name": "serde", "version": "1.0.0",
                    "source": "registry+https://github.com/rust-lang/crates.io-index",
                    "manifest_path": "/registry/serde/Cargo.toml",
                },
            ],
            "workspace_members": ["files", "kit", "build", "testkit", "deep", "devonly", "apart"],
            "resolve": {"nodes": [
                {"id": "files", "deps": [
                    edge("kit", None), edge("build", Some("build")),
                    edge("testkit", Some("dev")), edge("serde", None),
                ]},
                {"id": "kit", "deps": [edge("deep", None), edge("devonly", Some("dev"))]},
                {"id": "build", "deps": []},
                {"id": "testkit", "deps": []},
                {"id": "deep", "deps": []},
                {"id": "devonly", "deps": []},
                {"id": "apart", "deps": [edge("files", None)]},
                {"id": "serde", "deps": []},
            ]},
        });
        let metadata: crate::deps::metadata::Metadata =
            atomos_json::from_value(graph).expect("a graph");
        assert_eq!(
            beneath(&metadata, "atomos-files", Path::new("/w")),
            Some(BTreeSet::from(
                [
                    "crates/atomos-build",
                    "crates/atomos-deep",
                    "crates/atomos-kit",
                    "crates/atomos-testkit"
                ]
                .map(str::to_owned)
            ))
        );
        assert_eq!(beneath(&metadata, "atomos-none", Path::new("/w")), None);
    }

    /// Verifies: REQ-CI-799. Technique: equivalence partitioning of a
    /// start's variables -- set by cargo for each program, by name and by
    /// prefix, and the stage's own -- and of its paths: the change's build,
    /// its target directory beside it, its tree, a list of paths, a path
    /// of neither. Oracle: the Cargo Book's list of the variables it sets,
    /// and the rule that the base's program reads the base's tree and
    /// build, never the change's.
    #[test]
    fn a_start_is_moved_onto_the_base_s_tree_and_build() {
        let environment = BTreeMap::from(
            [
                ("CARGO_MANIFEST_DIR", "/w/crates/atomos-files"),
                ("CARGO_PKG_NAME", "atomos-files"),
                (
                    "CARGO_BIN_EXE_atomos-files",
                    "/w/target/profile/atomos-files",
                ),
                ("LLVM_PROFILE_FILE", "/w/target/p-%m.profraw"),
                ("RUSTFLAGS", "-C instrument-coverage"),
                ("TZ", "Etc/GMT+12"),
                ("PATH", "/w/target/profile:/usr/bin"),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned())),
        );
        assert_eq!(
            for_the_build(&environment).keys().collect::<Vec<_>>(),
            ["PATH", "RUSTFLAGS", "TZ"]
        );
        let moved = Moved::of(
            Path::new("/w/target/profile/deps/window-0123"),
            Path::new("/w/target/ci-base/affected-legacy/debug/deps/window-4567"),
            (Path::new("/w"), Path::new("/w/target")),
            Path::new("/w/target/ci-base/affected-legacy/tree"),
        );
        let start = Recorded {
            program: "/w/target/profile/deps/window-0123".to_owned(),
            arguments: vec!["--test-threads".to_owned(), "4".to_owned()],
            directory: "/w/crates/atomos-files".to_owned(),
            environment: environment.clone(),
            built: BTreeMap::from([(
                "/w/target/profile/atomos-files".to_owned(),
                "1:2".to_owned(),
            )]),
            target: Target::of("test/window"),
            features: Vec::new(),
        };
        let on_base = moved.start(
            &start,
            Path::new("/w/target/ci-base/affected-legacy/debug/deps/window-4567"),
        );
        let base = "/w/target/ci-base/affected-legacy";
        assert_eq!(
            on_base.directory,
            format!("{base}/tree/crates/atomos-files")
        );
        assert_eq!(on_base.arguments, start.arguments);
        // Its target the same; the base's binaries built for the judging,
        // none recorded as replaced since.
        assert_eq!(on_base.target, start.target);
        assert!(on_base.built.is_empty());
        assert_eq!(
            on_base.environment["CARGO_BIN_EXE_atomos-files"],
            format!("{base}/debug/atomos-files")
        );
        assert_eq!(
            on_base.environment["PATH"],
            format!("{base}/debug:/usr/bin")
        );
        // The change's target directory beside its build stays, and a
        // value that is no path of the change's is as it was.
        assert_eq!(
            on_base.environment["LLVM_PROFILE_FILE"],
            "/w/target/p-%m.profraw"
        );
        assert_eq!(on_base.environment["TZ"], "Etc/GMT+12");
        // A program that lies in no `deps` directory is its own build's.
        let flat = Moved::of(
            Path::new("/w/target/bin/t-01"),
            Path::new("/b/bin/t-02"),
            (Path::new("/w"), Path::new("/w/target")),
            Path::new("/b/tree"),
        );
        assert_eq!(flat.path("/w/target/bin/x"), "/b/bin/x");
        assert_eq!(
            package_directory(&start, Path::new("/w")).as_deref(),
            Some("crates/atomos-files")
        );
        assert_eq!(package_directory(&start, Path::new("/elsewhere")), None);
        let place = Place::of(Path::new("/w/target"), "affected/legacy");
        assert_eq!(
            [place.tree(), place.index(), place.lock(), place.profiles()],
            ["tree", "index", "lock", "profiles"]
                .map(|name| PathBuf::from(format!("{base}/{name}")))
        );
        // The base's build is cargo's target directory, the place itself,
        // its profiles three levels below the change's target directory.
        assert_eq!(place.build(), PathBuf::from(base));
    }

    /// Verifies: REQ-CI-799. Technique: equivalence partitioning of the
    /// base's programs -- of the crate and target, of another crate with
    /// the same target, of the crate with a target of another kind and the
    /// same name, a library cargo names by its crate type. Oracle: the
    /// lists' one identity of a program, its crate and its target as
    /// cargo's artifact messages say them, never its file's name.
    #[test]
    fn the_base_s_program_is_the_one_of_the_same_crate_and_name() {
        let unit = |krate: &str, file: &str, target: &str| Unit {
            program: PathBuf::from(format!("/b/debug/deps/{file}")),
            directory: PathBuf::from(format!("/b/tree/crates/{krate}")),
            krate: krate.to_owned(),
            target: target.to_owned(),
            tests: None,
        };
        let units = [
            unit("atomos-camera", "window-aa", "test/window"),
            unit("atomos-files", "window-bb", "bin/window"),
            unit("atomos-files", "window-cc", "test/window"),
            unit("atomos-files", "atomos_files-dd", "rlib/atomos_files"),
        ];
        let of = |directory: &str, target: &str| {
            counterpart(&units, directory, &Target::of(target).expect("a target"))
                .map(|unit| unit.program.clone())
        };
        assert_eq!(
            of("crates/atomos-files", "test/window"),
            Some(PathBuf::from("/b/debug/deps/window-cc"))
        );
        assert_eq!(
            of("crates/atomos-files", "bin/window"),
            Some(PathBuf::from("/b/debug/deps/window-bb"))
        );
        assert_eq!(
            of("crates/atomos-files", "lib/atomos_files"),
            Some(PathBuf::from("/b/debug/deps/atomos_files-dd"))
        );
        assert_eq!(of("crates/atomos-shell", "test/window"), None);
    }
}

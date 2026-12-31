// SPDX-License-Identifier: Apache-2.0

//! The `deps` stage (CONTRIBUTING §4, §5, §11; decision 0200's slice
//! CI-4): what the workspace depends on, and how.
//!
//! The stage is jobs side by side, each judging the tree a commit holds --
//! the index -- never the working tree beside it, and never the network.
//! The rules read the index through Git; Cargo and the tools read files,
//! so the index's files they read ([`EXPORTED`]) are written to a
//! directory out of the repository, in the person's own cache
//! ([`crate::repository::scratch`]) -- once for every job of a run, before
//! any starts, read-only ([`shared`]), or by a job run alone for itself --
//! and the tools are handed that: a manifest, a
//! lock or `deny.toml` changed and not staged, a file not tracked, or a
//! configuration of Cargo's in the working tree -- or one another user
//! wrote above the shared `/tmp` -- reaches no job, and what is staged is
//! judged although the working tree no longer says it. What chooses the
//! programs a job runs is read before any is started: every configuration
//! of Cargo's, by the one reader of Cargo's configuration, and the
//! toolchain's pin, `rust-toolchain.toml`, by the one reader of the pin
//! (`atomos_toolchain_file`), beside which the index may hold no other
//! toolchain file rustup obeys. One refused, and no job starts a program;
//! else each runs cargo under the release the pin names
//! ([`Program::under_release`]), over the toolchain rustup handed the
//! driver. What chose the driver's own toolchain, when rustup started it
//! by the working tree's pin, no job can ask: it ran before any.
//!
//! - **the rules** of `atomos-conformance`'s set [`Set::Deps`](atomos_conformance::Set::Deps)
//!   over the manifests, the locks and `deny.toml` ([`crate::rules`]);
//! - **the graph** ([`graph`]): what Cargo resolved for the workspace and
//!   the fuzz targets, every feature on -- the licence rule, each
//!   program's licence computed from what it links ([`licences`]), every
//!   package published or adopted ([`sources`]), every C library Debian's,
//!   `tempfile` in no member an image ships ([`development`]), and no
//!   member in the test kit's core but those it is written on
//!   ([`testkit`]), and every crate a living text names a member of
//!   either ([`names`]);
//! - **the shipped programs' graphs** ([`shipped()`]): each program a
//!   release ships, its graph held by cargo-deny to `ci/deny-shipped.toml`
//!   -- the features none may turn on and the crates none may link;
//! - **the derived files** ([`derived()`]): each file derived where a
//!   tree is put together -- what Cargo resolves in each build root, the
//!   file the cache epochs read ([`crate::features`], §13) -- held to its
//!   derivation byte for byte ([`crate::derive`]);
//! - **the tools**: cargo-deny over both graphs -- licences, bans, sources,
//!   and the advisories of the local snapshot ([`crate::snapshot`]) --
//!   cargo-audit over the same snapshot, and cargo-machete.

pub mod closure;
pub mod development;
pub mod driver;
pub mod licences;
pub mod metadata;
pub mod names;
pub mod sources;
pub mod testkit;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_cargo_workspace::origin::{self, Kind};
use atomos_conformance::Tree;
use atomos_conformance::manifests::toml_of;

use self::licences::Policy;
use self::metadata::Metadata;
use crate::process::{self, Program};
use crate::run::Outcome;
use crate::snapshot::{Current, NotCurrent};
use crate::touched;

/// The cargo the jobs ask, found along `PATH` as every program of a job
/// is, held to the committed lock by cargo's global `--locked` as
/// [`Program::cargo`] holds the driver's own; the driver hands it its
/// job's end ([`Program::until`]), a test its own.
#[must_use]
pub fn cargo() -> Program {
    Program::cargo_at("cargo")
}

/// cargo-deny's configuration for each shipped program's graph.
pub const DENY_SHIPPED: &str = "ci/deny-shipped.toml";

/// How long cargo-deny may take over one shipped program's graph.
const DENYING: Duration = Duration::from_secs(300);

/// The places of the index the graph's job reads beside what Cargo says.
const GRAPH_PLACES: &[&str] = &[
    "deny.toml",
    "Cargo.toml",
    "Cargo.lock",
    "fuzz/Cargo.toml",
    "README.md",
    "ci/tools.tsv",
    ":(glob)LICENSES/*.txt",
    ":(glob)crates/**/ATTRIBUTION.md",
    ":(glob)crates/**/Cargo.toml",
    ":(glob)**/.cargo/config",
    ":(glob)**/.cargo/config.toml",
    ":(glob)**/rust-toolchain",
    ":(glob)**/rust-toolchain.toml",
    crate::release::set::PATH,
    // The living texts, whose crates are held to the members (`names`).
    ":(glob)**/*.md",
    ":(glob)**/*.rs",
    ":(glob)manual/**",
    ":(glob)**/*.toml",
    ":(glob)**/*.sh",
    ":(glob)**/*.py",
    ":(glob)**/*.tsv",
    ":(glob)**/*.yaml",
    ":(glob)**/*.yml",
];

/// A job of the deps stage's own, beside its rules: each the driver's own
/// program, as a run starts it ([`run`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Job {
    /// What Cargo resolved for both workspaces, held by the driver: the
    /// licence rule, the sources of the packages, the C libraries, the test
    /// kit's core and the crates living texts name ([`graph`]).
    Graph,
    /// Each program a release ships, its graph held by cargo-deny to the
    /// features none may turn on and the crates none may link
    /// ([`shipped()`]).
    Shipped,
    /// cargo-deny over the workspace's graph, or the fuzz targets'
    /// ([`deny`]).
    Deny {
        /// Whether it is the fuzz targets' graph.
        fuzz: bool,
    },
    /// cargo-audit over the lock, against the advisory snapshot
    /// ([`audit`]).
    Audit,
    /// cargo-machete over the crates and the fuzz targets ([`machete`]).
    Machete,
    /// The files derived where a tree is put together, each held to its
    /// derivation ([`derived`]).
    Derived,
}

impl Job {
    /// What it does, as the plan says it.
    #[must_use]
    pub fn does(self) -> &'static str {
        match self {
            Self::Graph => {
                "what Cargo resolved for both workspaces: licences, sources, C libraries"
            }
            Self::Shipped => "cargo deny over each shipped program's graph (ci/deny-shipped.toml)",
            Self::Deny { fuzz: false } => "cargo deny over the workspace's graph",
            Self::Deny { fuzz: true } => "cargo deny over the fuzz targets' graph",
            Self::Audit => "cargo audit against the advisory snapshot",
            Self::Machete => "cargo machete over the crates and the fuzz targets",
            Self::Derived => {
                "the files derived where a tree is put together held to their derivation, \
                 byte for byte"
            }
        }
    }
}

/// `job` over the repository at `root`, `cargo` the program it starts
/// Cargo and its tools as, `advisories` the snapshot the run found: what
/// it found written to `log`, and how it came out; where `narrow`, the
/// commit tier's run, cargo-machete judges the crates the change touched
/// ([`machete_touched`]).
#[must_use]
pub fn run(
    job: Job,
    root: &Path,
    cargo: &Program,
    log: File,
    advisories: &Result<Current, NotCurrent>,
    narrow: bool,
) -> Outcome {
    match job {
        Job::Graph => graph(root, cargo, log),
        Job::Shipped => shipped(root, cargo, log),
        Job::Deny { fuzz } => deny(root, cargo, log, fuzz, advisories.is_ok()),
        Job::Audit => audit(root, cargo, log, advisories),
        Job::Machete if narrow => machete_touched(root, cargo, log),
        Job::Machete => machete(root, cargo, log),
        Job::Derived => derived(root, cargo, log),
    }
}

/// The index's files Cargo and the tools read: every manifest and lock,
/// Cargo's configuration and cargo-deny's, the toolchain's pin, and the
/// Rust sources -- the targets Cargo finds by their files, and what
/// cargo-machete reads -- and what the resolved features are held with:
/// the file, the release set beside it and the table of programs the set
/// takes the programs beside the command line and the atomos Desktop's
/// from.
pub const EXPORTED: &[&str] = &[
    ":(glob)**/Cargo.toml",
    ":(glob)**/Cargo.lock",
    ":(glob)**/.cargo/config",
    ":(glob)**/.cargo/config.toml",
    ":(glob)**/*.rs",
    "deny.toml",
    DENY_SHIPPED,
    PIN,
    atomos_cargo::resolved::PATH,
    crate::release::set::PATH,
    crate::release::set::TABLE,
];

/// The toolchain's pin, which names the release every job runs cargo, the
/// compiler and the tools of.
const PIN: &str = "rust-toolchain.toml";

/// The names of the files rustup takes a toolchain from: the nearest
/// above the directory a program starts in, and of two in one directory
/// the one without an extension.
const TOOLCHAIN_FILES: [&str; 2] = ["rust-toolchain", "rust-toolchain.toml"];

/// The places of the index read before any job starts a program: Cargo's
/// configuration, wherever it stands, since any cargo run below it would
/// take it, and every toolchain file, wherever it stands, since any
/// program rustup starts below it would run its toolchain.
const HELD: &[&str] = &[
    ":(glob)**/.cargo/config",
    ":(glob)**/.cargo/config.toml",
    ":(glob)**/rust-toolchain",
    ":(glob)**/rust-toolchain.toml",
];

/// Why a job's files could not be handed to Cargo and the tools.
#[derive(Debug, thiserror::Error)]
enum Unexported {
    /// The index could not be read, or written out.
    #[error("the index could not be read")]
    Read(#[from] crate::repository::Error),
    /// A configuration of Cargo's the index holds is refused, and Cargo
    /// would run under it.
    #[error(
        "Cargo is not run under a configuration of its own the graph's job refuses: {}",
        .0.join(", ")
    )]
    Configured(Vec<String>),
    /// The toolchain's pin the index holds is refused, or there is none,
    /// or another toolchain file stands beside it.
    #[error(
        "no program is run under a toolchain the pin does not name as a release: {}",
        .0.join("; ")
    )]
    Unpinned(Vec<String>),
}

/// Each configuration of Cargo's `tree` holds that the one reader of
/// Cargo's configuration refuses (decision 0149): its path, and the
/// finding that says why.
fn configured(tree: &Tree) -> Vec<(&str, String)> {
    tree.under(&[""])
        .filter(|(path, _)| sources::is_configuration(path))
        .filter_map(|(path, bytes)| {
            let why = match std::str::from_utf8(bytes) {
                Ok(text) => format!(
                    ", {}",
                    // Held to the keys and their forms: the processor named
                    // is the build's to hold, whose baseline the driver does
                    // not link (decision 0200).
                    atomos_error::said(
                        &atomos_cargo::configuration::read(
                            text,
                            atomos_cargo::configuration::Processor::Any,
                        )
                        .err()?
                    )
                ),
                Err(_) => {
                    " is no UTF-8, the one encoding Cargo reads a configuration in".to_owned()
                }
            };
            Some((path, format!("{path}{why} (decision 0149)")))
        })
        .collect()
}

/// The release of Rust's the toolchain's pin `tree` holds names, read by
/// the one reader of the pin; or each finding why it names none, or why
/// the tree is held to no one toolchain: the pin refused, not there, no
/// UTF-8 or a symbolic link, and each other toolchain file it holds.
/// rustup's proxies -- `cargo` and every tool run as its subcommand -- run
/// the toolchain of the nearest toolchain file above where they start: a
/// `path` would run a directory's programs as Cargo, unread and unsigned,
/// a name other than a release a toolchain the machine links anywhere, and
/// a second file the toolchain it names wherever it stands (§2). Without a
/// pin, rustup runs whatever the machine takes by default, which is not
/// the toolchain the tree is held to.
fn pinned(tree: &Tree) -> Result<String, Vec<String>> {
    let read = match tree.file(PIN).map(std::str::from_utf8) {
        Some(Ok(text)) => atomos_toolchain_file::read(text).map_err(|why| atomos_error::said(&why)),
        Some(Err(_)) => {
            Err("is no UTF-8, the one encoding rustup reads a toolchain file in".to_owned())
        }
        None if tree.links_under(&[PIN]).next().is_some() => {
            Err("is a symbolic link, which rustup follows and no rule reads".to_owned())
        }
        None => Err(
            "is not in the index, and rustup would run whichever toolchain the machine \
             takes by default"
                .to_owned(),
        ),
    };
    let mut found: Vec<String> = read
        .as_ref()
        .err()
        .map(|why| format!("{PIN}, {why} (§2)"))
        .into_iter()
        .collect();
    let others: BTreeSet<&str> = tree
        .under(&[""])
        .map(|(path, _)| path)
        .chain(tree.links_under(&[""]))
        .filter(|path| *path != PIN)
        .filter(|path| TOOLCHAIN_FILES.contains(&path.rsplit('/').next().unwrap_or(path)))
        .collect();
    found.extend(others.into_iter().map(|path| {
        format!(
            "{path}, a toolchain file beside {PIN}, the one pin: rustup runs the toolchain it \
             names for every program started at or below its directory, before the pin, and no \
             rule reads it (§2)"
        )
    }));
    match read {
        Ok(release) if found.is_empty() => Ok(release),
        _ => Err(found),
    }
}

/// What a job is handed: the index's files, and the cargo to run over
/// them.
struct Exported {
    /// The index's files Cargo and the tools read, written out.
    files: Files,
    /// The job's cargo, run under the release the pin names alone.
    cargo: Program,
}

/// The index's files Cargo and the tools read, written out: once for every
/// job of the run, read-only ([`crate::repository::Shared`]), or for this
/// job alone.
enum Files {
    /// The run's, where its driver wrote them ([`shared`]).
    Run(PathBuf),
    /// The job's own, removed when it is dropped.
    Own(tempfile::TempDir),
}

impl Files {
    /// Where they are.
    fn path(&self) -> &Path {
        match self {
            Self::Run(path) => path,
            Self::Own(directory) => directory.path(),
        }
    }
}

/// The index's files Cargo and the tools read ([`EXPORTED`]) written out of
/// the repository at `root` once for every job of a run that hands them to
/// a tool, before any of them starts, in the person's own cache, and made
/// read-only so that no job writes where another reads
/// ([`crate::repository::shared`]): a run of the commit tier wrote them
/// eight times, once a job, which cost each job 0.9 s to 1.3 s of the
/// processor of Git's reading the index's objects (measurement 0220). The
/// driver hands the jobs where they are ([`crate::inputs::EXPORTED`]).
///
/// # Errors
///
/// As [`crate::repository::shared`]'s.
pub fn shared(root: &Path) -> Result<crate::repository::Shared, crate::repository::Error> {
    let directories = atomos_directories::Directories::of_this_process();
    let within = crate::repository::scratch(directories.base(atomos_directories::Base::Cache))?;
    crate::repository::shared(root, EXPORTED, &within)
}

/// The index's files Cargo and the tools read, as the job is handed them:
/// those its run wrote out once for its jobs, where the driver names a
/// directory of them ([`shared`]); else written out of the repository at
/// `root` for the job alone ([`crate::repository::export`]), in the
/// person's own cache ([`crate::repository::scratch`]). And `cargo` held to
/// the release the toolchain's pin names -- unless a configuration of
/// Cargo's among them is refused, under which Cargo and the tools would
/// run, or the toolchain's pin, which names their release ([`pinned`]).
fn exported(root: &Path, cargo: &Program) -> Result<Exported, Unexported> {
    let held = crate::repository::index(root, HELD)?;
    let refused: Vec<String> = configured(&held)
        .into_iter()
        .map(|(path, _)| path.to_owned())
        .collect();
    if !refused.is_empty() {
        return Err(Unexported::Configured(refused));
    }
    let release = pinned(&held).map_err(Unexported::Unpinned)?;
    let files = handed(root, std::env::var_os(crate::inputs::EXPORTED))?;
    Ok(Exported {
        files,
        cargo: cargo.clone().under_release(&release),
    })
}

/// The files a job hands its tool: those of its run, where the driver
/// names a directory of them, `named` ([`shared`]); else the index's
/// files of the repository at `root` written out for the job alone.
fn handed(root: &Path, named: Option<std::ffi::OsString>) -> Result<Files, Unexported> {
    if let Some(written) = named
        .filter(|named| !named.is_empty())
        .map(PathBuf::from)
        .filter(|named| named.is_dir())
    {
        return Ok(Files::Run(written));
    }
    let directories = atomos_directories::Directories::of_this_process();
    let within = crate::repository::scratch(directories.base(atomos_directories::Base::Cache))?;
    Ok(Files::Own(crate::repository::export(
        root, EXPORTED, &within,
    )?))
}

/// The graph job's reading of the repository at `root`: the index under
/// its places, and what a job is handed -- nothing where a configuration of
/// Cargo's it holds is refused, or the toolchain's pin: Cargo answers under
/// every configuration of its own above where it runs, and is the cargo of
/// the release the pin names, so that what it resolves would be their
/// doing, and they are the one cause to name.
fn graphed(root: &Path, cargo: &Program) -> Result<(Tree, Option<Exported>), Unexported> {
    let tree = crate::repository::index(root, GRAPH_PLACES)?;
    let files = if configured(&tree).is_empty() && pinned(&tree).is_ok() {
        Some(exported(root, cargo)?)
    } else {
        None
    };
    Ok((tree, files))
}

/// The index read under `places`, and what a job is handed.
fn read(root: &Path, places: &[&str], cargo: &Program) -> Result<(Tree, Exported), Unexported> {
    let tree = crate::repository::index(root, places)?;
    exported(root, cargo).map(|files| (tree, files))
}

/// A tool's job that could not begin: the index could not be written out
/// for it -- said to `log` as its one finding.
fn unexported(mut log: File, error: &Unexported) -> Outcome {
    let why = atomos_error::said(error);
    let _ = writeln!(log, "  FAIL  {why}");
    Outcome::Failed(why)
}

/// The places of the index the shipped programs are read from: every
/// manifest and program root under `crates/`, at any depth, since a crate
/// lies under its place after the move; [`shipped::programs`] keeps the
/// crates' own.
const SHIPPED_PLACES: &[&str] = &[
    ":(glob)crates/**/Cargo.toml",
    ":(glob)crates/**/src/main.rs",
];

/// What a job says: its findings, failed, and its notes.
#[derive(Debug, Default)]
struct Said {
    /// Each finding.
    failed: Vec<String>,
    /// What holds.
    noted: Vec<String>,
}

impl Said {
    /// A finding.
    fn fail(&mut self, what: impl Into<String>) {
        self.failed.push(what.into());
    }

    /// A note.
    fn note(&mut self, what: impl Into<String>) {
        self.noted.push(what.into());
    }

    /// Written to `log`, the findings first, and how the job came out:
    /// failed with `why` where anything was found.
    fn outcome(self, mut log: File, why: &str) -> Outcome {
        self.written(&mut log);
        if self.failed.is_empty() {
            Outcome::Passed
        } else {
            Outcome::Failed(format!("{} finding(s) of {why}", self.failed.len()))
        }
    }

    /// Written to `log` as [`Said::outcome`] writes it, and after it
    /// `asked`, the program ended as the job was asked to end
    /// ([`process::Error::asked`]): the job is cancelled, what it found
    /// before stands in its log, and the program ended is no finding.
    fn cancelled(self, mut log: File, asked: &process::Error) -> Outcome {
        self.written(&mut log);
        let _ = writeln!(log, "        {}", atomos_error::said(asked));
        Outcome::Cancelled
    }

    /// The findings, then the notes, written to `log`.
    fn written(&self, log: &mut File) {
        for line in &self.failed {
            let _ = writeln!(log, "  FAIL  {line}");
        }
        for line in &self.noted {
            let _ = writeln!(log, "        {line}");
        }
    }
}

/// The graph's job, over the repository at `root`: the licence rule,
/// the sources of every package, the C libraries -- what it found written
/// to `log`.
#[must_use]
pub fn graph(root: &Path, cargo: &Program, log: File) -> Outcome {
    let mut said = Said::default();
    let (tree, files) = match graphed(root, cargo) {
        Ok(read) => read,
        Err(error) => {
            said.fail(atomos_error::said(&error));
            return said.outcome(log, "the dependency graph");
        }
    };
    for (_, finding) in configured(&tree) {
        said.fail(finding);
    }
    for finding in pinned(&tree).err().unwrap_or_default() {
        said.fail(finding);
    }
    if files.is_none() {
        said.note(
            "what Cargo resolves is not asked while a configuration of its own or the toolchain's pin is refused: it would answer under them",
        );
    }
    let root = files.as_ref().map_or_else(
        || root.to_owned(),
        |Exported { files, .. }| {
            std::fs::canonicalize(files.path()).unwrap_or_else(|_| files.path().to_owned())
        },
    );
    let asked = files
        .as_ref()
        .map_or_else(Vec::new, |Exported { cargo, .. }| {
            vec![
                ("workspace", root.clone(), cargo),
                ("fuzz", root.join("fuzz"), cargo),
            ]
        });
    let mut graphs: Vec<(&str, Metadata)> = Vec::new();
    for (name, directory, cargo) in asked {
        match metadata::asked(&directory, name, cargo, None) {
            Ok(mut metadata) => {
                for package in &mut metadata.packages {
                    package.manifest_path = std::fs::canonicalize(&package.manifest_path)
                        .map_or_else(
                            |_| package.manifest_path.clone(),
                            |path| path.to_string_lossy().into_owned(),
                        );
                }
                graphs.push((name, metadata));
            }
            // Ended as the job was asked to end: the graph was not said,
            // and nothing judged over it.
            Err(metadata::Error::Asked(error)) if error.asked() => {
                return said.cancelled(log, &error);
            }
            Err(error) => said.fail(format!(
                "what {name} resolves could not be said (decisions 0103, 0149): {}",
                atomos_error::said(&error)
            )),
        }
    }
    licence_rule(&tree, &root, &graphs, &mut said);
    published(&tree, &root, &graphs, &mut said);
    if let Some((_, workspace)) = graphs.iter().find(|(name, _)| *name == "workspace") {
        debian(&tree, workspace, &mut said);
        unshipped(&tree, workspace, &mut said);
        core_of_the_test_kit(workspace, &mut said);
        if let Some(Exported { cargo, .. }) = &files {
            driven(&tree, &root, workspace, cargo, &mut said);
        }
    }
    named_crates(&tree, &graphs, &mut said);
    said.outcome(log, "the dependency graph")
}

/// The C libraries the build program links in the repository written out
/// at `root`, held to README's first step and ci/tools.tsv as the index
/// `tree` holds them, each package's `links` key as the `workspace`'s
/// metadata says it ([`driver`]), into `said`.
fn driven(tree: &Tree, root: &Path, workspace: &Metadata, cargo: &Program, said: &mut Said) {
    let text = |path: &str| {
        tree.file(path)
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
    };
    let (Some(readme), Some(tools)) = (text("README.md"), text("ci/tools.tsv")) else {
        said.fail(
            "the build program's C libraries: README.md and ci/tools.tsv, which say what may be \
             linked, are not both in the index",
        );
        return;
    };
    let keys: BTreeMap<String, String> = workspace
        .packages
        .iter()
        .filter_map(|package| Some((package.name.clone(), package.links.clone()?)))
        .collect();
    let read = driver::Read {
        readme: &readme,
        tools: &tools,
        keys: &keys,
    };
    match driver::judged(root, cargo, read) {
        Ok((found, _)) if !found.is_empty() => found.into_iter().for_each(|one| said.fail(one)),
        Ok((_, linked)) => said.note(format!(
            "the build program links {linked} C librar{} and each is installed by README's first step",
            if linked == 1 { "y" } else { "ies" }
        )),
        Err(error) => said.fail(format!(
            "the build program's C libraries: {}",
            atomos_error::said(&error)
        )),
    }
}

/// The licence rule (§11; decision 0103; D-20261223-0809-6,
/// D-20261224-1329-2, D-20261230-0011-4), into `said`.
fn licence_rule(tree: &Tree, root: &Path, graphs: &[(&str, Metadata)], said: &mut Said) {
    let policy = match toml_of(tree, "deny.toml", "§11") {
        Ok(config) => Policy::of(&config),
        Err(unread) => {
            said.fail(format!("the licence rule: {}", unread.message));
            return;
        }
    };
    // Without a graph, nothing is judged, and nothing said to hold: the
    // graph that could not be said is the finding.
    if graphs.is_empty() {
        return;
    }
    let workspaces: Vec<(&str, &Metadata)> = graphs
        .iter()
        .map(|(name, metadata)| (*name, metadata))
        .collect();
    let held = licences::held(&workspaces, &policy, &beside(tree, root));
    let desktop = licences::members_under(&workspaces, licences::DESKTOP);
    let shared = licences::members_under(&workspaces, licences::SHARED);
    let offered: Vec<String> = licences::alternatives(licences::SHARED)
        .into_iter()
        .flatten()
        .flatten()
        .collect();
    // Each licence a member or a program is under has its text in
    // LICENSES/: the ports' GPL-3.0-or-later, each a shared part is offered
    // under, and each a program is conveyed under.
    let mut texts: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    if !desktop.is_empty() {
        texts
            .entry(licences::DESKTOP)
            .or_default()
            .extend(desktop.iter().map(String::as_str));
    }
    if !shared.is_empty() {
        for licence in &offered {
            texts
                .entry(licence.as_str())
                .or_default()
                .extend(shared.iter().map(String::as_str));
        }
    }
    for computed in held.linking.iter().filter(|computed| computed.is_changed()) {
        texts
            .entry(computed.conveyed.as_str())
            .or_default()
            .push(computed.program.as_str());
    }
    for (licence, under) in &texts {
        if tree.file(&format!("LICENSES/{licence}.txt")).is_none() {
            said.fail(format!(
                "LICENSES/{licence}.txt is missing, and {} crate(s) or program(s) are under it: {} (§11)",
                under.len(),
                under.join(", ")
            ));
        }
    }
    for finding in held.found {
        said.fail(finding);
    }
    let list = |names: Vec<String>| {
        if names.is_empty() {
            "none".to_owned()
        } else {
            names.join(", ")
        }
    };
    said.note(format!(
        "{} member(s) licensed {} ({})",
        desktop.len(),
        licences::DESKTOP,
        list(desktop.clone())
    ));
    said.note(format!(
        "{} shared part(s) offered under {}, permissive in their whole graph ({})",
        shared.len(),
        licences::SHARED,
        list(shared.clone())
    ));
    // The report: every program that links copyleft code beyond its
    // crate's licence, whose licence it changes or whose source the offer
    // carries.
    said.note(format!(
        "{} program(s) link copyleft code beyond their crate's licence: {}",
        held.linking.len(),
        list(held.linking.iter().map(licences::Computed::said).collect())
    ));
}

/// What `tree` holds beside each member's manifest, by the manifest's path
/// under `root`, as the graph names it: its `ATTRIBUTION.md`, directly in
/// its directory, flat or under its place, and the upstreams its origin
/// declares code of, read by the declaration's one reader. A declaration
/// that cannot be read yields none here: C-ORIGIN-1, a rule of this stage,
/// says it.
fn beside(tree: &Tree, root: &Path) -> licences::Beside {
    let mut beside = licences::Beside::default();
    for (path, text) in tree.under(&["crates/"]) {
        let Some(krate) = atomos_conformance::domains::in_crate(path) else {
            continue;
        };
        let manifest = root
            .join(krate.directory)
            .join("Cargo.toml")
            .to_string_lossy()
            .into_owned();
        if krate.within == "ATTRIBUTION.md" {
            beside.attributed.insert(manifest);
        } else if krate.within == "Cargo.toml"
            && let Ok(origin) = origin::read(&String::from_utf8_lossy(text))
            && origin.kind() != Kind::Studied
        {
            beside.upstreams.insert(
                manifest,
                origin
                    .upstreams()
                    .iter()
                    .map(|upstream| (upstream.name().to_owned(), upstream.licence().to_owned()))
                    .collect(),
            );
        }
    }
    beside
}

/// Every package published or adopted (§5d rule 47, decision 0149), into
/// `said`.
fn published(tree: &Tree, root: &Path, graphs: &[(&str, Metadata)], said: &mut Said) {
    let advice = "depend on the crate as published, or adopt it under crates/ as a member (CONTRIBUTING §5d rule 47)";
    for manifest in ["Cargo.toml", "fuzz/Cargo.toml"] {
        let Some(text) = tree.file(manifest) else {
            said.fail(format!("{manifest} is not there, and the sources of the crates are read from it (decision 0149)"));
            continue;
        };
        for key in sources::refused(&String::from_utf8_lossy(text)) {
            let what = if sources::MANIFEST_KEYS.contains(&key.as_str()) {
                format!("{manifest} has a [{key}] table")
            } else {
                format!("{manifest} is {key}")
            };
            said.fail(format!(
                "{what}, which no rule allows (decision 0149): {advice}"
            ));
        }
    }
    // Without the workspace's graph, which members may be built from a path
    // is unknown: the graph that could not be said is the one finding.
    let Some(workspace) = graphs
        .iter()
        .find(|(name, _)| *name == "workspace")
        .map(|(_, metadata)| metadata)
    else {
        return;
    };
    let allowed = sources::allowed(workspace, root);
    for (name, metadata) in graphs {
        let lock = if *name == "workspace" {
            "Cargo.lock"
        } else {
            "fuzz/Cargo.lock"
        };
        let outside = sources::outsiders(metadata, &allowed);
        for what in &outside {
            said.fail(format!(
                "{what} in {lock}: built from a path, and no member of the workspace under crates/, which no rule allows (decision 0149): {advice}"
            ));
        }
        if outside.is_empty() {
            said.note(format!(
                "every package of {lock} comes from crates.io, is a member under crates/ or is the fuzz targets' own"
            ));
        }
    }
}

/// `tempfile` built into no member but the test kits, the CI's driver, its
/// upstream watch and the manual's build, and none of them shipped by the
/// release set the index `tree` holds (REQ-DEP-11, decision 0052), into
/// `said`.
fn unshipped(tree: &Tree, workspace: &Metadata, said: &mut Said) {
    let package = development::DEVELOPMENT_ONLY;
    let mut findings = development::carried(workspace, package).findings(package);
    if let Some(set) = tree.file(crate::release::set::PATH) {
        findings.extend(development::released(&String::from_utf8_lossy(set)));
    }
    let clean = findings.is_empty();
    for finding in findings {
        said.fail(finding);
    }
    if clean {
        said.note(format!(
            "{package} is built into no member but {}",
            development::UNSHIPPED.join(", ")
        ));
    }
}

/// No member built into the test kit's core but those it is written on
/// (REQ-DEP-287, CONTRIBUTING §5d rule 3), into `said`.
fn core_of_the_test_kit(workspace: &Metadata, said: &mut Said) {
    let findings = testkit::findings(workspace);
    if findings.is_empty() {
        said.note(format!(
            "{} builds in no member but {}",
            testkit::CORE,
            testkit::BENEATH.join(", ")
        ));
    }
    for finding in findings {
        said.fail(finding);
    }
}

/// Every crate a living text of `tree` names a member of the workspace or
/// of the fuzz targets, as `graphs` say them (REQ-DEP-288, CONTRIBUTING §5d
/// rule 58), into `said`: judged where both were said, since a crate of a
/// graph not said cannot be told from one gone.
fn named_crates(tree: &Tree, graphs: &[(&str, Metadata)], said: &mut Said) {
    if graphs.len() < 2 {
        return;
    }
    let crates: BTreeSet<String> = graphs
        .iter()
        .flat_map(|(_, metadata)| {
            metadata
                .workspace_members
                .iter()
                .filter_map(|member| metadata.package(member))
                .map(|package| package.name.clone())
        })
        .collect();
    let findings = names::findings(tree.under(&[""]), &crates);
    if findings.is_empty() {
        said.note(
            "every crate a living text names is a member of the workspace or of the fuzz targets",
        );
    }
    for finding in findings {
        said.fail(finding);
    }
}

/// Every C library Debian's (decision 0039), into `said`: no `-sys` crate
/// compiles a copy of its own -- a feature named `vendored`, `bundled` or
/// `static` on, or `zstd-sys` not asked for `pkg-config` -- read from what
/// Cargo resolved, so that a feature turned on by a crate in between counts
/// as much as one in our manifests. The other way a copy arrives, a
/// library `pkg-config` did not find, each shipped program's
/// `tests/linked.rs` asks.
fn debian(tree: &Tree, workspace: &Metadata, said: &mut Said) {
    let mut found = false;
    for node in &workspace.resolve.nodes {
        let Some(package) = workspace.package(&node.id) else {
            continue;
        };
        if !package.name.ends_with("-sys") {
            continue;
        }
        for feature in &node.features {
            if ["vendored", "bundled", "static"]
                .iter()
                .any(|word| feature.contains(word))
            {
                found = true;
                said.fail(format!(
                    "{} has its feature {feature:?} on, which compiles a copy of its own (decision 0039): link Debian's library, its -dev package, found by pkg-config",
                    package.name
                ));
            }
        }
        if package.name == "zstd-sys"
            && !node.features.iter().any(|feature| feature == "pkg-config")
        {
            found = true;
            said.fail(
                "zstd-sys is not asked for pkg-config, and compiles its bundled copy (decision 0039): link Debian's library, its -dev package, found by pkg-config",
            );
        }
    }
    if found {
        return;
    }
    // Read by the one reader of a lock.
    let ring = tree.file("Cargo.lock").is_some_and(|lock| {
        atomos_cargo::lock::read(&String::from_utf8_lossy(lock))
            .is_ok_and(|lock| lock.packages.iter().any(|package| package.name == "ring"))
    });
    said.note(if ring {
        // Not a -sys crate, and C of its own all the same: under rustls,
        // until HTTPS is OpenSSL's (Q-237).
        "no -sys crate compiles a copy of its library; ring still compiles its own C, under rustls until Q-237"
    } else {
        "no -sys crate compiles a copy of its library; every C library is Debian's"
    });
}

/// The shipped programs' job, over the repository at `root`: each program
/// a release ships, its graph as a release builds it -- no development
/// dependency, the default features, from the lock and offline -- held by
/// cargo-deny to `ci/deny-shipped.toml`, a feature turned on or a crate
/// linked that it refuses each said once for the program; what it found
/// written to `log`.
#[must_use]
pub fn shipped(root: &Path, cargo: &Program, log: File) -> Outcome {
    let mut said = Said::default();
    let (tree, Exported { files, cargo }) = match read(root, SHIPPED_PLACES, cargo) {
        Ok(read) => read,
        Err(error) => {
            said.fail(atomos_error::said(&error));
            return said.outcome(log, SHIPPED);
        }
    };
    let root = files.path();
    let programs = match crate::release::set::assets(&tree) {
        Ok(programs) => programs,
        Err(unshipped) => {
            said.fail(format!(
                "the programs a release ships could not be read: {}",
                atomos_error::said(&unshipped)
            ));
            return said.outcome(log, SHIPPED);
        }
    };
    for (package, manifest) in crate::release::set::packages(&programs) {
        let program = cargo
            .clone()
            .args([
                "deny",
                "--frozen",
                "--exclude-dev",
                "--color",
                "never",
                "--manifest-path",
            ])
            .arg(root.join(manifest))
            .arg("--config")
            .arg(root.join(DENY_SHIPPED))
            .args(["check", "bans"])
            .current_dir(root);
        match program.output(DENYING) {
            Ok(answer) if answer.exit.success() => {}
            Ok(answer) => {
                let errors = String::from_utf8_lossy(&answer.errors);
                said.noted.extend(errors.lines().map(str::to_owned));
                let refused = Refused::of(&errors);
                if refused.is_empty() {
                    // Nothing refused: the graph could not be read -- a lock
                    // that no longer fits its manifests, which every package
                    // after this one shares. One finding for it.
                    said.fail(format!(
                        "cargo deny could not judge {package}'s graph: {}",
                        last_error(&errors).unwrap_or("it said no error")
                    ));
                    break;
                }
                for refused in refused {
                    said.fail(refused.finding(package));
                }
            }
            // Ended as the job was asked to end -- another job failed, or
            // the driver was signalled: no graph was judged, none refused.
            Err(error) if error.asked() => return said.cancelled(log, &error),
            Err(error) => {
                // cargo-deny could not be started: no package after this
                // one would fare otherwise. One finding for it.
                said.fail(format!(
                    "cargo deny could not hold {package}'s graph: {}",
                    atomos_error::said(&error)
                ));
                break;
            }
        }
    }
    if said.failed.is_empty() {
        said.note(format!(
            "{} program(s) a release ships, of {} package(s), none with a feature or a crate {DENY_SHIPPED} refuses",
            programs.len(),
            crate::release::set::packages(&programs).len()
        ));
    }
    said.outcome(log, SHIPPED)
}

/// The shipped programs' job's name.
const SHIPPED: &str = "the shipped programs' graphs";

/// What `ci/deny-shipped.toml` refuses in a shipped program's graph, by
/// the code cargo-deny gives it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Refused {
    /// A feature `[[bans.features]]` refuses: clap's colour (decision 0156).
    Feature,
    /// A crate `[bans]`'s `deny` refuses but beneath its wrappers, by its
    /// name as cargo-deny says it; `None` where it says none.
    Crate(Option<String>),
}

impl Refused {
    /// The code of cargo-deny's diagnostic of a refused feature.
    const FEATURE: &str = "error[feature-banned]";
    /// The code of cargo-deny's diagnostic of a refused crate, the crate's
    /// name and version following as `crate '<name> = <version>'`.
    const CRATE: &str = "error[banned]";

    /// What `errors`, cargo-deny's diagnostics, refuse: the feature once,
    /// each crate once by its name, in that order.
    fn of(errors: &str) -> BTreeSet<Self> {
        let mut refused = BTreeSet::new();
        for line in errors.lines() {
            if line.contains(Self::FEATURE) {
                refused.insert(Self::Feature);
            } else if let Some((_, said)) = line.split_once(Self::CRATE) {
                let name = said
                    .split_once("crate '")
                    .and_then(|(_, named)| named.split_once([' ', '\'']))
                    .map(|(name, _)| name.to_owned())
                    .filter(|name| !name.is_empty());
                refused.insert(Self::Crate(name));
            }
        }
        refused
    }

    /// The finding of `package`, a shipped program cargo-deny refused so.
    fn finding(&self, package: &str) -> String {
        match self {
            Self::Feature => format!(
                "{package}, a program a release ships, turns on a feature {DENY_SHIPPED} refuses (decision 0156): cargo tree -e features -i <crate> -p {package} names what asks for it; atomos-output alone decides whether a terminal is coloured"
            ),
            Self::Crate(name) => {
                let name = name.as_deref().unwrap_or("<crate>");
                format!(
                    "{package}, a program a release ships, has {name} in its graph as a release builds it, build scripts' dependencies too, and {DENY_SHIPPED} refuses it there (its entry says why): cargo tree -e no-dev -i {name} -p {package} names what brings it in"
                )
            }
        }
    }
}

/// The last line of `errors` that says an error: what a tool that stopped
/// said of why.
fn last_error(errors: &str) -> Option<&str> {
    errors
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| line.contains("error"))
}

/// How long a tool may take over a graph: seconds, offline.
const TOOL: Duration = Duration::from_secs(600);

/// `program`, run to its deadline, what it said written to
/// `log`: passed where it ended with 0, cancelled where it was ended as the
/// job was asked to end ([`process::Error::asked`]), failed with `what`
/// otherwise.
fn tool(program: &Program, mut log: File, what: &str) -> Outcome {
    match program.output(TOOL) {
        Ok(answer) => {
            let _ = log.write_all(&answer.output);
            let _ = log.write_all(&answer.errors);
            if answer.exit.success() {
                let _ = writeln!(log, "        {what} passed");
                return Outcome::Passed;
            }
            // Each diagnostic the tool gave a code, once: what it refused.
            // Without one, the last error it said: why it stopped.
            let errors = String::from_utf8_lossy(&answer.errors);
            let coded: BTreeSet<&str> = errors
                .lines()
                .map(str::trim)
                .filter(|line| line.starts_with("error["))
                .collect();
            for line in &coded {
                let _ = writeln!(log, "  FAIL  {what}: {line}");
            }
            if coded.is_empty() {
                let _ = match last_error(&errors) {
                    Some(line) => writeln!(log, "  FAIL  {what} failed: {line}"),
                    None => writeln!(log, "  FAIL  {what} failed; what it said is above"),
                };
            }
            Outcome::Failed(format!("{what} failed"))
        }
        // Ended as the job was asked to end: nothing judged, no finding.
        Err(error) if error.asked() => {
            let _ = writeln!(log, "        {}", atomos_error::said(&error));
            Outcome::Cancelled
        }
        Err(error) => {
            let why = format!("{what} could not be run: {}", atomos_error::said(&error));
            let _ = writeln!(log, "  FAIL  {why}");
            Outcome::Failed(why)
        }
    }
}

/// cargo-deny over the workspace's graph, or the fuzz targets' -- which
/// resolve their own -- offline: its bans, licences and sources, and the
/// advisories where `advisories` is a current snapshot; without one, the
/// rest is held all the same, and the audit's job says why the advisories
/// are not.
#[must_use]
pub fn deny(root: &Path, cargo: &Program, log: File, fuzz: bool, advisories: bool) -> Outcome {
    let Exported { files, cargo } = match exported(root, cargo) {
        Ok(files) => files,
        Err(error) => return unexported(log, &error),
    };
    let root = files.path();
    // Frozen: from the lock as the tree holds it, offline. cargo-deny asks
    // `cargo metadata` itself, which unlocked writes anew a lock that no
    // longer fits its manifests -- the tree changed under the run, and the
    // graph's job beside it judging the rewritten lock.
    let mut program = cargo
        .clone()
        .args(["deny", "--frozen", "--color", "never"])
        .current_dir(root);
    if fuzz {
        program = program
            .arg("--manifest-path")
            .arg(root.join("fuzz/Cargo.toml"))
            .arg("--config")
            .arg(root.join("deny.toml"));
    }
    program = program.args(["check", "bans", "licenses", "sources"]);
    if advisories {
        program = program.arg("advisories");
    }
    tool(
        &program,
        log,
        if fuzz {
            "cargo deny (fuzz)"
        } else {
            "cargo deny"
        },
    )
}

/// cargo-audit over the workspace's lock, against the advisory snapshot
/// alone, never fetched; refused, with why, where the snapshot is not
/// current.
#[must_use]
pub fn audit(
    root: &Path,
    cargo: &Program,
    mut log: File,
    snapshot: &Result<Current, NotCurrent>,
) -> Outcome {
    match snapshot {
        Ok(current) => {
            let Exported { files, cargo } = match exported(root, cargo) {
                Ok(files) => files,
                Err(error) => return unexported(log, &error),
            };
            let _ = writeln!(log, "        {}", current.said);
            tool(
                &cargo
                    .clone()
                    .args(["audit", "--no-fetch", "--db", &current.held])
                    .current_dir(files.path()),
                log,
                "cargo audit",
            )
        }
        Err(refused) => {
            let why = format!(
                "the advisories are not judged: {}",
                atomos_error::said(refused)
            );
            let _ = writeln!(log, "  FAIL  {why}");
            Outcome::Failed(why)
        }
    }
}

/// cargo-machete over the crates and the fuzz targets: every dependency a
/// manifest declares, used. cargo-machete rather than cargo-udeps, which
/// needs nightly (§2). Without `--with-metadata`: with it, the tool asks
/// `cargo metadata` unlocked, which writes anew a lock that no longer fits
/// its manifests while the run judges it, and cannot be told otherwise; a
/// dependency is named by its key, as every member names it.
#[must_use]
pub fn machete(root: &Path, cargo: &Program, log: File) -> Outcome {
    let Exported { files, cargo } = match exported(root, cargo) {
        Ok(files) => files,
        Err(error) => return unexported(log, &error),
    };
    let root = files.path();
    tool(
        &cargo
            .clone()
            .arg("machete")
            .arg(root.join("crates"))
            .arg(root.join("fuzz"))
            .current_dir(root),
        log,
        "cargo machete",
    )
}

/// Whether a run of `tier` plans cargo-machete: the feature and release
/// tiers, which judge the whole tree; in the commit tier C-DEPS-4 judges
/// every key of every manifest, which finds what the tool would, within
/// stage 1's bound (decision 0200's amendment of 2026-12-30).
#[must_use]
pub const fn machete_planned(tier: crate::model::Tier) -> bool {
    !matches!(tier, crate::model::Tier::Commit)
}

/// What cargo-machete reads for every crate: the workspace's manifest,
/// whose dependencies a crate's may name, and its configuration there; its
/// version, in the list of tools; and this job's own code.
const MACHETE_READS: touched::Reads = touched::Reads {
    files: &[
        "Cargo.toml",
        "ci/tools.tsv",
        "crates/atomos-ci/src/deps/mod.rs",
        "crates/atomos-ci/src/touched.rs",
    ],
    named: &[],
    follows_paths: false,
};

/// cargo-machete as [`machete`] runs it, but over the crates of `crates/`
/// the change in the index touched since `develop` ([`crate::touched`]),
/// the others standing on `develop`'s verdict -- where the index differs
/// from HEAD; a clean index, a commit judged, judges every crate.
/// cargo-machete reads the
/// Rust and the manifest under the directory it is given and no file out
/// of it. The fuzz targets are judged in every run.
#[must_use]
pub fn machete_touched(root: &Path, cargo: &Program, mut log: File) -> Outcome {
    let Exported { files, cargo } = match exported(root, cargo) {
        Ok(files) => files,
        Err(error) => return unexported(log, &error),
    };
    let exported = files.path();
    let crates = match crates_in(&exported.join("crates")) {
        Ok(crates) => crates,
        Err(error) => {
            let why = format!(
                "the crates written out could not be listed: {}",
                atomos_error::said(&error)
            );
            let _ = writeln!(log, "  FAIL  {why}");
            return Outcome::Failed(why);
        }
    };
    let judged = touched::judged(root, &crates, &MACHETE_READS, touched::Reading::Index);
    let _ = writeln!(log, "{}", judged.said());
    let mut program = cargo.clone().arg("machete");
    match &judged {
        touched::Judged::Whole(_) => program = program.arg(exported.join("crates")),
        touched::Judged::Packages { judged, .. } => {
            for krate in judged {
                program = program.arg(exported.join(&krate.directory));
            }
        }
    }
    tool(
        &program.arg(exported.join("fuzz")).current_dir(exported),
        log,
        "cargo machete",
    )
}

/// Each directory of `crates`, `crates/` written out, that holds a
/// manifest: a crate, named by its directory, in their names' order.
fn crates_in(crates: &Path) -> Result<Vec<touched::Package>, std::io::Error> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(crates)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.path().join("Cargo.toml").is_file() {
            found.push(touched::Package {
                directory: format!("crates/{name}"),
                name,
            });
        }
    }
    found.sort_by(|one, other| one.name.cmp(&other.name));
    Ok(found)
}

/// The derived files' job, over the repository at `root`: each file
/// `ci/generated.tsv` marks `derived:`, derived from the index's files
/// written out, `cargo` asked, and held to it byte for byte -- a stale copy
/// a finding, with the command that writes it -- and the table held to
/// `.gitattributes` ([`crate::derive`]; decision 0252, amended
/// 2026-12-28); and the release set, which is judged and never derived,
/// held byte for byte to the programs' table and manifests
/// ([`crate::features::check`]; decision 0159).
#[must_use]
pub fn derived(root: &Path, cargo: &Program, log: File) -> Outcome {
    let Exported { files, cargo } = match exported(root, cargo) {
        Ok(files) => files,
        Err(error) => return unexported(log, &error),
    };
    let mut said = Said::default();
    if let Err(error) = crate::derive::judge(
        root,
        files.path(),
        &cargo,
        &mut said.failed,
        &mut said.noted,
    ) {
        said.fail(atomos_error::said(&error));
    }
    match crate::features::check(files.path()) {
        Ok(held) => said.note(held),
        Err(error) => said.fail(atomos_error::said(&error)),
    }
    said.outcome(log, "the derived files")
}

#[cfg(test)]
mod tests {
    use atomos_conformance::Tree;

    use super::{Said, core_of_the_test_kit, debian, last_error, metadata, named_crates};
    use crate::deps::development::tests::{NORMAL, graph};
    use crate::run::Outcome;

    /// Verifies: REQ-DEP-165. Technique: partition by tier. Oracle:
    /// specification (cargo-machete runs where the whole tree is judged,
    /// the commit tier's C-DEPS-4 judging what it would find).
    #[test]
    fn machete_is_planned_in_the_tiers_that_judge_the_whole_tree() {
        use crate::model::Tier;
        assert!(!super::machete_planned(Tier::Commit));
        assert!(super::machete_planned(Tier::Feature));
        assert!(super::machete_planned(Tier::Release));
    }

    /// Verifies: REQ-DEP-288. Technique: partition -- one graph said, both
    /// said with a page that names their members alone, and one that names
    /// a crate of neither. Oracle: specification -- nothing judged without
    /// both, a note where every name is a member's, a finding where not.
    #[test]
    fn the_crates_living_text_names_are_judged_against_both_graphs() {
        let workspace = graph(&["atomos-alpha"], &[]);
        let fuzz = graph(&["atomos-fuzz"], &[]);
        let mut tree = Tree::new();
        tree.insert("docs/page.md", "atomos_alpha::x and atomos_fuzz::y");
        let mut said = Said::default();
        named_crates(&tree, &[("workspace", workspace.clone())], &mut said);
        assert_eq!((said.failed.len(), said.noted.len()), (0, 0));
        let graphs = [("workspace", workspace), ("fuzz", fuzz)];
        named_crates(&tree, &graphs, &mut said);
        assert_eq!(said.failed, Vec::<String>::new());
        assert_eq!(
            said.noted,
            ["every crate a living text names is a member of the workspace or of the fuzz targets"]
        );
        tree.insert("docs/other.md", "crates/atomos-gone");
        let mut said = Said::default();
        named_crates(&tree, &graphs, &mut said);
        assert_eq!(said.noted, Vec::<String>::new());
        assert_eq!(said.failed.len(), 1, "{:?}", said.failed);
        assert!(
            said.failed[0].starts_with("docs/other.md:1: names the crate atomos-gone,"),
            "{:?}",
            said.failed
        );
    }

    /// Verifies: REQ-DEP-287. Technique: partition -- a core built on the
    /// members beneath it alone, and one that builds a product's member in.
    /// Oracle: specification -- the first noted as holding, the second a
    /// finding and no note.
    #[test]
    fn the_core_of_the_test_kit_is_noted_where_it_holds_and_failed_where_not() {
        let mut said = Said::default();
        core_of_the_test_kit(
            &graph(
                &["atomos-testkit", "atomos-error"],
                &[("atomos-testkit", "atomos-error", NORMAL)],
            ),
            &mut said,
        );
        assert_eq!(said.failed, Vec::<String>::new());
        assert_eq!(
            said.noted,
            [
                "atomos-testkit builds in no member but atomos-arguments, atomos-cbor, \
                 atomos-checksum, atomos-diff, atomos-error, atomos-event-loop, atomos-gettext, \
                 atomos-hexadecimal, atomos-journal, atomos-monotonic, atomos-mounts, \
                 atomos-namespace, atomos-preferences-model, atomos-programs, \
                 atomos-syscall, atomos-syscall-process"
            ]
        );
        let mut said = Said::default();
        core_of_the_test_kit(
            &graph(
                &["atomos-testkit", "atomos-image"],
                &[("atomos-testkit", "atomos-image", NORMAL)],
            ),
            &mut said,
        );
        assert_eq!(said.noted, Vec::<String>::new());
        assert_eq!(said.failed.len(), 1, "{:?}", said.failed);
        assert!(
            said.failed[0].starts_with("atomos-testkit builds atomos-image in, and every test"),
            "{:?}",
            said.failed
        );
    }

    #[test]
    fn a_job_takes_its_run_s_files_where_the_driver_names_them() {
        // Partition: a directory named; a name of none or of no directory,
        // the job's own written out -- here of no repository, refused.
        let written = tempfile::tempdir().expect("a directory");
        let nowhere = std::path::Path::new("/nonexistent/atomos");
        let files = super::handed(nowhere, Some(written.path().into())).expect("the run's");
        assert!(matches!(files, super::Files::Run(_)));
        assert_eq!(files.path(), written.path());
        for named in [None, Some("".into()), Some(nowhere.join("x").into())] {
            assert!(super::handed(nowhere, named).is_err());
        }
    }

    #[test]
    fn a_c_library_compiled_of_its_own_is_found() {
        // Partition: a -sys crate vendored; zstd-sys with and without
        // pkg-config; a crate that is no -sys crate with a vendored
        // feature; ring in the lock or not.
        let graph = |features: &[(&str, &[&str])]| {
            let packages: Vec<String> = features
                .iter()
                .map(|(name, _)| format!("{{\"id\":\"{name}\",\"name\":\"{name}\",\"version\":\"1.0.0\",\"source\":null,\"manifest_path\":\"/{name}\"}}"))
                .collect();
            // A node of a package the graph does not list, passed over.
            let nodes: Vec<String> = features
                .iter()
                .map(|(name, on)| format!("{{\"id\":\"{name}\",\"features\":{on:?}}}"))
                .chain(std::iter::once("{\"id\":\"gone\"}".to_owned()))
                .collect();
            metadata::read(
                format!(
                    "{{\"packages\":[{}],\"workspace_members\":[],\"resolve\":{{\"nodes\":[{}]}}}}",
                    packages.join(","),
                    nodes.join(",")
                )
                .as_bytes(),
            )
            .expect("its form")
        };
        let mut said = Said::default();
        debian(
            &Tree::new(),
            &graph(&[
                ("openssl-sys", &["vendored"]),
                ("zstd-sys", &["std"]),
                ("x", &["bundled"]),
            ]),
            &mut said,
        );
        assert_eq!(said.failed.len(), 2, "{:?}", said.failed);
        assert!(said.failed[0].starts_with("openssl-sys has its feature \"vendored\" on"));
        assert!(said.failed[1].starts_with("zstd-sys is not asked for pkg-config"));
        let mut said = Said::default();
        let mut lock = Tree::new();
        lock.insert(
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"ring\"\nversion = \"0.17.14\"\n",
        );
        debian(&lock, &graph(&[("zstd-sys", &["pkg-config"])]), &mut said);
        assert!(said.failed.is_empty() && said.noted[0].contains("ring still compiles its own C"));
        let mut said = Said::default();
        debian(&Tree::new(), &graph(&[]), &mut said);
        assert_eq!(
            said.noted,
            ["no -sys crate compiles a copy of its library; every C library is Debian's"]
        );
    }

    #[test]
    fn a_job_fails_with_its_findings_and_passes_without() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("log");
        let mut said = Said::default();
        said.note("held");
        assert_eq!(
            said.outcome(std::fs::File::create(&path).expect("made"), "x"),
            Outcome::Passed
        );
        let mut said = Said::default();
        said.fail("one");
        said.fail("two");
        assert_eq!(
            said.outcome(std::fs::File::create(&path).expect("made"), "the rule"),
            Outcome::Failed("2 finding(s) of the rule".to_owned())
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("written"),
            "  FAIL  one\n  FAIL  two\n"
        );
    }

    #[test]
    fn a_tool_that_stopped_is_quoted_by_its_last_error() {
        // Partition: an error line before a help line; no error line; nothing.
        assert_eq!(
            last_error(
                "  Blocking waiting\nerror: cannot update the lock file\nhelp: remove --frozen\n\n"
            ),
            Some("error: cannot update the lock file")
        );
        assert_eq!(last_error("first\n  last  \n"), None);
        assert_eq!(last_error(""), None);
    }
}

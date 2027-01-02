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
//!   and `tempfile` in no member an image ships ([`development`]); and the
//!   page of the dependency tables, `docs/dependencies.md`, held to what
//!   the index's locks, manifests, judgements and records and the licences
//!   of the same graphs write, each row that differs named with its source
//!   (`page`) -- where the change that moves a lock is made, in stage 1,
//!   at no cost of Cargo's beyond the graphs it is asked for anyway;
//! - **the shipped programs' graphs** ([`shipped()`]): each program a
//!   release ships, its graph held by cargo-deny to `ci/deny-shipped.toml`
//!   -- the features none may turn on and the crates none may link -- over
//!   an export whose Rust files are there but empty, so that its verdict
//!   rests on no byte of them; in the commit tier it stands on its base's
//!   verdict where the change moved nothing that verdict can rest on
//!   ([`shipped_narrow`]);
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
pub mod sources;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_cargo_workspace::origin::{self, Kind};
use atomos_conformance::Tree;
use atomos_conformance::dependencies;
use atomos_conformance::manifests::toml_of;
use atomos_syscall_process::supervision;
use serde::Deserialize;

use self::licences::Policy;
use self::metadata::Metadata;
use crate::generate::{self, Compared};
use crate::process::Program;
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

/// The places of the index the graph's job reads beside what Cargo says:
/// what the licence rule and the sources' read, what the build program's C
/// libraries are held to -- README and the list of tools -- and what the
/// page of the dependency tables is written from and held to -- the locks,
/// the manifests, the list of judgements, the decision records' names and
/// the page.
const GRAPH_PLACES: &[&str] = &[
    "deny.toml",
    "Cargo.toml",
    "Cargo.lock",
    "fuzz/Cargo.toml",
    "README.md",
    "ci/tools.tsv",
    "fuzz/Cargo.lock",
    "ci/dependencies.tsv",
    "docs/decisions/",
    dependencies::PAGE,
    ":(glob)LICENSES/*.txt",
    ":(glob)crates/**/ATTRIBUTION.md",
    ":(glob)crates/**/Cargo.toml",
    ":(glob)**/.cargo/config",
    ":(glob)**/.cargo/config.toml",
    ":(glob)**/rust-toolchain",
    ":(glob)**/rust-toolchain.toml",
    crate::release::set::PATH,
];

/// A job of the deps stage's own, beside its rules: each the driver's own
/// program, as a run starts it ([`run`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Job {
    /// What Cargo resolved for both workspaces, held by the driver: the
    /// licence rule, the sources of the packages, the C libraries, and the
    /// page of the dependency tables ([`graph`]).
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
                "what Cargo resolved for both workspaces: licences, sources, C libraries, the \
                 dependency tables' page"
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
/// commit tier's run, against the base `narrow` leads to: the shipped
/// programs' graphs stand on their base's verdict where the change moved
/// nothing it can rest on ([`shipped_narrow`]), and cargo-machete, asked by
/// name, judges the crates the change touched ([`machete_touched`]).
#[must_use]
pub fn run(
    job: Job,
    root: &Path,
    cargo: &Program,
    log: File,
    advisories: &Result<Current, NotCurrent>,
    narrow: Option<touched::Given<'_>>,
) -> Outcome {
    match job {
        Job::Graph => graph(root, cargo, log),
        Job::Shipped => match narrow {
            Some(given) => shipped_narrow(root, cargo, log, given),
            None => shipped(root, cargo, log),
        },
        Job::Deny { fuzz } => deny(root, cargo, log, fuzz, advisories.is_ok()),
        Job::Audit => audit(root, cargo, log, advisories),
        Job::Machete => match narrow {
            Some(given) => machete_touched(root, cargo, log, given),
            None => machete(root, cargo, log),
        },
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
    RUST,
    "deny.toml",
    DENY_SHIPPED,
    PIN,
    atomos_cargo::resolved::PATH,
    crate::release::set::PATH,
    crate::release::set::TABLE,
];

/// The Rust sources of the index, wherever they stand.
const RUST: &str = ":(glob)**/*.rs";

/// The toolchain's pin, which names the release every job runs cargo, the
/// compiler and the tools of: the driver's name of it.
const PIN: &str = crate::toolchain::PIN;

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

atomos_error::error! {
    /// Why a job's files could not be handed to Cargo and the tools.
    #[derive(Debug)]
    enum Unexported {
        /// The index could not be read, or written out.
        #[error("the index could not be read")]
        Read(#[from] crate::repository::Error),
        /// A configuration of Cargo's the index holds is refused, and Cargo
        /// would run under it.
        #[error(
            "Cargo is not run under a configuration of its own the graph's job refuses: {}", .0.join(", ")
        )]
        Configured(Vec<String>),
        /// The toolchain's pin the index holds is refused, or there is none,
        /// or another toolchain file stands beside it.
        #[error(
            "no program is run under a toolchain the pin does not name as a release: {}", .0.join("; ")
        )]
        Unpinned(Vec<String>),
    }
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
    let cargo = pinned_cargo(root, cargo)?;
    let files = handed(root, std::env::var_os(crate::inputs::EXPORTED))?;
    Ok(Exported { files, cargo })
}

/// `cargo` held to the release the toolchain's pin of the repository at
/// `root` names -- unless a configuration of Cargo's the index holds is
/// refused, under which Cargo and the tools would run, or the pin, which
/// names their release ([`pinned`]).
fn pinned_cargo(root: &Path, cargo: &Program) -> Result<Program, Unexported> {
    let held = crate::repository::index(root, HELD)?;
    let refused: Vec<String> = configured(&held)
        .into_iter()
        .map(|(path, _)| path.to_owned())
        .collect();
    if !refused.is_empty() {
        return Err(Unexported::Configured(refused));
    }
    let release = pinned(&held).map_err(Unexported::Unpinned)?;
    Ok(cargo.clone().under_release(&release))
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
    /// ([`supervision::Error::asked`]): the job is cancelled, what it found
    /// before stands in its log, and the program ended is no finding.
    fn cancelled(self, mut log: File, asked: &supervision::Error) -> Outcome {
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
/// the sources of every package, the C libraries, and the page of the
/// dependency tables (`page`) -- what it found written to `log`.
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
    let mut every = !asked.is_empty();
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
            Err(error) => {
                every = false;
                said.fail(format!(
                    "what {name} resolves could not be said (decisions 0103, 0149): {}",
                    atomos_error::said(&error)
                ));
            }
        }
    }
    if every {
        page(&tree, &graphs, &mut said);
    }
    licence_rule(&tree, &root, &graphs, &mut said);
    published(&tree, &root, &graphs, &mut said);
    if let Some((_, workspace)) = graphs.iter().find(|(name, _)| *name == "workspace") {
        debian(&tree, workspace, &mut said);
        unshipped(&tree, workspace, &mut said);
        if let Some(Exported { cargo, .. }) = &files {
            driven(&tree, &root, workspace, cargo, &mut said);
        }
    }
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

/// The page of the dependency tables, `docs/dependencies.md`, held to what
/// the index's locks, manifests, list of judgements and decision records
/// and the licences of `graphs` -- both workspaces', as Cargo resolved them
/// from the same locks -- write (C-DEPS-1's page, CONTRIBUTING §4), into
/// `said`: each row that differs a finding at the page, with the source it
/// is written from, the first [`generate::DIFFERENCES_SAID`] said
/// and the rest counted. Nothing is written: the page is the change's to
/// write, by `cargo xtask build generated dependencies`. A tree the tables cannot
/// be read from -- no lock, a lock Cargo does not write, a root manifest
/// that is no TOML -- is C-DEPS-1's and §5's to say, not again here. The
/// members' manifests are read under `crates/`, where this job's own rule
/// of the sources holds every package built from a path to sit (decision
/// 0149): a member elsewhere is its finding.
fn page(tree: &Tree, graphs: &[(&str, Metadata)], said: &mut Said) {
    let licences = metadata::licences(graphs.iter().map(|(_, graph)| graph));
    if let Ok(written) = dependencies::page(tree, &licences) {
        let compared = Compared::of(
            tree.file(dependencies::PAGE),
            &written,
            generate::rows_differ,
        );
        for difference in compared.said() {
            said.fail(format!("{}: {difference}", dependencies::PAGE));
        }
        if !compared.held() {
            said.note(format!(
                "{} is not what the index's sources write: write it again with `cargo xtask \
                 build generated dependencies` and stage it",
                dependencies::PAGE
            ));
        }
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
    // The ports' licence is every member's that holds a port's work: the
    // ports' own, and the icon pack's, which holds the Adwaita theme's
    // beside it (decision 0393).
    let themed = licences::members_under(&workspaces, licences::THEMED);
    let mut desktop = licences::members_under(&workspaces, licences::DESKTOP);
    desktop.extend(themed.iter().cloned());
    desktop.sort();
    let shared = licences::members_under(&workspaces, licences::SHARED);
    let offered: Vec<String> = licences::alternatives(licences::SHARED)
        .into_iter()
        .flatten()
        .flatten()
        .collect();
    // Each licence a member or a program is under has its text in
    // LICENSES/: the ports' GPL-3.0-or-later, the Adwaita theme's
    // LGPL-3.0-only, each a shared part is offered under, and each a
    // program is conveyed under.
    let mut texts: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    if !desktop.is_empty() {
        texts
            .entry(licences::DESKTOP)
            .or_default()
            .extend(desktop.iter().map(String::as_str));
    }
    if !themed.is_empty() {
        texts
            .entry(licences::ADWAITA)
            .or_default()
            .extend(themed.iter().map(String::as_str));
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
/// written to `log`. cargo-deny is handed the index's files with every Rust
/// file there but empty (`hollowed`): Cargo finds a package's targets by
/// which files there are, and `check bans` reads none of their bytes but
/// under `[bans.build]`, which the configuration's one reader refuses
/// (`DenyShipped`) -- so that the verdict rests on what the commit tier's
/// run compares ([`shipped_narrow`]), by construction.
#[must_use]
pub fn shipped(root: &Path, cargo: &Program, log: File) -> Outcome {
    held_shipped(root, cargo, log, Said::default())
}

/// The shipped programs' job of the commit tier, over the repository at
/// `root`: where the change, against the base `given` leads to
/// ([`touched::based`]), moved nothing the job's verdict rests on, and
/// that base's own verdict of the job is known green (`unmoved`), no
/// program is judged and the job stands on that verdict, said; else every
/// program is judged as [`shipped`] judges it, what moved or why not said
/// first.
#[must_use]
pub fn shipped_narrow(
    root: &Path,
    cargo: &Program,
    mut log: File,
    given: touched::Given<'_>,
) -> Outcome {
    match unmoved(root, given) {
        Ok(Rested::Stands(said)) => {
            let _ = writeln!(log, "        {said}");
            Outcome::Passed
        }
        Ok(Rested::Moved(said)) => {
            let mut noted = Said::default();
            noted.note(said);
            held_shipped(root, cargo, log, noted)
        }
        Err(why) => {
            let mut noted = Said::default();
            noted.note(atomos_error::said(&why));
            held_shipped(root, cargo, log, noted)
        }
    }
}

atomos_error::error! {
    /// Why every shipped program is judged, where the commit tier's run could
    /// not say what the change moved of what the verdict rests on.
    #[derive(Debug)]
    enum Unrested {
        /// The change's base could not be worked out, or the tree is judged
        /// whole.
        #[error("every program judged")]
        Unbased(#[source] touched::Unjudged),
        /// A manifest the job's own code is found by could not be read.
        #[error(
            "every program judged: the job's own code could not be found: {path} of the index could not be read"
        )]
        OwnUnread {
            /// The manifest.
            path: String,
            /// Why.
            #[source]
            source: crate::repository::Error,
        },
        /// The one reader of a manifest refuses one the job's own code is
        /// found by.
        #[error(
            "every program judged: the job's own code could not be found: {path} of the index is \
             refused by the one reader of a manifest"
        )]
        OwnRefused {
            /// The manifest.
            path: String,
            /// Why.
            #[source]
            source: atomos_cargo_workspace::Error,
        },
        /// Git could not say what the change moved.
        #[error("every program judged: what the change moved against {against} could not be read")]
        Unread {
            /// The base, said.
            against: String,
            /// Why.
            #[source]
            source: crate::repository::Error,
        },
    }
}

/// How the shipped programs' verdict stands against a change's base: on
/// the base's, nothing it rests on moved; or judged anew, for what moved.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Rested {
    /// Nothing moved: the base's verdict stands, said.
    Stands(String),
    /// What moved, said: every program is judged.
    Moved(String),
}

/// The driver's crate, from which the shipped programs' job's own code is
/// found ([`own_code`]).
const DRIVER: &str = "crates/atomos-ci";

/// The places beside [`EXPORTED`] and [`HELD`] the shipped programs'
/// verdict rests on, as the index of the repository at `root` holds them:
/// the job's own code -- the driver's crate and every crate of the
/// workspace it links, and the crates those link, each whole: the reader
/// of a manifest, the domain table a manifest's crate is found by, which
/// the programs a release ships are read with
/// ([`crate::release::set::assets`]), Cargo's configuration's reader, the
/// toolchain file's -- and the list of tools, whose row of cargo-deny's
/// names the release that judges; or why they could not be found. Each
/// crate's `[dependencies]` is read by the one reader of a manifest, which
/// refuses a dependency taken by its path rather than from the workspace,
/// so that every crate linked is found by `[workspace.dependencies]`; a
/// crate the change makes the driver link moves a manifest, which is
/// compared whole.
fn own_code(root: &Path) -> Result<Vec<String>, Unrested> {
    let manifest = |directory: &str| {
        let path = if directory.is_empty() {
            touched::MANIFEST.to_owned()
        } else {
            format!("{directory}/{}", touched::MANIFEST)
        };
        let text = crate::repository::asked(root, &["cat-file", "blob", &format!(":{path}")], None)
            .map_err(|source| Unrested::OwnUnread {
                path: path.clone(),
                source,
            })?;
        atomos_cargo_workspace::manifest::read(&String::from_utf8_lossy(&text))
            .map_err(|source| Unrested::OwnRefused { path, source })
    };
    let places = manifest("")?.places;
    // Each crate is queued once, where it is first reached, so that a crate
    // two others link is read once.
    let mut found = BTreeSet::from([DRIVER.to_owned()]);
    let mut waiting = vec![DRIVER.to_owned()];
    while let Some(directory) = waiting.pop() {
        let reached: Vec<String> = manifest(&directory)?
            .linked
            .iter()
            .filter_map(|linked| places.get(linked))
            .map(|place| place.to_string_lossy().trim_end_matches('/').to_owned())
            .collect();
        waiting.extend(
            reached
                .into_iter()
                .filter(|place| found.insert(place.clone())),
        );
    }
    let mut own: Vec<String> = found
        .into_iter()
        .map(|directory| format!("{directory}/"))
        .collect();
    own.push(atomos_conformance::tools::LIST.to_owned());
    Ok(own)
}

/// Whether the change of the repository at `root`, in [`touched`]'s sense
/// -- the index against the base `given` leads to, a clean index judged
/// whole -- moved anything the shipped programs' verdict rests on: the
/// index's files of [`EXPORTED`] with every Rust file's bytes taken as
/// none -- so a Rust file added, removed or made another kind of entry
/// moves it, its contents changed do not -- every toolchain file and
/// configuration of Cargo's ([`HELD`]), the job's own code and cargo-deny's
/// row of the list of tools ([`own_code`]); or why every program is judged.
/// Nothing moved stands only on a base whose own verdict of the job is
/// known green: the base recorded green, or the commit of develop the gate
/// names clear of an open red of the job (`given`'s `clear`); on any other
/// every program is judged, saying why.
fn unmoved(root: &Path, given: touched::Given<'_>) -> Result<Rested, Unrested> {
    let against =
        touched::based(root, touched::Reading::Index, given).map_err(Unrested::Unbased)?;
    let own = own_code(root)?;
    let mut arguments = vec![
        "diff-index",
        "--cached",
        "--name-status",
        "--no-renames",
        "-z",
        against.commit.as_str(),
        "--",
    ];
    arguments.extend(EXPORTED.iter().chain(HELD));
    arguments.extend(own.iter().map(String::as_str));
    let said =
        crate::repository::asked(root, &arguments, None).map_err(|source| Unrested::Unread {
            against: against.said(),
            source,
        })?;
    let mut moved = Vec::new();
    for (status, path) in statuses(&said) {
        let owned = own.iter().any(|place| {
            path == *place || (place.ends_with('/') && path.starts_with(place.as_str()))
        });
        let rust = Path::new(&path)
            .extension()
            .is_some_and(|extension| extension == "rs");
        if rust && !owned && status == "M" {
            continue;
        }
        if path == atomos_conformance::tools::LIST
            && deny_row(root, &format!("{}:{path}", against.commit))
                == deny_row(root, &format!(":{path}"))
        {
            continue;
        }
        moved.push(format!("{path} ({status})"));
    }
    if moved.is_empty() && !against.green && !cleared(root, given.clear, &against.commit) {
        return Ok(Rested::Moved(format!(
            "every program judged: against {}, the change moved nothing the verdict rests on, but \
             the gate names that commit neither recorded green ({}) nor clear of an open red of \
             this job ({}), and standing would hide a red develop's own run of it has",
            against.said(),
            crate::base::GREEN,
            crate::base::SHIPPED_CLEAR
        )));
    }
    if moved.is_empty() {
        return Ok(Rested::Stands(format!(
            "no program judged: against {}, the change moved nothing the verdict rests on -- no \
             manifest, lock, configuration of Cargo's or cargo-deny's, toolchain file, release \
             set, Rust file added or removed, cargo-deny's row of {} or the job's own code -- so \
             it stands on that commit's own verdict of this job",
            against.said(),
            atomos_conformance::tools::LIST
        )));
    }
    let shown = moved.len().min(MOVED_SHOWN);
    Ok(Rested::Moved(format!(
        "every program judged: against {}, the change moved {} path(s) the verdict rests on: {}{}",
        against.said(),
        moved.len(),
        moved[..shown].join(", "),
        if moved.len() > shown { ", ..." } else { "" }
    )))
}

/// Whether `clear`, the commit of develop the gate found clear of an open
/// red of the shipped programs' job ([`crate::base::SHIPPED_CLEAR`]), is
/// `commit` as the repository at `root` resolves it: none, or a name of no
/// commit, is not.
fn cleared(root: &Path, clear: Option<&str>, commit: &str) -> bool {
    clear.is_some_and(|clear| {
        crate::repository::asked(
            root,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("{clear}^{{commit}}"),
            ],
            None,
        )
        .is_ok_and(|named| String::from_utf8_lossy(&named).trim() == commit)
    })
}

/// How many moved paths the shipped programs' job names in its log.
const MOVED_SHOWN: usize = 8;

/// `git diff-index --name-status -z`'s answer `said` read: each entry's
/// status, a letter, and its path.
fn statuses(said: &[u8]) -> Vec<(String, String)> {
    let mut names = crate::repository::names(said).into_iter();
    std::iter::from_fn(|| Some((names.next()?, names.next()?))).collect()
}

/// cargo-deny's row of the list of tools Git holds as `object`, as the
/// list's one reader reads it: its kind, name and version; none where the
/// list is not there, cannot be read or holds no row of it -- which, either
/// side, is held apart from a row.
fn deny_row(root: &Path, object: &str) -> Option<String> {
    let text = crate::repository::asked(root, &["cat-file", "blob", object], None).ok()?;
    crate::tools::read(&String::from_utf8_lossy(&text))
        .ok()?
        .into_iter()
        .find(|tool| {
            tool.kind == atomos_conformance::tools::Kind::Cargo && tool.name == "cargo-deny"
        })
        .map(|tool| format!("{} {:?}", tool.name, tool.version))
}

/// `ci/deny-shipped.toml` as the shipped programs' job knows it: the tables
/// and keys of cargo-deny's it reads, and no other. cargo-deny's
/// `[bans.build]` reads the build scripts' and the packages' sources, on
/// which the verdict would then rest beyond what [`unmoved`] compares; a
/// new table is therefore a change of this reader, the job's own code.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DenyShipped {
    /// `[graph]`: the targets the graph is resolved for.
    #[serde(default)]
    graph: Graph,
    /// `[bans]`.
    #[serde(default)]
    bans: Bans,
}

/// `[graph]` of [`DenyShipped`].
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Graph {
    /// The targets.
    #[serde(default)]
    targets: Vec<String>,
}

/// `[bans]` of [`DenyShipped`].
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Bans {
    /// How a crate in more than one version is taken.
    multiple_versions: Option<String>,
    /// The crates refused, each but beneath its wrappers.
    #[serde(default)]
    deny: Vec<Denied>,
    /// The features refused, each of a crate.
    #[serde(default)]
    features: Vec<Features>,
}

/// An entry of `[bans]`'s `deny`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Denied {
    /// The crate.
    #[serde(rename = "crate")]
    krate: String,
    /// The crates it may stand beneath.
    #[serde(default)]
    wrappers: Vec<String>,
    /// Why, for a person: cargo-deny says it.
    #[serde(rename = "reason")]
    _reason: Option<String>,
}

/// An entry of `[[bans.features]]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Features {
    /// The crate.
    #[serde(rename = "crate")]
    krate: String,
    /// Its features refused.
    #[serde(default)]
    deny: Vec<String>,
    /// Why, for a person: cargo-deny says it.
    #[serde(rename = "reason")]
    _reason: Option<String>,
}

atomos_error::error! {
    /// Why `ci/deny-shipped.toml` is not taken: the shipped programs' job
    /// fails, judging no graph.
    #[derive(Debug)]
    enum Unheld {
        /// It is not in the export.
        #[error("ci/deny-shipped.toml could not be read")]
        Unread(#[source] std::io::Error),
        /// It holds a table or key the job does not know, or is no TOML.
        #[error(
            "ci/deny-shipped.toml holds what the shipped programs' job does not read -- every table \
             and key of it is one the job knows, so that none makes cargo-deny read what the job's \
             verdict may not rest on ([bans.build] reads the sources): {message}"
        )]
        Unknown {
            /// What the reader of TOML said, its place in the text without the
            /// text.
            message: String,
        },
    }
}

impl DenyShipped {
    /// `text` read; or why not.
    fn read(text: &str) -> Result<Self, Unheld> {
        toml::from_str(text).map_err(|error| Unheld::Unknown {
            message: error.message().to_owned(),
        })
    }

    /// What it holds the graphs to, said.
    fn said(&self) -> String {
        let crates: Vec<String> = self
            .bans
            .deny
            .iter()
            .map(|denied| {
                if denied.wrappers.is_empty() {
                    denied.krate.clone()
                } else {
                    format!(
                        "{} (but beneath {})",
                        denied.krate,
                        denied.wrappers.join(", ")
                    )
                }
            })
            .collect();
        let features: Vec<String> = self
            .bans
            .features
            .iter()
            .map(|features| format!("{}: {}", features.krate, features.deny.join(", ")))
            .collect();
        let none = |said: Vec<String>| {
            if said.is_empty() {
                "none".to_owned()
            } else {
                said.join("; ")
            }
        };
        format!(
            "{DENY_SHIPPED} refuses the crates {} and the features {}, on the targets {}, more \
             than one version {}",
            none(crates),
            none(features),
            none(self.graph.targets.clone()),
            self.bans
                .multiple_versions
                .as_deref()
                .unwrap_or("as cargo-deny takes it")
        )
    }
}

/// The index's files Cargo and the tools read ([`EXPORTED`]), every Rust
/// file there but empty ([`crate::repository::export_hollow`]), written
/// for the job alone in the person's own cache, and `cargo` held to the
/// release the toolchain's pin names: the shipped programs' job's. An
/// export of its own beside the run's, which machete reads the Rust of;
/// Git is asked for no Rust file's object.
fn hollowed(root: &Path, cargo: &Program) -> Result<Exported, Unexported> {
    let cargo = pinned_cargo(root, cargo)?;
    let places: Vec<&str> = EXPORTED
        .iter()
        .copied()
        .filter(|place| *place != RUST)
        .collect();
    let directories = atomos_directories::Directories::of_this_process();
    let within = crate::repository::scratch(directories.base(atomos_directories::Base::Cache))?;
    Ok(Exported {
        files: Files::Own(crate::repository::export_hollow(
            root,
            &places,
            &[RUST],
            &within,
        )?),
        cargo,
    })
}

/// The shipped programs' graphs of the repository at `root` held, as
/// [`shipped`] says, into `said`, which may hold notes already.
fn held_shipped(root: &Path, cargo: &Program, log: File, mut said: Said) -> Outcome {
    let read = crate::repository::index(root, SHIPPED_PLACES)
        .map_err(Unexported::from)
        .and_then(|tree| hollowed(root, cargo).map(|files| (tree, files)));
    let (tree, Exported { files, cargo }) = match read {
        Ok(read) => read,
        Err(error) => {
            said.fail(atomos_error::said(&error));
            return said.outcome(log, SHIPPED);
        }
    };
    let root = files.path();
    match std::fs::read_to_string(root.join(DENY_SHIPPED))
        .map_err(Unheld::Unread)
        .and_then(|text| DenyShipped::read(&text))
    {
        Ok(held) => said.note(held.said()),
        Err(why) => {
            said.fail(atomos_error::said(&why));
            return said.outcome(log, SHIPPED);
        }
    }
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
/// job was asked to end ([`supervision::Error::asked`]), failed with `what`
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
/// needs nightly (§2). With `--with-metadata` (Q-008), which reads a
/// package's name apart from the name it is imported under and judges the
/// development dependencies too (`machete_program`). With the flag the
/// tool asks Cargo once a crate -- 218 s of the processor over the whole
/// tree (2026-12-29), against stage 1's bound of 230 s for its whole tier
/// -- so it runs in the feature and release tiers, and the commit tier's
/// C-DEPS-4 judges every key of every manifest ([`machete_planned`]).
#[must_use]
pub fn machete(root: &Path, cargo: &Program, log: File) -> Outcome {
    let Exported { files, cargo } = match exported(root, cargo) {
        Ok(files) => files,
        Err(error) => return unexported(log, &error),
    };
    let root = files.path();
    tool(
        &machete_program(&cargo)
            .arg(root.join("crates"))
            .arg(root.join("fuzz"))
            .current_dir(root),
        log,
        "cargo machete",
    )
}

/// cargo-machete as every run of it is started: with `--with-metadata`,
/// whose `cargo metadata` may write a lock anew -- so it runs over the
/// index's files written out of the work tree, whose locks are copies, and
/// offline (`CARGO_NET_OFFLINE`), so that a lock that no longer fits its
/// manifests is never resolved anew from the network; the graph's job
/// finds such a lock, by `--frozen`.
fn machete_program(cargo: &Program) -> Program {
    cargo
        .clone()
        .args(["machete", "--with-metadata"])
        .env("CARGO_NET_OFFLINE", "true")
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
    directories: &[],
    follows_paths: false,
    keys: &[],
};

/// cargo-machete as [`machete`] runs it, but over the workspace's crates,
/// wherever its manifests lay them ([`touched::members`]), that the change
/// in the index touched since the base `given` leads to
/// ([`crate::touched`]), the others standing on its verdict -- where the
/// index differs from HEAD; a clean index, a commit judged, judges every
/// crate. cargo-machete reads the Rust and the manifest under the
/// directory it is given and no file out of it. The fuzz targets are
/// judged in every run.
#[must_use]
pub fn machete_touched(
    root: &Path,
    cargo: &Program,
    mut log: File,
    given: touched::Given<'_>,
) -> Outcome {
    let Exported { files, cargo } = match exported(root, cargo) {
        Ok(files) => files,
        Err(error) => return unexported(log, &error),
    };
    let exported = files.path();
    // In their names' order, as cargo-machete is handed them.
    let crates = match touched::members(exported) {
        Ok(mut crates) => {
            crates.sort_unstable_by(|one, other| one.name.cmp(&other.name));
            crates
        }
        Err(error) => {
            let why = format!(
                "the crates written out could not be listed: {}",
                atomos_error::said(&error)
            );
            let _ = writeln!(log, "  FAIL  {why}");
            return Outcome::Failed(why);
        }
    };
    let judged = touched::judged(
        root,
        &crates,
        &MACHETE_READS,
        touched::Reading::Index,
        given,
    );
    let _ = writeln!(log, "{}", judged.said());
    let mut program = machete_program(&cargo);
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

    use super::{Said, debian, last_error, metadata};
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

    /// Verifies: REQ-DEP-299 (manifestreads' interdiff review, finding 1:
    /// the clearance is held to the base's own commit). Technique: decision
    /// table over the commit the gate names clear -- develop's tip, made
    /// after the lane parted from it; the lane's own commit; the merge base
    /// itself -- over a change of a Rust file's contents alone.
    /// Oracle: specification -- a clearance of any commit but the base's
    /// stands on nothing, every program judged and why said; the base's
    /// own stands.
    #[test]
    fn a_clearance_of_any_commit_but_the_base_stands_on_nothing() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let write = |path: &str, text: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("in a directory")).expect("made");
            std::fs::write(path, text).expect("written");
        };
        let git = |arguments: &[&str]| crate::touched::tests::git(root, arguments);
        git(&["init", "-q", "-b", "develop"]);
        write("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n");
        write(
            "crates/atomos-ci/Cargo.toml",
            "[package]\nname = \"atomos-ci\"\n",
        );
        write("crates/atomos-ci/src/lib.rs", "");
        write("crates/atomos-a/src/lib.rs", "");
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "base"]);
        git(&["switch", "-q", "-c", "block"]);
        // develop moves on after the lane parted from it.
        git(&["switch", "-q", "develop"]);
        write("notes.md", "after\n");
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "after"]);
        git(&["switch", "-q", "block"]);
        // The lane's own commit, above the base.
        write("lane.md", "lane\n");
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "lane"]);
        write("crates/atomos-a/src/lib.rs", "pub fn f() {}\n");
        git(&["add", "."]);
        let rested = |clear: &str| {
            let given = crate::touched::Given {
                clear: Some(clear),
                ..crate::touched::Given::default()
            };
            super::unmoved(root, given).map_err(|why| atomos_error::said(&why))
        };
        let unvouched = "the change moved nothing the verdict rests on, but the gate names that \
                         commit neither recorded green (ATOMOS_GREEN_BASE) nor clear of an open \
                         red of this job (ATOMOS_SHIPPED_CLEAR)";
        for other in ["develop", "block"] {
            assert!(
                matches!(rested(other), Ok(super::Rested::Moved(said)) if said.contains(unvouched)),
                "{other}: {:?}",
                rested(other)
            );
        }
        assert!(
            matches!(rested("develop~1"), Ok(super::Rested::Stands(_))),
            "{:?}",
            rested("develop~1")
        );
    }

    /// Verifies: REQ-DEP-299 (the job's own code is the driver's crate and
    /// every crate of the workspace it links, and the crates those link).
    /// Technique: graph coverage over a workspace where the driver links
    /// two crates that both link a third (a diamond) and a crate from
    /// outside the workspace, beside a crate nothing links. Oracle:
    /// specification -- the driver's crate and the three it reaches, each
    /// named once, then the list of tools; neither the outside crate nor
    /// the unlinked one.
    #[test]
    fn the_job_s_own_code_is_the_driver_and_every_crate_it_reaches_once() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let write = |path: &str, text: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("in a directory")).expect("made");
            std::fs::write(path, text).expect("written");
        };
        let crate_linking = |name: &str, linked: &[&str]| {
            let linked: Vec<String> = linked
                .iter()
                .map(|name| format!("{name} = {{ workspace = true }}\n"))
                .collect();
            format!(
                "[package]\nname = \"{name}\"\n\n[dependencies]\n{}",
                linked.concat()
            )
        };
        write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\n\
             atomos-a = { path = \"crates/atomos-a\" }\n\
             atomos-b = { path = \"crates/atomos-b\" }\n\
             atomos-c = { path = \"crates/atomos-c\" }\n\
             atomos-d = { path = \"crates/atomos-d\" }\nserde = \"1\"\n",
        );
        for (name, linked) in [
            ("atomos-ci", &["atomos-a", "atomos-b", "serde"][..]),
            ("atomos-a", &["atomos-c"][..]),
            ("atomos-b", &["atomos-c"][..]),
            ("atomos-c", &[][..]),
            ("atomos-d", &["atomos-c"][..]),
        ] {
            write(
                &format!("crates/{name}/Cargo.toml"),
                &crate_linking(name, linked),
            );
        }
        let git = |arguments: &[&str]| crate::touched::tests::git(root, arguments);
        git(&["init", "-q", "-b", "develop"]);
        git(&["add", "."]);
        let own = super::own_code(root).map_err(|why| atomos_error::said(&why));
        assert_eq!(
            own,
            Ok(vec![
                "crates/atomos-a/".to_owned(),
                "crates/atomos-b/".to_owned(),
                "crates/atomos-c/".to_owned(),
                "crates/atomos-ci/".to_owned(),
                atomos_conformance::tools::LIST.to_owned(),
            ])
        );
    }
}

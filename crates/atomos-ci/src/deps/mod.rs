// SPDX-License-Identifier: Apache-2.0

//! The `deps` stage (CONTRIBUTING §4, §5, §11; decision 0200's slice
//! CI-4): what the workspace depends on, and how.
//!
//! The stage is jobs side by side, each judging the tree a commit holds --
//! the index -- never the working tree beside it, and never the network.
//! The rules read the index through Git; Cargo and the tools read files,
//! so each job writes the index's files they read ([`EXPORTED`]) to a
//! directory of its own out of the repository, in the person's own cache
//! ([`crate::repository::scratch`]), and hands them that: a manifest, a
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
//!   the fuzz targets, every feature on -- the licence boundary of the
//!   atomos Desktop ([`licences`]), every package published or adopted
//!   ([`sources`]), every C library Debian's, and `tempfile` in no member
//!   an image ships ([`development`]);
//! - **the shipped programs' features** ([`shipped()`]): each program a
//!   release ships, its graph held by cargo-deny to `ci/deny-shipped.toml`;
//! - **the resolved features** ([`features()`]): what Cargo resolves in
//!   each build root, held byte for byte to the file the cache epochs read
//!   ([`crate::features`], §13);
//! - **the tools**: cargo-deny over both graphs -- licences, bans, sources,
//!   and the advisories of the local snapshot ([`crate::snapshot`]) --
//!   cargo-audit over the same snapshot, and cargo-machete.

pub mod development;
pub mod libraries;
pub mod licences;
pub mod metadata;
pub mod shipped;
pub mod sources;

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Write as _;
use std::path::Path;
use std::time::Duration;

use atomos_conformance::Tree;
use atomos_conformance::manifests::toml_of;

use self::licences::Policy;
use self::metadata::Metadata;
use crate::process::Program;
use crate::run::Outcome;
use crate::snapshot::{Current, NotCurrent};

/// The cargo the jobs ask, found along `PATH` as every program of a job
/// is; the driver hands it its job's end ([`Program::until`]), a test its
/// own.
pub const CARGO: &str = "cargo";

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
    "LICENSES/GPL-3.0-or-later.txt",
    libraries::PATH,
    ":(glob)crates/*/ATTRIBUTION.md",
    ":(glob)**/.cargo/config",
    ":(glob)**/.cargo/config.toml",
    ":(glob)**/rust-toolchain",
    ":(glob)**/rust-toolchain.toml",
];

/// A job of the deps stage's own, beside its rules: each the driver's own
/// program, as a run starts it ([`run`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Job {
    /// What Cargo resolved for both workspaces, held by the driver: the
    /// licence boundary, the sources of the packages, the C libraries
    /// ([`graph`]).
    Graph,
    /// Each program a release ships, its graph held by cargo-deny to the
    /// features none may turn on ([`shipped()`]).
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
    /// What Cargo resolves in each build root, held to the file the cache
    /// epochs read ([`features()`]).
    Features,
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
            Self::Features => {
                "what Cargo resolves in each build root, held to the file the cache epochs \
                 read"
            }
        }
    }
}

/// `job` over the repository at `root`, `cargo` the program it starts
/// Cargo and its tools as, `advisories` the snapshot the run found: what
/// it found written to `log`, and how it came out.
#[must_use]
pub fn run(
    job: Job,
    root: &Path,
    cargo: &Program,
    log: File,
    advisories: &Result<Current, NotCurrent>,
) -> Outcome {
    match job {
        Job::Graph => graph(root, cargo, log),
        Job::Shipped => shipped(root, cargo, log),
        Job::Deny { fuzz } => deny(root, cargo, log, fuzz, advisories.is_ok()),
        Job::Audit => audit(root, cargo, log, advisories),
        Job::Machete => machete(root, cargo, log),
        Job::Features => features(root, cargo, log),
    }
}

/// The index's files Cargo and the tools read: every manifest and lock,
/// Cargo's configuration and cargo-deny's, the toolchain's pin, and the
/// Rust sources -- the targets Cargo finds by their files, and what
/// cargo-machete reads.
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
                        &atomos_cargo_configuration::read(
                            text,
                            atomos_cargo_configuration::Processor::Any,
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
    files: tempfile::TempDir,
    /// The job's cargo, run under the release the pin names alone.
    cargo: Program,
}

/// The index's files Cargo and the tools read, written out of the
/// repository at `root` for a job ([`crate::repository::export`]), in the
/// person's own cache ([`crate::repository::scratch`]), and `cargo` held to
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
    let within = crate::repository::scratch(&|name| std::env::var_os(name))
        .ok_or(crate::repository::Error::Placeless)?;
    Ok(Exported {
        files: crate::repository::export(root, EXPORTED, &within)?,
        cargo: cargo.clone().under_release(&release),
    })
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

/// The places of the index the shipped programs are read from.
const SHIPPED_PLACES: &[&str] = &[":(glob)crates/*/Cargo.toml", ":(glob)crates/*/src/main.rs"];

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
        for line in &self.failed {
            let _ = writeln!(log, "  FAIL  {line}");
        }
        for line in &self.noted {
            let _ = writeln!(log, "        {line}");
        }
        if self.failed.is_empty() {
            Outcome::Passed
        } else {
            Outcome::Failed(format!("{} finding(s) of {why}", self.failed.len()))
        }
    }
}

/// The graph's job, over the repository at `root`: the licence boundary,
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
        match metadata::asked(&directory, name, cargo) {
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
            Err(error) => said.fail(format!(
                "what {name} resolves could not be said (decisions 0103, 0149): {}",
                atomos_error::said(&error)
            )),
        }
    }
    boundary(&tree, &root, &graphs, &mut said);
    published(&tree, &root, &graphs, &mut said);
    if let Some((_, workspace)) = graphs.iter().find(|(name, _)| *name == "workspace") {
        debian(&tree, workspace, &mut said);
        unshipped(workspace, &mut said);
    }
    said.outcome(log, "the dependency graph")
}

/// The licence boundary (§11, decision 0103), into `said`.
fn boundary(tree: &Tree, root: &Path, graphs: &[(&str, Metadata)], said: &mut Said) {
    let policy = match toml_of(tree, "deny.toml", "§11") {
        Ok(config) => Policy::of(&config),
        Err(unread) => {
            said.fail(format!("the licence boundary: {}", unread.message));
            return;
        }
    };
    // Without a graph, nothing is judged, and nothing said to hold: the
    // graph that could not be said is the finding.
    if graphs.is_empty() {
        return;
    }
    let attributed: BTreeSet<String> = tree
        .under(&["crates/"])
        .filter_map(|(path, _)| path.strip_suffix("/ATTRIBUTION.md"))
        .map(|directory| {
            root.join(directory)
                .join("Cargo.toml")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let workspaces: Vec<(&str, &Metadata)> = graphs
        .iter()
        .map(|(name, metadata)| (*name, metadata))
        .collect();
    let found = licences::held(&workspaces, &policy, &attributed);
    let desktop = licences::desktop_members(&workspaces);
    if !desktop.is_empty() && tree.file("LICENSES/GPL-3.0-or-later.txt").is_none() {
        said.fail(format!(
            "LICENSES/GPL-3.0-or-later.txt is missing, and {} crate(s) are licensed under it (§11)",
            desktop.len()
        ));
    }
    for finding in &found {
        said.fail(format!(
            "{finding}: license what ports GNOME GPL-3.0-or-later, grant its copyleft dependencies in deny.toml, and depend on it from GPL crates alone (decision 0103)"
        ));
    }
    if found.is_empty() {
        said.note(format!(
            "{} member(s) licensed {} ({}), and no Apache-2.0 member links copyleft code",
            desktop.len(),
            licences::DESKTOP,
            if desktop.is_empty() {
                "none".to_owned()
            } else {
                desktop.join(", ")
            }
        ));
    }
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

/// `tempfile` built into no member but the test kits, the CI's driver and
/// the manual's build (REQ-DEP-11, decision 0052), into `said`.
fn unshipped(workspace: &Metadata, said: &mut Said) {
    let package = development::DEVELOPMENT_ONLY;
    let findings = development::carried(workspace, package).findings(package);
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

/// Every C library Debian's (decision 0039) and a row of
/// `ci/c-libraries.tsv` (D-20261223-2358), into `said`: no `-sys` crate
/// compiles a copy of its own -- a feature named `vendored`, `bundled` or
/// `static` on, or `zstd-sys` not asked for `pkg-config` -- read from what
/// Cargo resolved, so that a feature turned on by a crate in between counts
/// as much as one in our manifests; and every `-sys` crate with a build
/// script is a crate of a row, every crate a row names in the graph
/// ([`libraries::unlisted`]). The other way a copy arrives, a library
/// `pkg-config` did not find, the clippy stage's `links` asks of what the
/// build scripts link ([`libraries::run`]), and each shipped program's
/// `tests/linked.rs` of what it was linked with.
fn debian(tree: &Tree, workspace: &Metadata, said: &mut Said) {
    let mut found = false;
    match tree
        .file(libraries::PATH)
        .map(|text| libraries::Libraries::read(&String::from_utf8_lossy(text)))
    {
        Some(Ok(table)) => {
            for finding in libraries::unlisted(&table, workspace) {
                found = true;
                said.fail(finding);
            }
        }
        Some(Err(unread)) => {
            found = true;
            said.fail(unread.to_string());
        }
        None => {
            found = true;
            said.fail(format!(
                "{} is not in the index, and every C library a program links is a row of it \
                 (D-20261223-2358)",
                libraries::PATH
            ));
        }
    }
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
    let ring = tree.file("Cargo.lock").is_some_and(|lock| {
        String::from_utf8_lossy(lock)
            .lines()
            .any(|line| line == "name = \"ring\"")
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
/// cargo-deny to `ci/deny-shipped.toml`; what it found written to `log`.
#[must_use]
pub fn shipped(root: &Path, cargo: &Program, log: File) -> Outcome {
    let mut said = Said::default();
    let (tree, Exported { files, cargo }) = match read(root, SHIPPED_PLACES, cargo) {
        Ok(read) => read,
        Err(error) => {
            said.fail(atomos_error::said(&error));
            return said.outcome(log, "the shipped programs' features");
        }
    };
    let root = files.path();
    let programs = match shipped::programs(&tree) {
        Ok(programs) => programs,
        Err(unshipped) => {
            said.fail(format!(
                "the programs a release ships could not be read: {}",
                atomos_error::said(&unshipped)
            ));
            return said.outcome(log, "the shipped programs' features");
        }
    };
    for (package, manifest) in shipped::packages(&programs) {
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
                if !errors.contains(BANNED) {
                    // Not a feature refused: the graph could not be read --
                    // a lock that no longer fits its manifests, which every
                    // package after this one shares. One finding for it.
                    said.fail(format!(
                        "cargo deny could not judge {package}'s features: {}",
                        last_error(&errors).unwrap_or("it said no error")
                    ));
                    break;
                }
                said.fail(format!(
                    "{package}, a program a release ships, turns on a feature {DENY_SHIPPED} refuses (decision 0156): cargo tree -e features -i <crate> -p {package} names what asks for it; atomos-output alone decides whether a terminal is coloured"
                ));
            }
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
            "{} program(s) a release ships, of {} package(s), none with a feature {DENY_SHIPPED} refuses",
            programs.len(),
            shipped::packages(&programs).len()
        ));
    }
    said.outcome(log, "the shipped programs' features")
}

/// The code cargo-deny gives a feature `[[bans.features]]` refuses.
const BANNED: &str = "error[feature-banned]";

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
/// `log`: passed where it ended with 0, failed with `what` otherwise.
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

/// The resolved features' job, over the repository at `root`: what Cargo
/// resolves in each build root of the index's files written out, `cargo`
/// asked, held byte for byte to the file the cache epochs read there
/// ([`crate::features`]; decision 0159's amendment of 2026-12-22, §13).
#[must_use]
pub fn features(root: &Path, cargo: &Program, log: File) -> Outcome {
    let Exported { files, cargo } = match exported(root, cargo) {
        Ok(files) => files,
        Err(error) => return unexported(log, &error),
    };
    let mut said = Said::default();
    match crate::features::check(files.path(), &cargo) {
        Ok(held) => said.note(held),
        Err(error) => said.fail(atomos_error::said(&error)),
    }
    said.outcome(log, "the resolved features")
}

#[cfg(test)]
mod tests {
    use atomos_conformance::Tree;

    use super::{Said, debian, last_error, metadata};
    use crate::run::Outcome;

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
        // The table, with no row: no package of these graphs has a build
        // script.
        let mut table = Tree::new();
        table.insert(super::libraries::PATH, "# kind: data\n");
        let mut said = Said::default();
        debian(
            &table,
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
        let mut lock = table.clone();
        lock.insert("Cargo.lock", "[[package]]\nname = \"ring\"\n");
        debian(&lock, &graph(&[("zstd-sys", &["pkg-config"])]), &mut said);
        assert!(said.failed.is_empty() && said.noted[0].contains("ring still compiles its own C"));
        let mut said = Said::default();
        debian(&table, &graph(&[]), &mut said);
        assert_eq!(
            said.noted,
            ["no -sys crate compiles a copy of its library; every C library is Debian's"]
        );
        // Without the table, or with one that does not read, nothing holds.
        let mut said = Said::default();
        debian(&Tree::new(), &graph(&[]), &mut said);
        assert_eq!(said.failed.len(), 1, "{:?}", said.failed);
        assert!(said.failed[0].starts_with("ci/c-libraries.tsv is not in the index"));
        let mut unread = Tree::new();
        unread.insert(super::libraries::PATH, "zstd\n");
        let mut said = Said::default();
        debian(&unread, &graph(&[]), &mut said);
        assert!(
            said.failed[0].contains("line 1, has 1 column(s)"),
            "{:?}",
            said.failed
        );
        // A row naming a crate the graph does not hold.
        let mut gone = Tree::new();
        gone.insert(
            super::libraries::PATH,
            "z\tshared\tlibz-sys\tdebian:zlib1g-dev\tlibz.so.1\t0039\twhy\n",
        );
        let mut said = Said::default();
        debian(&gone, &graph(&[]), &mut said);
        assert!(
            said.failed[0].contains("names libz-sys among the crates of z"),
            "{:?}",
            said.failed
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

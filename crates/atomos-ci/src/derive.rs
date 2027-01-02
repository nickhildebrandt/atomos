// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask build derived`: every file derived where a tree is put
//! together, written again from the tree in one step -- the rows of
//! `ci/generated.tsv` marked `derived:`, each by its own derivation
//! ([`Derivation`]); `cargo xtask validate derived` writes nothing and
//! fails where a file is not what its derivation writes now (decision 0252,
//! amended 2026-12-28 and 2026-12-31).
//!
//! A derived file is one written from the tree's own files alone, whose
//! stale copy is sound: the resolved features, which a lane that changed a
//! manifest and forgot to write again carried stale into 105 red stage-2
//! runs in a week (measurement 0471), and, derived in part (below), the
//! fuzz targets' lock, at the workspace's versions, and two pages. It is
//! derived where a tree is put together, and a fold runs `cargo xtask build
//! derived` as its last step. A wholly derived file's merge keeps ours's
//! copy (`merge=atomos-derived`, [`crate::fold::driver`]). Its merge
//! driver is the same command in the driver's form -- `build derived
//! --ancestor <FILE> --ours <FILE> --theirs <FILE> <FILE>`, as `fold merge`
//! takes Git's versions -- so that one command writes a derived file,
//! whether a person asks it or Git meets the file in a merge, where the
//! tree is not yet whole and ours's version stands. Every tier fails a
//! stale copy, with the change and the command that writes it, until the
//! landing derives each candidate before its run (roadmap M0.538:
//! 01-landqueue, which relaxes the check in the commit that adds that step;
//! the coordinator's ruling of 2026-12-28). A test's golden file is a
//! reviewed expectation: it is not derived here, and C-GENERATED-1 refuses
//! a `derived:` row of a generator this program does not run.
//!
//! A file derived in part (`part:` beside `derived:`) keeps a part written
//! by hand, which its derivation keeps as written: the test kinds' whys of
//! a kind a crate has none of, the inventory of sources' whys of a source
//! that yields none, and the packages the fuzz targets alone use, as cargo
//! resolved them. It is merged by its own driver, as every file of its
//! form, and derived again after (M0.798). The two pages are held to their
//! derivations by their rules of the lint stage, which read the tree
//! whole ([`Derivation::held_by`]); the deps stage's job holds the rest.
//!
//! The table and the attribute are one set: every `derived:` row's file
//! wholly derived is `merge=atomos-derived` in `.gitattributes`, no file
//! derived in part is, and every file so named is a `derived:` row's
//! ([`disagreements`]) -- a derived file merged as text would stop a pick,
//! one kept as ours that nothing derives would stay stale, and a part
//! written by hand kept as ours would drop theirs.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_arguments::Invocation;
use atomos_conformance::generated::{DERIVATIONS, DERIVED, REGISTRY, registered};
use atomos_conformance::{derivations, manifests};
use atomos_output::{Outcome, Output};
use atomos_task_grammar::derive::VALIDATE_DERIVED;

use crate::fold::locks::{self, Lock};
use crate::fold::{Merge, driver};
use crate::process::Program;
use crate::repository;
use crate::task::{Misread, operands};

/// The workspace's lock, from the repository's root.
const WORKSPACE_LOCK: &str = "Cargo.lock";

/// The fuzz targets' lock, from the repository's root.
const FUZZ_TARGETS_LOCK: &str = "fuzz/Cargo.lock";

/// The fuzz targets' manifest, from the repository's root.
const FUZZ_MANIFEST: &str = "fuzz/Cargo.toml";

/// The tables of a manifest whose dependencies may name a path.
const DEPENDENCY_TABLES: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];

/// How long cargo may take to resolve the fuzz targets' lock offline: it
/// reads the manifests and the registry's cached index, and fetches
/// nothing.
const RESOLVED_WITHIN: Duration = Duration::from_mins(2);

/// A derivation `cargo xtask build derived` runs: one of the generators a
/// `derived:` row may name ([`DERIVATIONS`]), for its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Derivation {
    /// What cargo resolves, the features each build root turns on, from
    /// the workspace's manifests and lock ([`crate::features`]).
    ResolvedFeatures,
    /// The fuzz targets' lock, every package the workspace's lock holds
    /// as it holds it ([`fuzz_lock`]).
    FuzzLock,
    /// The test kinds of each crate, but for the whys of a kind it has
    /// none of (`atomos_conformance::derivations::test_kinds`).
    TestKinds,
    /// The inventory of sources' yields and its records' states, but for
    /// the whys of a source that yields none
    /// (`atomos_conformance::derivations::inventory_of_sources`).
    Sources,
}

impl Derivation {
    /// Every one.
    pub const ALL: [Self; 4] = [
        Self::ResolvedFeatures,
        Self::FuzzLock,
        Self::TestKinds,
        Self::Sources,
    ];

    /// Its command, as a row of the registry names it: the resolved
    /// features' own, and `cargo xtask build derived` for the rest, which no
    /// command of their own writes ([`DERIVED`]).
    #[must_use]
    pub fn command(self) -> &'static str {
        match self {
            Self::ResolvedFeatures => atomos_cargo::resolved::REGENERATE,
            Self::FuzzLock | Self::TestKinds | Self::Sources => DERIVED,
        }
    }

    /// The one file it derives, where it derives one alone: the resolved
    /// features' command writes the file its row names.
    #[must_use]
    pub fn file(self) -> Option<&'static str> {
        match self {
            Self::ResolvedFeatures => None,
            Self::FuzzLock => Some(FUZZ_TARGETS_LOCK),
            Self::TestKinds => Some(derivations::TEST_KINDS_PAGE),
            Self::Sources => Some(atomos_conformance::specification::SOURCES),
        }
    }

    /// The derivation a row's `generator` names for its file `path`.
    #[must_use]
    pub fn of(generator: &str, path: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|derivation| {
            derivation.command() == generator && derivation.file().is_none_or(|file| file == path)
        })
    }

    /// The rule of the lint stage that holds its file to it where one
    /// does, reading the tree it is derived from as the rule reads it for
    /// its other findings: the test kinds and the inventory of sources,
    /// whose derivations read the crates and the records whole, which the
    /// deps stage's job does not read again.
    #[must_use]
    pub fn held_by(self) -> Option<&'static str> {
        match self {
            Self::ResolvedFeatures | Self::FuzzLock => None,
            Self::TestKinds => Some("C-INVENTORY-3"),
            Self::Sources => Some("C-SPEC-2"),
        }
    }

    /// The file's text, as it derives it from the workspace at `root`,
    /// asking `cargo`.
    ///
    /// # Errors
    ///
    /// What it is derived from could not be read or asked.
    pub fn derived(self, root: &Path, cargo: &Program) -> Result<String, Error> {
        match self {
            Self::ResolvedFeatures => Ok(crate::features::generated(root, cargo)?.resolved),
            // Cargo as a person's own cargo runs, not the driver's held to
            // the lock ([`Program::cargo`]): the derivation writes a lock.
            Self::FuzzLock => fuzz_lock(root, &unlocked()),
            Self::TestKinds => {
                let tree = repository::working(root, derivations::TEST_KINDS_PLACES)?;
                derivations::test_kinds(&tree).map_err(|findings| Error::Underivable {
                    path: derivations::TEST_KINDS_PAGE,
                    said: findings.iter().map(ToString::to_string).collect(),
                })
            }
            Self::Sources => {
                let tree = repository::working(root, derivations::INVENTORY_OF_SOURCES_PLACES)?;
                derivations::inventory_of_sources(&tree).ok_or(Error::Underivable {
                    path: atomos_conformance::specification::SOURCES,
                    said: vec!["the inventory of sources is not there".to_owned()],
                })
            }
        }
    }
}

/// The fuzz targets' lock as cargo resolves the fuzz project of the
/// workspace at `root` offline from the lock [`seeded`] -- every package of
/// the workspace's lock, and of the fuzz targets' lock those whose name the
/// workspace's does not hold -- so that a package both use is at the
/// workspace's version wherever cargo counts the two compatible, and what
/// the fuzz targets alone use keeps its own. Cargo keeps what the seed
/// locks wherever the manifests still ask for it, and drops what nothing
/// asks for. It is asked of a copy of the fuzz project's manifest in a
/// directory of its own, every path of its dependencies written whole, so
/// that the project's own lock is never written but by its derivation.
///
/// # Errors
///
/// A lock or the manifest that could not be read, a directory or a file
/// that could not be made, or cargo's refusal.
pub fn fuzz_lock(root: &Path, cargo: &Program) -> Result<String, Error> {
    let read = |path: &'static str| -> Result<String, Error> {
        let file_at = root.join(path);
        std::fs::read_to_string(&file_at).map_err(file(file_at, "read"))
    };
    let lock = |path: &'static str| -> Result<Lock, Error> {
        locks::read(&read(path)?).map_err(|why| Error::Lock { path, why })
    };
    let seed = seeded(&lock(WORKSPACE_LOCK)?, &lock(FUZZ_TARGETS_LOCK)?);
    let manifest = placed(&read(FUZZ_MANIFEST)?, &root.join("fuzz"))?;
    let directories = atomos_directories::Directories::of_this_process();
    let within = repository::scratch(directories.base(atomos_directories::Base::Cache))?;
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&within)
            .map_err(file(within.clone(), "made"))?;
    }
    let project = tempfile::Builder::new()
        .prefix("atomos-ci-fuzz-lock-")
        .tempdir_in(&within)
        .map_err(file(within.clone(), "made"))?;
    let write = |path: &str, text: &str| -> Result<(), Error> {
        let file_at = project.path().join(path);
        std::fs::write(&file_at, text).map_err(file(file_at, "written"))
    };
    let sources = project.path().join("src");
    std::fs::create_dir(&sources).map_err(file(sources, "made"))?;
    write("Cargo.toml", &manifest)?;
    write("Cargo.lock", &locks::written(&seed))?;
    // A library of nothing: cargo resolves a package of one target at
    // least, and what it resolves is its dependencies' alone.
    write("src/lib.rs", "")?;
    // Cargo is asked where the fuzz project is, so that it reads the
    // configuration and the toolchain's pin a build of the fuzz targets
    // reads.
    let program = cargo
        .clone()
        .args([
            "metadata",
            "--format-version",
            "1",
            "--offline",
            "--manifest-path",
        ])
        .arg(project.path().join("Cargo.toml"))
        .current_dir(root.join("fuzz"));
    let said = program.output(RESOLVED_WITHIN)?;
    if !said.exit.success() {
        return Err(Error::Refused {
            asked: program.said(),
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        });
    }
    let resolved = project.path().join("Cargo.lock");
    std::fs::read_to_string(&resolved).map_err(file(resolved, "read"))
}

/// Cargo as a person's own cargo runs it, the one that runs the driver
/// (`CARGO`): not held to the lock by the global `--locked` the driver's
/// cargo is ([`Program::cargo`]), since the fuzz targets' lock is what
/// cargo writes of its seed, every package nothing asks for dropped -- a
/// change of the lock `--locked` refuses. The programs that write a lock
/// start cargo so ([`Program::new`]).
fn unlocked() -> Program {
    Program::new(std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo")))
}

/// The files the derivations of `cargo xtask build derived` alone write,
/// said as a list.
fn own_files() -> String {
    let files: Vec<&str> = Derivation::ALL
        .into_iter()
        .filter_map(Derivation::file)
        .collect();
    files.join(", ")
}

/// What an error of the file at `path` is, `done` what was not done to it.
fn file(path: PathBuf, done: &'static str) -> impl FnOnce(std::io::Error) -> Error {
    move |source| Error::File { path, done, source }
}

/// The lock cargo resolves the fuzz targets from: every package of the
/// `workspace`'s lock, and every package of the `fuzz` targets' lock whose
/// name the workspace's does not hold, its head the fuzz targets'. What
/// such a package depends on that the seed does not hold -- a version of a
/// package the workspace holds at another -- it depends on at the
/// workspace's version Cargo counts compatible, or where none is, at its
/// own, which it brings along, and so on for what that one depends on, so
/// that cargo resolves nothing the seed does not lock.
#[must_use]
pub fn seeded(workspace: &Lock, fuzz: &Lock) -> Lock {
    let held: BTreeSet<&str> = workspace
        .packages
        .keys()
        .map(|id| id.name.as_str())
        .collect();
    let mut packages = workspace.packages.clone();
    // Each with its package, as the fuzz targets' lock holds it.
    let mut waiting: Vec<(&locks::Id, &locks::Package)> = fuzz
        .packages
        .iter()
        .filter(|(id, _)| !held.contains(id.name.as_str()))
        .collect();
    while let Some((id, package)) = waiting.pop() {
        if packages.contains_key(id) {
            continue;
        }
        let mut package = package.clone();
        package.dependencies = package
            .dependencies
            .into_iter()
            .map(|dependency| {
                if packages.contains_key(&dependency) || !held.contains(dependency.name.as_str()) {
                    return dependency;
                }
                let compatible = workspace
                    .packages
                    .keys()
                    .filter(|other| {
                        other.name == dependency.name
                            && other.source == dependency.source
                            && manifests::compatibility(&other.version).is_some()
                            && manifests::compatibility(&other.version)
                                == manifests::compatibility(&dependency.version)
                    })
                    .max();
                compatible.cloned().unwrap_or(dependency)
            })
            .collect();
        for dependency in &package.dependencies {
            if !packages.contains_key(dependency)
                && let Some(brought) = fuzz.packages.get_key_value(dependency)
            {
                waiting.push(brought);
            }
        }
        packages.insert(id.clone(), package);
    }
    Lock {
        head: fuzz.head.clone(),
        packages,
    }
}

/// The fuzz project's `manifest` with every dependency's path written whole,
/// from its directory `directory`: a copy of it that resolves elsewhere as
/// it does in its place.
///
/// # Errors
///
/// [`Error::Manifest`] for a manifest that is no TOML, [`Error::Unwritten`]
/// for one that cannot be written again.
pub fn placed(manifest: &str, directory: &Path) -> Result<String, Error> {
    let mut read: toml::Table = manifest.parse().map_err(|why: toml::de::Error| {
        let at = why.span().map_or(0, |span| span.start);
        Error::Manifest {
            line: manifest
                .get(..at)
                .map_or(1, |before| before.matches('\n').count() + 1),
        }
    })?;
    let mut tables: Vec<&mut toml::Table> = Vec::new();
    let (targets, rest): (Vec<_>, Vec<_>) = read
        .iter_mut()
        .partition(|(key, _)| key.as_str() == "target");
    for (key, value) in rest {
        if DEPENDENCY_TABLES.contains(&key.as_str())
            && let Some(table) = value.as_table_mut()
        {
            tables.push(table);
        }
    }
    for (_, value) in targets {
        for (_, platform) in value.as_table_mut().into_iter().flatten() {
            tables.extend(
                platform
                    .as_table_mut()
                    .into_iter()
                    .flatten()
                    .filter(|(key, _)| DEPENDENCY_TABLES.contains(&key.as_str()))
                    .filter_map(|(_, table)| table.as_table_mut()),
            );
        }
    }
    for table in tables {
        for (_, dependency) in table.iter_mut() {
            if let Some(path) = dependency.get_mut("path")
                && let Some(relative) = path.as_str()
            {
                *path = toml::Value::String(directory.join(relative).display().to_string());
            }
        }
    }
    toml::to_string(&read).map_err(|_| Error::Unwritten)
}

/// A derived file: its path, from the repository's root, and how it is
/// derived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Derived {
    /// The file.
    pub path: String,
    /// How.
    pub derivation: Derivation,
    /// Whether it is derived in part: a file that holds a part written by
    /// hand beside its derived one, merged by its own driver as any file
    /// of its form and derived again after (`part:`), rather than kept as
    /// ours whole.
    pub part: bool,
}

/// Why the derived files could not be read, derived or written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The repository could not be read.
    #[error(transparent)]
    Repository(#[from] repository::Error),
    /// The registry could not be read.
    #[error("{REGISTRY} could not be read")]
    Unregistered(#[source] std::io::Error),
    /// A `derived:` row of a generator this program does not run.
    #[error(
        "{path}: `derived:` names `{generator}`, which `cargo xtask build derived` does not run: \
         it runs {}", DERIVATIONS.join(", ")
    )]
    Underived {
        /// The row's path.
        path: String,
        /// Its generator.
        generator: String,
    },
    /// A `derived:` row that names `cargo xtask build derived` for a file
    /// no derivation of its own writes.
    #[error(
        "{path}: `derived:` names `{DERIVED}`, whose derivations of their own write {} alone",
        own_files()
    )]
    Unplaced {
        /// The row's path.
        path: String,
    },
    /// The table and the attribute name other files.
    #[error("{}", .0.join("; "))]
    Disagreeing(Vec<String>),
    /// What a file is derived from could not be read or asked.
    #[error(transparent)]
    Features(#[from] crate::features::Error),
    /// A lock a derivation reads is out of its form.
    #[error("{path} could not be read as a lock")]
    Lock {
        /// The lock.
        path: &'static str,
        /// Why.
        #[source]
        why: crate::fold::locks::Error,
    },
    /// The fuzz targets' manifest is no TOML, from about its line `line`:
    /// said by its place alone, as the reader's message may quote the
    /// manifest (C-ERROR-8).
    #[error("{FUZZ_MANIFEST} could not be read as TOML, from about its line {line}")]
    Manifest {
        /// Where the reader stopped, counted from one.
        line: usize,
    },
    /// The fuzz targets' manifest, read, could not be written again.
    #[error("{FUZZ_MANIFEST} could not be written again as TOML")]
    Unwritten,
    /// Cargo could not be started or waited for.
    #[error(transparent)]
    Process(#[from] atomos_syscall_process::supervision::Error),
    /// Cargo refused to resolve.
    #[error("`{asked}` refused: {said}")]
    Refused {
        /// What was asked.
        asked: String,
        /// What it said.
        said: String,
    },
    /// The file could not be derived from what the tree holds.
    #[error("{path} could not be derived: {}", said.join("; "))]
    Underivable {
        /// The file.
        path: &'static str,
        /// Why, a reason each.
        said: Vec<String>,
    },
    /// A file could not be read or written.
    #[error("{} could not be {done}", path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// `read` or `written`.
        done: &'static str,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

/// The derived files the registry `text` names, in its order.
///
/// # Errors
///
/// [`Error::Underived`] for a `derived:` row whose generator is no
/// [`Derivation`], [`Error::Unplaced`] for one that names `cargo xtask
/// build derived` for a file no derivation of its own writes.
pub fn rows(text: &str) -> Result<Vec<Derived>, Error> {
    registered(text)
        .into_iter()
        .filter(|row| row.derived)
        .map(|row| match Derivation::of(&row.generator, &row.path) {
            Some(derivation) => Ok(Derived {
                path: row.path,
                derivation,
                part: row.part,
            }),
            None if row.generator == DERIVED => Err(Error::Unplaced { path: row.path }),
            None => Err(Error::Underived {
                path: row.path,
                generator: row.generator,
            }),
        })
        .collect()
}

/// The files of the repository at `root` that `.gitattributes` names
/// `merge=atomos-derived`, as Git reads the attribute: the index's files
/// and its `.gitattributes` where `cached`; otherwise the work tree's, a
/// file Git does not ignore among them though not yet added. The table's
/// `rows` are asked as well, a derived file not yet in the tree among
/// them: its attribute holds before it is first derived.
///
/// # Errors
///
/// Git could not be asked.
pub fn attributed(root: &Path, cached: bool, rows: &[Derived]) -> Result<BTreeSet<String>, Error> {
    let listed: &[&str] = if cached {
        &["ls-files", "-z"]
    } else {
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ]
    };
    let mut files = repository::asked(root, listed, None)?;
    for row in rows {
        files.extend_from_slice(row.path.as_bytes());
        files.push(0);
    }
    let mut asked = vec!["check-attr", "-z", "--stdin"];
    if cached {
        asked.push("--cached");
    }
    asked.push(driver::ATTRIBUTE);
    let answer = repository::asked(root, &asked, Some(files))?;
    let fields: Vec<&[u8]> = answer.split(|byte| *byte == 0).collect();
    // Three fields a path, `<path> NUL merge NUL <value> NUL`.
    Ok(fields
        .as_chunks::<3>()
        .0
        .iter()
        .filter(|[_, _, value]| *value == Merge::Derived.driver().as_bytes())
        .map(|[path, _, _]| String::from_utf8_lossy(path).into_owned())
        .collect())
}

/// Where the table `rows` and the files `attributed` disagree, each said.
#[must_use]
pub fn disagreements(rows: &[Derived], attributed: &BTreeSet<String>) -> Vec<String> {
    let mut said = Vec::new();
    for row in rows
        .iter()
        .filter(|row| !row.part && !attributed.contains(&row.path))
    {
        said.push(format!(
            "{} is derived ({REGISTRY}), and .gitattributes names no merge={} for it: a pick \
             would stop on it",
            row.path,
            Merge::Derived.driver()
        ));
    }
    for row in rows
        .iter()
        .filter(|row| row.part && attributed.contains(&row.path))
    {
        said.push(format!(
            "{} is derived in part ({REGISTRY}), and .gitattributes names merge={} for it: \
             a merge would keep ours's written part and drop theirs",
            row.path,
            Merge::Derived.driver()
        ));
    }
    for path in attributed {
        if !rows.iter().any(|row| &row.path == path) {
            said.push(format!(
                "{path}: .gitattributes names merge={}, and no `derived:` row of {REGISTRY} says \
                 how it is derived: nothing would derive it again",
                Merge::Derived.driver()
            ));
        }
    }
    said
}

/// The first lines one text holds and the other does not, each way: what
/// is said of a derived file that differs, a line each after `- ` (the
/// file's) or `+ ` (the derivation's).
#[must_use]
pub fn change(held: &str, derived: &str) -> String {
    let apart = |one: &str, other: &str| -> Vec<String> {
        let other: BTreeSet<&str> = other.lines().collect();
        one.lines()
            .filter(|line| !other.contains(line))
            .take(5)
            .map(str::to_owned)
            .collect()
    };
    let mut lines = String::new();
    for (sign, lines_apart) in [('-', apart(held, derived)), ('+', apart(derived, held))] {
        for line in lines_apart {
            let _ = write!(lines, "\n{sign} {line}");
        }
    }
    lines
}

/// What `derived` is as the workspace at `root` holds it, against its
/// derivation by `cargo`: its derived text, and the file's where it is
/// there.
///
/// # Errors
///
/// The file could not be read, or not derived.
pub fn compared(
    root: &Path,
    derived: &Derived,
    cargo: &Program,
) -> Result<(String, Option<String>), Error> {
    let fresh = derived.derivation.derived(root, cargo)?;
    let path = root.join(&derived.path);
    let held = match std::fs::read_to_string(&path) {
        Ok(held) => Some(held),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(source) => {
            return Err(Error::File {
                path,
                done: "read",
                source,
            });
        }
    };
    Ok((fresh, held))
}

/// The `deps` stage's judgement over the repository at `root` -- the
/// table and the attribute read from the index -- and the workspace's copy
/// at `exported`, its derivations asked of `cargo`: its findings into
/// `failed` and the rest into `noted`. A file a rule of the lint stage
/// holds to its derivation ([`Derivation::held_by`]) is left to the rule.
///
/// # Errors
///
/// The index, the attribute or a file could not be read, or a file not
/// derived.
pub fn judge(
    root: &Path,
    exported: &Path,
    cargo: &Program,
    failed: &mut Vec<String>,
    noted: &mut Vec<String>,
) -> Result<(), Error> {
    let rows = index_rows(root)?;
    failed.extend(disagreements(&rows, &attributed(root, true, &rows)?));
    for row in &rows {
        if let Some(rule) = row.derivation.held_by() {
            noted.push(format!(
                "{} is held to its derivation by {rule}, in the lint stage",
                row.path
            ));
            continue;
        }
        let (fresh, held) = compared(exported, row, cargo)?;
        if held.as_deref() == Some(fresh.as_str()) {
            noted.push(format!("{} is as derived, byte for byte", row.path));
            continue;
        }
        failed.push(format!(
            "{} is not as derived: `cargo xtask build derived` writes it{}",
            row.path,
            change(held.as_deref().unwrap_or_default(), &fresh)
        ));
    }
    Ok(())
}

/// The derived files the index's registry of the repository at `root`
/// names.
///
/// # Errors
///
/// The index could not be read, or a row names no derivation.
fn index_rows(root: &Path) -> Result<Vec<Derived>, Error> {
    let tree = repository::index(root, &[REGISTRY])?;
    let text = tree
        .under(&[REGISTRY])
        .next()
        .map_or_else(String::new, |(_, bytes)| {
            String::from_utf8_lossy(bytes).into_owned()
        });
    rows(&text)
}

/// Every derived file of the work tree at `root` written again where it
/// differs, or, `check`, only compared, each said to `output`: whether
/// every one was as derived, or written.
///
/// # Errors
///
/// The registry, the attribute or a file could not be read, the table and
/// the attribute disagree, or a file could not be derived or written.
pub fn derived(root: &Path, check: bool, cargo: &Program, output: &Output) -> Result<bool, Error> {
    let text = std::fs::read_to_string(root.join(REGISTRY)).map_err(Error::Unregistered)?;
    let rows = rows(&text)?;
    let disagreeing = disagreements(&rows, &attributed(root, false, &rows)?);
    if !disagreeing.is_empty() {
        return Err(Error::Disagreeing(disagreeing));
    }
    let mut held = true;
    for row in &rows {
        let (fresh, was) = compared(root, row, cargo)?;
        if was.as_deref() == Some(fresh.as_str()) {
            output.outcome(Outcome::Held, &row.path, "as derived, byte for byte");
            continue;
        }
        let change = change(was.as_deref().unwrap_or_default(), &fresh);
        if check {
            held = false;
            output.outcome(Outcome::Failed, &row.path, "not as derived");
        } else {
            let path = root.join(&row.path);
            std::fs::write(&path, &fresh).map_err(file(path.clone(), "written"))?;
            output.outcome(Outcome::Held, &row.path, "derived anew");
        }
        output.relayed(change.trim_start_matches('\n'));
    }
    Ok(held)
}

/// What `build derived` or `validate derived` asks, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// Every derived file written again from the tree -- or, `check`, only
    /// compared.
    Derive {
        /// Write nothing; fail where a file differs.
        check: bool,
    },
    /// Git's merge driver of a derived file: the files Git hands it.
    Drive(driver::Arguments),
}

/// What the command `invocation` names asks, `build derived` or `validate
/// derived`: or how its driver's form is misused, which the tree cannot
/// say -- a path without Git's versions, or versions without one path.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading of it disagree.
pub fn asked(invocation: &Invocation) -> Result<Result<Asked, driver::Misused>, Misread> {
    if std::ptr::eq(invocation.command(), &raw const VALIDATE_DERIVED) {
        return Ok(Ok(Asked::Derive { check: true }));
    }
    let paths: Vec<String> = operands(invocation, 0)?;
    Ok(match driver::driven(invocation, &paths)? {
        Ok(Some(arguments)) => Ok(Asked::Drive(arguments)),
        Ok(None) => match paths.into_iter().next() {
            Some(path) => Err(driver::Misused::Unversioned(path)),
            None => Ok(Asked::Derive { check: false }),
        },
        Err(misused) => Err(misused),
    })
}

/// `cargo xtask build derived` and `validate derived`: 0 every file as
/// derived or written, 1 one that differs under `validate` or that could
/// not be derived. In the driver's form, `build derived` with Git's
/// versions and the path: 0, ours's version kept, or 1 where it could not
/// be read; 3 for a driver's form the tree cannot refuse.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let check = match asked(invocation)? {
        Ok(Asked::Derive { check }) => check,
        // Git's driver: the files Git handed it, wherever Git runs it.
        Ok(Asked::Drive(arguments)) => {
            return Ok(if driver::run(Merge::Derived, &arguments, output) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            });
        }
        Err(misused) => {
            output.error(&atomos_error::said(&misused));
            return Ok(ExitCode::from(crate::task::USAGE));
        }
    };
    let here = std::env::current_dir().unwrap_or_default();
    // The cargo that runs the driver, as a person's own cargo would.
    let cargo = Program::new(std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo")));
    let ran = repository::root(&here)
        .map_err(Error::from)
        .and_then(|root| derived(&root, check, &cargo, output));
    Ok(match ran {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::OsString;
    use std::fmt::Write as _;
    use std::path::Path;

    use atomos_arguments::{Asked as Read, Environment, Refusal};
    use atomos_conformance::generated::{DERIVATIONS, DERIVED};
    use atomos_output::Output;

    use super::{
        Asked, Derivation, Derived, Error, asked, change, derived, disagreements, fuzz_lock, judge,
        placed, rows, seeded, unlocked,
    };
    use crate::fold::driver::{Arguments, Misused};
    use crate::fold::locks;
    use crate::process::Program;

    /// The words of `line`, read by the driver's tree: what `build
    /// derived`'s or `validate derived`'s handler reads of them -- or how
    /// they misuse the driver's form -- or the reader's refusal.
    fn read(line: &str) -> Result<Result<Asked, Misused>, atomos_arguments::Error> {
        let words: Vec<OsString> = line.split_whitespace().map(OsString::from).collect();
        match atomos_arguments::read(
            &crate::task::grammar::PROGRAM,
            &words,
            &Environment::default(),
        )? {
            Read::Run(invocation) => {
                Ok(asked(&invocation).expect("the tree and the reading agree"))
            }
            other => panic!("{line}: {other:?}"),
        }
    }

    /// Verifies: CLI-020; decision 0252 as amended 2026-12-28. Technique:
    /// error guessing (the driver's form misused, Git's versions that cannot
    /// be read). Oracle: the program's table -- 3 for a misuse the tree
    /// cannot refuse, said; 1 where the merge cannot be made, ours left.
    #[test]
    fn a_misused_or_unreadable_driver_s_form_ends_without_deriving() {
        let run = |line: &str| {
            let words: Vec<OsString> = line.split_whitespace().map(OsString::from).collect();
            let Ok(Read::Run(invocation)) = atomos_arguments::read(
                &crate::task::grammar::PROGRAM,
                &words,
                &Environment::default(),
            ) else {
                panic!("{line} is not read as a run");
            };
            let (output, kept) = atomos_output::Output::kept(false);
            let code = super::run(&invocation, &output).expect("the tree and the reading agree");
            (code, kept.status())
        };
        let (code, said) = run("build derived data/derived.tsv");
        assert_eq!(code, std::process::ExitCode::from(crate::task::USAGE));
        assert!(
            said.contains("data/derived.tsv: a path is named only as Git's merge driver names it"),
            "{said}"
        );
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let gone = directory.path().join("gone");
        let gone = gone.display();
        let (code, said) = run(&format!(
            "build derived --ancestor {gone} --ours {gone} --theirs {gone} data/derived.tsv"
        ));
        assert_eq!(code, std::process::ExitCode::FAILURE);
        assert!(said.contains("left in conflict as ours had it"), "{said}");
    }

    /// Verifies: CLI-020, CLI-021; decision 0252 as amended 2026-12-28
    /// (one command writes a derived file, a person's or Git's driver's).
    /// Technique: partition (each command; the driver's form, its flags in
    /// any order) and a refusal per kind (a version missing, a path without
    /// versions, versions without a path or beside two, an operand of
    /// validate, a former spelling). Oracle: specification (the grammar of
    /// `build derived` and `validate derived` as the module declares it,
    /// decision 0285; gitattributes(5), a merge driver's `%O %A %B %P`).
    #[test]
    fn a_command_line_of_derived_derives_checks_or_drives_one_path() {
        assert_eq!(
            read("build derived").expect("read"),
            Ok(Asked::Derive { check: false })
        );
        assert_eq!(
            read("validate derived").expect("read"),
            Ok(Asked::Derive { check: true })
        );
        let driven = Ok(Asked::Drive(Arguments {
            base: ".merge_file_1".to_owned(),
            ours: ".merge_file_2".to_owned(),
            theirs: ".merge_file_3".to_owned(),
            path: "data/derived.tsv".to_owned(),
        }));
        assert_eq!(
            read(
                "build derived --ancestor .merge_file_1 --ours .merge_file_2 --theirs \
                 .merge_file_3 data/derived.tsv"
            )
            .expect("read"),
            driven
        );
        assert_eq!(
            read(
                "build derived data/derived.tsv --theirs .merge_file_3 --ours .merge_file_2 \
                 --ancestor .merge_file_1"
            )
            .expect("read"),
            driven
        );
        assert_eq!(
            read("build derived data/derived.tsv").expect("read"),
            Err(Misused::Unversioned("data/derived.tsv".to_owned()))
        );
        assert_eq!(
            read("build derived --ancestor o --ours a --theirs b").expect("read"),
            Err(Misused::Paths(0))
        );
        let refused = |line: &str| {
            let error = read(line).expect_err(line);
            assert_eq!(error.status, crate::task::USAGE, "{line}");
            error.refusal
        };
        assert_eq!(
            refused("build derived --ancestor o --ours a x"),
            Refusal::Requires("--ours".to_owned(), "--theirs".to_owned())
        );
        assert_eq!(
            refused("build derived --ancestor o --ours a --theirs b x y"),
            Refusal::ExtraOperand(OsString::from("y"))
        );
        assert!(matches!(
            refused("validate derived x"),
            Refusal::ExtraOperand(_)
        ));
        assert!(matches!(
            refused("validate derived --ours a"),
            Refusal::Scan(_)
        ));
        for former in ["derive", "derive --check", "fold derived --driver o a b x"] {
            assert!(
                matches!(
                    refused(former),
                    Refusal::UnknownCommand { .. } | Refusal::Scan(_)
                ),
                "{former}"
            );
        }
    }

    /// Verifies: the derivations this program runs are the generators a
    /// `derived:` row may name, the one declaration both read. Technique:
    /// exhaustive. Oracle: C-GENERATED-1's `DERIVATIONS`.
    #[test]
    fn every_derivation_the_registry_allows_is_one_this_program_runs() {
        let mut commands: Vec<&str> = Derivation::ALL
            .into_iter()
            .map(Derivation::command)
            .collect();
        commands.dedup();
        assert_eq!(commands, DERIVATIONS);
        for derivation in Derivation::ALL {
            let file = derivation.file().unwrap_or("a.tsv");
            assert_eq!(
                Derivation::of(derivation.command(), file),
                Some(derivation),
                "{file}"
            );
        }
        assert_eq!(Derivation::of(DERIVED, "a.tsv"), None);
        assert_eq!(
            Derivation::of("cargo xtask build generated host-tools", "a.tsv"),
            None
        );
    }

    /// Verifies: the derived rows are those the registry marks, each with
    /// whether it is derived in part, and a row of a generator this program
    /// does not run, or of `cargo xtask build derived` for a file none of
    /// its own derivations writes, is refused. Technique: partition -- a
    /// derived row, one derived in part, a row that is not, a derived row
    /// of another generator, one of `build derived` at another path.
    /// Oracle: specification.
    #[test]
    fn the_derived_rows_are_read_and_one_no_derivation_runs_is_refused() {
        let head = "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[held:]\t\
                    [derived:]\twhy\n";
        let read = rows(&format!(
            "{head}a.tsv\tcargo xtask build features\tCargo.lock\tderived: pure\tit\n\
             docs/test-kinds.md\tcargo xtask build derived\tcrates/\tpart: whys\tderived: \
             pure\tit\n\
             docs/b.md\tcargo xtask build generated host-tools\tci/tools.tsv\tit\n"
        ))
        .expect("read");
        assert_eq!(
            read,
            [
                Derived {
                    path: "a.tsv".to_owned(),
                    derivation: Derivation::ResolvedFeatures,
                    part: false,
                },
                Derived {
                    path: "docs/test-kinds.md".to_owned(),
                    derivation: Derivation::TestKinds,
                    part: true,
                }
            ]
        );
        let refused = rows(&format!(
            "{head}docs/b.md\tcargo xtask build generated host-tools\tci/tools.tsv\tderived: \
             no\tit\n"
        ))
        .expect_err("refused");
        assert!(matches!(refused, Error::Underived { .. }), "{refused:?}");
        assert_eq!(
            atomos_error::said(&refused),
            "docs/b.md: `derived:` names `cargo xtask build generated host-tools`, which `cargo \
             xtask build derived` does not run: it runs cargo xtask build features, cargo xtask \
             build derived"
        );
        let refused = rows(&format!(
            "{head}docs/b.md\tcargo xtask build derived\tci/tools.tsv\tderived: no\tit\n"
        ))
        .expect_err("refused");
        assert_eq!(
            atomos_error::said(&refused),
            "docs/b.md: `derived:` names `cargo xtask build derived`, whose derivations of their \
             own write fuzz/Cargo.lock, docs/test-kinds.md, docs/specification/sources.md alone"
        );
    }

    /// Verifies: the table and the attribute are held to one set, each
    /// way. Technique: partition -- agreeing, a row the attribute misses,
    /// an attribute no row names. Oracle: specification.
    #[test]
    fn the_table_and_the_attribute_name_one_set() {
        let row = Derived {
            path: "a.tsv".to_owned(),
            derivation: Derivation::ResolvedFeatures,
            part: false,
        };
        let part = Derived {
            path: "docs/c.md".to_owned(),
            derivation: Derivation::TestKinds,
            part: true,
        };
        let set = |paths: &[&str]| -> BTreeSet<String> {
            paths.iter().map(|path| (*path).to_owned()).collect()
        };
        assert_eq!(
            disagreements(std::slice::from_ref(&row), &set(&["a.tsv"])),
            Vec::<String>::new()
        );
        assert_eq!(
            disagreements(std::slice::from_ref(&row), &set(&[])),
            [
                "a.tsv is derived (ci/generated.tsv), and .gitattributes names no \
              merge=atomos-derived for it: a pick would stop on it"
            ]
        );
        assert_eq!(
            disagreements(std::slice::from_ref(&part), &set(&[])),
            Vec::<String>::new()
        );
        assert_eq!(
            disagreements(std::slice::from_ref(&part), &set(&["docs/c.md"])),
            [
                "docs/c.md is derived in part (ci/generated.tsv), and .gitattributes names \
              merge=atomos-derived for it: a merge would keep ours's written part and drop theirs"
            ]
        );
        assert_eq!(
            disagreements(&[], &set(&["b.tsv"])),
            [
                "b.tsv: .gitattributes names merge=atomos-derived, and no `derived:` row of \
              ci/generated.tsv says how it is derived: nothing would derive it again"
            ]
        );
    }

    /// Verifies: the change is said line by line each way. Technique:
    /// example. Oracle: specification.
    #[test]
    fn a_stale_copy_is_said_with_its_change() {
        assert_eq!(change("a\nb\n", "a\nc\n"), "\n- b\n+ c");
        assert_eq!(change("a\n", "a\n"), "");
    }

    /// Verifies: REQ-CI-539 -- the seed holds the workspace's packages as
    /// it holds them, and of the fuzz targets' own those the workspace has
    /// no package of the name of; a dependency of such a one on a version
    /// the workspace holds another of is rewired to the workspace's
    /// compatible one, and where none is, its own version comes along,
    /// rewired alike. Technique: example -- a shared package a compatible
    /// version behind, one an incompatible version apart that depends on
    /// the first, a package of neither's name. Oracle: specification.
    #[test]
    fn the_seed_is_the_workspace_s_lock_and_the_fuzz_targets_own_packages() {
        let head = HEAD;
        let registry = "registry+https://github.com/rust-lang/crates.io-index";
        let package = |name: &str, version: &str, dependencies: &[&str]| -> String {
            let mut text = format!(
                "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \
                 \"{registry}\"\nchecksum = \"{}\"\n",
                "0".repeat(64)
            );
            if !dependencies.is_empty() {
                text.push_str("dependencies = [\n");
                for dependency in dependencies {
                    let _ = writeln!(text, " \"{dependency}\",");
                }
                text.push_str("]\n");
            }
            text
        };
        let workspace = locks::read(&format!(
            "{head}{}{}",
            package("libc", "0.2.170", &[]),
            package("serde", "1.0.200", &[])
        ))
        .expect("the workspace's");
        let fuzz = locks::read(&format!(
            "{head}{}{}{}{}{}",
            package(
                "afl",
                "0.15.0",
                &["libc 0.2.160", "rustc_version", "serde 0.9.0"]
            ),
            package("libc", "0.2.160", &[]),
            package("rustc_version", "0.4.0", &["semver 0.9.0"]),
            package("semver", "0.9.0", &[]),
            package("serde", "0.9.0", &["libc 0.2.160"])
        ))
        .expect("the fuzz targets'");
        let seed = seeded(&workspace, &fuzz);
        let names: Vec<String> = seed
            .packages
            .keys()
            .map(|id| format!("{} {}", id.name, id.version))
            .collect();
        assert_eq!(
            names,
            [
                "afl 0.15.0",
                "libc 0.2.170",
                "rustc_version 0.4.0",
                "semver 0.9.0",
                "serde 0.9.0",
                "serde 1.0.200"
            ]
        );
        let dependencies = |name: &str, version: &str| -> Vec<String> {
            seed.packages
                .iter()
                .find(|(id, _)| id.name == name && id.version == version)
                .map_or_default(|(_, package)| {
                    package
                        .dependencies
                        .iter()
                        .map(|id| format!("{} {}", id.name, id.version))
                        .collect()
                })
        };
        assert_eq!(
            dependencies("afl", "0.15.0"),
            ["libc 0.2.170", "rustc_version 0.4.0", "serde 0.9.0"]
        );
        assert_eq!(dependencies("serde", "0.9.0"), ["libc 0.2.170"]);
        assert_eq!(seed.head, fuzz.head);
    }

    /// Verifies: a copy of the manifest names every dependency's path
    /// whole, from the project's directory, in each table of
    /// dependencies, a platform's among them, and leaves the rest as it
    /// reads. Technique: example. Oracle: specification.
    #[test]
    fn the_manifest_s_copy_names_its_paths_whole() {
        let manifest = "[package]\nname = \"fuzz\"\nversion = \"0.0.0\"\n\n[dependencies]\n\
                        a = { path = \"../crates/a\", features = [\"harness\"] }\nb = \"1\"\n\n\
                        [target.'cfg(unix)'.dependencies]\nc = { path = \"../crates/c\" }\n\n\
                        [build-dependencies]\nd = { path = \"../crates/d\" }\n";
        let written = placed(manifest, std::path::Path::new("/tree/fuzz")).expect("placed");
        let read: toml::Table = written.parse().expect("TOML");
        let path = |table: &toml::Value| -> Option<String> {
            table
                .get("path")
                .and_then(toml::Value::as_str)
                .map(str::to_owned)
        };
        assert_eq!(
            path(&read["dependencies"]["a"]).as_deref(),
            Some("/tree/fuzz/../crates/a")
        );
        assert_eq!(
            read["dependencies"]["a"]["features"],
            toml::Value::Array(vec![toml::Value::String("harness".to_owned())])
        );
        assert_eq!(read["dependencies"]["b"].as_str(), Some("1"));
        assert_eq!(
            path(&read["target"]["cfg(unix)"]["dependencies"]["c"]).as_deref(),
            Some("/tree/fuzz/../crates/c")
        );
        assert_eq!(
            path(&read["build-dependencies"]["d"]).as_deref(),
            Some("/tree/fuzz/../crates/d")
        );
        assert_eq!(read["package"]["name"].as_str(), Some("fuzz"));
    }

    /// The lock's head, as cargo writes it.
    const HEAD: &str = "# This file is automatically @generated by Cargo.\n# It is not intended for \
                        manual editing.\nversion = 4\n";

    /// The test kinds' page of the repository [`laid`] lays, as derived.
    const KINDS: &str = "| Crate | Unit | Integration | Property | Fuzz |\n\
                         | --- | --- | --- | --- | --- |\n\
                         | atomos-a | no -- none | no -- none | no -- none | no -- none |\n";

    /// `text` written to `path` under `root`, its directories made.
    fn put(root: &Path, path: &str, text: &str) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a file in a directory")).expect("made");
        std::fs::write(at, text).expect("written");
    }

    /// A repository at `root` of one crate, `atomos-a`, its test kinds'
    /// page `kinds`, and the registry's rows of the two pages, every file
    /// in the index.
    fn laid(root: &Path, kinds: &str) {
        atomos_testkit::repository::made(root, &[]);
        put(root, "crates/atomos-a/src/lib.rs", "");
        put(root, "docs/test-kinds.md", kinds);
        put(
            root,
            "ci/generated.tsv",
            "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[derived:]\twhy\n\
             docs/test-kinds.md\tcargo xtask build derived\tthe crates\tpart: the whys\t\
             derived: read by people alone\tthe test kinds\n\
             docs/specification/sources.md\tcargo xtask build derived\tthe book\tpart: the \
             whys\tderived: read by people alone\tthe inventory\n",
        );
        let said = atomos_testkit::run::Run::new("git")
            .args(["add", "-A"])
            .current_dir(root)
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("git runs");
        assert!(said.status.success(), "{said:?}");
    }

    /// Verifies: REQ-CI-679. Technique: exhaustive over the derivations.
    /// Oracle: specification -- the two pages are held to their
    /// derivations by the lint stage's rules, the locks by the deps job.
    #[test]
    fn the_pages_are_held_by_their_rules_and_the_locks_by_the_deps_job() {
        let held: Vec<Option<&str>> = Derivation::ALL
            .into_iter()
            .map(Derivation::held_by)
            .collect();
        assert_eq!(held, [None, None, Some("C-INVENTORY-3"), Some("C-SPEC-2")]);
    }

    /// Verifies: REQ-CI-679. Technique: partition -- a work tree that holds
    /// the test kinds' page as derived and no inventory of sources, then
    /// none of the pages. Oracle: specification (each page derived from
    /// the work tree by its rule's derivation; a page not there refused,
    /// said).
    #[test]
    fn the_pages_are_derived_from_the_work_tree_and_refused_where_not_there() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        laid(root, KINDS);
        let cargo = Program::cargo();
        assert_eq!(
            Derivation::TestKinds
                .derived(root, &cargo)
                .expect("derived"),
            KINDS
        );
        let refused = Derivation::Sources.derived(root, &cargo);
        assert!(
            matches!(
                &refused,
                Err(Error::Underivable {
                    path: "docs/specification/sources.md",
                    said,
                }) if said == &["the inventory of sources is not there"]
            ),
            "{refused:?}"
        );
        std::fs::remove_file(root.join("docs/test-kinds.md")).expect("removed");
        let refused = Derivation::TestKinds.derived(root, &cargo);
        assert!(
            matches!(
                &refused,
                Err(Error::Underivable {
                    path: "docs/test-kinds.md",
                    said,
                }) if !said.is_empty() && said.iter().all(|finding| finding.contains("C-INVENTORY-3"))
            ),
            "{refused:?}"
        );
    }

    /// Verifies: REQ-CI-539. Technique: scenario -- a stale fuzz lock
    /// derived by cargo, then each thing it is derived from made wrong:
    /// the lock gone, a lock that is no lock, a manifest that is no TOML,
    /// a dependency cargo cannot find. Oracle: cargo's resolution of the
    /// project beside the workspace's lock; each refusal said as its own.
    #[test]
    fn the_fuzz_lock_is_resolved_by_cargo_beside_the_seed_and_refused_where_it_cannot_be() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        put(
            root,
            "Cargo.lock",
            &format!("{HEAD}\n[[package]]\nname = \"json\"\nversion = \"1.0.0\"\n"),
        );
        put(
            root,
            "crates/json/Cargo.toml",
            "[package]\nname = \"json\"\nversion = \"1.0.0\"\nedition = \"2024\"\n",
        );
        put(root, "crates/json/src/lib.rs", "");
        let manifest = "[package]\nname = \"fuzz\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
                        publish = false\n\n[dependencies]\njson = { path = \"../crates/json\" }\n";
        put(root, "fuzz/Cargo.toml", manifest);
        put(
            root,
            "fuzz/Cargo.lock",
            &format!(
                "{HEAD}\n[[package]]\nname = \"fuzz\"\nversion = \"0.0.0\"\ndependencies = [\n \
                 \"gone\",\n \"json\",\n]\n\n[[package]]\nname = \"gone\"\nversion = \
                 \"0.1.0\"\n\n[[package]]\nname = \"json\"\nversion = \"1.0.0\"\n"
            ),
        );
        let cargo = unlocked();
        assert_eq!(
            Derivation::FuzzLock
                .derived(root, &cargo)
                .expect("resolved"),
            format!(
                "{HEAD}\n[[package]]\nname = \"fuzz\"\nversion = \"0.0.0\"\ndependencies = [\n \
                 \"json\",\n]\n\n[[package]]\nname = \"json\"\nversion = \"1.0.0\"\n"
            )
        );
        put(
            root,
            "fuzz/Cargo.toml",
            "[package]\nname = \"fuzz\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n\
             [dependencies]\nnone = { path = \"../crates/none\" }\n",
        );
        assert!(
            matches!(fuzz_lock(root, &cargo), Err(Error::Refused { .. })),
            "a dependency cargo cannot find"
        );
        put(root, "fuzz/Cargo.toml", "[package\n");
        assert!(matches!(
            fuzz_lock(root, &cargo),
            Err(Error::Manifest { .. })
        ));
        put(root, "fuzz/Cargo.lock", "[[package]]\nname = 1\n");
        assert!(matches!(
            fuzz_lock(root, &cargo),
            Err(Error::Lock {
                path: "fuzz/Cargo.lock",
                ..
            })
        ));
        std::fs::remove_file(root.join("fuzz/Cargo.lock")).expect("removed");
        let refused = fuzz_lock(root, &cargo);
        assert!(
            matches!(
                &refused,
                Err(Error::File { path, done: "read", .. }) if *path == root.join("fuzz/Cargo.lock")
            ),
            "{refused:?}"
        );
    }

    /// Verifies: a package of the fuzz targets alone that is reached both
    /// as one of them and as another's dependency is seeded as the fuzz
    /// targets' lock holds it. Technique: example -- `b` brings `a`, which
    /// waits of its own too. Oracle: specification (what the fuzz targets
    /// alone use keeps its own).
    #[test]
    fn a_package_reached_itself_and_as_a_dependency_is_seeded_as_the_fuzz_lock_holds_it() {
        let workspace = locks::read(HEAD).expect("the workspace's");
        let fuzz = locks::read(&format!(
            "{HEAD}\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \
             \"b\"\nversion = \"1.0.0\"\ndependencies = [\n \"a\",\n]\n"
        ))
        .expect("the fuzz targets'");
        let seed = seeded(&workspace, &fuzz);
        assert_eq!(seed.packages, fuzz.packages);
    }

    /// Verifies: REQ-CI-679. Technique: example -- a registry of the two
    /// pages, judged as the deps job judges. Oracle: specification (a page
    /// a lint rule holds to its derivation is noted as its, never judged
    /// again).
    #[test]
    fn the_deps_job_notes_the_pages_the_lint_stage_holds() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        laid(root, KINDS);
        let (mut failed, mut noted) = (Vec::new(), Vec::new());
        judge(root, root, &Program::cargo(), &mut failed, &mut noted).expect("judged");
        assert_eq!(failed, Vec::<String>::new());
        assert_eq!(
            noted,
            [
                "docs/test-kinds.md is held to its derivation by C-INVENTORY-3, in the lint stage",
                "docs/specification/sources.md is held to its derivation by C-SPEC-2, in the \
                 lint stage"
            ]
        );
    }

    /// Verifies: REQ-CI-679. Technique: scenario -- the test kinds' page as
    /// derived, held; stale, a row of no crate in it, held and left; stale,
    /// written; a directory of no repository. Oracle: specification (every
    /// file as derived or written; one that differs under `validate
    /// derived` said, and left; a tree that cannot be read refused).
    #[test]
    fn the_pages_are_held_and_written_as_derived() {
        let output = Output::new(false);
        let cargo = Program::cargo();
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        laid(root, KINDS);
        // The registry of the test kinds' page alone.
        put(
            root,
            "ci/generated.tsv",
            "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[derived:]\twhy\n\
             docs/test-kinds.md\tcargo xtask build derived\tthe crates\tpart: the whys\t\
             derived: read by people alone\tthe test kinds\n",
        );
        assert!(derived(root, true, &cargo, &output).expect("held"));
        // A row of a crate the tree does not hold.
        let stale = format!("{KINDS}| atomos-gone | yes | yes | yes | yes |\n");
        put(root, "docs/test-kinds.md", &stale);
        assert!(!derived(root, true, &cargo, &output).expect("held"));
        let page = || std::fs::read_to_string(root.join("docs/test-kinds.md")).expect("read");
        assert_eq!(page(), stale);
        assert!(derived(root, false, &cargo, &output).expect("written"));
        assert_eq!(page(), KINDS);
        let elsewhere = tempfile::tempdir().expect("a directory");
        assert!(derived(elsewhere.path(), false, &cargo, &output).is_err());
    }
}

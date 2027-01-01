// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask generate [--check | --settled] [<name>...]`: every
//! generated file of the repository written again by the one command
//! (STD-STRUCT-15, STD-UNI-05), each by the command `ci/generated.tsv` names
//! for it; `--check` writes nothing and fails where a file is not what its
//! command writes now; `--settled` writes, runs every generator again and
//! fails where the second run writes a file: one whose generator draws it
//! anew -- a key, a day, a process's number -- and whose test does not
//! judge the next alike (REQ-CI-796), so that generating twice writes
//! nothing and two trees that each generate agree.
//!
//! The registry is read as the conformance rule C-GENERATED-1 reads it
//! ([`atomos_conformance::generated::registered`]), and each row's
//! generator is run where it is one of the tree's:
//!
//! - the driver's own, which it writes without the product: `cargo xtask
//!   generate host-tools`, `docs/host-tools.md` from `ci/tools.tsv`
//!   ([`crate::tools::page`]); `cargo xtask generate dependencies`,
//!   `docs/dependencies.md` from the locks, the manifests and
//!   `ci/dependencies.tsv` ([`atomos_conformance::dependencies::page`]),
//!   whose rows the `deps` stage's rule C-DEPS-1 holds, and its graph job
//!   the page, in stage 1;
//!   `cargo xtask generate development-machine`, the figures of
//!   `docs/development-machine.md` from the measurement it cites
//!   ([`crate::development_machine::page`]);
//!   and `cargo xtask generate oracles-asked`, `ci/oracles-asked.tsv`, the
//!   tests that ask the oracles' pinned environment, from the crates of
//!   the working tree ([`atomos_conformance::oracles::asked::listed`]),
//!   which the `lint` stage's rule C-ORACLES-2 holds the list to;
//! - every other `cargo xtask generate <name>`: handed to
//!   `atomos-manual-build`, which links the product the driver does not,
//!   told which names are the driver's so that it holds the rest of the
//!   registry to its own generators;
//! - `cargo xtask bless [--ignored] <package> <test> ...`: that test, run
//!   with `ATOMOS_BLESS=1` to write its files ([`crate::bless`]), or
//!   without it under `--check`, where it fails on a file it would write
//!   otherwise.
//!
//! Generators named after the options run alone, each a `cargo xtask
//! generate <name>` some row names; with none named, every row's command
//! runs, and a row written from outside the tree -- an upstream's data, a
//! package, the network -- is said with its command, and not run: a row
//! that names no tree's generator, or one whose check is its own (`held:`),
//! whichever command writes it. A page of the driver's own that is not
//! what its sources write is said with what differs, the first
//! [`DIFFERENCES_SAID`] lines: the dependency tables' row by row, each
//! cell with the source it is written from, the others' line by line. A
//! run that writes lists every file it changed, as `cargo xtask bless`
//! lists a test's, once, in `target/bless/written.tsv`: the list a build
//! machine's files are brought back by (decision 0252).
//!
//! Verifies: STD-STRUCT-15, STD-UNI-05.

use std::path::Path;
use std::process::ExitCode;

use atomos_conformance::dependencies::{self, Licences};
use atomos_conformance::generated::{REGISTRY, Registered, registered};
use atomos_conformance::oracles::asked;
use atomos_output::{Outcome, Output};

use crate::bless::{self, Test};
use crate::deps::metadata;
use crate::development_machine::{self, Malformed};
use crate::process::Program;
use crate::tools;

/// The command of a generator of `cargo xtask generate`, before its name.
const GENERATE: &str = "cargo xtask generate ";

/// The command of a test that writes its files, before its words.
const BLESS: &str = "cargo xtask bless ";

/// The generator of the page of the host's tools, the driver's own.
pub const HOST_TOOLS: &str = "host-tools";

/// The generator of the page of the dependency tables, the driver's own.
pub const DEPENDENCIES: &str = "dependencies";

/// The generator of the figures of the development machine's page, the
/// driver's own.
pub const DEVELOPMENT_MACHINE: &str = "development-machine";

/// The generator of the list of the tests that ask the oracles' pinned
/// environment, the driver's own.
pub const ORACLES_ASKED: &str = "oracles-asked";

/// A generator the driver runs itself, without the product.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Driver {
    /// The page of the host's tools, from `ci/tools.tsv`.
    HostTools,
    /// The page of the dependency tables, from the locks, the manifests
    /// and `ci/dependencies.tsv`.
    Dependencies,
    /// The figures of the development machine's page, from the
    /// measurement it cites.
    DevelopmentMachine,
    /// The list of the tests that ask the oracles' pinned environment, from
    /// the crates.
    OraclesAsked,
}

impl Driver {
    /// Every one, in the order the driver runs them.
    pub const ALL: [Self; 4] = [
        Self::HostTools,
        Self::Dependencies,
        Self::DevelopmentMachine,
        Self::OraclesAsked,
    ];

    /// Its word, as `cargo xtask generate` takes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::HostTools => HOST_TOOLS,
            Self::Dependencies => DEPENDENCIES,
            Self::DevelopmentMachine => DEVELOPMENT_MACHINE,
            Self::OraclesAsked => ORACLES_ASKED,
        }
    }

    /// The file it writes: a page, or a list.
    #[must_use]
    pub const fn page(self) -> &'static str {
        match self {
            Self::HostTools => tools::PAGE,
            Self::Dependencies => dependencies::PAGE,
            Self::DevelopmentMachine => development_machine::PAGE,
            Self::OraclesAsked => asked::LIST,
        }
    }

    /// Its page of the repository at `root` held against what it writes,
    /// and the page written where `write` and it is not.
    ///
    /// # Errors
    ///
    /// What it is written from not read, or the page not written.
    pub fn held_or_written(
        self,
        root: &Path,
        write: bool,
        licences: &dyn Fn() -> Result<Licences, Error>,
    ) -> Result<Compared, Error> {
        match self {
            Self::HostTools => host_tools(root, write),
            Self::Dependencies => dependencies(root, &licences()?, write),
            Self::DevelopmentMachine => development_machine(root, write),
            Self::OraclesAsked => oracles_asked(root, write),
        }
    }
}

/// How many differences a page that is not what its sources write is said
/// with, the first first; the rest are counted.
pub const DIFFERENCES_SAID: usize = 12;

/// A page of the driver's own held against what its sources write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Compared {
    /// As its sources write it.
    Held,
    /// Not what they write -- and written, where that was asked: what
    /// differs, one line each, the first first.
    Differs(Vec<String>),
}

impl Compared {
    /// `held`, a page's bytes where it is there as a file that can be
    /// read, against `written`, what its sources write, what differs said
    /// by `differs`, the held text first -- never a page that differs with
    /// nothing said of it.
    #[must_use]
    pub fn of(held: Option<&[u8]>, written: &str, differs: fn(&str, &str) -> Vec<String>) -> Self {
        match held {
            Some(held) if held == written.as_bytes() => Self::Held,
            Some(held) => {
                let mut said = differs(&String::from_utf8_lossy(held), written);
                if said.is_empty() {
                    // Bytes that are no UTF-8, which the text read of them
                    // hides: the difference said all the same.
                    said.push(
                        "its bytes differ where their text reads the same: bytes that are no UTF-8"
                            .to_owned(),
                    );
                }
                Self::Differs(said)
            }
            None => Self::Differs(vec!["not there as a file that can be read".to_owned()]),
        }
    }

    /// Whether the page was what its sources write.
    #[must_use]
    pub fn held(&self) -> bool {
        matches!(self, Self::Held)
    }

    /// The first [`DIFFERENCES_SAID`] differences, one a line, the rest
    /// counted after them; nothing where the page was held.
    #[must_use]
    pub fn said(&self) -> Vec<String> {
        let Self::Differs(differences) = self else {
            return Vec::new();
        };
        let mut said: Vec<String> = differences.iter().take(DIFFERENCES_SAID).cloned().collect();
        if differences.len() > DIFFERENCES_SAID {
            said.push(format!(
                "and {} more difference(s)",
                differences.len() - DIFFERENCES_SAID
            ));
        }
        said
    }
}

/// A command line of `generate`, read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Asked {
    /// Write nothing; fail where a file differs.
    pub check: bool,
    /// Write, then run again; fail where the second run writes a file.
    pub settled: bool,
    /// The generators named; every row's command where none is.
    pub names: Vec<String>,
}

/// What is wrong with a command line of `generate`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// An option it does not take, or `--check` or `--settled` twice or
    /// together.
    #[error(
        "generate takes one of --check and --settled once, then the names of generators: not \
         {0}"
    )]
    Option(String),
}

/// A command line of `generate`, read.
///
/// # Errors
///
/// An option other than one `--check` or one `--settled`.
pub fn read_command(arguments: &[String]) -> Result<Asked, Misused> {
    let mut asked = Asked::default();
    for word in arguments {
        let free = !asked.check && !asked.settled;
        if word == "--check" && free {
            asked.check = true;
        } else if word == "--settled" && free {
            asked.settled = true;
        } else if word.starts_with('-') {
            return Err(Misused::Option(word.clone()));
        } else {
            asked.names.push(word.clone());
        }
    }
    Ok(asked)
}

/// Why the generated files were not written or compared.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The registry could not be read.
    #[error("{REGISTRY} could not be read")]
    Unread(#[source] std::io::Error),
    /// A name of no generator a row names.
    #[error("`{name}` is no generator a row of {REGISTRY} names: {known}")]
    Unknown {
        /// The name.
        name: String,
        /// The names the rows give, one after another.
        known: String,
    },
    /// A generator of the driver's own has no row.
    #[error("{REGISTRY} names no file `{GENERATE}{}` writes: its row is {}'s", .0.word(), .0.page())]
    Unregistered(Driver),
    /// A row's command verifies a list, and writes nothing.
    #[error(
        "{path}: `{generator}` verifies what a bless wrote and writes nothing: name the test \
         that writes the file"
    )]
    Verifying {
        /// The row's path.
        path: String,
        /// Its generator.
        generator: String,
    },
    /// A row's test is no command line of `bless`.
    #[error("{path}: `{generator}` is no test `cargo xtask bless` runs")]
    Untestable {
        /// The row's path.
        path: String,
        /// Its generator.
        generator: String,
        /// Why.
        #[source]
        source: bless::Misused,
    },
    /// The list of the host's tools.
    #[error(transparent)]
    Tools(#[from] tools::Error),
    /// A file of the driver's own could not be written.
    #[error("writing {path} failed")]
    Unwritten {
        /// The page.
        path: &'static str,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A file or a directory a page of the driver's own is written from
    /// could not be read: the sources of the dependency tables, or the
    /// development machine's page and its measurement.
    #[error("{path} could not be read")]
    Source {
        /// The file, from the repository's root.
        path: String,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// Cargo could not say the licences the page of the dependency tables
    /// is written with.
    #[error(transparent)]
    Metadata(#[from] metadata::Error),
    /// The page of the dependency tables could not be written from them.
    #[error("{} is not written: {}", dependencies::PAGE, joined(.0))]
    Dependencies(Vec<atomos_conformance::Finding>),
    /// The figures of the development machine's page could not be written
    /// from its measurement: either is not in its form.
    #[error(transparent)]
    Figures(#[from] Malformed),
    /// The crates the list of the tests that ask the pinned environment is
    /// written from could not be read.
    #[error("the crates of the working tree could not be read")]
    Crates(#[source] crate::repository::Error),
    /// The list of the tests that ask the pinned environment could not be
    /// written from them.
    #[error("{} is not written: {}", asked::LIST, joined(.0))]
    OraclesAsked(Vec<atomos_conformance::Finding>),
    /// No thread could be started to read the crates on.
    #[error("no thread could be started to read the crates on")]
    Thread(#[source] std::io::Error),
    /// A program could not be started or waited for.
    #[error(transparent)]
    Program(#[from] crate::process::Error),
    /// A test's files could not be listed.
    #[error(transparent)]
    Bless(#[from] bless::Error),
}

/// The findings that kept a page from being written, one after another.
fn joined(findings: &[atomos_conformance::Finding]) -> String {
    findings
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// What a run of `generate` does, from the registry: each part said
/// before anything runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The driver's own generators it runs, in [`Driver::ALL`]'s order.
    pub driver: Vec<Driver>,
    /// What `atomos-manual-build generate` is told after the driver's
    /// names, where it is run at all: the generators named, or none for
    /// every one.
    pub product: Option<Vec<String>>,
    /// The tests that write files, each once, in the registry's order.
    pub tests: Vec<Test>,
    /// The rows written from outside the tree: each path, and its command.
    pub outside: Vec<(String, String)>,
    /// The rows derived where a tree is put together, `derived:`: each
    /// path, which `cargo xtask derive` writes ([`crate::derive`]).
    pub derived: Vec<String>,
}

/// What `asked` makes of the registry's `rows`.
///
/// # Errors
///
/// [`Error::Unknown`] for a name no row gives; [`Error::Unregistered`]
/// where no row names a generator of the driver's own; [`Error::Untestable`]
/// for a test that is no command line of `bless`.
pub fn plan(rows: &[Registered], asked: &Asked) -> Result<Plan, Error> {
    let mut names: Vec<&str> = Vec::new();
    for row in rows {
        if let Some(name) = row.generator.strip_prefix(GENERATE)
            && !names.contains(&name)
        {
            names.push(name);
        }
    }
    if let Some(missing) = Driver::ALL
        .into_iter()
        .find(|driver| !names.contains(&driver.word()))
    {
        return Err(Error::Unregistered(missing));
    }
    if let Some(name) = asked
        .names
        .iter()
        .find(|name| !names.contains(&name.as_str()))
    {
        return Err(Error::Unknown {
            name: name.clone(),
            known: names.join(", "),
        });
    }
    let every = asked.names.is_empty();
    let product: Vec<String> = asked
        .names
        .iter()
        .filter(|name| {
            Driver::ALL
                .iter()
                .all(|driver| driver.word() != name.as_str())
        })
        .cloned()
        .collect();
    let mut plan = Plan {
        driver: Driver::ALL
            .into_iter()
            .filter(|driver| every || asked.names.iter().any(|named| named == driver.word()))
            .collect(),
        product: (every || !product.is_empty()).then_some(product),
        tests: Vec::new(),
        outside: Vec::new(),
        derived: Vec::new(),
    };
    if !every {
        return Ok(plan);
    }
    for row in rows {
        if row.generator.starts_with(GENERATE) {
            continue;
        }
        if row.derived {
            plan.derived.push(row.path.clone());
            continue;
        }
        let Some(words) = row.generator.strip_prefix(BLESS).filter(|_| !row.held) else {
            plan.outside.push((row.path.clone(), row.generator.clone()));
            continue;
        };
        let words: Vec<String> = words.split(' ').map(str::to_owned).collect();
        let test = match bless::read_command(&words) {
            Ok(bless::Command::Bless(test)) => test,
            Ok(bless::Command::Verify { .. }) => {
                return Err(Error::Verifying {
                    path: row.path.clone(),
                    generator: row.generator.clone(),
                });
            }
            Err(source) => {
                return Err(Error::Untestable {
                    path: row.path.clone(),
                    generator: row.generator.clone(),
                    source,
                });
            }
        };
        if !plan.tests.contains(&test) {
            plan.tests.push(test);
        }
    }
    Ok(plan)
}

/// The file `page` of the repository at `root` held against `text`, what
/// differs said by `differs` (the held text first), and it written where
/// `write` and it is not `text`.
///
/// # Errors
///
/// The page not written.
fn held_or_written(
    root: &Path,
    page: &'static str,
    text: &str,
    write: bool,
    differs: fn(&str, &str) -> Vec<String>,
) -> Result<Compared, Error> {
    let unwritten = |source| Error::Unwritten { path: page, source };
    let path = root.join(page);
    let held = std::fs::symlink_metadata(&path)
        .is_ok_and(|found| found.file_type().is_file())
        .then(|| std::fs::read(&path).ok())
        .flatten();
    let compared = Compared::of(held.as_deref(), text, differs);
    let is = compared.held();
    if !is && write {
        // A link where the page goes is replaced, never written through.
        if std::fs::symlink_metadata(&path).is_ok_and(|found| found.file_type().is_symlink()) {
            std::fs::remove_file(&path).map_err(unwritten)?;
        }
        // Its directory made where it is not there.
        std::fs::create_dir_all(path.parent().unwrap_or(root)).map_err(unwritten)?;
        std::fs::write(&path, text).map_err(unwritten)?;
    }
    Ok(compared)
}

/// What two texts of a page that is no table differ by: the lines of
/// their unified difference, without the context around them.
fn lines_differ(held: &str, written: &str) -> Vec<String> {
    let labels = atomos_diff::Labels {
        old: "held",
        new: "written",
    };
    atomos_diff::unified(held, written, labels, 0)
        .lines()
        .skip(2)
        .map(str::to_owned)
        .collect()
}

/// What the page of the dependency tables a tree holds differs from the
/// page its sources write by, row by row
/// ([`atomos_conformance::dependencies::differences`]).
pub(crate) fn rows_differ(held: &str, written: &str) -> Vec<String> {
    dependencies::differences(held, written)
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// `docs/host-tools.md` of the repository at `root` held against what
/// `ci/tools.tsv` writes, and it written where `write` and it is not.
///
/// # Errors
///
/// The list not read, or the page not written.
pub fn host_tools(root: &Path, write: bool) -> Result<Compared, Error> {
    let page = tools::page(&tools::read_file(&root.join(tools::LIST))?);
    held_or_written(root, tools::PAGE, &page, write, lines_differ)
}

/// `docs/development-machine.md` of the repository at `root` held against
/// what its part written by hand and the measurement it cites write, and
/// it written where `write` and it is not.
///
/// # Errors
///
/// The page or the measurement not read, either not in its form, or the
/// page not written.
pub fn development_machine(root: &Path, write: bool) -> Result<Compared, Error> {
    let read = |path: &str| {
        std::fs::read_to_string(root.join(path)).map_err(|source| Error::Source {
            path: path.to_owned(),
            source,
        })
    };
    let page = development_machine::page(
        &read(development_machine::PAGE)?,
        &read(development_machine::MEASUREMENT)?,
    )?;
    held_or_written(root, development_machine::PAGE, &page, write, lines_differ)
}

/// The members' places a pattern of `[workspace] members` names in the
/// working tree at `root`, as the rule expands them: each segment with a
/// `*` matched against the directories there, in order.
///
/// # Errors
///
/// A directory there could not be listed.
fn expanded(root: &Path, pattern: &str) -> Result<Vec<String>, Error> {
    let mut places = vec![String::new()];
    for segment in pattern.split('/').filter(|segment| !segment.is_empty()) {
        let mut next = Vec::new();
        for place in places {
            let joined = |name: &str| {
                if place.is_empty() {
                    name.to_owned()
                } else {
                    format!("{place}/{name}")
                }
            };
            if !segment.contains('*') {
                next.push(joined(segment));
                continue;
            }
            let listed = std::fs::read_dir(root.join(&place))
                .and_then(Iterator::collect::<Result<Vec<_>, _>>);
            let entries = match listed {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(Error::Source {
                        path: format!("{place}/"),
                        source,
                    });
                }
            };
            let mut names = Vec::new();
            for entry in entries {
                let name = entry.file_name().to_string_lossy().into_owned();
                if entry.path().is_dir() && dependencies::matches_segment(segment, &name) {
                    names.push(joined(&name));
                }
            }
            names.sort();
            next.extend(names);
        }
        places = next;
    }
    Ok(places)
}

/// What the page of the dependency tables is written from, as the working
/// tree of the repository at `root` holds it now -- what a person changed
/// and has not yet staged among it: the root's manifest and lock, the
/// manifest of every member the root names, read as the rule reads them
/// ([`dependencies::member_patterns`]), the fuzz targets' manifest and
/// lock, the list of judgements and the decision records, each where it is
/// there; a symbolic link among them as a link, never followed.
///
/// # Errors
///
/// A directory could not be listed, or a file could not be read.
fn sources(root: &Path) -> Result<atomos_conformance::Tree, Error> {
    let unread = |path: &str| {
        let path = path.to_owned();
        move |source| Error::Source { path, source }
    };
    let mut paths: Vec<String> = [
        "Cargo.toml",
        "Cargo.lock",
        "fuzz/Cargo.toml",
        "fuzz/Cargo.lock",
        "ci/dependencies.tsv",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let manifest = match std::fs::read_to_string(root.join("Cargo.toml")) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(source) => return Err(unread("Cargo.toml")(source)),
    };
    for pattern in dependencies::member_patterns(&manifest).unwrap_or_default() {
        for place in expanded(root, &pattern)? {
            paths.push(format!("{place}/Cargo.toml"));
        }
    }
    let decisions = "docs/decisions/";
    match std::fs::read_dir(root.join(decisions)) {
        Ok(entries) => {
            let mut names = Vec::new();
            for entry in entries {
                let entry = entry.map_err(unread(decisions))?;
                names.push(format!(
                    "{decisions}{}",
                    entry.file_name().to_string_lossy()
                ));
            }
            names.sort();
            paths.extend(names);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => return Err(unread(decisions)(source)),
    }
    let mut tree = atomos_conformance::Tree::new();
    for path in paths {
        let at = root.join(&path);
        match std::fs::symlink_metadata(&at) {
            Ok(found) if found.file_type().is_symlink() => tree.insert_link(path),
            Ok(found) if found.is_file() => {
                let bytes = std::fs::read(&at).map_err(unread(&path))?;
                tree.insert(path, bytes);
            }
            // Not there, or a directory: nothing the page is written from.
            _ => {}
        }
    }
    Ok(tree)
}

/// The licence each package of the workspace's graph and of the fuzz
/// targets' declares, as `cargo metadata` reads its manifest, from the
/// locks, offline: a package that declares none, by a licence file alone,
/// is left out.
///
/// # Errors
///
/// Cargo could not be asked, refused, or answered out of its form.
pub fn licences(root: &Path, cargo: &Program) -> Result<Licences, Error> {
    let mut projects = vec![(root.to_path_buf(), "the workspace")];
    if root.join("fuzz/Cargo.toml").is_file() {
        projects.push((root.join("fuzz"), "the fuzz targets"));
    }
    let mut graphs = Vec::new();
    for (directory, project) in projects {
        graphs.push(metadata::asked(&directory, project, cargo, None)?);
    }
    Ok(metadata::licences(&graphs))
}

/// `docs/dependencies.md` of the repository at `root` held against what
/// the locks, the manifests and `ci/dependencies.tsv` of its working tree
/// and `licences` write, row by row, and it written where `write` and it
/// is not.
///
/// # Errors
///
/// A file not read, the page not written from them -- the lock not there,
/// a lock Cargo does not write or a root manifest that is no TOML -- or not
/// written.
pub fn dependencies(root: &Path, licences: &Licences, write: bool) -> Result<Compared, Error> {
    let tree = sources(root)?;
    let page = dependencies::page(&tree, licences).map_err(Error::Dependencies)?;
    held_or_written(root, dependencies::PAGE, &page, write, rows_differ)
}

/// `ci/oracles-asked.tsv` of the repository at `root` held against the
/// list of the tests of its working tree's crates -- what a person changed
/// and has not yet staged among them -- that ask the oracles' pinned
/// environment, and it written where `write` and it is not. The crates are read on a thread whose stack holds the
/// deepest file the rules read, as their run reads them
/// ([`atomos_conformance::syntax::STACK`]).
///
/// # Errors
///
/// The crates not read, a file of theirs no Rust the call graph can read,
/// or the list not written.
pub fn oracles_asked(root: &Path, write: bool) -> Result<Compared, Error> {
    listed_on(
        std::thread::Builder::new().stack_size(atomos_conformance::syntax::STACK),
        root,
        write,
        asked::listed,
    )
}

/// The reading of a tree into the list of the tests that ask
/// ([`asked::listed`]).
type Reading = fn(&atomos_conformance::Tree) -> Result<String, Vec<atomos_conformance::Finding>>;

/// [`oracles_asked`], the crates read by `read` on the thread `thread`
/// makes.
///
/// # Errors
///
/// As [`oracles_asked`], and no thread made.
///
/// # Panics
///
/// Where the reading panics: its panic passed on.
fn listed_on(
    thread: std::thread::Builder,
    root: &Path,
    write: bool,
    read: Reading,
) -> Result<Compared, Error> {
    let tree = crate::repository::working(root, &["crates/"]).map_err(Error::Crates)?;
    let list = std::thread::scope(|scope| {
        thread
            .spawn_scoped(scope, || read(&tree))
            .map(std::thread::ScopedJoinHandle::join)
    })
    .map_err(Error::Thread)?
    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    .map_err(Error::OraclesAsked)?;
    held_or_written(root, asked::LIST, &list, write, lines_differ)
}

/// What runs the parts of a plan that start programs: the product's
/// generators, handed their arguments, and a test, written or held.
pub(crate) struct Runners<'a> {
    /// `atomos-manual-build` with these arguments: whether it passed.
    pub(crate) product: &'a dyn Fn(&[String]) -> Result<bool, Error>,
    /// The test, with its files written where `true`: whether it passed.
    pub(crate) test: &'a dyn Fn(&Test, bool) -> Result<bool, Error>,
    /// The licences Cargo's metadata says, which the page of the
    /// dependency tables is written with.
    pub(crate) licences: &'a dyn Fn() -> Result<Licences, Error>,
}

/// `asked` run on the repository at `root`, its parts said to `output`:
/// whether every part held.
///
/// # Errors
///
/// The registry not read or not in agreement with what was asked, or a
/// part that could not run.
pub(crate) fn run(
    root: &Path,
    asked: &Asked,
    output: &Output,
    runners: &Runners<'_>,
) -> Result<bool, Error> {
    let text = std::fs::read_to_string(root.join(REGISTRY)).map_err(Error::Unread)?;
    let plan = plan(&registered(&text), asked)?;
    let mut held = true;
    for driver in &plan.driver {
        let (page, compared) = (
            driver.page(),
            driver.held_or_written(root, !asked.check, runners.licences)?,
        );
        let was = compared.held();
        let (outcome, said) = match (was, asked.check) {
            (true, _) => (Outcome::Held, "as its sources write it"),
            (false, true) => (Outcome::Failed, "not what its sources write"),
            (false, false) => (Outcome::Held, "written"),
        };
        held &= was || !asked.check;
        output.outcome(outcome, page, said);
        if asked.check {
            for difference in compared.said() {
                output.note(&format!("{page}: {difference}"));
            }
        }
    }
    if let Some(names) = &plan.product {
        let mut arguments = vec!["generate".to_owned()];
        if asked.check {
            arguments.push("--check".to_owned());
        }
        for driver in Driver::ALL {
            arguments.extend(["--driver".to_owned(), driver.word().to_owned()]);
        }
        arguments.extend(names.iter().cloned());
        held &= (runners.product)(&arguments)?;
    }
    for test in &plan.tests {
        let passed = (runners.test)(test, !asked.check)?;
        held &= passed;
        output.outcome(
            if passed {
                Outcome::Held
            } else {
                Outcome::Failed
            },
            &format!("{BLESS}{}", said(test)),
            if passed { "" } else { "the test failed" },
        );
    }
    for (path, generator) in &plan.outside {
        output.note(&format!(
            "{path}: written from outside the tree, by `{generator}`; not run here"
        ));
    }
    for path in &plan.derived {
        output.note(&format!(
            "{path}: derived where a tree is put together; `cargo xtask derive` writes it"
        ));
    }
    Ok(held)
}

/// What a second run of `--settled` says of a file it wrote again.
pub const WRITTEN_AGAIN: &str = "written again by a second run: what its generator writes is drawn \
                                 anew, and its test does not judge it alike its golden \
                                 (REQ-CI-796)";

/// [`run`], and where it writes, every file it changed listed once, as
/// `cargo xtask bless` lists a test's ([`bless::listed_since`]), and said;
/// `--settled`, run again, and each file the second run wrote said as a
/// failure ([`WRITTEN_AGAIN`]): whether every part held, and the second run
/// wrote nothing.
fn listed_around(
    root: &Path,
    asked: &Asked,
    output: &Output,
    runners: &Runners<'_>,
) -> Result<bool, Error> {
    let before = if asked.check {
        None
    } else {
        Some(bless::changed(root)?)
    };
    let held = run(root, asked, output, runners)?;
    let Some(before) = before else {
        return Ok(held);
    };
    let written = bless::listed_since(root, &before)?;
    output.note(&format!(
        "{} file(s) written, listed in {}",
        written.len(),
        bless::LIST
    ));
    output.answer(&bless::listed(&written).map_err(bless::Error::Unlistable)?);
    if !asked.settled {
        return Ok(held);
    }
    // A first run that failed is said as it is: a second would only
    // repeat its failure.
    if !held {
        return Ok(false);
    }
    // The second run, held to the tree the first left: the list stays the
    // first run's, which a build machine's files are brought back by.
    let first = bless::changed(root)?;
    output.note("every generator run again: the second run writes nothing");
    let again = run(root, asked, output, runners)?;
    let rewritten = bless::written(&first, &bless::changed(root)?, &|_| None);
    for path in rewritten.keys() {
        output.outcome(Outcome::Failed, path, WRITTEN_AGAIN);
    }
    Ok(again && rewritten.is_empty())
}

/// The words `bless` is told for `test`.
fn said(test: &Test) -> String {
    let mut words = Vec::new();
    if test.ignored {
        words.push("--ignored");
    }
    words.push(&test.package);
    words.push(&test.test);
    words.extend(test.filters.iter().map(String::as_str));
    words.join(" ")
}

/// `cargo xtask generate ...`.
pub fn task(arguments: &[String], output: &Output) -> ExitCode {
    let asked = match read_command(arguments) {
        Ok(asked) => asked,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return ExitCode::from(crate::task::USAGE);
        }
    };
    let here = std::env::current_dir().unwrap_or_default();
    let root = match crate::repository::root(&here) {
        Ok(root) => root,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return ExitCode::FAILURE;
        }
    };
    let product = |arguments: &[String]| -> Result<bool, Error> {
        let exit = Program::cargo()
            .args(["run", "--quiet", "--package", "atomos-manual-build", "--"])
            .args(arguments)
            .current_dir(&root)
            .run_in_place()?;
        Ok(exit.status() == 0)
    };
    let test = |test: &Test, write: bool| -> Result<bool, Error> {
        Ok(test.program(&root, write).run_in_place()?.status() == 0)
    };
    let metadata = || licences(&root, &Program::cargo());
    let runners = Runners {
        product: &product,
        test: &test,
        licences: &metadata,
    };
    match listed_around(&root, &asked, output, &runners) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use atomos_conformance::generated::registered;
    use atomos_conformance::oracles::asked;
    use atomos_output::Output;

    use super::{
        Asked, Compared, Driver, Error, GENERATE, HOST_TOOLS, Licences, Misused, ORACLES_ASKED,
        Plan, Runners, dependencies, development_machine, host_tools, listed_on, metadata,
        oracles_asked, plan, read_command, run,
    };
    use crate::bless::Test;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    /// The registry of a test's own: a row of each kind.
    const ROWS: &str = "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\t[derived:]\twhy\n\
        docs/host-tools.md\tcargo xtask generate host-tools\tci/tools.tsv\tthe page\n\
        docs/dependencies.md\tcargo xtask generate dependencies\tci/dependencies.tsv\tthe tables\n\
        docs/development-machine.md\tcargo xtask generate development-machine\tdocs/measurements/0527-one-ordinary-machine.md\tpart: tail\tthe figures\n\
        ci/oracles-asked.tsv\tcargo xtask generate oracles-asked\tcrates/\tthe tests that ask\n\
        docs/r.md\tcargo xtask generate requirements\tcrates/c/src/r.rs\tpart: tail\tthe table\n\
        manual/a.txt\tcargo xtask generate vocabulary\tmanual/t.yaml\tthe words\n\
        crates/a/po/a.pot\tcargo xtask bless a translations\tcrates/a/\tthe template\n\
        crates/a/po/LINGUAS\tcargo xtask bless a translations\tcrates/a/po/\tthe list\n\
        crates/p/data/l.tsv\tcargo xtask bless --ignored p oracle the_table\tl.xml\tthe table\n\
        crates/p/data/u.tsv\tcargo xtask bless --ignored p upstream all\tu.xml\theld: all\tthe data\n\
        Cargo.lock\tcargo update\tCargo.toml\theld: --locked\tthe lock\n\
        crates/e/data/f.tsv\tcargo xtask features regenerate\tCargo.lock\tderived: pure\tthe features\n";

    fn translations() -> Test {
        Test {
            package: "a".to_owned(),
            test: "translations".to_owned(),
            filters: Vec::new(),
            ignored: false,
        }
    }

    fn oracle() -> Test {
        Test {
            package: "p".to_owned(),
            test: "oracle".to_owned(),
            filters: vec!["the_table".to_owned()],
            ignored: true,
        }
    }

    #[test]
    fn the_command_line_is_check_or_settled_once_and_names() {
        assert_eq!(read_command(&[]), Ok(Asked::default()));
        assert_eq!(
            read_command(&words("--settled")),
            Ok(Asked {
                check: false,
                settled: true,
                names: Vec::new(),
            })
        );
        for twice in [
            "--settled --settled",
            "--check --settled",
            "--settled --check",
        ] {
            let last = twice.rsplit(' ').next().expect("a word").to_owned();
            assert_eq!(
                read_command(&words(twice)),
                Err(Misused::Option(last)),
                "{twice}"
            );
        }
        assert_eq!(
            read_command(&words("--check vocabulary wayland")),
            Ok(Asked {
                check: true,
                settled: false,
                names: words("vocabulary wayland"),
            })
        );
        assert_eq!(
            read_command(&words("--check --check")),
            Err(Misused::Option("--check".to_owned()))
        );
        assert_eq!(
            read_command(&words("--all")),
            Err(Misused::Option("--all".to_owned()))
        );
    }

    /// Partition of what is asked: nothing named (every row's command, a
    /// test's row held by a check of its own among those written from
    /// outside), the driver's generator alone, the product's alone, both.
    #[test]
    fn a_plan_runs_every_row_s_command_or_the_generators_named_alone() {
        let rows = registered(ROWS);
        assert_eq!(
            plan(&rows, &Asked::default()).expect("planned"),
            Plan {
                driver: Driver::ALL.to_vec(),
                product: Some(Vec::new()),
                tests: vec![translations(), oracle()],
                outside: vec![
                    (
                        "crates/p/data/u.tsv".to_owned(),
                        "cargo xtask bless --ignored p upstream all".to_owned()
                    ),
                    ("Cargo.lock".to_owned(), "cargo update".to_owned())
                ],
                derived: vec!["crates/e/data/f.tsv".to_owned()],
            }
        );
        let named = |names: &str| {
            plan(
                &rows,
                &Asked {
                    check: false,
                    settled: false,
                    names: words(names),
                },
            )
            .expect("planned")
        };
        assert_eq!(
            named(HOST_TOOLS),
            Plan {
                driver: vec![Driver::HostTools],
                product: None,
                tests: Vec::new(),
                outside: Vec::new(),
                derived: Vec::new(),
            }
        );
        assert_eq!(
            named("vocabulary"),
            Plan {
                driver: Vec::new(),
                product: Some(words("vocabulary")),
                tests: Vec::new(),
                outside: Vec::new(),
                derived: Vec::new(),
            }
        );
        assert_eq!(
            named("requirements host-tools").product,
            Some(words("requirements"))
        );
        assert_eq!(
            named("dependencies requirements").driver,
            vec![Driver::Dependencies]
        );
        assert_eq!(named("oracles-asked").driver, vec![Driver::OraclesAsked]);
    }

    /// What a plan refuses: a name no row gives, a registry without the
    /// driver's own generator, and a test that is no command of `bless`.
    #[test]
    fn a_plan_refuses_a_name_of_none_a_registry_without_the_page_and_an_untestable_row() {
        let rows = registered(ROWS);
        let refused = plan(
            &rows,
            &Asked {
                check: true,
                settled: false,
                names: words("tools"),
            },
        )
        .expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "`tools` is no generator a row of ci/generated.tsv names: host-tools, dependencies, \
             development-machine, oracles-asked, requirements, vocabulary"
        );
        let without = ROWS.replace(
            "cargo xtask generate host-tools",
            "cargo xtask generate page",
        );
        assert!(matches!(
            plan(&registered(&without), &Asked::default()),
            Err(Error::Unregistered(Driver::HostTools))
        ));
        let without = ROWS.replace(
            "cargo xtask generate dependencies",
            "cargo xtask generate tables",
        );
        let refused = plan(&registered(&without), &Asked::default()).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "ci/generated.tsv names no file `cargo xtask generate dependencies` writes: its row \
             is docs/dependencies.md's"
        );
        for broken in ["cargo xtask bless a --features qemu", "cargo xtask bless a"] {
            let rows = ROWS.replace("cargo xtask bless a translations", broken);
            let refused = plan(&registered(&rows), &Asked::default()).expect_err("refused");
            assert!(
                matches!(refused, Error::Untestable { .. }),
                "{broken}: {refused:?}"
            );
        }
        let rows = ROWS.replace(
            "cargo xtask bless a translations",
            "cargo xtask bless --verify list",
        );
        let refused = plan(&registered(&rows), &Asked::default()).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "crates/a/po/a.pot: `cargo xtask bless --verify list` verifies what a bless wrote and \
             writes nothing: name the test that writes the file"
        );
    }

    /// The words the product is told the driver's generators by.
    const DRIVERS: &str = "--driver host-tools --driver dependencies --driver development-machine \
                       --driver oracles-asked";

    /// The development machine's page of a test's own, its part written by
    /// hand and its mark.
    fn development_page() -> String {
        format!(
            "# The development machine\n\nBy hand.\n\n{}\n",
            crate::development_machine::GENERATED
        )
    }

    /// A workspace of a test's own: a repository of Git's, the registry,
    /// the list of the host's tools from the repository, a workspace of no
    /// member and its lock, the development machine's page and its
    /// measurement, and the pages as they write them or not.
    fn workspace(root: &std::path::Path) {
        atomos_testkit::repository::made(root, &[]);
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::create_dir_all(root.join("docs/measurements")).expect("made");
        std::fs::write(
            root.join(crate::development_machine::PAGE),
            development_page(),
        )
        .expect("written");
        std::fs::write(
            root.join(crate::development_machine::MEASUREMENT),
            "# 0527\n\n**Date:** 2026-01-02\n\n## The figures\n\n| Step | Wall |\n\
             | --- | --- |\n",
        )
        .expect("written");
        std::fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = []\n").expect("written");
        std::fs::write(root.join("Cargo.lock"), "version = 4\n").expect("written");
        std::fs::write(root.join("ci/generated.tsv"), ROWS).expect("written");
        std::fs::write(
            root.join("ci/tools.tsv"),
            std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/tools.tsv"))
                .expect("the list read"),
        )
        .expect("written");
    }

    /// State transition of a run: the page missing, written, held; a link
    /// in its place replaced; the product handed the driver's names and
    /// `--check`; each test written or held; a failure of either the run's.
    #[test]
    fn a_run_writes_or_holds_every_part_and_fails_with_any() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root);
        let (output, kept) = Output::kept(false);
        let handed = RefCell::new(Vec::new());
        let tested = RefCell::new(Vec::new());
        let product_passes = RefCell::new(true);
        let test_passes = RefCell::new(true);
        let product = |arguments: &[String]| -> Result<bool, Error> {
            handed.borrow_mut().push(arguments.join(" "));
            Ok(*product_passes.borrow())
        };
        let test = |test: &Test, write: bool| -> Result<bool, Error> {
            tested.borrow_mut().push((test.package.clone(), write));
            Ok(*test_passes.borrow())
        };
        let none = || -> Result<Licences, Error> { Ok(Licences::new()) };
        let runners = Runners {
            product: &product,
            test: &test,
            licences: &none,
        };
        let checked = Asked {
            check: true,
            settled: false,
            names: Vec::new(),
        };
        assert!(
            !run(root, &checked, &output, &runners).expect("ran"),
            "no page yet"
        );
        // Each page that differs said as a check that failed, with what
        // differs.
        for said in [
            "\u{2717} docs/host-tools.md: not what its sources write\n",
            "docs/dependencies.md: not there as a file that can be read",
        ] {
            assert!(kept.status().contains(said), "{}", kept.status());
        }
        for page in ["docs/host-tools.md", "docs/dependencies.md"] {
            assert!(!root.join(page).exists(), "nothing written");
        }
        assert!(run(root, &Asked::default(), &output, &runners).expect("ran"));
        assert!(host_tools(root, false).expect("compared").held());
        assert!(
            dependencies(root, &Licences::new(), false)
                .expect("compared")
                .held()
        );
        assert!(development_machine(root, false).expect("compared").held());
        assert!(oracles_asked(root, false).expect("compared").held());
        assert!(run(root, &checked, &output, &runners).expect("ran"));
        assert_eq!(
            handed.borrow().as_slice(),
            [
                format!("generate --check {DRIVERS}"),
                format!("generate {DRIVERS}"),
                format!("generate --check {DRIVERS}"),
            ]
        );
        assert_eq!(
            tested.borrow().as_slice(),
            [
                ("a".to_owned(), false),
                ("p".to_owned(), false),
                ("a".to_owned(), true),
                ("p".to_owned(), true),
                ("a".to_owned(), false),
                ("p".to_owned(), false),
            ]
        );
        // A link in the page's place: found, and replaced, never written
        // through.
        let elsewhere = root.join("elsewhere");
        std::fs::write(&elsewhere, "outside").expect("written");
        std::fs::remove_file(root.join("docs/host-tools.md")).expect("removed");
        std::os::unix::fs::symlink(&elsewhere, root.join("docs/host-tools.md")).expect("linked");
        assert!(!host_tools(root, true).expect("written").held());
        assert_eq!(
            std::fs::read_to_string(&elsewhere).expect("read"),
            "outside"
        );
        assert!(host_tools(root, false).expect("compared").held());
        // A failure of the product's or of a test's is the run's.
        *product_passes.borrow_mut() = false;
        assert!(!run(root, &checked, &output, &runners).expect("ran"));
        *product_passes.borrow_mut() = true;
        *test_passes.borrow_mut() = false;
        assert!(!run(root, &checked, &output, &runners).expect("ran"));
        // Named generators alone: the product told the names after the
        // driver's, and no test run.
        tested.borrow_mut().clear();
        handed.borrow_mut().clear();
        let named = Asked {
            check: true,
            settled: false,
            names: vec!["vocabulary".to_owned()],
        };
        assert!(run(root, &named, &output, &runners).expect("ran"));
        assert_eq!(
            handed.borrow().as_slice(),
            [format!("generate --check {DRIVERS} vocabulary")]
        );
        assert!(tested.borrow().is_empty());
    }

    /// Verifies: STD-STRUCT-15. Technique: partition (a page of no table:
    /// a line more than its sources write). Oracle: specification -- the
    /// page's lines that differ, held against written, the held one's
    /// first; written again, it is held.
    #[test]
    fn a_page_of_no_table_that_differs_is_said_by_its_lines() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root);
        assert!(!host_tools(root, true).expect("written").held());
        let page = std::fs::read_to_string(root.join("docs/host-tools.md")).expect("read");
        std::fs::write(root.join("docs/host-tools.md"), format!("{page}by hand\n"))
            .expect("written");
        let lines = host_tools(root, false).expect("compared").said();
        assert_eq!(
            lines.last().map(String::as_str),
            Some("-by hand"),
            "{lines:?}"
        );
        assert!(!host_tools(root, true).expect("written").held());
        assert!(host_tools(root, false).expect("compared").held());
    }

    /// What stops a run before anything runs: the registry unread, the
    /// list of the host's tools unread, the page unwritable.
    #[test]
    fn a_run_without_its_registry_or_its_list_or_its_page_fails() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let (output, _kept) = Output::kept(false);
        let never = |_: &[String]| -> Result<bool, Error> { Ok(true) };
        let untested = |_: &Test, _: bool| -> Result<bool, Error> { Ok(true) };
        let none = || -> Result<Licences, Error> { Ok(Licences::new()) };
        let runners = Runners {
            product: &never,
            test: &untested,
            licences: &none,
        };
        assert!(matches!(
            run(root, &Asked::default(), &output, &runners),
            Err(Error::Unread(_))
        ));
        workspace(root);
        std::fs::create_dir(root.join("docs/host-tools.md")).expect("made");
        let refused = run(root, &Asked::default(), &output, &runners).expect_err("refused");
        assert_eq!(refused.to_string(), "writing docs/host-tools.md failed");
        std::fs::remove_file(root.join("ci/tools.tsv")).expect("removed");
        assert!(matches!(host_tools(root, false), Err(Error::Tools(_))));
        // The page of the dependency tables: its lock not there, and a
        // directory where a member's manifest is read.
        std::fs::remove_file(root.join("Cargo.lock")).expect("removed");
        let unwritten = dependencies(root, &Licences::new(), false).expect_err("not written");
        assert_eq!(
            unwritten.to_string(),
            "docs/dependencies.md is not written: Cargo.lock:0:0: Cargo.lock is not there, and \
             the dependency tables count from it: a check with nothing to read holds nothing \
             (§10) (C-DEPS-1, §4)"
        );
        std::fs::create_dir_all(root.join("docs/decisions")).expect("made");
        std::fs::write(root.join("docs/decisions/0001-a.md"), [0xff]).expect("written");
        std::fs::create_dir_all(root.join("crates/atomos-a/Cargo.toml/inner")).expect("made");
        std::fs::write(root.join("Cargo.lock"), "version = 4\n").expect("written");
        assert!(
            !dependencies(root, &Licences::new(), true)
                .expect("written")
                .held()
        );
        assert!(
            dependencies(root, &Licences::new(), false)
                .expect("held")
                .held()
        );
        // A link among the sources is the tree's as a link, never followed:
        // the fuzz targets' manifest through one is no manifest read.
        std::fs::create_dir_all(root.join("fuzz")).expect("made");
        std::fs::write(root.join("elsewhere.toml"), "[package]\nname = \"x\"\n").expect("written");
        std::os::unix::fs::symlink(root.join("elsewhere.toml"), root.join("fuzz/Cargo.toml"))
            .expect("linked");
        assert!(
            dependencies(root, &Licences::new(), false)
                .expect("held")
                .held()
        );
        // A directory of the sources that cannot be listed stops the page.
        std::fs::remove_dir_all(root.join("docs/decisions")).expect("removed");
        std::fs::write(root.join("docs/decisions"), "no directory").expect("written");
        let unlisted = dependencies(root, &Licences::new(), false).expect_err("not listed");
        assert_eq!(unlisted.to_string(), "docs/decisions/ could not be read");
        // The development machine's page: its mark gone, and its
        // measurement not there.
        std::fs::write(root.join(crate::development_machine::PAGE), "# A page\n").expect("written");
        let unmarked = development_machine(root, false).expect_err("not written");
        assert!(
            matches!(
                unmarked,
                Error::Figures(crate::development_machine::Malformed::Unmarked)
            ),
            "{unmarked:?}"
        );
        std::fs::remove_file(root.join(crate::development_machine::MEASUREMENT)).expect("removed");
        let unread = development_machine(root, false).expect_err("not read");
        assert_eq!(
            unread.to_string(),
            "docs/measurements/0527-one-ordinary-machine.md could not be read"
        );
    }

    /// Verifies: REQ-CI-6211. Technique: state transition (no list, the
    /// list written, a test that asks added and not yet staged, the list
    /// written again; a file of the crates that is no Rust, the list left
    /// as it was; a root that is no repository; no thread to read on; a
    /// reading that panics, its panic passed on and the list as it was).
    /// Oracle: specification -- the list is the one C-ORACLES-2 derives
    /// from the crates of the working tree, each test that asks the
    /// environment by the lists' one identity, and the command the rule
    /// names is the generator's.
    #[test]
    fn the_list_of_the_tests_that_ask_is_written_from_the_working_tree() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root);
        let list = root.join("ci/oracles-asked.tsv");
        std::fs::create_dir_all(root.join("crates/atomos-testkit/src")).expect("made");
        std::fs::write(
            root.join("crates/atomos-testkit/src/oracle.rs"),
            "pub const ENVIRONMENT: &str = \"ATOMOS_ORACLES\";\n",
        )
        .expect("written");
        assert!(!oracles_asked(root, true).expect("written").held());
        let written = std::fs::read_to_string(&list).expect("read");
        assert!(
            written.ends_with("# kind: data\n# columns:\ttest\n"),
            "{written}"
        );
        assert!(oracles_asked(root, false).expect("compared").held());
        std::fs::create_dir_all(root.join("crates/atomos-a/tests")).expect("made");
        std::fs::write(
            root.join("crates/atomos-a/tests/asks.rs"),
            "#[test]\nfn the_environment_is_named() {\n    \
             let _ = std::env::var_os(atomos_testkit::oracle::ENVIRONMENT);\n}\n",
        )
        .expect("written");
        assert!(!oracles_asked(root, false).expect("compared").held());
        assert!(!oracles_asked(root, true).expect("written").held());
        let written = std::fs::read_to_string(&list).expect("read");
        assert!(
            written.ends_with("# columns:\ttest\natomos-a/test/asks/the_environment_is_named\n"),
            "{written}"
        );
        std::fs::write(root.join("crates/atomos-a/tests/broken.rs"), "fn (\n").expect("written");
        let before = std::fs::read(&list).expect("read");
        let unwritten = oracles_asked(root, true).expect_err("not written");
        assert_eq!(
            std::fs::read(&list).expect("read"),
            before,
            "nothing written"
        );
        let said = atomos_error::said(&unwritten);
        assert!(
            said.starts_with(
                "ci/oracles-asked.tsv is not written: crates/atomos-a/tests/broken.rs:0:0: is no \
                 Rust the rule can read"
            ),
            "{said}"
        );
        assert!(matches!(
            oracles_asked(&root.join("absent"), false),
            Err(Error::Crates(_))
        ));
        // A thread the machine cannot give, as a stack no address space
        // holds.
        let refused = listed_on(
            std::thread::Builder::new().stack_size(1 << 50),
            root,
            false,
            asked::listed,
        )
        .expect_err("no thread");
        let said = atomos_error::said(&refused);
        assert!(
            matches!(refused, Error::Thread(_))
                && said.starts_with("no thread could be started to read the crates on: "),
            "{said}"
        );
        // A reading that panics: its panic passed on, nothing written.
        let caught = std::panic::catch_unwind(|| {
            listed_on(std::thread::Builder::new(), root, true, |_| {
                panic!("the reading's own")
            })
        })
        .expect_err("passed on");
        assert_eq!(caught.downcast_ref::<&str>(), Some(&"the reading's own"));
        assert_eq!(
            std::fs::read(&list).expect("read"),
            before,
            "nothing written"
        );
        // The rule's command is the generator's.
        assert_eq!(asked::GENERATOR, format!("{GENERATE}{ORACLES_ASKED}"));
    }

    /// Verifies: REQ-DEP-19. Technique: partition over where a member sits
    /// (one directory below `crates/`, two, as movedomain's domains put
    /// them). Oracle: specification -- the page reads the members the root
    /// names, as the rule reads them, wherever they sit.
    #[test]
    fn a_member_below_a_domain_s_directory_is_read_as_the_rule_reads_it() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root);
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\", \"crates/*/atomos-*\"]\n",
        )
        .expect("written");
        for (place, name, dependency) in [
            ("crates/atomos-a", "atomos-a", "x"),
            ("crates/net/atomos-b", "atomos-b", "y"),
        ] {
            std::fs::create_dir_all(root.join(place)).expect("made");
            std::fs::write(
                root.join(format!("{place}/Cargo.toml")),
                format!("[package]\nname = \"{name}\"\n\n[dependencies]\n{dependency} = \"1\"\n"),
            )
            .expect("written");
        }
        let registry = "source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        std::fs::write(
            root.join("Cargo.lock"),
            format!(
                "version = 4\n\n[[package]]\nname = \"atomos-a\"\nversion = \"0.1.0\"\n\
                 dependencies = [\n \"x\",\n]\n\n[[package]]\nname = \"atomos-b\"\n\
                 version = \"0.1.0\"\ndependencies = [\n \"y\",\n]\n\n[[package]]\nname = \"x\"\n\
                 version = \"1.0.0\"\n{registry}\n[[package]]\nname = \"y\"\n\
                 version = \"1.2.0\"\n{registry}"
            ),
        )
        .expect("written");
        let licences = Licences::from([(("y".to_owned(), "1.2.0".to_owned()), "MIT".to_owned())]);
        assert!(!dependencies(root, &licences, true).expect("written").held());
        let page = std::fs::read_to_string(root.join("docs/dependencies.md")).expect("read");
        assert!(
            page.contains("| `x` | 1.0.0 | (not declared) | a |"),
            "{page}"
        );
        assert!(page.contains("| `y` | 1.2.0 | MIT | b |"), "{page}");
        assert!(page.contains("## Linked by a member (2)"), "{page}");
        // A pattern whose directory is not there names no member; one
        // whose directory is a file, or a root manifest that is a
        // directory, stops the page; a root manifest not there is the
        // rule's own finding.
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\", \"nowhere/*\"]\n",
        )
        .expect("written");
        assert!(
            !dependencies(root, &licences, false)
                .expect("compared")
                .held()
        );
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"Cargo.lock/*\"]\n",
        )
        .expect("written");
        let unlisted = dependencies(root, &licences, false).expect_err("not listed");
        assert_eq!(unlisted.to_string(), "Cargo.lock/ could not be read");
        std::fs::remove_file(root.join("Cargo.toml")).expect("removed");
        assert!(matches!(
            dependencies(root, &licences, false),
            Err(Error::Dependencies(_))
        ));
        std::fs::create_dir(root.join("Cargo.toml")).expect("made");
        let unread = dependencies(root, &licences, false).expect_err("not read");
        assert_eq!(unread.to_string(), "Cargo.toml could not be read");
    }

    /// Verifies: REQ-DEP-19, STD-STRUCT-15. Technique: boundary value (as
    /// many differences as are said, one more; none). Oracle: specification
    /// -- the first differences said one a line, the rest counted, nothing
    /// said of a page held.
    #[test]
    fn a_page_that_differs_is_said_by_its_first_differences_and_the_rest_counted() {
        let lines =
            |count: usize| -> Vec<String> { (1..=count).map(|n| format!("d{n}")).collect() };
        let said = Compared::Differs(lines(super::DIFFERENCES_SAID)).said();
        assert_eq!(said, lines(super::DIFFERENCES_SAID));
        let mut said = Compared::Differs(lines(super::DIFFERENCES_SAID + 1)).said();
        assert_eq!(said.pop().as_deref(), Some("and 1 more difference(s)"));
        assert_eq!(said, lines(super::DIFFERENCES_SAID));
        assert_eq!(Compared::Held.said(), Vec::<String>::new());
        let differs: fn(&str, &str) -> Vec<String> = |_, _| vec!["differs".to_owned()];
        assert_eq!(
            Compared::of(Some(b"page".as_slice()), "page", differs),
            Compared::Held
        );
        assert_eq!(
            Compared::of(Some(b"page".as_slice()), "other", differs),
            Compared::Differs(vec!["differs".to_owned()])
        );
        assert_eq!(
            Compared::of(None, "page", differs),
            Compared::Differs(vec!["not there as a file that can be read".to_owned()])
        );
        let silent: fn(&str, &str) -> Vec<String> = |_, _| Vec::new();
        assert_eq!(
            Compared::of(Some(b"\xff".as_slice()), "\u{fffd}", silent),
            Compared::Differs(vec![
                "its bytes differ where their text reads the same: bytes that are no UTF-8"
                    .to_owned()
            ])
        );
    }

    /// Verifies: REQ-DEP-19. Technique: partition (a package that declares
    /// its licence, one that declares none, the workspace's and the fuzz
    /// targets'). Oracle: specification -- what Cargo's metadata says of
    /// each manifest, from the locks and offline, and nothing for a package
    /// that declares no licence.
    #[test]
    fn the_licences_are_what_cargo_reads_of_both_workspaces_from_their_locks() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let package = |place: &std::path::Path, name: &str, licence: &str| {
            std::fs::create_dir_all(place.join("src")).expect("made");
            std::fs::write(place.join("src/lib.rs"), "").expect("written");
            std::fs::write(
                place.join("Cargo.toml"),
                format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
                     {licence}\n[workspace]\n"
                ),
            )
            .expect("written");
            std::fs::write(
                place.join("Cargo.lock"),
                format!("version = 4\n\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n"),
            )
            .expect("written");
        };
        package(root, "a", "license = \"MIT\"");
        package(&root.join("fuzz"), "a-fuzz", "");
        let licences = super::licences(root, &crate::process::Program::cargo()).expect("said");
        assert_eq!(
            licences,
            Licences::from([(("a".to_owned(), "0.1.0".to_owned()), "MIT".to_owned())])
        );
    }

    /// Verifies: REQ-DEP-19. Technique: error guessing (a directory Cargo
    /// finds no workspace in). Oracle: specification -- the licences are
    /// Cargo's to say, and its refusal stops the page.
    #[test]
    fn the_licences_are_cargo_s_and_its_refusal_stops_the_page() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let refused = super::licences(directory.path(), &crate::process::Program::cargo())
            .expect_err("no workspace");
        assert!(
            matches!(refused, Error::Metadata(metadata::Error::Refused { .. })),
            "{refused:?}"
        );
    }
}

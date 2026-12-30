// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask build generated [--settled] [<GENERATOR>...]`: every
//! generated file of the repository written again by the one command
//! (STD-STRUCT-15, STD-UNI-05), each by the command `ci/generated.tsv` names
//! for it; `cargo xtask validate generated [<GENERATOR>...]` writes nothing
//! and fails where a file is not what its command writes now; `--settled`
//! writes, runs every generator again and fails where the second run writes
//! a file: one whose generator draws it anew -- a key, a day, a process's
//! number -- and whose test does not judge the next alike (REQ-CI-796), so
//! that generating twice writes nothing and two trees that each generate
//! agree.
//!
//! The registry is read as the conformance rule C-GENERATED-1 reads it
//! ([`atomos_conformance::generated::registered`]), each row's command of
//! `cargo xtask` read by the driver's tree as a person's would be, and each
//! row's generator is run where it is one of the tree's:
//!
//! - the driver's own, which it writes without the product: `cargo xtask
//!   build generated host-tools`, `docs/host-tools.md` from `ci/tools.tsv`
//!   ([`crate::tools::page`]); `cargo xtask build generated dependencies`,
//!   `docs/dependencies.md` from the locks, the manifests and
//!   `ci/dependencies.tsv` ([`atomos_conformance::dependencies::page`]),
//!   which the `deps` stage's rule C-DEPS-1 holds the page to in stage 1;
//!   `cargo xtask build generated development-machine`, the figures of
//!   `docs/development-machine.md` from the measurement it cites
//!   ([`crate::development_machine::page`]);
//!   and `cargo xtask build generated oracles-asked`,
//!   `ci/oracles-asked.tsv`, the tests that ask the oracles' pinned
//!   environment, from the crates of the working tree
//!   ([`atomos_conformance::oracles::asked::listed`]), which the `lint`
//!   stage's rule C-ORACLES-2 holds the list to;
//! - every other `cargo xtask build generated <GENERATOR>`: handed to
//!   `atomos-manual-build` as `__generate`, which links the product the
//!   driver does not, told which names are the driver's so that it holds
//!   the rest of the registry to its own generators;
//! - `cargo xtask build golden [--ignored] --package <CRATE> --test <TEST>
//!   ...`: that test, run with `ATOMOS_BLESS=1` to write its files
//!   ([`crate::bless`]), or without it under `validate`, where it fails on
//!   a file it would write otherwise.
//!
//! Generators named run alone, each one some row names; with none named,
//! every row's command runs, and a row written from outside the tree -- an
//! upstream's data, a package, the network -- is said with its command, and
//! not run: a row that names no tree's generator, or one whose check is its
//! own (`held:`), whichever command writes it; a row derived where a tree
//! is put together (`derived:`) is said too, and left to `cargo xtask build
//! derived` ([`crate::derive`]). A run that writes lists every file it
//! changed, as `cargo xtask build golden` lists a test's,
//! once, in `target/bless/written.tsv`: the list a build machine's files
//! are brought back by (decision 0252).
//!
//! Verifies: STD-STRUCT-15, STD-UNI-05.

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

use atomos_arguments::{
    Argument, Arity, Command, Environment, Example, Flag, Invocation, Kind, Operand,
};
use atomos_conformance::dependencies::{self, Licences};
use atomos_conformance::generated::{REGISTRY, Registered, registered};
use atomos_conformance::oracles;
use atomos_output::{Outcome, Output};

use crate::bless::{self, Test};
use crate::deps::metadata;
use crate::development_machine::{self, Malformed};
use crate::process::Program;
use crate::task::grammar::{NAME, PROGRAM, TASK_EXITS};
use crate::task::{Misread, operands};
use crate::tools;

/// The command of a generator of `cargo xtask build generated`, before its
/// name.
const GENERATE: &str = "cargo xtask build generated ";

/// The hidden command of `atomos-manual-build` the product's generators
/// are handed to.
const HANDED: &str = "__generate";

/// The generators named, or every one: the operand of both commands.
/// A generator's name is no word of the grammar's: the registry's rows,
/// `ci/generated.tsv`, are the one place generators are named, and the run
/// refuses a name none of them gives ([`Error::Unknown`]), so that a new
/// generator needs no line here.
const GENERATORS: Operand = Operand::new(
    Argument::new("GENERATOR", Kind::Name("generator")).read_as::<String>(),
    Arity::Any,
    "a generator, as a row of ci/generated.tsv names it; every row's command where none is named",
);

/// `--settled`: every generator run a second time after the first, which
/// must write nothing (REQ-CI-796).
pub static SETTLED: Flag = Flag::long(
    "settled",
    "run every generator again, and fail where the second run writes a file",
);

/// `build generated`: every generated file written again, attached beneath
/// `build`.
pub static BUILD_GENERATED: Command = Command {
    description: "Runs the command ci/generated.tsv names for each generated file of the tree: \
                  the driver's own pages, the product's generators by atomos-manual-build, and \
                  every test that writes its golden files, each once. A file written from \
                  outside the tree is named with its command and not run. Every file the run \
                  changed is listed in target/bless/written.tsv, as build golden lists a test's. \
                  A file derived where a tree is put together is named, and left to build \
                  derived. With --settled every generator runs again once the first run held, \
                  and a file the second run writes fails: its generator draws it anew and its \
                  test does not judge it alike its golden, so two trees that each generate \
                  would not agree.",
    flags: &[&SETTLED],
    operands: &[GENERATORS],
    examples: &[
        Example {
            line: "cargo xtask build generated",
            says: "every generated file of the tree written again",
        },
        Example {
            line: "cargo xtask build generated vocabulary",
            says: "what Vale reads of the manual's terminology written again, alone",
        },
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "generated",
        "Write every generated file again by its generator, or those named",
    )
};

/// `validate generated`: every generated file compared with what its
/// generator writes, attached beneath `validate`.
pub static VALIDATE_GENERATED: Command = Command {
    description: "Runs what build generated runs, writing nothing: each generator compares its \
                  files, and each test that writes golden files runs without writing them, \
                  failing where a file differs.",
    operands: &[GENERATORS],
    examples: &[Example {
        line: "cargo xtask validate generated host-tools",
        says: "the page of the host's tools held to ci/tools.tsv",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "generated",
        "Compare every generated file with what its generator writes",
    )
};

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

    /// Its word, as `cargo xtask build generated` takes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::HostTools => HOST_TOOLS,
            Self::Dependencies => DEPENDENCIES,
            Self::DevelopmentMachine => DEVELOPMENT_MACHINE,
            Self::OraclesAsked => ORACLES_ASKED,
        }
    }

    /// The driver's own generator `name` names, where it names one.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|driver| driver.word() == name)
    }

    /// The file it writes: a page, or a list.
    #[must_use]
    pub const fn page(self) -> &'static str {
        match self {
            Self::HostTools => tools::PAGE,
            Self::Dependencies => dependencies::PAGE,
            Self::DevelopmentMachine => development_machine::PAGE,
            Self::OraclesAsked => oracles::asked::LIST,
        }
    }

    /// Whether its page of the repository at `root` is what it writes, and
    /// the page written where `write` and it is not.
    ///
    /// # Errors
    ///
    /// What it is written from not read, or the page not written.
    pub fn held_or_written(
        self,
        root: &Path,
        write: bool,
        licences: &dyn Fn() -> Result<Licences, Error>,
    ) -> Result<bool, Error> {
        match self {
            Self::HostTools => host_tools(root, write),
            Self::Dependencies => dependencies(root, &licences()?, write),
            Self::DevelopmentMachine => development_machine(root, write),
            Self::OraclesAsked => oracles_asked(root, write),
        }
    }
}

/// What `build generated` or `validate generated` asks, read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Asked {
    /// Write nothing; fail where a file differs.
    pub check: bool,
    /// Write, then run again; fail where the second run writes a file.
    pub settled: bool,
    /// The generators named; every row's command where none is.
    pub names: Vec<String>,
}

/// What the command `invocation` names asks: `build generated` or
/// `validate generated`.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading of it disagree.
pub fn asked(invocation: &Invocation) -> Result<Asked, Misread> {
    Ok(Asked {
        check: std::ptr::eq(invocation.command(), &raw const VALIDATE_GENERATED),
        settled: invocation.flag(&SETTLED),
        names: operands(invocation, 0)?,
    })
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
        "{path}: `{generator}` verifies what a test wrote and writes nothing: name the test \
         that writes the file"
    )]
    Verifying {
        /// The row's path.
        path: String,
        /// Its generator.
        generator: String,
    },
    /// A row's command of `cargo xtask` that the driver's tree refuses.
    #[error("{path}: `{generator}` is no command line {NAME} takes")]
    Unreadable {
        /// The row's path.
        path: String,
        /// Its generator.
        generator: String,
        /// What the tree refuses of it.
        #[source]
        source: Box<atomos_arguments::Error>,
    },
    /// A row's command the tree takes, which the driver reads otherwise:
    /// a fault of the driver's, which names what it misread.
    #[error(transparent)]
    Misread(#[from] Misread),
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
    #[error("{} is not written: {}", oracles::asked::LIST, joined(.0))]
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

/// What a run of `build generated` or `validate generated` does, from the
/// registry:
/// each part said before anything runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The driver's own generators it runs, in [`Driver::ALL`]'s order.
    pub driver: Vec<Driver>,
    /// What `atomos-manual-build __generate` is told after the driver's
    /// names, where it is run at all: the generators named, or none for
    /// every one.
    pub product: Option<Vec<String>>,
    /// The tests that write files, each once, in the registry's order.
    pub tests: Vec<Test>,
    /// The rows written from outside the tree: each path, and its command.
    pub outside: Vec<(String, String)>,
    /// The rows derived where a tree is put together, `derived:`: each
    /// path, which `cargo xtask build derived` writes ([`crate::derive`]).
    pub derived: Vec<String>,
}

/// What writes a row's file, as its command of `cargo xtask` says, read by
/// the driver's tree.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Writer {
    /// `build generated`: the generators it names.
    Generators(Vec<String>),
    /// `build golden`: the test that writes the file.
    Test(Test),
    /// Another command of the tree.
    Other,
}

/// The command `row` names, read by the driver's tree from its words after
/// the program's name, split at spaces as a person's command line is
/// split: nothing where it is no command of `cargo xtask`.
///
/// # Errors
///
/// [`Error::Unreadable`] for a command line the tree refuses,
/// [`Error::Verifying`] for one that verifies a list and writes nothing.
fn row_command(row: &Registered) -> Result<Option<Writer>, Error> {
    let Some(rest) = row
        .generator
        .strip_prefix(NAME)
        .and_then(|rest| rest.strip_prefix(' '))
    else {
        return Ok(None);
    };
    let words: Vec<OsString> = rest.split_whitespace().map(OsString::from).collect();
    let invocation = match atomos_arguments::read(&PROGRAM, &words, &Environment::default()) {
        Ok(atomos_arguments::Asked::Run(invocation)) => invocation,
        Ok(atomos_arguments::Asked::Help(_) | atomos_arguments::Asked::Version) => {
            return Ok(Some(Writer::Other));
        }
        Err(source) => {
            return Err(Error::Unreadable {
                path: row.path.clone(),
                generator: row.generator.clone(),
                source: Box::new(source),
            });
        }
    };
    if std::ptr::eq(invocation.command(), &raw const BUILD_GENERATED) {
        return Ok(Some(Writer::Generators(operands(&invocation, 0)?)));
    }
    let command = invocation.command();
    if !std::ptr::eq(command, &raw const bless::BUILD_GOLDEN)
        && !std::ptr::eq(command, &raw const bless::VALIDATE_GOLDEN)
    {
        return Ok(Some(Writer::Other));
    }
    match bless::asked(&invocation)? {
        bless::Asked::Update(test) => Ok(Some(Writer::Test(test))),
        bless::Asked::Verify { .. } => Err(Error::Verifying {
            path: row.path.clone(),
            generator: row.generator.clone(),
        }),
    }
}

/// What `asked` makes of the registry's `rows`.
///
/// # Errors
///
/// [`Error::Unknown`] for a generator no row names;
/// [`Error::Unregistered`] where no row names a generator of the driver's
/// own; [`Error::Unreadable`] and [`Error::Verifying`] for a row whose
/// command of `cargo xtask` the tree refuses, or that writes nothing.
pub fn plan(rows: &[Registered], asked: &Asked) -> Result<Plan, Error> {
    let mut read = Vec::with_capacity(rows.len());
    for row in rows {
        read.push((row, row_command(row)?));
    }
    let mut names: Vec<String> = Vec::new();
    for (_, command) in &read {
        if let Some(Writer::Generators(named)) = command {
            for name in named {
                if !names.contains(name) {
                    names.push(name.clone());
                }
            }
        }
    }
    if let Some(missing) = Driver::ALL
        .into_iter()
        .find(|driver| !names.iter().any(|name| name == driver.word()))
    {
        return Err(Error::Unregistered(missing));
    }
    if let Some(name) = asked.names.iter().find(|name| !names.contains(name)) {
        return Err(Error::Unknown {
            name: name.clone(),
            known: names.join(", "),
        });
    }
    let every = asked.names.is_empty();
    let mut product: Vec<String> = Vec::new();
    for name in &asked.names {
        if Driver::named(name).is_none() && !product.contains(name) {
            product.push(name.clone());
        }
    }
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
    for (row, command) in read {
        match command {
            Some(Writer::Generators(_)) => {}
            _ if row.derived => plan.derived.push(row.path.clone()),
            Some(Writer::Test(test)) if !row.held => {
                if !plan.tests.contains(&test) {
                    plan.tests.push(test);
                }
            }
            _ => plan.outside.push((row.path.clone(), row.generator.clone())),
        }
    }
    Ok(plan)
}

/// Whether the file `page` of the repository at `root` is `text`, and it
/// written where `write` and it is not: whether it was as written.
///
/// # Errors
///
/// The page not written.
fn held_or_written(
    root: &Path,
    page: &'static str,
    text: &str,
    write: bool,
) -> Result<bool, Error> {
    let unwritten = |source| Error::Unwritten { path: page, source };
    let path = root.join(page);
    let is = std::fs::symlink_metadata(&path).is_ok_and(|found| found.file_type().is_file())
        && std::fs::read(&path).ok().as_deref() == Some(text.as_bytes());
    if !is && write {
        // A link where the page goes is replaced, never written through.
        if std::fs::symlink_metadata(&path).is_ok_and(|found| found.file_type().is_symlink()) {
            std::fs::remove_file(&path).map_err(unwritten)?;
        }
        // Its directory made where it is not there.
        std::fs::create_dir_all(path.parent().unwrap_or(root)).map_err(unwritten)?;
        std::fs::write(&path, text).map_err(unwritten)?;
    }
    Ok(is)
}

/// Whether `docs/host-tools.md` of the repository at `root` is what
/// `ci/tools.tsv` writes, and it written where `write` and it is not:
/// whether it was as written.
///
/// # Errors
///
/// The list not read, or the page not written.
pub fn host_tools(root: &Path, write: bool) -> Result<bool, Error> {
    let page = tools::page(&tools::read_file(&root.join(tools::LIST))?);
    held_or_written(root, tools::PAGE, &page, write)
}

/// Whether `docs/development-machine.md` of the repository at `root` is
/// what its part written by hand and the measurement it cites write, and it
/// written where `write` and it is not: whether it was as written.
///
/// # Errors
///
/// The page or the measurement not read, either not in its form, or the
/// page not written.
pub fn development_machine(root: &Path, write: bool) -> Result<bool, Error> {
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
    held_or_written(root, development_machine::PAGE, &page, write)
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
    let mut licences = Licences::new();
    for (directory, project) in projects {
        let graph = metadata::asked(&directory, project, cargo, None)?;
        licences.extend(graph.packages.into_iter().filter_map(|package| {
            let licence = package.license?;
            Some(((package.name, package.version), licence))
        }));
    }
    Ok(licences)
}

/// Whether `docs/dependencies.md` of the repository at `root` is what the
/// locks, the manifests and `ci/dependencies.tsv` of its working tree and
/// `licences` write, and it written where `write` and it is not: whether
/// it was as written.
///
/// # Errors
///
/// A file not read, the page not written from them -- the lock not there,
/// a lock Cargo does not write or a root manifest that is no TOML -- or not
/// written.
pub fn dependencies(root: &Path, licences: &Licences, write: bool) -> Result<bool, Error> {
    let tree = sources(root)?;
    let page = dependencies::page(&tree, licences).map_err(Error::Dependencies)?;
    held_or_written(root, dependencies::PAGE, &page, write)
}

/// Whether `ci/oracles-asked.tsv` of the repository at `root` is the list
/// of the tests of its working tree's crates -- what a person changed and
/// has not yet staged among them -- that ask the oracles' pinned
/// environment, and it written where `write` and it is not: whether it was
/// as written. The crates are read on a thread whose stack holds the
/// deepest file the rules read, as their run reads them
/// ([`atomos_conformance::syntax::STACK`]).
///
/// # Errors
///
/// The crates not read, a file of theirs no Rust the call graph can read,
/// or the list not written.
pub fn oracles_asked(root: &Path, write: bool) -> Result<bool, Error> {
    listed_on(
        std::thread::Builder::new().stack_size(atomos_conformance::syntax::STACK),
        root,
        write,
        oracles::asked::listed,
    )
}

/// The reading of a tree into the list of the tests that ask
/// ([`oracles::asked::listed`]).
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
) -> Result<bool, Error> {
    let tree = crate::repository::working(root, &["crates/"]).map_err(Error::Crates)?;
    let list = std::thread::scope(|scope| {
        thread
            .spawn_scoped(scope, || read(&tree))
            .map(std::thread::ScopedJoinHandle::join)
    })
    .map_err(Error::Thread)?
    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    .map_err(Error::OraclesAsked)?;
    held_or_written(root, oracles::asked::LIST, &list, write)
}

/// What runs the parts of a plan that start programs: the product's
/// generators, handed their words, and a test, written or held.
pub(crate) struct Runners<'a> {
    /// `atomos-manual-build` with these words: whether it passed.
    pub(crate) product: &'a dyn Fn(&[OsString]) -> Result<bool, Error>,
    /// The test, with its files written where `true`: whether it passed.
    pub(crate) test: &'a dyn Fn(&Test, bool) -> Result<bool, Error>,
    /// The licences Cargo's metadata says, which the page of the
    /// dependency tables is written with.
    pub(crate) licences: &'a dyn Fn() -> Result<Licences, Error>,
}

/// The words `atomos-manual-build` is handed for `names` -- every one of
/// its generators where none is named -- written, or compared where
/// `check`: its hidden command, the verb, and the driver's own generators,
/// whose rows are not its to hold.
#[must_use]
pub fn handed(check: bool, names: &[String]) -> Vec<OsString> {
    let mut words: Vec<OsString> = vec![
        OsString::from(HANDED),
        OsString::from(if check { "verify" } else { "build" }),
    ];
    for driver in Driver::ALL {
        words.extend([OsString::from("--driver"), OsString::from(driver.word())]);
    }
    words.extend(names.iter().map(OsString::from));
    words
}

/// `asked` run on the repository at `root`, its parts said to `output`:
/// whether every part held.
///
/// # Errors
///
/// The registry not read or not in agreement with what was asked, or a
/// part that could not run.
pub(crate) fn generated(
    root: &Path,
    asked: &Asked,
    output: &Output,
    runners: &Runners<'_>,
) -> Result<bool, Error> {
    let text = std::fs::read_to_string(root.join(REGISTRY)).map_err(Error::Unread)?;
    let plan = plan(&registered(&text), asked)?;
    let mut held = true;
    for driver in &plan.driver {
        let (page, was) = (
            driver.page(),
            driver.held_or_written(root, !asked.check, runners.licences)?,
        );
        let (outcome, said) = match (was, asked.check) {
            (true, _) => (Outcome::Held, "as its sources write it"),
            (false, true) => (Outcome::Failed, "not what its sources write"),
            (false, false) => (Outcome::Held, "written"),
        };
        held &= was || !asked.check;
        output.outcome(outcome, page, said);
    }
    if let Some(names) = &plan.product {
        held &= (runners.product)(&handed(asked.check, names))?;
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
            &test.command(),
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
            "{path}: derived where a tree is put together; `cargo xtask build derived` writes it"
        ));
    }
    Ok(held)
}

/// What a second run of `--settled` says of a file it wrote again.
pub const WRITTEN_AGAIN: &str = "written again by a second run: what its generator writes is drawn \
                                 anew, and its test does not judge it alike its golden \
                                 (REQ-CI-796)";

/// [`generated`], and where it writes, every file it changed listed once,
/// as `cargo xtask build golden` lists a test's
/// ([`bless::listed_since`]), and said; `--settled`, run again, and each
/// file the second run wrote said as a failure ([`WRITTEN_AGAIN`]):
/// whether every part held, and the second run wrote nothing.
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
    let held = generated(root, asked, output, runners)?;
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
    let again = generated(root, asked, output, runners)?;
    let rewritten = bless::written(&first, &bless::changed(root)?, &|_| None);
    for path in rewritten.keys() {
        output.outcome(Outcome::Failed, path, WRITTEN_AGAIN);
    }
    Ok(again && rewritten.is_empty())
}

/// `cargo xtask build generated` and `validate generated`, run in the
/// repository the working directory is in: 0 where every part held, 1
/// otherwise.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let asked = asked(invocation)?;
    let here = std::env::current_dir().unwrap_or_default();
    let root = match crate::repository::root(&here) {
        Ok(root) => root,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return Ok(ExitCode::FAILURE);
        }
    };
    let product = |words: &[OsString]| -> Result<bool, Error> {
        Ok(crate::task::manual::handed(words, output) == ExitCode::SUCCESS)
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
    Ok(match listed_around(&root, &asked, output, &runners) {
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
    use std::cell::RefCell;
    use std::ffi::OsString;

    use atomos_arguments::{Asked as Read, Environment, Refusal};
    use atomos_conformance::generated::registered;
    use atomos_conformance::oracles;
    use atomos_output::Output;

    use super::{
        Asked, Driver, Error, GENERATE, Licences, ORACLES_ASKED, Plan, Registered, Runners, Writer,
        asked, dependencies, development_machine, generated, handed, host_tools, listed_on,
        metadata, oracles_asked, plan, row_command,
    };
    use crate::bless::Test;

    /// The registry of a test's own: a row of each kind.
    const ROWS: &str = "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\t[derived:]\twhy\n\
        docs/host-tools.md\tcargo xtask build generated host-tools\tci/tools.tsv\tthe page\n\
        docs/dependencies.md\tcargo xtask build generated dependencies\tci/dependencies.tsv\tthe tables\n\
        docs/development-machine.md\tcargo xtask build generated development-machine\tdocs/measurements/0527-one-ordinary-machine.md\tpart: tail\tthe figures\n\
        ci/oracles-asked.tsv\tcargo xtask build generated oracles-asked\tcrates/\tthe tests that ask\n\
        docs/r.md\tcargo xtask build generated requirements\tcrates/c/src/r.rs\tpart: tail\tthe table\n\
        manual/a.txt\tcargo xtask build generated vocabulary\tmanual/t.yaml\tthe words\n\
        crates/a/po/a.pot\tcargo xtask build golden --package a --test translations\tcrates/a/\tthe template\n\
        crates/a/po/LINGUAS\tcargo xtask build golden --package a --test translations\tcrates/a/po/\tthe list\n\
        crates/p/data/l.tsv\tcargo xtask build golden --ignored --package p --test oracle --only the_table\tl.xml\tthe table\n\
        crates/p/data/u.tsv\tcargo xtask build golden --ignored --package p --test upstream --only all\tu.xml\theld: all\tthe data\n\
        crates/u/data/w.tsv\tcargo xtask build unicode --files ucd/\tucd/\theld: its own\tthe widths\n\
        Cargo.lock\tcargo update\tCargo.toml\theld: --locked\tthe lock\n\
        crates/e/data/f.tsv\tcargo xtask build features\tCargo.lock\tderived: pure\tthe features\n";

    /// The generators' names `given`, as the command line reads them.
    fn names(given: &[&str]) -> Vec<String> {
        given.iter().map(|name| (*name).to_owned()).collect()
    }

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

    /// The words of `line`, read by the driver's tree: what `build
    /// generated`'s or `validate generated`'s handler reads of them, or the
    /// reader's refusal.
    fn command(line: &str) -> Result<Asked, atomos_arguments::Error> {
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

    /// Verifies: STD-STRUCT-15, CLI-020, CLI-021, CLI-027. Technique:
    /// partition (each verb; no generator, one, several, one by a prefix)
    /// and a refusal per kind (a name of no generator, an option neither
    /// command takes, a former spelling). Oracle: specification (the
    /// grammar of `build generated` and `validate generated` as the module
    /// declares it, decision 0285).
    #[test]
    fn a_command_line_of_generated_names_its_verb_and_the_generators() {
        assert_eq!(command("build generated").expect("read"), Asked::default());
        assert_eq!(
            command("validate generated vocabulary wayland").expect("read"),
            Asked {
                check: true,
                settled: false,
                names: names(&["vocabulary", "wayland"]),
            }
        );
        // A generator's name is the registry's, read whole as it is given:
        // the run holds it to the rows (`Error::Unknown`).
        assert_eq!(
            command("build generated host-tools every-construct s3").expect("read"),
            Asked {
                check: false,
                settled: false,
                names: names(&["host-tools", "every-construct", "s3"]),
            }
        );
        let error = command("validate generated --all").expect_err("refused");
        assert_eq!(error.status, crate::task::USAGE);
        assert!(
            matches!(error.refusal, Refusal::Scan(_)),
            "{:?}",
            error.refusal
        );
        for former in [
            "generate",
            "generate --check",
            "file regenerate",
            "file verify host-tools",
        ] {
            let error = command(former).expect_err(former);
            assert!(
                matches!(
                    error.refusal,
                    Refusal::UnknownCommand { .. } | Refusal::Scan(_)
                ),
                "{former}: {:?}",
                error.refusal
            );
        }
    }

    /// Verifies: STD-STRUCT-15. Technique: partition (a row whose command
    /// the tree answers by its help, by its version). Oracle:
    /// specification (a command that writes nothing names no writer of the
    /// driver's: another's, as a command of another program is).
    #[test]
    fn a_row_whose_command_is_answered_by_help_or_version_names_another_writer() {
        for generator in [
            "cargo xtask --version",
            "cargo xtask build generated --help",
        ] {
            let row = Registered {
                path: "docs/x.txt".to_owned(),
                generator: generator.to_owned(),
                held: false,
                derived: false,
            };
            assert_eq!(
                row_command(&row).expect(generator),
                Some(Writer::Other),
                "{generator}"
            );
        }
    }

    /// Verifies: CLI-020, STD-STRUCT-15. Technique: exhaustive (every
    /// generator of the repository's registry). Oracle: the registry,
    /// `ci/generated.tsv`, the one place generators are named: each name a
    /// row gives is read by the command line as it is and planned, the
    /// driver's own among them, and a name no row gives is refused by the
    /// run, naming the registry's.
    #[test]
    fn every_generator_is_named_by_the_registry_alone() {
        let registry = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../ci/generated.tsv"
        ))
        .expect("the registry read");
        let rows = registered(&registry);
        let mut named: Vec<String> = rows
            .iter()
            .filter_map(|row| row.generator.strip_prefix("cargo xtask build generated "))
            .map(str::to_owned)
            .collect();
        named.sort_unstable();
        named.dedup();
        for driver in Driver::ALL {
            assert!(named.iter().any(|name| name == driver.word()), "{driver:?}");
            assert_eq!(Driver::named(driver.word()), Some(driver));
        }
        for name in &named {
            let asked = command(&format!("validate generated {name}")).expect(name);
            assert_eq!(asked.names, std::slice::from_ref(name));
            assert!(plan(&rows, &asked).is_ok(), "{name}");
        }
        assert!(matches!(
            plan(
                &rows,
                &command("validate generated no-generator-of-the-registry").expect("read")
            ),
            Err(Error::Unknown { .. })
        ));
        assert_eq!(Driver::named("vocabulary"), None);
    }

    /// Verifies: STD-STRUCT-15. Technique: partition (the hidden command's
    /// verb; no generator named and several). Oracle: specification (the
    /// words `atomos-manual-build`'s `__generate` takes, the driver's own
    /// generators named by `--driver`).
    #[test]
    fn the_product_is_handed_its_verb_the_driver_s_generators_and_the_names() {
        let said = |words: Vec<OsString>| {
            words
                .iter()
                .map(|word| word.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(
            said(handed(false, &[])),
            "__generate build --driver host-tools --driver dependencies --driver \
             development-machine --driver oracles-asked"
        );
        assert_eq!(
            said(handed(true, &names(&["vocabulary", "s3"]))),
            "__generate verify --driver host-tools --driver dependencies --driver \
             development-machine --driver oracles-asked vocabulary s3"
        );
    }

    /// Partition of what is asked: nothing named (every row's command, a
    /// test's row held by a check of its own among those written from
    /// outside, and another command of the tree), the driver's generator
    /// alone, the product's alone, both.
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
                        "cargo xtask build golden --ignored --package p --test upstream --only all"
                            .to_owned()
                    ),
                    (
                        "crates/u/data/w.tsv".to_owned(),
                        "cargo xtask build unicode --files ucd/".to_owned()
                    ),
                    ("Cargo.lock".to_owned(), "cargo update".to_owned())
                ],
                derived: vec!["crates/e/data/f.tsv".to_owned()],
            }
        );
        let named = |given: &[&str]| {
            plan(
                &rows,
                &Asked {
                    check: false,
                    settled: false,
                    names: names(given),
                },
            )
            .expect("planned")
        };
        assert_eq!(
            named(&["host-tools"]),
            Plan {
                driver: vec![Driver::HostTools],
                product: None,
                tests: Vec::new(),
                outside: Vec::new(),
                derived: Vec::new(),
            }
        );
        assert_eq!(
            named(&["vocabulary", "vocabulary"]),
            Plan {
                driver: Vec::new(),
                product: Some(names(&["vocabulary"])),
                tests: Vec::new(),
                outside: Vec::new(),
                derived: Vec::new(),
            }
        );
        assert_eq!(
            named(&["requirements", "host-tools"]).product,
            Some(names(&["requirements"]))
        );
        assert_eq!(
            named(&["dependencies", "requirements"]).driver,
            vec![Driver::Dependencies]
        );
        assert_eq!(named(&["oracles-asked"]).driver, vec![Driver::OraclesAsked]);
    }

    /// What a plan refuses: a generator no row names, a registry without
    /// the driver's own generator, a row's command the tree refuses, and a
    /// row that verifies and writes nothing.
    #[test]
    fn a_plan_refuses_a_name_of_none_a_registry_without_the_page_and_an_unreadable_row() {
        let rows = registered(ROWS);
        let refused = plan(
            &rows,
            &Asked {
                check: true,
                settled: false,
                names: names(&["wayland"]),
            },
        )
        .expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "`wayland` is no generator a row of ci/generated.tsv names: host-tools, dependencies, \
             development-machine, oracles-asked, requirements, vocabulary"
        );
        let without = ROWS.replace(
            "cargo xtask build generated host-tools",
            "cargo xtask build generated vocabulary",
        );
        assert!(matches!(
            plan(&registered(&without), &Asked::default()),
            Err(Error::Unregistered(Driver::HostTools))
        ));
        let without = ROWS.replace(
            "cargo xtask build generated dependencies",
            "cargo xtask build generated requirements",
        );
        let refused = plan(&registered(&without), &Asked::default()).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "ci/generated.tsv names no file `cargo xtask build generated dependencies` writes: \
             its row is docs/dependencies.md's"
        );
        for broken in [
            "cargo xtask build golden --package a --test translations --features qemu",
            "cargo xtask build golden --package a",
            "cargo xtask bless a translations",
            "cargo xtask golden regenerate --package a --test translations",
            "cargo xtask build generated --check",
        ] {
            let rows = ROWS.replace(
                "cargo xtask build golden --package a --test translations",
                broken,
            );
            let refused = plan(&registered(&rows), &Asked::default()).expect_err("refused");
            assert!(
                matches!(&refused, Error::Unreadable { source, .. } if source.status == crate::task::USAGE),
                "{broken}: {refused:?}"
            );
            assert!(
                refused
                    .to_string()
                    .ends_with(&format!("`{broken}` is no command line cargo xtask takes")),
                "{}",
                atomos_error::said(&refused)
            );
        }
        let rows = ROWS.replace(
            "cargo xtask build golden --package a --test translations",
            "cargo xtask validate golden --list list",
        );
        let refused = plan(&registered(&rows), &Asked::default()).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "crates/a/po/a.pot: `cargo xtask validate golden --list list` verifies what a test \
             wrote and writes nothing: name the test that writes the file"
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
        let product = |words: &[OsString]| -> Result<bool, Error> {
            let words: Vec<String> = words
                .iter()
                .map(|word| word.to_string_lossy().into_owned())
                .collect();
            handed.borrow_mut().push(words.join(" "));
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
            !generated(root, &checked, &output, &runners).expect("ran"),
            "no page yet"
        );
        // Each page that differs said as a check that failed.
        assert!(
            kept.status()
                .contains("\u{2717} docs/host-tools.md: not what its sources write\n"),
            "{}",
            kept.status()
        );
        assert!(!root.join("docs/host-tools.md").exists(), "nothing written");
        assert!(
            !root.join("docs/dependencies.md").exists(),
            "nothing written"
        );
        assert!(generated(root, &Asked::default(), &output, &runners).expect("ran"));
        assert!(host_tools(root, false).expect("compared"));
        assert!(dependencies(root, &Licences::new(), false).expect("compared"));
        assert!(development_machine(root, false).expect("compared"));
        assert!(oracles_asked(root, false).expect("compared"));
        assert!(generated(root, &checked, &output, &runners).expect("ran"));
        assert_eq!(
            handed.borrow().as_slice(),
            [
                format!("__generate verify {DRIVERS}"),
                format!("__generate build {DRIVERS}"),
                format!("__generate verify {DRIVERS}"),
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
        assert!(!host_tools(root, true).expect("written"));
        assert_eq!(
            std::fs::read_to_string(&elsewhere).expect("read"),
            "outside"
        );
        assert!(host_tools(root, false).expect("compared"));
        // A failure of the product's or of a test's is the run's.
        *product_passes.borrow_mut() = false;
        assert!(!generated(root, &checked, &output, &runners).expect("ran"));
        *product_passes.borrow_mut() = true;
        *test_passes.borrow_mut() = false;
        assert!(!generated(root, &checked, &output, &runners).expect("ran"));
        // Named generators alone: the product told the names after the
        // driver's, and no test run.
        tested.borrow_mut().clear();
        handed.borrow_mut().clear();
        let named = Asked {
            check: true,
            settled: false,
            names: names(&["vocabulary"]),
        };
        assert!(generated(root, &named, &output, &runners).expect("ran"));
        assert_eq!(
            handed.borrow().as_slice(),
            [format!("__generate verify {DRIVERS} vocabulary")]
        );
        assert!(tested.borrow().is_empty());
    }

    /// What stops a run before anything runs: the registry unread, the
    /// list of the host's tools unread, the page unwritable.
    #[test]
    fn a_run_without_its_registry_or_its_list_or_its_page_fails() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let (output, _kept) = Output::kept(false);
        let never = |_: &[OsString]| -> Result<bool, Error> { Ok(true) };
        let untested = |_: &Test, _: bool| -> Result<bool, Error> { Ok(true) };
        let none = || -> Result<Licences, Error> { Ok(Licences::new()) };
        let runners = Runners {
            product: &never,
            test: &untested,
            licences: &none,
        };
        assert!(matches!(
            generated(root, &Asked::default(), &output, &runners),
            Err(Error::Unread(_))
        ));
        workspace(root);
        std::fs::create_dir(root.join("docs/host-tools.md")).expect("made");
        let refused = generated(root, &Asked::default(), &output, &runners).expect_err("refused");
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
        assert!(!dependencies(root, &Licences::new(), true).expect("written"));
        assert!(dependencies(root, &Licences::new(), false).expect("held"));
        // A link among the sources is the tree's as a link, never followed:
        // the fuzz targets' manifest through one is no manifest read.
        std::fs::create_dir_all(root.join("fuzz")).expect("made");
        std::fs::write(root.join("elsewhere.toml"), "[package]\nname = \"x\"\n").expect("written");
        std::os::unix::fs::symlink(root.join("elsewhere.toml"), root.join("fuzz/Cargo.toml"))
            .expect("linked");
        assert!(dependencies(root, &Licences::new(), false).expect("held"));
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
        assert!(!oracles_asked(root, true).expect("written"));
        let written = std::fs::read_to_string(&list).expect("read");
        assert!(
            written.ends_with("# kind: data\n# columns:\ttest\n"),
            "{written}"
        );
        assert!(oracles_asked(root, false).expect("compared"));
        std::fs::create_dir_all(root.join("crates/atomos-a/tests")).expect("made");
        std::fs::write(
            root.join("crates/atomos-a/tests/asks.rs"),
            "#[test]\nfn the_environment_is_named() {\n    \
             let _ = std::env::var_os(atomos_testkit::oracle::ENVIRONMENT);\n}\n",
        )
        .expect("written");
        assert!(!oracles_asked(root, false).expect("compared"));
        assert!(!oracles_asked(root, true).expect("written"));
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
            oracles::asked::listed,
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
        assert_eq!(
            oracles::asked::GENERATOR,
            format!("{GENERATE}{ORACLES_ASKED}")
        );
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
        assert!(!dependencies(root, &licences, true).expect("written"));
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
        assert!(!dependencies(root, &licences, false).expect("compared"));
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

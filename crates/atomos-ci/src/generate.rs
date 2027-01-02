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
//!   whose rows the `deps` stage's rule C-DEPS-1 holds, and its graph job
//!   the page, in stage 1;
//!   `cargo xtask build generated development-machine`, the figures of
//!   `docs/development-machine.md` from the measurement it cites
//!   ([`crate::development_machine::page`]);
//!   and `cargo xtask build generated oracles-asked`,
//!   `ci/oracles-asked.tsv`, the tests that ask the oracles' pinned
//!   environment, from the crates of the working tree
//!   ([`atomos_conformance::oracles::asked::listed`]), which the `lint`
//!   stage's rule C-ORACLES-2 holds the list to;
//!   and `cargo xtask build generated pins`, `ci/pins.tsv`, the tree's
//!   pins, from the toolchain's pin, the list of the host's tools, Vale's
//!   installer and the crates' manifests of the working tree
//!   ([`atomos_conformance::pins::listed`]), which the `lint` stage's rule
//!   C-PINS-1 holds the file to;
//! - every other `cargo xtask build generated <GENERATOR>`: handed to
//!   `atomos-manual-build` as `__generate`, which links the product the
//!   driver does not, told which names are the driver's so that it holds
//!   the rest of the registry to its own generators;
//! - `cargo xtask build golden [--ignored] --package <CRATE> --test <TEST>
//!   ...`: that test, run with `ATOMOS_BLESS=1` to write its files
//!   ([`crate::bless`]), or without it under `validate`, where it fails on
//!   a file it would write otherwise. Every such test of a run is built in
//!   one `cargo test` of their packages, under one resolution of features,
//!   and recorded, not started ([`bless::built`]); each is then run out of
//!   that build, in the registry's order, as cargo would have started it
//!   ([`bless::Test`]) -- never one `cargo test` a package, which would
//!   compile the crates they share again under another hash for each.
//!   `atomos-manual-build`'s run is not among them: a program's build
//!   resolves the features of its one package without any test's
//!   dev-dependencies, and to join the tests' build its package would be
//!   taken among theirs, moving every test's resolution, and its program
//!   would be started out of a test build, as no stage starts one.
//!
//! Generators named run alone, each one some row names; with none named,
//! every row's command runs, and a row written from outside the tree -- an
//! upstream's data, a package, the network -- is said with its command, and
//! not run: a row that names no tree's generator, or one whose check is its
//! own (`held:`), whichever command writes it; a row derived where a tree
//! is put together (`derived:`) is said too, and left to `cargo xtask build
//! derived` ([`crate::derive`]). A page of the driver's own that is not
//! what its sources write is said with what differs, the first
//! [`DIFFERENCES_SAID`] lines: the dependency tables' row by row, each
//! cell with the source it is written from, the others' line by line. A
//! run that writes lists every file it changed, as `cargo xtask build
//! golden` lists a test's, once, in `target/bless/written.tsv`: the list a
//! build machine's files are brought back by (decision 0252).
//!
//! Verifies: STD-STRUCT-15, STD-UNI-05.

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

use atomos_arguments::{Environment, Invocation};
use atomos_conformance::dependencies::{self, Licences};
use atomos_conformance::generated::{REGISTRY, Registered, registered};
use atomos_conformance::oracles;
use atomos_conformance::pins;
use atomos_output::{Outcome, Output};
use atomos_task_grammar::generate::{BUILD_GENERATED, SETTLED, VALIDATE_GENERATED};

use crate::bless::{self, Ran, Selection, Test};
use crate::deps::metadata;
use crate::development_machine::{self, Malformed};
use crate::process::Program;
use crate::programs::recorded::Recorded;
use crate::task::grammar::{NAME, PROGRAM};
use crate::task::{Misread, operands};
use crate::tools;

/// The command of a generator of `cargo xtask build generated`, before its
/// name.
const GENERATE: &str = "cargo xtask build generated ";

/// The hidden command of `atomos-manual-build` the product's generators
/// are handed to.
const HANDED: &str = "__generate";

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

/// The generator of the file of the tree's pins, the driver's own.
pub const PINS: &str = "pins";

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
    /// The file of the tree's pins, from the files that pin them.
    Pins,
}

impl Driver {
    /// Every one, in the order the driver runs them.
    pub const ALL: [Self; 5] = [
        Self::HostTools,
        Self::Dependencies,
        Self::DevelopmentMachine,
        Self::OraclesAsked,
        Self::Pins,
    ];

    /// Its word, as `cargo xtask build generated` takes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::HostTools => HOST_TOOLS,
            Self::Dependencies => DEPENDENCIES,
            Self::DevelopmentMachine => DEVELOPMENT_MACHINE,
            Self::OraclesAsked => ORACLES_ASKED,
            Self::Pins => PINS,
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
            Self::Pins => pins::LIST,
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
            Self::Pins => pinned(root, write),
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

atomos_error::error! {
    /// Why the generated files were not written or compared.
    #[derive(Debug)]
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
        /// The files the pins are written from could not be read.
        #[error("the files the pins are written from could not be read")]
        PinSources(#[source] crate::repository::Error),
        /// The file of the tree's pins could not be written from them.
        #[error("{} is not written: {}", pins::LIST, joined(.0))]
        Pins(Vec<atomos_conformance::Finding>),
        /// No thread could be started to read the crates on.
        #[error("no thread could be started to read the crates on")]
        Thread(#[source] std::io::Error),
        /// A program could not be started or waited for.
        #[error(transparent)]
        Program(#[from] atomos_syscall_process::supervision::Error),
        /// A test's files could not be listed.
        #[error(transparent)]
        Bless(#[from] bless::Error),
    }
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
    /// The tests that write files, each once, in the registry's order: one
    /// build of them all ([`Selection`]).
    pub tests: Selection,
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
    if !std::ptr::eq(command, &raw const atomos_task_grammar::bless::BUILD_GOLDEN)
        && !std::ptr::eq(
            command,
            &raw const atomos_task_grammar::bless::VALIDATE_GOLDEN,
        )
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
        tests: Selection::default(),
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
            Some(Writer::Test(test)) if !row.held => plan.tests = plan.tests.with(test),
            _ => plan.outside.push((row.path.clone(), row.generator.clone())),
        }
    }
    Ok(plan)
}

/// The tests that write files of the repository at `root`, as a run of
/// every row's command builds them ([`Plan::tests`]): the selection `cargo
/// xtask build golden` builds a test of too.
///
/// # Errors
///
/// The registry not read, or not in agreement with itself ([`plan`]).
pub fn selection(root: &Path) -> Result<Selection, Error> {
    let text = std::fs::read_to_string(root.join(REGISTRY)).map_err(Error::Unread)?;
    Ok(plan(&registered(&text), &Asked::default())?.tests)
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
    let page = tools::page(&tools::read_file(
        &root.join(atomos_conformance::tools::LIST),
    )?);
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
    held_or_written(root, oracles::asked::LIST, &list, write, lines_differ)
}

/// `ci/pins.tsv` of the repository at `root` held against the file of the
/// pins its working tree's sources write -- what a person changed and has
/// not yet staged among them: the toolchain's pin, the list of the host's
/// tools, Vale's installer and the crates' manifests -- and it written where
/// `write` and it is not.
///
/// # Errors
///
/// The sources not read, one of them refused or a word of theirs out of its
/// form, or the file not written.
pub fn pinned(root: &Path, write: bool) -> Result<Compared, Error> {
    let tree = crate::repository::working(root, &pins::PINNED_FROM).map_err(Error::PinSources)?;
    let text = pins::listed(&tree).map_err(Error::Pins)?;
    held_or_written(root, pins::LIST, &text, write, lines_differ)
}

/// The tests' programs, built together and recorded: none where the build
/// failed ([`bless::built`]).
pub(crate) type Built = Option<Vec<Recorded>>;

/// What runs the parts of a plan that start programs: the product's
/// generators, handed their words, the one build of the tests, and a test,
/// written or held.
pub(crate) struct Runners<'a> {
    /// `atomos-manual-build` with these words: whether it passed.
    pub(crate) product: &'a dyn Fn(&[OsString]) -> Result<bool, Error>,
    /// The tests' programs, built together and recorded: none where the
    /// build failed ([`bless::built`]).
    pub(crate) built: &'a dyn Fn(&Selection) -> Result<Built, Error>,
    /// The test, run as its program was recorded, with its files written
    /// where `true`: how it came out.
    pub(crate) test: &'a dyn Fn(&Test, &Recorded, bool) -> Result<Ran, Error>,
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
        held &= (runners.product)(&handed(asked.check, names))?;
    }
    let built = if plan.tests.tests().is_empty() {
        Some(Vec::new())
    } else {
        output.note(&format!(
            "the tests that write files built together: cargo test {}",
            plan.tests.words().join(" ")
        ));
        (runners.built)(&plan.tests)?
    };
    // Each test's program found before any runs: a test the build holds
    // none of stops the run before a file is written.
    let programs = built
        .as_deref()
        .map(|programs| {
            plan.tests
                .tests()
                .iter()
                .map(|test| bless::picked(programs, test))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    for (at, test) in plan.tests.tests().iter().enumerate() {
        let ran = match programs.as_ref().and_then(|programs| programs.get(at)) {
            Some(program) => (runners.test)(test, program, !asked.check)?,
            None => Ran::Unbuilt,
        };
        held &= ran.passed();
        let (outcome, said) = ran.said();
        output.outcome(outcome, &test.command(), &said);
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

/// `test`'s program, `program` as the one build recorded it, run as
/// [`bless::Test::started`] starts it where no binary it starts was built
/// again since ([`bless::unreplaced`]), with its files written where
/// `write`, said to `output` before it runs, its output and its errors the
/// caller's, and held to `within`: how it came out. A binary built again,
/// or a run past `within`, is the test's failure, said with its reason
/// ([`Ran::stopped`]), never the run's: the tests after it still run, and
/// what the run wrote is still listed.
///
/// # Errors
///
/// It could not be started or waited for, or the driver was asked to end.
fn ran(
    test: &Test,
    program: &Recorded,
    write: bool,
    within: std::time::Duration,
    output: &Output,
) -> Result<Ran, Error> {
    let program = match bless::unreplaced(program, test) {
        Ok(program) => test.started(program, write),
        Err(error) => return Ok(Ran::stopped(error)?),
    };
    output.note(&format!(
        "{}{}",
        if write { "ATOMOS_BLESS=1 " } else { "" },
        program.said()
    ));
    match program.run_in_place_within(within) {
        Ok(exit) => Ok(Ran::of(exit.success())),
        Err(error) => Ok(Ran::stopped(bless::Error::Program(error))?),
    }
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
    let built = |selection: &Selection| -> Result<Built, Error> {
        let driver = crate::programs::recorded::own_program().map_err(bless::Error::from)?;
        Ok(bless::built(Program::cargo(), &root, selection, &driver)?)
    };
    let test = |test: &Test, program: &Recorded, write: bool| -> Result<Ran, Error> {
        ran(test, program, write, bless::RUNNING, output)
    };
    let metadata = || licences(&root, &Program::cargo());
    let runners = Runners {
        product: &product,
        built: &built,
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
    use atomos_conformance::pins;
    use atomos_output::Output;

    use super::{
        Asked, Compared, Driver, Error, GENERATE, Licences, ORACLES_ASKED, PINS, Plan, Registered,
        Runners, Writer, asked, dependencies, development_machine, generated, handed, host_tools,
        listed_on, metadata, oracles_asked, pinned, plan, row_command,
    };
    use crate::bless::{Ran, Selection, Test};
    use crate::programs::recorded::Recorded;

    /// The registry of a test's own: a row of each kind.
    const ROWS: &str = "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\t[derived:]\twhy\n\
        docs/host-tools.md\tcargo xtask build generated host-tools\tci/tools.tsv\tthe page\n\
        docs/dependencies.md\tcargo xtask build generated dependencies\tci/dependencies.tsv\tthe tables\n\
        docs/development-machine.md\tcargo xtask build generated development-machine\tdocs/measurements/0527-one-ordinary-machine.md\tpart: tail\tthe figures\n\
        ci/oracles-asked.tsv\tcargo xtask build generated oracles-asked\tcrates/\tthe tests that ask\n\
        ci/pins.tsv\tcargo xtask build generated pins\tci/tools.tsv\tthe pins\n\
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
             development-machine --driver oracles-asked --driver pins"
        );
        assert_eq!(
            said(handed(true, &names(&["vocabulary", "s3"]))),
            "__generate verify --driver host-tools --driver dependencies --driver \
             development-machine --driver oracles-asked --driver pins vocabulary s3"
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
                tests: Selection::of([translations(), oracle()]),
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
                tests: Selection::default(),
                outside: Vec::new(),
                derived: Vec::new(),
            }
        );
        assert_eq!(
            named(&["vocabulary", "vocabulary"]),
            Plan {
                driver: Vec::new(),
                product: Some(names(&["vocabulary"])),
                tests: Selection::default(),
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
        assert_eq!(named(&[PINS]).driver, vec![Driver::Pins]);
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
             development-machine, oracles-asked, pins, requirements, vocabulary"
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
                       --driver oracles-asked --driver pins";

    /// The development machine's page of a test's own, its part written by
    /// hand and its mark.
    fn development_page() -> String {
        format!(
            "# The development machine\n\nBy hand.\n\n{}\n",
            crate::development_machine::GENERATED
        )
    }

    /// A workspace of a test's own: a repository of Git's, the registry,
    /// the list of the host's tools and Vale's installer from the
    /// repository, a workspace of no member and its lock, the development
    /// machine's page and its measurement, and the pages as they write them
    /// or not.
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
        std::fs::write(
            root.join("ci/install-vale.sh"),
            std::fs::read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../ci/install-vale.sh"
            ))
            .expect("the installer read"),
        )
        .expect("written");
    }

    /// Verifies: REQ-CI-727, REQ-CI-726, REQ-CI-6272. Technique:
    /// state-transition -- a run with the pages missing, written, held; a
    /// link in a page's place; the product passing and failing, a test
    /// passing and failing; every generator, and one named alone. Oracle:
    /// specification -- `validate` writes nothing and fails where a page
    /// differs; a write makes each page as its sources write it, in a
    /// link's place, never through it; the product is handed the driver's
    /// names and its verb; the tests are built once a run and each written
    /// or held; a failure of either is the run's; a generator named alone
    /// runs no test.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one run's transitions in order, each step beside what it holds"
    )]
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
        let builds = RefCell::new(Vec::new());
        let built = |selection: &Selection| -> Result<Option<Vec<Recorded>>, Error> {
            builds.borrow_mut().push(selection.words().join(" "));
            Ok(Some(built_programs()))
        };
        let test = |test: &Test, program: &Recorded, write: bool| -> Result<Ran, Error> {
            assert!(
                test.is(program),
                "{} handed {}",
                test.command(),
                program.program
            );
            tested
                .borrow_mut()
                .push(format!("{} {write}", test.package));
            Ok(Ran::of(*test_passes.borrow()))
        };
        let none = || -> Result<Licences, Error> { Ok(Licences::new()) };
        let runners = Runners {
            product: &product,
            built: &built,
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
        assert!(generated(root, &Asked::default(), &output, &runners).expect("ran"));
        assert!(host_tools(root, false).expect("compared").held());
        assert!(
            dependencies(root, &Licences::new(), false)
                .expect("compared")
                .held()
        );
        assert!(development_machine(root, false).expect("compared").held());
        assert!(oracles_asked(root, false).expect("compared").held());
        assert!(pinned(root, false).expect("compared").held());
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
                "a false", "p false", "a true", "p true", "a false", "p false"
            ]
        );
        // One build a run, of every test: each test's program picked from
        // it.
        assert_eq!(builds.borrow().as_slice(), [ONE_BUILD; 3]);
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
        assert_eq!(builds.borrow().len(), 5, "no build where no test runs");
    }

    /// The words of the one build of [`ROWS`]' tests: both packages, and
    /// both test targets.
    const ONE_BUILD: &str = "--all-features --message-format=json-render-diagnostics --package a \
                             --package p --test translations --test oracle";

    /// A program of `package` built from `target`, as the one build
    /// records it.
    fn built_of(package: &str, target: &str) -> Recorded {
        let mut program = Recorded::new(
            format!("/t/{package}/{}", target.replace('/', "-")),
            Vec::new(),
            format!("/t/{package}"),
            std::collections::BTreeMap::from([("CARGO_PKG_NAME".to_owned(), package.to_owned())]),
        );
        program.target = atomos_conformance::lists::identity::Target::of(target);
        program
    }

    /// The programs the one build of [`ROWS`]' tests records: each test's,
    /// and one no test names -- a library's unit tests cargo built as it
    /// builds `--lib` of every package.
    fn built_programs() -> Vec<Recorded> {
        vec![
            built_of("p", "lib/p"),
            built_of("a", "test/translations"),
            built_of("p", "test/oracle"),
        ]
    }

    /// Verifies: REQ-CI-6272. Technique: state-transition -- over the one
    /// build -- failed, and holding no program of a test. Oracle:
    /// specification -- a build that failed fails every test, none run,
    /// each said; a test whose program the build does not hold is refused
    /// by its name, before any is run.
    #[test]
    fn a_failed_build_fails_every_test_and_a_program_not_built_is_refused_by_its_test() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root);
        let (output, kept) = Output::kept(false);
        let passing = |_: &[OsString]| -> Result<bool, Error> { Ok(true) };
        let tested = RefCell::new(0);
        let test = |_: &Test, _: &Recorded, _: bool| -> Result<Ran, Error> {
            *tested.borrow_mut() += 1;
            Ok(Ran::Passed)
        };
        let none = || -> Result<Licences, Error> { Ok(Licences::new()) };
        let failed = |_: &Selection| -> Result<Option<Vec<Recorded>>, Error> { Ok(None) };
        let runners = Runners {
            product: &passing,
            built: &failed,
            test: &test,
            licences: &none,
        };
        assert!(!generated(root, &Asked::default(), &output, &runners).expect("ran"));
        assert_eq!(*tested.borrow(), 0);
        assert!(
            kept.status().contains(
                "\u{2717} cargo xtask build golden --package a --test translations: not run: the \
                 build of the tests failed\n"
            ),
            "{}",
            kept.status()
        );
        let without = |_: &Selection| -> Result<Option<Vec<Recorded>>, Error> {
            Ok(Some(vec![
                built_of("a", "test/translations"),
                built_of("p", "test/window"),
            ]))
        };
        let runners = Runners {
            built: &without,
            ..runners
        };
        // The second test's program missing: the first is not run either.
        let refused = generated(root, &Asked::default(), &output, &runners).expect_err("refused");
        assert_eq!(
            atomos_error::said(&refused),
            "the build of the tests that write files holds no program of `cargo xtask build \
             golden --ignored --package p --test oracle --only the_table`: cargo built its \
             package's test target of that name, or its library's unit tests for lib, from none"
        );
        assert_eq!(*tested.borrow(), 0);
    }

    /// Verifies: REQ-CI-6272. Technique: partition -- the registry of
    /// [`ROWS`], and none. Oracle: specification -- the tests `cargo xtask
    /// build golden` builds beside its own are the rows' tests a run of
    /// every row builds, each once, the held one and the generators not
    /// among them.
    #[test]
    fn the_selection_a_bless_builds_is_the_registry_s_tests() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        assert!(matches!(super::selection(root), Err(Error::Unread(_))));
        workspace(root);
        assert_eq!(
            super::selection(root).expect("read"),
            Selection::of([translations(), oracle()])
        );
    }

    /// A program of `package`'s target `target` as the one build recorded
    /// it: `/bin/sh` running `script` in `directory`, with `more` beside
    /// the package cargo names.
    fn planted_in(
        package: &str,
        target: &str,
        script: &str,
        directory: &std::path::Path,
        more: &[(String, String)],
    ) -> Recorded {
        let mut environment =
            std::collections::BTreeMap::from([("CARGO_PKG_NAME".to_owned(), package.to_owned())]);
        environment.extend(more.iter().cloned());
        let mut program = Recorded::new(
            "/bin/sh".to_owned(),
            vec!["-c".to_owned(), script.to_owned(), "sh".to_owned()],
            directory.display().to_string(),
            environment,
        );
        program.target = atomos_conformance::lists::identity::Target::of(target);
        program
    }

    /// The binary at `binary` replaced by another build's, a file of its
    /// own at the same path, as cargo links every build of a crate's
    /// binary to one path.
    fn built_again(binary: &std::path::Path) {
        let next = binary.with_extension("next");
        std::fs::write(&next, "another build").expect("written");
        atomos_syscall_process::replacement::moved(
            atomos_syscall_process::replacement::Name::path(&next),
            atomos_syscall_process::replacement::Name::path(binary),
            atomos_syscall_process::replacement::Existing::Replaced,
        )
        .expect("moved");
    }

    /// Verifies: REQ-CI-6272. Technique: state-transition -- a planted
    /// program that passes, one that fails, one whose binary was built
    /// again since it was recorded, one that runs past its bound, each run
    /// by `build generated`, in place, and by `build golden`, its output
    /// kept. Oracle: specification -- each run as it was recorded, its exit
    /// its verdict; the one whose binary was built again not started, and
    /// the one past its bound ended, each the test's failure with its
    /// reason, never the run's error; `build golden` relays what a failing
    /// test said; both runs come out alike.
    #[test]
    fn a_test_s_program_runs_as_recorded_and_its_own_stop_is_its_failure() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (output, kept) = Output::kept(false);
        let within = atomos_testkit::timeout::Timeout::Start.duration();
        let shell =
            |script: &str| planted_in("a", "test/translations", script, directory.path(), &[]);
        let test = translations();
        assert_eq!(
            super::ran(&test, &shell("exit 1"), false, within, &output).expect("ran"),
            Ran::Failed
        );
        assert!(
            !kept.status().contains("ATOMOS_BLESS=1"),
            "{}",
            kept.status()
        );
        let in_place = |program: &Recorded, within: std::time::Duration| {
            super::ran(&test, program, true, within, &output).expect("ran")
        };
        let by_hand = |program: &Recorded, within: std::time::Duration| {
            crate::bless::blessed(&test, program, within, &output).expect("ran")
        };
        let binary = directory.path().join("atomos");
        for run in [
            &in_place as &dyn Fn(&Recorded, std::time::Duration) -> Ran,
            &by_hand,
        ] {
            assert_eq!(run(&shell("exit 0"), within), Ran::Passed);
            assert_eq!(
                run(
                    &shell("printf 'said %s\\n' out; printf 'said %s\\n' err >&2; exit 1"),
                    within
                ),
                Ran::Failed
            );
            std::fs::write(&binary, "the build recorded").expect("written");
            let started = planted_in(
                "a",
                "test/translations",
                "exit 0",
                directory.path(),
                &[(
                    "CARGO_BIN_EXE_atomos".to_owned(),
                    binary.display().to_string(),
                )],
            );
            built_again(&binary);
            assert_eq!(
                run(&started, within),
                Ran::Stopped(format!(
                    "`cargo xtask build golden --package a --test translations` is not started: \
                     {} was built again since the build of the tests recorded it",
                    binary.display()
                ))
            );
            let overran = run(
                &shell("exec sleep 600"),
                std::time::Duration::from_millis(200),
            );
            assert!(
                matches!(&overran, Ran::Stopped(why) if why.ends_with("ran past its deadline of 0 s and was ended")),
                "{overran:?}"
            );
        }
        let status = kept.status();
        assert!(
            status.contains("ATOMOS_BLESS=1 /bin/sh -c exit 0 sh"),
            "{status}"
        );
        // What the failing test said, relayed by `build golden` alone (its
        // command, noted, does not say it whole): `build generated` ran it
        // in place, where it said it itself.
        for said in ["said out", "said err"] {
            assert_eq!(status.matches(said).count(), 1, "{status}");
        }
    }

    /// Verifies: REQ-CI-6272, REQ-CI-796. Technique: state-transition -- a
    /// run whose first test's binary was built again since the build, the
    /// second test writing a file. Oracle: specification -- the first test
    /// fails with its reason, the second still runs, and what it wrote is
    /// listed in `target/bless/written.tsv`, the list a build machine's
    /// files are brought back by (decision 0252).
    #[test]
    fn a_test_stopped_mid_run_leaves_the_others_run_and_the_list_written() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root);
        let (output, kept) = Output::kept(false);
        let binary = root.join("target/atomos");
        std::fs::create_dir_all(root.join("target")).expect("made");
        std::fs::write(&binary, "the build recorded").expect("written");
        let programs = vec![
            planted_in(
                "a",
                "test/translations",
                "exit 0",
                root,
                &[(
                    "CARGO_BIN_EXE_atomos".to_owned(),
                    binary.display().to_string(),
                )],
            ),
            planted_in(
                "p",
                "test/oracle",
                "printf 'the oracle' > written-by-the-oracle.txt",
                root,
                &[],
            ),
        ];
        built_again(&binary);
        let passing = |_: &[OsString]| -> Result<bool, Error> { Ok(true) };
        let built =
            |_: &Selection| -> Result<Option<Vec<Recorded>>, Error> { Ok(Some(programs.clone())) };
        let test = |test: &Test, program: &Recorded, write: bool| -> Result<Ran, Error> {
            super::ran(
                test,
                program,
                write,
                atomos_testkit::timeout::Timeout::Start.duration(),
                &output,
            )
        };
        let none = || -> Result<Licences, Error> { Ok(Licences::new()) };
        let runners = Runners {
            product: &passing,
            built: &built,
            test: &test,
            licences: &none,
        };
        assert!(!super::listed_around(root, &Asked::default(), &output, &runners).expect("ran"));
        assert!(
            kept.status().contains(
                "\u{2717} cargo xtask build golden --package a --test translations: `cargo xtask \
                 build golden --package a --test translations` is not started: "
            ),
            "{}",
            kept.status()
        );
        assert_eq!(
            std::fs::read_to_string(root.join("written-by-the-oracle.txt")).expect("written"),
            "the oracle"
        );
        let list = std::fs::read_to_string(root.join(crate::bless::LIST)).expect("listed");
        assert!(
            list.lines()
                .any(|line| line.ends_with("\twritten-by-the-oracle.txt")),
            "{list}"
        );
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
        let never = |_: &[OsString]| -> Result<bool, Error> { Ok(true) };
        let unbuilt = |_: &Selection| -> Result<Option<Vec<Recorded>>, Error> { Ok(None) };
        let untested = |_: &Test, _: &Recorded, _: bool| -> Result<Ran, Error> { Ok(Ran::Passed) };
        let none = || -> Result<Licences, Error> { Ok(Licences::new()) };
        let runners = Runners {
            product: &never,
            built: &unbuilt,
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

    /// Verifies: REQ-CI-6248. Technique: state transition (no file, the file
    /// written and held; the toolchain raised and a crate beneath its domain's
    /// place adopting a release, neither staged, the file written again; a
    /// second run writing nothing; Vale's installer pinning another release,
    /// the file left as it was; a root that is no repository). Oracle:
    /// specification -- the file is the one C-PINS-1 derives from the working
    /// tree's sources, and the command the rule names is the generator's.
    #[test]
    fn the_pins_are_written_from_the_working_tree_s_sources() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root);
        let file = root.join(pins::LIST);
        std::fs::write(
            root.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.101.0\"\n",
        )
        .expect("written");
        assert!(!pinned(root, true).expect("written").held());
        let written = std::fs::read_to_string(&file).expect("read");
        assert!(
            written.starts_with("# @generated by `cargo xtask build generated pins`")
                && written.contains("\ntoolchain\trust\t1.101.0\n")
                && written.contains("\ncargo\tcargo-deny\t"),
            "{written}"
        );
        assert!(pinned(root, false).expect("compared").held());
        std::fs::write(
            root.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.102.0\"\n",
        )
        .expect("written");
        std::fs::create_dir_all(root.join("crates/tools/atomos-a")).expect("made");
        std::fs::write(
            root.join("crates/tools/atomos-a/Cargo.toml"),
            "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos.origin]\nkind = \
             \"adopted\"\n\n[[package.metadata.atomos.origin.upstream]]\nchecksum = \
             \"0000000000000000000000000000000000000000000000000000000000000000\"\nfollows = \
             \"1.1.7\"\nlicence = \"MIT\"\nname = \"rustix\"\nsource = \"crates.io\"\nversion \
             = \"1.1.7\"\n",
        )
        .expect("written");
        assert!(!pinned(root, false).expect("compared").held());
        // Written again, and a second run writes nothing, as `cargo xtask
        // build generated --settled` asks of every generator (REQ-CI-796; held end
        // to end by atomos-xtask's tests/fold.rs).
        assert!(!pinned(root, true).expect("written").held());
        assert!(pinned(root, true).expect("nothing left to write").held());
        let written = std::fs::read_to_string(&file).expect("read");
        assert!(
            written.contains("\ntoolchain\trust\t1.102.0\n")
                && written.ends_with(
                    "\nadopted\trustix\t1.1.7\tchecksum: \
                     0000000000000000000000000000000000000000000000000000000000000000\n"
                ),
            "{written}"
        );
        std::fs::write(
            root.join(pins::vale::SCRIPT),
            "VERSION=3.0.0\nSHA256=0000000000000000000000000000000000000000000000000000000000000000\n\
             URL=\"https://example.org/vale-${VERSION}.tar.gz\"\n",
        )
        .expect("written");
        let before = std::fs::read(&file).expect("read");
        let unwritten = pinned(root, true).expect_err("not written");
        assert!(matches!(unwritten, Error::Pins(_)), "{unwritten:?}");
        assert!(
            atomos_error::said(&unwritten).starts_with(
                "ci/pins.tsv is not written: ci/install-vale.sh:0:0: pins vale 3.0.0, and \
                 ci/tools.tsv pins vale "
            ),
            "{}",
            atomos_error::said(&unwritten)
        );
        assert_eq!(
            std::fs::read(&file).expect("read"),
            before,
            "nothing written"
        );
        assert!(matches!(
            pinned(&root.join("absent"), false),
            Err(Error::PinSources(_))
        ));
        // The rule's command is the generator's.
        assert_eq!(pins::GENERATOR, format!("{GENERATE}{PINS}"));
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

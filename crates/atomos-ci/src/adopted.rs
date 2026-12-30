// SPDX-License-Identifier: Apache-2.0

//! Adopted code's advisories, judged as the tree holds them and offline: a
//! job of the driver's own that the legacy `deps` stage starts (decision
//! 0125 §6, changed 2026-12-22 and 2026-12-24; decision 0200, "new checks
//! are written only in Rust").
//!
//! Adopted code is another project's code taken into a crate of atomos's own
//! and held to the whole standard there (decisions 0125 and 0149). What it
//! follows is a fact of its manifest alone: `[package.metadata.atomos.origin]`
//! declares the crate `adopted` and names each upstream, the version taken
//! and the version followed and, for a crates.io release, that `.crate`'s
//! SHA-256. The register here is derived from the manifests
//! ([`atomos_conformance::origin::adoptions`]), each read by the one reader
//! of the declaration ([`atomos_cargo_workspace::origin`]);
//! whether the declaration, the crate's `ATTRIBUTION.md` and the upstream
//! files `ci/adopted/` keeps agree is stage 1's conformance rule C-ORIGIN-1.
//! The stage asks three questions of the tree at `ROOT`, through the
//! internal command `__adopted` ([`ADOPTED`]); the last two are answered a
//! line `FAIL`, `NOTE` or `SKIP` each, a tab, what was found:
//!
//! - `cargo xtask __adopted lock ROOT`: a `Cargo.lock` of the releases the
//!   code is judged by -- each crates.io release followed, and for an
//!   upstream followed at a Git commit the crates.io release it names as
//!   published nearest below it -- for cargo audit to read against the
//!   run's advisory snapshot, and for a gate host's snapshot to keep the
//!   index entries of;
//! - `cargo xtask __adopted unjudged ROOT [INDEX]`: what the run's
//!   advisory snapshot cannot judge, a line `SKIP` naming the crates --
//!   every crate of the lock where no snapshot is current (no `INDEX`),
//!   and where one is, each release followed whose version no crates.io
//!   index entry in `INDEX`, the snapshot's registry, holds
//!   ([`crate::snapshot::index::unkept`]): whether upstream yanked it is
//!   not known there. Unjudged is never a pass: the stage's skip, which a
//!   strict run refuses and `ci/skips-allowed.tsv` judges. Each upstream
//!   followed at a Git commit is a line `NOTE`: no advisory database names
//!   a commit, so it is judged by the release it names as published nearest
//!   below the commit, or not at all where it names none, and the upstream
//!   watch reads its repository for what came after (`atomos-watch`, a program of its own);
//! - `cargo xtask __adopted advisories ROOT REPORT`: cargo audit's JSON
//!   report on that lock. A vulnerability or an unsound advisory against a
//!   release the code is judged by fails, unless a row of
//!   `ci/adopted-advisories.tsv` clears it and holds -- its fix taken over
//!   in a commit of the history up to HEAD that changes the adopting crate,
//!   or its file one the crate does not follow. An unmaintained advisory or
//!   a notice is a note: adopted code is atomos's own and maintained here.
//!   A version followed that upstream yanked -- read from crates.io's index
//!   entries the snapshot keeps -- fails, and no row clears it; a release
//!   only nearest below a commit followed is a note where yanked, since the
//!   commit is not withdrawn with it.
//!
//! One question more is asked of an upstream release by whoever reads one,
//! a person, and by no stage -- the upstream watch holds the same files to
//! each release itself:
//!
//! - `cargo xtask component verify --upstream NAME --checksums FILE`
//!   ([`VERIFY`]), in the repository found upward from the working
//!   directory: the files `ci/adopted/<NAME>.sha256` keeps, held to `FILE`
//!   -- the upstream's files at a release or commit, as `sha256sum` writes
//!   them over its tree, read by the same reader -- a line `FAIL` each kept
//!   file the release changed or lacks, and a line `NOTE` saying how many
//!   are as kept. A path outside the upstream's root, in either record, is
//!   refused before anything is compared.
//!
//! Nothing here asks the network: the same tree, read against the same
//! snapshot, has the same verdict on any day. A newer upstream release is a
//! dated work item of the scheduled upstream watch (`atomos-watch`, a program of its own),
//! never a failure of the tree. The status: 0 nothing failed, 1 a `FAIL` line said,
//! 2 what is judged could not be read, 3 a usage error.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_arguments::{
    Argument, Arity, Command, Example, Flag, Invocation, Kind, Operand, Relation,
};
use atomos_cargo_workspace::origin::Source;
use atomos_conformance::origin::Adoption;
use atomos_conformance::origin::sums::Unlike;
use atomos_output::Output;
use serde::Deserialize;

use crate::task::grammar::PARTLY_EXITS;
use crate::task::{Misread, operand, operands, required};

/// `--upstream`: an upstream crate adopted code follows, by its name.
pub static UPSTREAM: Flag = Flag::long(
    "upstream",
    "the upstream meant, by its name: component verify's, the crate whose kept files are held, as \
     ci/adopted/NAME.sha256 names it; component confirm's, the upstream of the watch's item",
)
.takes(Argument::new("NAME", Kind::Text).read_as::<String>());

/// `--checksums`: an upstream release's files and their sums.
pub static CHECKSUMS: Flag = Flag::long(
    "checksums",
    "the upstream release's files and their SHA-256 sums, as sha256sum writes them over its tree",
)
.takes(Argument::new("FILE", Kind::Path));

/// `component verify`: an upstream release's files held to those kept.
pub static VERIFY: Command = Command {
    description: "In the repository found upward from the working directory: each file \
                  ci/adopted/NAME.sha256 keeps that the release changed or lacks, a line FAIL \
                  each, and a line NOTE saying how many are as kept. Exit 1 where one is not, \
                  2 where either record cannot be read or names a path outside the upstream's \
                  root.",
    flags: &[&UPSTREAM, &CHECKSUMS],
    relations: &[
        Relation::AtLeastOne(&[&UPSTREAM]),
        Relation::AtLeastOne(&[&CHECKSUMS]),
    ],
    examples: &[Example {
        line: "cargo xtask component verify --upstream rustix --checksums rustix-1.1.8.sha256",
        says: "whether rustix 1.1.8 changed a file atomos follows",
    }],
    exits: PARTLY_EXITS,
    ..Command::named(
        "verify",
        "Hold the files adopted code follows to an upstream release's",
    )
};

/// The noun `component`.
pub static COMPONENT: Command = Command {
    description: "Adopted code is another project's code taken into a crate of atomos's own \
                  and held to the whole standard there (decisions 0125 and 0149); what it \
                  follows is a fact of its manifest alone.",
    commands: &[&crate::schedule::CONFIRM, &VERIFY],
    ..Command::named(
        "component",
        "Foreign code atomos builds in, and the releases it follows",
    )
};

/// The tree whose adopted code is judged.
const ROOT: Operand = Operand::new(
    Argument::new("ROOT", Kind::Path),
    Arity::One,
    "the tree whose adopted code is judged",
);

/// `__adopted lock`: the releases judged by, as a lock.
pub static LOCK: Command = Command {
    operands: &[ROOT],
    exits: PARTLY_EXITS,
    ..Command::named(
        "lock",
        "Write a lock of the releases adopted code is judged by",
    )
};

/// `__adopted unjudged`: what the run's advisory snapshot cannot judge.
pub static UNJUDGED: Command = Command {
    operands: &[
        ROOT,
        Operand::new(
            Argument::new("INDEX", Kind::Path),
            Arity::Optional,
            "the current advisory snapshot's registry, where one is",
        ),
    ],
    exits: PARTLY_EXITS,
    ..Command::named(
        "unjudged",
        "Name what the run's advisory snapshot cannot judge",
    )
};

/// `__adopted advisories`: cargo audit's report judged.
pub static ADVISORIES: Command = Command {
    operands: &[
        ROOT,
        Operand::new(
            Argument::new("REPORT", Kind::Path),
            Arity::One,
            "cargo audit's JSON report on the lock",
        ),
    ],
    exits: PARTLY_EXITS,
    ..Command::named("advisories", "Judge cargo audit's report on adopted code")
};

/// `__adopted`: the `deps` stage's questions.
pub static ADOPTED: Command = Command {
    shown: false,
    commands: &[&LOCK, &UNJUDGED, &ADVISORIES],
    ..Command::named(
        "__adopted",
        "Answer the deps stage's questions of adopted code",
    )
};

/// What `component` or `__adopted` is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// An upstream's files that repository keeps, held to a release's.
    Compare {
        /// The upstream, by its name.
        upstream: String,
        /// The release's files and their sums.
        release: PathBuf,
    },
    /// The lock of the releases the tree at the root is judged by.
    Lock(PathBuf),
    /// What the snapshot cannot judge of the tree at the root, given the
    /// registry of the current one.
    Unjudged(PathBuf, Option<PathBuf>),
    /// cargo audit's report judged for the tree at the root.
    Advisories(PathBuf, PathBuf),
}

/// What the command line `invocation` reads asks of `component` or
/// `__adopted`.
///
/// # Errors
///
/// [`Misread`], a fault of the tree.
pub fn asked(invocation: &Invocation) -> Result<Asked, Misread> {
    let command = invocation.command();
    Ok(if std::ptr::eq(command, &raw const VERIFY) {
        Asked::Compare {
            upstream: required(invocation, &UPSTREAM)?,
            release: required(invocation, &CHECKSUMS)?,
        }
    } else if std::ptr::eq(command, &raw const LOCK) {
        Asked::Lock(operand(invocation, 0)?)
    } else if std::ptr::eq(command, &raw const UNJUDGED) {
        Asked::Unjudged(
            operand(invocation, 0)?,
            operands(invocation, 1)?.into_iter().next(),
        )
    } else {
        Asked::Advisories(operand(invocation, 0)?, operand(invocation, 1)?)
    })
}

/// The command of `component` or `__adopted` `invocation` names, run:
/// what was found, a line each on `output`'s standard output, and the
/// status.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    Ok(answered(&asked(invocation)?, repository_here, output))
}

/// The repository found upward from the working directory.
///
/// # Errors
///
/// The working directory could not be read, or is in no repository.
fn repository_here() -> Result<PathBuf, Error> {
    let here = std::env::current_dir().map_err(Error::Here)?;
    crate::repository::root(&here).map_err(Error::Unrooted)
}

/// The status of a question whose record or report could not be read: no
/// pass, and no finding either.
pub const UNREADABLE: u8 = 2;

/// The kinds of advisory that say nothing of adopted code's own soundness:
/// its upstream's upkeep, and notices.
const MAINTAINED_HERE: [&str; 2] = ["unmaintained", "notice"];

/// The kind cargo audit says a release upstream withdrew under: no advisory.
const YANKED: &str = "yanked";

/// The registry every version followed is a release of, as a lock names it.
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// The table of how advisories against adopted code were read.
const EXEMPTIONS: &str = "ci/adopted-advisories.tsv";

/// Where the members are, a directory each.
const MEMBERS: &str = "crates";

/// Why what is judged could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file could not be read.
    #[error("{} could not be read", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A line of a table is not in its form: a line that says nothing
    /// checkable clears nothing.
    #[error("{file}: {line:?} {why}")]
    Malformed {
        /// The table.
        file: String,
        /// The line.
        line: String,
        /// What is wrong with it.
        why: String,
    },
    /// A table's header does not declare the columns its rows are read by.
    #[error("{file} does not declare the columns its rows are read by")]
    Columns {
        /// The table.
        file: String,
        /// What it declares instead.
        #[source]
        source: atomos_tsv::Undeclared,
    },
    /// cargo audit wrote no report.
    #[error("{} is empty: cargo audit wrote no report (its error is above)", path.display())]
    NoReport {
        /// Where the report was to be.
        path: PathBuf,
    },
    /// The report is not cargo audit's.
    #[error("{} is no cargo audit JSON report", path.display())]
    Report {
        /// The report.
        path: PathBuf,
        /// Why, by kind and place, never by what it held (CONTRIBUTING §6).
        #[source]
        source: crate::json::Unparsed,
    },
    /// Git could not say whether a row's commit holds.
    #[error("Git could not be asked of a row's commit")]
    Git(#[from] crate::repository::Error),
    /// The working directory could not be read.
    #[error("the working directory could not be read")]
    Here(#[source] std::io::Error),
    /// The working directory is in no repository.
    #[error("the working directory is in no repository")]
    Unrooted(#[source] crate::repository::Error),
    /// A member's manifest declares no origin that can be read.
    #[error("the register of adopted code could not be derived")]
    Undeclared(#[from] atomos_conformance::origin::Error),
    /// What names an upstream is no upstream's name.
    #[error("{0:?} is no upstream's name: lower-case letters, digits, - and _")]
    Unnamed(String),
    /// A file of upstream files kept is out of its form.
    #[error("{file} is out of its form")]
    Unkept {
        /// The file.
        file: String,
        /// Its first line out of its form.
        #[source]
        error: atomos_conformance::origin::sums::Error,
    },
}

/// A line of what was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// What fails the stage.
    Fail(String),
    /// What the stage says, and does not fail.
    Note(String),
    /// What the stage could not judge: its skip, never a pass.
    Skip(String),
}

impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fail(text) => write!(formatter, "FAIL\t{text}"),
            Self::Note(text) => write!(formatter, "NOTE\t{text}"),
            Self::Skip(text) => write!(formatter, "SKIP\t{text}"),
        }
    }
}

/// A row of the register: a crates.io release adopted code is judged by, as
/// the adopting crate's manifest declares it -- the release it follows, or,
/// for code that follows a Git commit, the release its upstream published
/// nearest below that commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The adopting crate's directory.
    pub directory: String,
    /// The upstream crate.
    pub upstream: String,
    /// The version its code was taken from.
    pub version: String,
    /// The release its code is judged by: the one it follows now, or the
    /// one nearest below the commit it follows.
    pub follows: String,
    /// The SHA-256 of that release's `.crate` file.
    pub checksum: String,
    /// The Git commit its code follows, where the release is only the one
    /// nearest below it; `None` where the code follows the release itself.
    pub commit: Option<String>,
}

impl Row {
    /// What the row's crate follows, as a finding says it: `rustix 1.1.7`,
    /// or `smithay at c1328901, its release 0.7.0 the nearest below`.
    fn followed(&self) -> String {
        match &self.commit {
            None => format!("{} {}", self.upstream, self.follows),
            Some(commit) => format!(
                "{} at {commit}, its release {} the nearest below",
                self.upstream, self.follows
            ),
        }
    }
}

/// How a row of `ci/adopted-advisories.tsv` says an advisory was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// Its fix was taken over into the adopting crate.
    Taken,
    /// The upstream file it is in is not in the adopted copy.
    Absent,
}

/// A row of `ci/adopted-advisories.tsv`: what clears one advisory against
/// one adopting crate, said so that it can be checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exemption {
    /// The advisory's identifier.
    pub advisory: String,
    /// The adopting crate's directory.
    pub directory: String,
    /// The day it was read.
    pub read: String,
    /// How it was read.
    pub way: Way,
    /// The upstream release or commit of the fix, or the upstream file left
    /// out.
    pub upstream: String,
    /// The commit of atomos's that took the fix over; `-` for a file left
    /// out.
    pub ours: String,
    /// Why, in a line.
    pub reason: String,
}

/// The rows of `ci/adopted-advisories.tsv`, by advisory and adopting crate.
pub type Exemptions = BTreeMap<(String, String), Exemption>;

/// The upstream files each upstream crate's code is followed in: each path
/// and its SHA-256, by upstream crate.
pub type Kept = BTreeMap<String, BTreeMap<String, String>>;

/// What says why a commit is not one of this history that changes a
/// directory, or `None` where it is: a row's fix taken over, checked.
pub type Landed<'a> = dyn FnMut(&str, &str) -> Result<Option<String>, Error> + 'a;

/// cargo audit's JSON report, as far as it is read here.
#[derive(Debug, Deserialize)]
pub struct Report {
    database: Database,
    vulnerabilities: Vulnerabilities,
    warnings: BTreeMap<String, Vec<Audited>>,
}

/// The advisory database a report was read against.
#[derive(Debug, Deserialize)]
struct Database {
    #[serde(rename = "advisory-count")]
    advisory_count: u64,
}

/// A report's vulnerabilities.
#[derive(Debug, Deserialize)]
struct Vulnerabilities {
    list: Vec<Audited>,
}

/// An advisory that names a package of the lock.
#[derive(Debug, Deserialize)]
struct Audited {
    package: Package,
    advisory: Option<Advisory>,
    versions: Option<Versions>,
}

impl Audited {
    /// The advisory's identifier, or what says it has none.
    fn identifier(&self) -> &str {
        self.advisory
            .as_ref()
            .and_then(|advisory| advisory.id.as_deref())
            .unwrap_or("an advisory without an identifier")
    }

    /// The advisory's title, or what says it has none.
    fn title(&self) -> &str {
        self.advisory
            .as_ref()
            .and_then(|advisory| advisory.title.as_deref())
            .unwrap_or("no title")
    }

    /// The releases the advisory says are patched, or `none`.
    fn patched(&self) -> String {
        self.versions
            .as_ref()
            .and_then(|versions| versions.patched.as_ref())
            .filter(|patched| !patched.is_empty())
            .map_or_else(|| "none".to_owned(), |patched| patched.join(", "))
    }
}

/// A package of the lock.
#[derive(Debug, Deserialize)]
struct Package {
    name: String,
    version: String,
}

/// What an advisory says of itself.
#[derive(Debug, Deserialize)]
struct Advisory {
    id: Option<String>,
    title: Option<String>,
}

/// The versions an advisory says are patched.
#[derive(Debug, Deserialize)]
struct Versions {
    patched: Option<Vec<String>>,
}

/// `asked` answered, as the watch, a person or the legacy `deps` stage asks
/// it: what was found, a line each on standard output, and the status;
/// `here` finds the repository a question of the working directory's is
/// of.
fn answered(
    asked: &Asked,
    here: impl FnOnce() -> Result<PathBuf, Error>,
    output: &Output,
) -> ExitCode {
    let judged = match asked {
        Asked::Compare { upstream, release } => {
            here().and_then(|root| compared(&root, upstream, release))
        }
        Asked::Lock(root) => locked(root).map(|text| {
            output.answer(&text);
            Vec::new()
        }),
        Asked::Unjudged(root, index) => {
            adopted(root).map(|adoptions| unjudged(&adoptions, index.as_deref()))
        }
        Asked::Advisories(root, report) => judged_advisories(root, report),
    };
    match judged {
        Ok(found) => {
            let mut text = String::new();
            for line in &found {
                text.push_str(&line.to_string());
                text.push('\n');
            }
            output.answer(&text);
            if found.iter().any(|line| matches!(line, Finding::Fail(_))) {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::from(UNREADABLE)
        }
    }
}

/// The register of the tree at `root`: every crates.io release an adopted
/// crate's manifest declares it follows ([`rows`] of [`adopted`]).
///
/// # Errors
///
/// The members could not be listed, or a manifest could not be read or
/// declares no origin that can be read.
pub fn register(root: &Path) -> Result<Vec<Row>, Error> {
    adopted(root).map(|adoptions| rows(&adoptions))
}

/// The register's rows of `adoptions`, in their order: each crates.io
/// release followed, and each crates.io release a Git upstream followed at
/// a commit names as published nearest below it.
#[must_use]
pub fn rows(adoptions: &[Adoption]) -> Vec<Row> {
    adoptions
        .iter()
        .filter_map(|adoption| {
            let upstream = &adoption.upstream;
            let checksum = upstream.checksum()?.to_owned();
            let follows = upstream.follows()?.to_owned();
            let (follows, commit) = match upstream.published() {
                Some(published) => (published.to_owned(), Some(follows)),
                None => (follows, None),
            };
            Some(Row {
                directory: adoption.directory.clone(),
                upstream: upstream.name().to_owned(),
                version: upstream.version().to_owned(),
                follows,
                checksum,
                commit,
            })
        })
        .collect()
}

/// Every upstream every adopted crate of the tree at `root` declares,
/// derived from the members' manifests, wherever a crate lies -- directly
/// in `crates/` or beneath its place -- by the one reader of the
/// declaration, in the order of the crates' directories.
///
/// # Errors
///
/// The members could not be listed, or a manifest could not be read or
/// declares no origin that can be read.
pub fn adopted(root: &Path) -> Result<Vec<Adoption>, Error> {
    let manifests = manifests(root)?;
    Ok(atomos_conformance::origin::adoptions(
        manifests
            .iter()
            .map(|(name, text)| (name.as_str(), text.as_str())),
    )?)
}

/// The manifests of the members of the checkout at `root`, each by its
/// path from the root and its text, in the order of their paths.
///
/// # Errors
///
/// A folder could not be listed, or a manifest could not be read.
pub fn manifests(root: &Path) -> Result<Vec<(String, String)>, Error> {
    let mut manifests = Vec::new();
    manifests_beneath((&root.join(MEMBERS), MEMBERS), &mut manifests)?;
    Ok(manifests)
}

/// The manifests of the crates beneath `directory`, named `name` from the
/// root, into `manifests`, each by its path from the root and its text, in
/// the order of their paths: a folder that holds a `Cargo.toml` is a crate,
/// its manifest read -- one that cannot be read an error, never a crate
/// left out of the register -- and one that holds none is descended into,
/// so that a crate is found wherever it lies, directly in `crates/` before
/// the repository's move and beneath its place after it (roadmap M3.82).
///
/// # Errors
///
/// A folder could not be listed, or a manifest could not be read.
fn manifests_beneath(
    (directory, name): (&Path, &str),
    manifests: &mut Vec<(String, String)>,
) -> Result<(), Error> {
    let unread = |source| Error::Read {
        path: directory.to_owned(),
        source,
    };
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(directory).map_err(unread)? {
        let entry = entry.map_err(unread)?;
        entries.push((
            entry.path(),
            entry.file_name().to_string_lossy().into_owned(),
        ));
    }
    entries.sort();
    for (path, folder) in entries.into_iter().filter(|(path, _)| path.is_dir()) {
        let manifest = path.join("Cargo.toml");
        let named = format!("{name}/{folder}");
        if manifest.symlink_metadata().is_ok() {
            manifests.push((format!("{named}/Cargo.toml"), read_file(&manifest)?));
        } else {
            manifests_beneath((&path, &named), manifests)?;
        }
    }
    Ok(())
}

/// The upstream files a `.sha256` file keeps, read from `text`, the file
/// `file`, by the one reader of the format
/// ([`atomos_conformance::origin::sums::read`]).
///
/// # Errors
///
/// A line that is no SHA-256, two spaces and a path, or that names a path
/// twice.
pub fn kept(text: &str, file: &str) -> Result<BTreeMap<String, String>, Error> {
    atomos_conformance::origin::sums::read(text)
        .map(|kept| {
            kept.into_iter()
                .map(|(path, kept_file)| (path, kept_file.digest))
                .collect()
        })
        .map_err(|error| Error::Unkept {
            file: file.to_owned(),
            error,
        })
}

/// `value` as a TOML string, whatever it holds: a field of a declaration
/// written into a lock never ends its own value or starts another.
#[must_use]
pub fn quoted(value: &str) -> String {
    toml::Value::String(value.to_owned()).to_string()
}

/// A `Cargo.lock` of the versions `rows` follow, for cargo audit to judge:
/// each release once, however many crates follow it, each field
/// [`quoted`].
#[must_use]
pub fn lock(rows: &[Row]) -> String {
    let packages: BTreeSet<String> = rows
        .iter()
        .map(|row| {
            format!(
                "\n[[package]]\nname = {}\nversion = {}\nsource = \"{CRATES_IO}\"\nchecksum = {}\n",
                quoted(&row.upstream),
                quoted(&row.follows),
                quoted(&row.checksum)
            )
        })
        .collect();
    format!(
        "version = 4\n{}",
        packages.into_iter().collect::<Vec<_>>().concat()
    )
}

/// The `Cargo.lock` of the versions the adopted code of the checkout at
/// `root` follows ([`lock`] of its [`register`]): what cargo audit judges,
/// and the crates whose index entries the advisory snapshot keeps.
///
/// # Errors
///
/// The register could not be derived.
pub fn locked(root: &Path) -> Result<String, Error> {
    register(root).map(|rows| lock(&rows))
}

/// The rows of `ci/adopted-advisories.tsv`, read from `text`.
///
/// # Errors
///
/// A row of any other shape than the table's, or a second row for the same
/// advisory and crate: a row that says nothing checkable clears nothing;
/// and a header that does not declare the table's columns.
pub fn exemptions(text: &str) -> Result<Exemptions, Error> {
    let mut rows = Exemptions::new();
    for line in records(text) {
        let [advisory, directory, read, way, upstream, ours, reason] = EXEMPTIONS_FORM
            .row(line)
            .map_err(|misfit| malformed(EXEMPTIONS, line, atomos_error::said(&misfit)))?;
        let way = match way {
            "taken" if is_commit(ours) => Way::Taken,
            "taken" => {
                return Err(malformed(
                    EXEMPTIONS,
                    line,
                    "names no upstream release or commit, or no commit of atomos's, for a fix taken over"
                        .to_owned(),
                ));
            }
            "absent" if is_upstream_file(upstream) && ours == "-" => Way::Absent,
            "absent" => {
                return Err(malformed(
                    EXEMPTIONS,
                    line,
                    "names no upstream file, a path from its root, with `-` for atomos's commit, for a file left out"
                        .to_owned(),
                ));
            }
            other => {
                return Err(malformed(
                    EXEMPTIONS,
                    line,
                    format!("says {other:?}, neither `taken` nor `absent`"),
                ));
            }
        };
        let wrong = if !is_advisory(advisory) {
            Some(format!("names {advisory:?}, no advisory's identifier"))
        } else if !is_date(read) {
            Some(format!("dates it {read:?}, no date"))
        } else {
            None
        };
        if let Some(why) = wrong {
            return Err(malformed(EXEMPTIONS, line, why));
        }
        let key = (advisory.to_owned(), directory.to_owned());
        if rows.contains_key(&key) {
            return Err(malformed(
                EXEMPTIONS,
                line,
                format!("is a second row for {advisory} and {directory}"),
            ));
        }
        rows.insert(
            key,
            Exemption {
                advisory: advisory.to_owned(),
                directory: directory.to_owned(),
                read: read.to_owned(),
                way,
                upstream: upstream.to_owned(),
                ours: ours.to_owned(),
                reason: reason.to_owned(),
            },
        );
    }
    EXEMPTIONS_FORM
        .declared(text)
        .map_err(|undeclared| Error::Columns {
            file: EXEMPTIONS.to_owned(),
            source: undeclared,
        })?;
    Ok(rows)
}

/// The columns of a row of [`EXEMPTIONS`], as its header declares them.
const EXEMPTIONS_FORM: atomos_tsv::Form<7> = atomos_tsv::Form::new([
    "advisory", "crate", "read", "kind", "upstream", "commit", "why",
]);

/// cargo audit's JSON report, `text`, read from `path`.
///
/// # Errors
///
/// An empty file -- cargo audit wrote none -- or one that is no report of
/// cargo audit's.
pub fn report(text: &str, path: &Path) -> Result<Report, Error> {
    if text.trim().is_empty() {
        return Err(Error::NoReport {
            path: path.to_owned(),
        });
    }
    atomos_json::from_str(text).map_err(|source| Error::Report {
        path: path.to_owned(),
        source: crate::json::Unparsed::of(&source),
    })
}

/// Each crate of `followers` that follows the release `name` `version` an
/// advisory names: its directory, what it follows, and whether that is a
/// commit the release is only nearest below; one of no crate where the
/// register names none.
fn named_by(
    followers: &BTreeMap<(&str, &str), Vec<&Row>>,
    name: &str,
    version: &str,
) -> Vec<(String, String, bool)> {
    followers.get(&(name, version)).map_or_else(
        || {
            vec![(
                "no crate the register names".to_owned(),
                format!("{name} {version}"),
                false,
            )]
        },
        |crates| {
            crates
                .iter()
                .map(|row| (row.directory.clone(), row.followed(), row.commit.is_some()))
                .collect()
        },
    )
}

/// What a yank of the release the crate at `directory` is judged by means:
/// a failure no advisory and no row can clear, the release withdrawn
/// whatever was read of it -- or, where the crate follows a commit the
/// release is only nearest below (`at_commit`), a note, since the commit is
/// not withdrawn with it.
fn yanked(directory: &str, followed: &str, at_commit: bool) -> Finding {
    if at_commit {
        Finding::Note(format!(
            "{directory} follows {followed}, which upstream yanked: the commit followed is not withdrawn with it; read why"
        ))
    } else {
        Finding::Fail(format!(
            "{directory} follows {followed}, which upstream yanked: read why, take over what matters, and follow a release that is not yanked"
        ))
    }
}

/// What cargo audit's `report` on the versions `rows` follow means for
/// adopted code: a vulnerability or an unsound advisory fails, unless a row
/// of `exemptions` clears it and holds -- `kept` each upstream's followed
/// files, `landed` why a commit is not one of this history that changes a
/// directory, or `None`; an unmaintained advisory or a notice is a note.
///
/// # Errors
///
/// What `landed` could not answer.
pub fn advisories(
    rows: &[Row],
    report: &Report,
    exemptions: &Exemptions,
    kept: &Kept,
    landed: &mut Landed<'_>,
) -> Result<Vec<Finding>, Error> {
    let mut followers: BTreeMap<(&str, &str), Vec<&Row>> = BTreeMap::new();
    for row in rows {
        followers
            .entry((&row.upstream, &row.follows))
            .or_default()
            .push(row);
    }
    let named: Vec<(&str, &Audited)> =
        report
            .vulnerabilities
            .list
            .iter()
            .map(|audited| ("vulnerability", audited))
            .chain(report.warnings.iter().flat_map(|(kind, found)| {
                found.iter().map(move |audited| (kind.as_str(), audited))
            }))
            .collect();
    let none = BTreeMap::new();
    let mut found = Vec::new();
    let mut used = BTreeSet::new();
    for (kind, audited) in &named {
        let Package { name, version } = &audited.package;
        let (identifier, title, patched) =
            (audited.identifier(), audited.title(), audited.patched());
        for (directory, followed, at_commit) in named_by(&followers, name, version) {
            if *kind == YANKED {
                found.push(yanked(&directory, &followed, at_commit));
                continue;
            }
            let said = format!(
                "{directory} follows {followed}, which {identifier} names ({kind}: {title}; patched: {patched})"
            );
            if MAINTAINED_HERE.contains(kind) {
                found.push(Finding::Note(format!(
                    "{said}: adopted code is atomos's own and maintained here"
                )));
                continue;
            }
            let key = (identifier.to_owned(), directory.clone());
            let Some(row) = exemptions.get(&key) else {
                found.push(Finding::Fail(format!(
                    "{said}: take over its fix and follow a patched release, or record how it was read in {EXEMPTIONS}"
                )));
                continue;
            };
            used.insert(key);
            let wrong = match row.way {
                Way::Taken => landed(&row.ours, &row.directory)?,
                Way::Absent => kept
                    .get(name)
                    .unwrap_or(&none)
                    .contains_key(&row.upstream)
                    .then(|| format!("{} follows {name}'s {}", row.directory, row.upstream)),
            };
            found.push(match (wrong, row.way) {
                (Some(wrong), _) => Finding::Fail(format!(
                    "{EXEMPTIONS}'s row for {identifier} and {directory} does not hold: {wrong}"
                )),
                (None, Way::Taken) => Finding::Note(format!(
                    "{said}: read on {}, its fix ({}) taken over in {}: {}",
                    row.read, row.upstream, row.ours, row.reason
                )),
                (None, Way::Absent) => Finding::Note(format!(
                    "{said}: read on {}, {} is not in the copy: {}",
                    row.read, row.upstream, row.reason
                )),
            });
        }
    }
    for (advisory, directory) in exemptions.keys().filter(|key| !used.contains(*key)) {
        found.push(Finding::Note(format!(
            "{EXEMPTIONS}'s row for {advisory} and {directory} clears no advisory of this snapshot: remove it once the version followed has moved past it"
        )));
    }
    let count = report.database.advisory_count;
    if count == 0 {
        // An empty database judges nothing: cargo audit passes over it, and
        // drops an advisory whose identifier is the template's
        // (RUSTSEC-0000-0000) as silently.
        found.push(Finding::Fail(
            "the advisory database holds no advisory: no version followed was judged".to_owned(),
        ));
    }
    found.push(Finding::Note(format!(
        "{count} advisories read, {} against the versions adopted code follows",
        named.len()
    )));
    Ok(found)
}

/// What the run's advisory snapshot cannot judge of the versions
/// `adoptions` follow: each upstream followed at a Git commit, a note, since
/// no advisory database names a commit -- judged by the crates.io release
/// it names as published nearest below the commit where it names one, and
/// not judged where it names none; and of the crates.io releases followed,
/// said as the stage's skip naming the crates, all of them where no
/// snapshot is current (`index` none), and where one is, each release
/// followed whose version no crates.io index entry in `index` -- the
/// snapshot's registry, as cargo keeps one -- holds
/// ([`crate::snapshot::index::unkept`]), so that whether upstream yanked it
/// is not known. Nothing where everything can be judged.
#[must_use]
pub fn unjudged(adoptions: &[Adoption], index: Option<&Path>) -> Vec<Finding> {
    let mut found: Vec<Finding> = adoptions
        .iter()
        .filter_map(|Adoption { directory, upstream }| {
            let Source::Git(url) = upstream.source() else {
                return None;
            };
            let at = format!(
                "the advisories against {}, which {directory} follows at {} of {url}",
                upstream.name(),
                upstream.follows().unwrap_or_else(|| upstream.version())
            );
            Some(Finding::Note(match upstream.published() {
                Some(published) => format!(
                    "{at}: judged by its release nearest below that commit, {published}, since no \
                     advisory database names a commit -- a fix the commit has is cleared by a row \
                     of {EXEMPTIONS}, and the upstream watch reads its repository for what came \
                     after"
                ),
                None => format!(
                    "{at}: not judged, no advisory database names a commit and it names no \
                     crates.io release; the upstream watch reads its repository"
                ),
            }))
        })
        .collect();
    found.extend(skipped(&rows(adoptions), index));
    found
}

/// The releases of `rows` whose yank is judged, as (crate, version): each
/// release the code follows -- never one only nearest below a commit
/// followed, which a yank does not withdraw. What the deps stage's skip and
/// the advisory snapshot's check given a checkout ask the snapshot to keep.
pub fn yank_judged(rows: &[Row]) -> impl Iterator<Item = (&str, &str)> {
    rows.iter()
        .filter(|row| row.commit.is_none())
        .map(|row| (row.upstream.as_str(), row.follows.as_str()))
}

/// The stage's skip of what the run's advisory snapshot cannot judge of the
/// crates.io releases `rows` judge the code by ([`unjudged`]): with no
/// snapshot, every one; with one, whether upstream yanked a release the code
/// follows, where no index entry the snapshot keeps holds its version.
fn skipped(rows: &[Row], index: Option<&Path>) -> Vec<Finding> {
    let Some(index) = index else {
        let crates: BTreeSet<&str> = rows.iter().map(|row| row.upstream.as_str()).collect();
        return if crates.is_empty() {
            Vec::new()
        } else {
            vec![Finding::Skip(format!(
                "the advisories against adopted code: not judged, the advisory snapshot is not \
                 current, for {}",
                crates.into_iter().collect::<Vec<_>>().join(", ")
            ))]
        };
    };
    let missing = crate::snapshot::index::unkept(yank_judged(rows), index);
    if missing.is_empty() {
        Vec::new()
    } else {
        vec![Finding::Skip(format!(
            "the yanked versions adopted code follows: not judged, the advisory snapshot keeps no \
             index entry of {}; the refresh of the snapshot's owner keeps them once given this \
             checkout (cargo xtask schedule run --checkout . advisory-snapshot, as that user; a \
             gate host does so before a gate)",
            crate::snapshot::index::said(&missing)
        ))]
    }
}

/// `advisories` over the tree at `root` and the report at `report_path`.
fn judged_advisories(root: &Path, report_path: &Path) -> Result<Vec<Finding>, Error> {
    let report = report(&read_file(report_path)?, report_path)?;
    let rows = register(root)?;
    let exemptions = exemptions(&read(root, EXEMPTIONS)?)?;
    let mut kept_files = Kept::new();
    for row in &rows {
        let sums = format!("ci/adopted/{}.sha256", row.upstream);
        kept_files.insert(row.upstream.clone(), kept(&read(root, &sums)?, &sums)?);
    }
    advisories(
        &rows,
        &report,
        &exemptions,
        &kept_files,
        &mut |commit, directory| Ok(crate::repository::landed(root, commit, directory)?),
    )
}

/// The files of `upstream` a release changed or lacks: `kept`, the text of
/// `ci/adopted/<upstream>.sha256`, held to `release`, the release's files
/// as `sha256sum` writes them, the file `release_file` -- a line `FAIL`
/// each, and a `NOTE` of how many are as kept.
///
/// # Errors
///
/// Either record out of its form, a path outside the upstream's root
/// among them.
pub fn compare(
    upstream: &str,
    kept: &str,
    release: &str,
    release_file: &str,
) -> Result<Vec<Finding>, Error> {
    let record = format!("ci/adopted/{upstream}.sha256");
    let read = |text: &str, file: &str| {
        atomos_conformance::origin::sums::read(text).map_err(|error| Error::Unkept {
            file: file.to_owned(),
            error,
        })
    };
    let kept = read(kept, &record)?;
    let release = read(release, release_file)?;
    let unlike = atomos_conformance::origin::sums::unlike(&kept, &release);
    let mut found: Vec<Finding> = unlike
        .iter()
        .map(|(file, kept_file, how)| {
            let what = match how {
                Unlike::Changed => "changes",
                Unlike::Gone => "has no",
            };
            Finding::Fail(format!(
                "{release_file} {what} {upstream}'s {file}, which {record} keeps on line {}: read \
                 what changed and take over what matters before the release is followed",
                kept_file.line
            ))
        })
        .collect();
    found.push(Finding::Note(format!(
        "{} of the {} files of {upstream} {record} keeps are as {release_file} has them",
        kept.len() - unlike.len(),
        kept.len()
    )));
    Ok(found)
}

/// [`compare`] of the checkout at `root` and the release record at
/// `release`.
fn compared(root: &Path, upstream: &str, release: &Path) -> Result<Vec<Finding>, Error> {
    if upstream.is_empty()
        || !upstream
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_".contains(&byte))
    {
        return Err(Error::Unnamed(upstream.to_owned()));
    }
    compare(
        upstream,
        &read(root, &format!("ci/adopted/{upstream}.sha256"))?,
        &read_file(release)?,
        &release.display().to_string(),
    )
}

/// The lines of a table that say something: neither empty nor a comment.
fn records(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

/// `line` of `file`, and what is wrong with it.
fn malformed(file: &str, line: &str, why: String) -> Error {
    Error::Malformed {
        file: file.to_owned(),
        line: line.to_owned(),
        why,
    }
}

/// The file `file` of the tree at `root`.
fn read(root: &Path, file: &str) -> Result<String, Error> {
    read_file(&root.join(file))
}

/// The file at `path`.
fn read_file(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_owned(),
        source,
    })
}

/// Whether `text` is `count` lowercase hexadecimal digits, `count` in
/// `lengths`.
fn is_hex(text: &str, lengths: std::ops::RangeInclusive<usize>) -> bool {
    lengths.contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether `text` names a commit, as Git abbreviates one or not.
fn is_commit(text: &str) -> bool {
    is_hex(text, 7..=40)
}

/// Whether `text` is `count` decimal digits.
fn is_digits(text: &str, count: usize) -> bool {
    text.len() == count && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether `text` is a date, `YYYY-MM-DD`.
fn is_date(text: &str) -> bool {
    matches!(text.split('-').collect::<Vec<_>>()[..], [year, month, day]
        if is_digits(year, 4) && is_digits(month, 2) && is_digits(day, 2))
}

/// Whether `text` is an advisory's identifier: a `RUSTSEC-`, `GHSA-` or
/// `CVE-` one.
fn is_advisory(text: &str) -> bool {
    match text.split('-').collect::<Vec<_>>()[..] {
        ["RUSTSEC", year, number] => is_digits(year, 4) && is_digits(number, 4),
        ["CVE", year, number] => {
            is_digits(year, 4) && number.len() >= 4 && is_digits(number, number.len())
        }
        ["GHSA", first, second, third] => [first, second, third].iter().all(|part| {
            part.len() == 4
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase())
        }),
        _ => false,
    }
}

/// Whether `byte` may be in an upstream file's path as a record names it.
fn path_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'/' | b'.' | b'-')
}

/// Whether `text` is an upstream file as a record names one: a path from
/// the upstream's root, as `ci/adopted/<upstream>.sha256` keeps it --
/// `src/lib.rs` of a crate's release, `crates/s3s/src/path.rs` of a
/// repository -- no `/` before it, no segment of it empty, `.` or `..`.
fn is_upstream_file(text: &str) -> bool {
    !text.is_empty()
        && text
            .split('/')
            .all(|segment| !matches!(segment, "" | "." | ".."))
        && text.bytes().all(path_byte)
}

#[cfg(test)]
mod tests {
    //! Decision 0125 §6 (changed 2026-12-22), each requirement a topic: the
    //! record judged as it agrees with itself, the versions followed as a
    //! lock, the advisories against them and the rows that clear one, the
    //! history a row's commit is checked in, and the command the legacy
    //! stage asks. The oracle of each case is the requirement's own words,
    //! written out as the expected lines.

    use std::path::Path;

    use proptest::prelude::*;

    use super::{
        Error, Exemption, Finding, Kept, Row, Way, advisories, compare, exemptions, kept, lock,
        register, report, repository_here, skipped, unjudged,
    };

    /// Verifies: decision 0125 §6, the record and its comparison read in
    /// the repository the command runs in. Technique: the one case a test
    /// can stand in -- its own crate's directory, inside the repository.
    /// Oracle: specification (the root is the directory whose `Cargo.toml`
    /// declares the workspace, above the crate's own).
    #[test]
    fn the_repository_is_found_upward_from_where_the_command_runs() {
        let root = repository_here().expect("the tests run in the repository");
        assert!(
            Path::new(env!("CARGO_MANIFEST_DIR")).starts_with(&root),
            "{}",
            root.display()
        );
        assert!(root.join("Cargo.toml").is_file(), "{}", root.display());
    }

    /// A SHA-256 of `digit` repeated, as the tables write one.
    fn digest(digit: char) -> String {
        std::iter::repeat_n(digit, 64).collect()
    }

    /// `files` written under `root`, each a path and its text.
    fn written(root: &Path, files: &[(&str, &str)]) {
        for (path, text) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a file's directory")).expect("made");
            std::fs::write(path, text).expect("written");
        }
    }

    /// The manifest of crates/atomos-a, adopted from `upstream` at
    /// `version`, following `follows`, the `.crate` of SHA-256
    /// `checksum`.
    fn adopted(upstream: &str, version: &str, follows: &str, checksum: &str) -> String {
        format!(
            "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n\
             [[package.metadata.atomos.origin.upstream]]\nchecksum = \"{checksum}\"\nfollows = \"{follows}\"\n\
             licence = \"MIT\"\nname = \"{upstream}\"\nsource = \"crates.io\"\nversion = \"{version}\"\n"
        )
    }

    /// A tree whose record is whole: crates/atomos-a adopts src/a.rs of
    /// `upstream` 1.0.0, taken from 1.0.0; crates/atomos-own is atomos's
    /// own.
    fn whole(root: &Path) {
        written(
            root,
            &[
                (
                    "crates/atomos-a/Cargo.toml",
                    &adopted("upstream", "1.0.0", "1.0.0", &digest('0')),
                ),
                (
                    "crates/atomos-own/Cargo.toml",
                    "[package]\nname = \"atomos-own\"\n\n[package.metadata.atomos.origin]\nkind = \"own\"\n",
                ),
                (
                    "ci/adopted/upstream.sha256",
                    &format!("{}  src/a.rs\n", digest('1')),
                ),
                (
                    "ci/adopted-advisories.tsv",
                    "# advisory, directory, ...\n# kind: data\n\
                     # columns:\tadvisory\tcrate\tread\tkind\tupstream\tcommit\twhy\n",
                ),
            ],
        );
    }

    fn row(directory: &str, upstream: &str, follows: &str) -> Row {
        Row {
            directory: directory.to_owned(),
            upstream: upstream.to_owned(),
            version: "1.0.0".to_owned(),
            follows: follows.to_owned(),
            checksum: digest('0'),
            commit: None,
        }
    }

    fn fail(text: &str) -> Finding {
        Finding::Fail(text.to_owned())
    }

    fn note(text: &str) -> Finding {
        Finding::Note(text.to_owned())
    }

    mod the_register {
        use super::{Error, Row, adopted, digest, kept, register, whole, written};

        /// Verifies: REQ-CI-636. Technique: partition, a workspace of
        /// adopted crates of crates.io, two of one release, one of two Git
        /// upstreams -- one naming its release nearest below the commit
        /// followed, one naming none -- a ported and an own one, a file and
        /// a directory without a manifest beside them. Oracle:
        /// specification (the register is the crates.io releases the
        /// adopted crates are judged by, as their manifests declare them; a
        /// Git upstream that names no release has no `.crate` for cargo
        /// audit, and other kinds follow nothing adopted).
        #[test]
        fn the_register_is_derived_from_the_adopted_crates_manifests() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            whole(root);
            written(
                root,
                &[
                    (
                        "crates/atomos-b/Cargo.toml",
                        &adopted("rustix", "1.1.6", "1.1.7", &digest('2')),
                    ),
                    (
                        "crates/atomos-c/Cargo.toml",
                        &adopted("rustix", "1.1.6", "1.1.7", &digest('2')),
                    ),
                    (
                        "crates/atomos-w/Cargo.toml",
                        &format!(
                            "[package]\nname = \"atomos-w\"\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n[[package.metadata.atomos.origin.upstream]]\nchecksum = \"{}\"\nfollows = \"c1328901\"\nlicence = \"MIT\"\nname = \"smithay\"\npublished = \"0.7.0\"\nsource = \"git+https://github.com/Smithay/smithay\"\nversion = \"c1328901\"\n\n[[package.metadata.atomos.origin.upstream]]\nfollows = \"v1.0\"\nlicence = \"ISC\"\nname = \"quirc\"\nsource = \"git+https://github.com/dlbeer/quirc\"\nversion = \"v1.0\"\n",
                            digest('3')
                        ),
                    ),
                    (
                        "crates/atomos-p/Cargo.toml",
                        "[package]\nname = \"atomos-p\"\n\n[package.metadata.atomos.origin]\nkind = \"ported\"\n\n[[package.metadata.atomos.origin.upstream]]\nfollows = \"48.7\"\nlicence = \"GPL-2.0-or-later\"\nname = \"gnome-shell\"\nsource = \"git+https://gitlab.gnome.org/GNOME/gnome-shell\"\nversion = \"48.7\"\n",
                    ),
                    ("crates/README.md", "not a crate\n"),
                    // A crate's directory without a manifest: no member.
                    ("crates/atomos-gone/src/lib.rs", ""),
                ],
            );
            let rows = register(root).expect("derived");
            let rustix = |directory: &str| Row {
                directory: directory.to_owned(),
                upstream: "rustix".to_owned(),
                version: "1.1.6".to_owned(),
                follows: "1.1.7".to_owned(),
                checksum: digest('2'),
                commit: None,
            };
            assert_eq!(
                rows,
                [
                    Row {
                        directory: "crates/atomos-a".to_owned(),
                        upstream: "upstream".to_owned(),
                        version: "1.0.0".to_owned(),
                        follows: "1.0.0".to_owned(),
                        checksum: digest('0'),
                        commit: None,
                    },
                    rustix("crates/atomos-b"),
                    rustix("crates/atomos-c"),
                    Row {
                        directory: "crates/atomos-w".to_owned(),
                        upstream: "smithay".to_owned(),
                        version: "c1328901".to_owned(),
                        follows: "0.7.0".to_owned(),
                        checksum: digest('3'),
                        commit: Some("c1328901".to_owned()),
                    },
                ]
            );
        }

        /// Verifies: REQ-CI-636, REQ-CI-649. Technique: partition, each way the
        /// record cannot be read, a member's manifest among them. Oracle:
        /// specification (what cannot be read is no pass and no finding: the
        /// question is unanswered, and no member is left out of the register).
        #[test]
        fn a_record_that_cannot_be_read_is_an_error_not_a_verdict() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let unread = register(root).expect_err("no members");
            assert!(
                matches!(unread, Error::Read { ref path, .. } if path.ends_with("crates")),
                "{unread:?}"
            );
            written(
                root,
                &[(
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n",
                )],
            );
            // A member whose manifest cannot be read -- here a directory in
            // its place -- is an error, never a crate left out.
            let other = tempfile::tempdir().expect("a directory of the test's own");
            std::fs::create_dir_all(other.path().join("crates/atomos-z/Cargo.toml")).expect("made");
            let unread = register(other.path()).expect_err("a manifest unread");
            assert!(
                matches!(unread, Error::Read { ref path, .. } if path.ends_with("crates/atomos-z/Cargo.toml")),
                "{unread:?}"
            );
            let said = atomos_error::said(&register(root).expect_err("no declaration"));
            assert!(
                said.starts_with("the register of adopted code could not be derived")
                    && said.contains(
                        "the origin crates/atomos-a/Cargo.toml declares could not be read: declares no \
                 [package.metadata.atomos.origin]"
                    ),
                "{said}"
            );
            assert_eq!(
                atomos_error::said(
                    &kept("not a sum\n", "ci/adopted/upstream.sha256")
                        .expect_err("a sum out of its form")
                ),
                "ci/adopted/upstream.sha256 is out of its form: line 1 is no SHA-256, two spaces and a path"
            );
            let history = Error::from(crate::repository::Error::Refused {
                asked: "git rev-parse".to_owned(),
                said: "not a repository".to_owned(),
            });
            let said = atomos_error::said(&history);
            assert!(
                said.starts_with("Git could not be asked of a row's commit")
                    && said.contains("git rev-parse failed: not a repository"),
                "{said}"
            );
        }

        /// Verifies: REQ-CI-636. Technique: boundary values of a kept
        /// file's line. Oracle: specification (`sha256sum`'s form).
        #[test]
        fn a_kept_file_is_read_as_sha256sum_writes_it() {
            assert_eq!(
                kept(&format!("{}  src/a.rs\n", digest('a')), "x.sha256").expect("read")["src/a.rs"],
                digest('a')
            );
            assert!(
                kept(&format!("{} src/a.rs\n", digest('a')), "x.sha256").is_err(),
                "one space"
            );
            assert!(
                kept(&format!("{}  src/a.rs\n", digest('A')), "x.sha256").is_err(),
                "upper case"
            );
            assert!(
                kept(
                    &format!("{0}  src/a.rs\n{0}  src/a.rs\n", digest('a')),
                    "x.sha256"
                )
                .is_err(),
                "a path twice"
            );
        }

        /// Verifies: REQ-CI-636. Technique: partition of an upstream file
        /// as a record names one: a path from the root of a crate's release
        /// or of a repository -- named; a path outside the root (`/` before
        /// it, `../` once or more), an empty, `.` or `..` segment, a
        /// directory, an empty name, a byte no path has -- not. Oracle:
        /// specification (a path the kept files name, beneath the root).
        #[test]
        fn an_upstream_file_is_a_path_beneath_its_root() {
            for named in [
                "src/b.rs",
                "src/v1/ops.rs",
                "codegen/src/v1/ops.rs",
                "crates/s3s/src/path.rs",
                "libarchive/archive_ppmd7.c",
            ] {
                assert!(super::super::is_upstream_file(named), "{named}");
            }
            for not in [
                "",
                "/etc/passwd",
                "../../codegen/src/v1/ops.rs",
                "../tool/src/a.rs",
                "src/./a.rs",
                "src/../a.rs",
                "src//a.rs",
                "src/",
                "src/a b.rs",
                "../src/a.rs",
                "../..//src/a.rs",
                "../../a/./src/b.rs",
                "../../a/../src/b.rs",
                "../../codegen/v1/ops.rs",
                "../../codegen/src/ops.txt",
                "../../codegen/src/.rs",
                "../../codegen/src//a.rs",
                "../../codegen/src/../a.rs",
            ] {
                assert!(!super::super::is_upstream_file(not), "{not}");
            }
        }
    }

    mod the_lock {
        use super::{digest, lock, row};

        /// Verifies: REQ-CI-636. Technique: partition, no release, two and
        /// one followed by two crates. Oracle: specification (a Cargo.lock
        /// of version 4 that cargo audit reads: one package each, from
        /// crates.io, with its checksum; cargo refuses a lock that names a
        /// package twice).
        #[test]
        fn the_lock_names_each_version_followed_once_with_its_checksum() {
            assert_eq!(lock(&[]), "version = 4\n");
            assert_eq!(
                lock(&[
                    row("crates/a", "rustix", "1.1.7"),
                    row("crates/b", "rug", "1.27.0"),
                    row("crates/c", "rustix", "1.1.7"),
                ]),
                format!(
                    "version = 4\n\n[[package]]\nname = \"rug\"\nversion = \"1.27.0\"\n\
                     source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{0}\"\n\
                     \n[[package]]\nname = \"rustix\"\nversion = \"1.1.7\"\n\
                     source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{0}\"\n",
                    digest('0')
                )
            );
        }

        /// Verifies: REQ-CI-651. Technique: error guessing -- a row of
        /// another's list whose fields hold quotes, a line break and a
        /// table's header. Oracle: specification -- each field is written
        /// as a TOML string of its own, and the one reader of a lock, which
        /// reads only what cargo writes, refuses the lock rather than read
        /// a package the declaration did not name.
        #[test]
        fn a_field_of_another_s_list_stays_its_own_value_in_the_lock() {
            let mut hostile = row("crates/a", "rug\" #", "1.0.0\"\n[[package]]\nname = \"x");
            hostile.checksum = "0\"".to_owned();
            let written = lock(&[hostile]);
            let read: toml::Table = written.parse().expect("TOML");
            let packages = read["package"].as_array().expect("packages");
            assert_eq!(packages.len(), 1, "{written}");
            assert_eq!(packages[0]["name"].as_str(), Some("rug\" #"));
            assert!(
                crate::snapshot::adopted::packages(&written).is_err(),
                "{written}"
            );
            assert_eq!(super::super::quoted("rug"), "\"rug\"");
        }
    }

    mod the_rows {
        use super::{Exemption, Way, exemptions};

        const TAKEN: &str = "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\tabc1234\tthe length checked as 1.0.1 does";
        const ABSENT: &str = "GHSA-ab12-cd34-ef56\tcrates/atomos-a\t2026-12-22\tabsent\tsrc/fs/xattr.rs\t-\tthe trim left extended attributes out";
        /// The table's header, which declares its columns.
        const HEADER: &str =
            "# kind: data\n# columns:\tadvisory\tcrate\tread\tkind\tupstream\tcommit\twhy\n";

        /// A row that says how an advisory was read, in either way, is read
        /// whole; comments and empty lines say nothing.
        #[test]
        fn a_row_of_either_way_is_read_whole() {
            let rows = exemptions(&format!("# the table's comment\n{HEADER}\n{TAKEN}\n{ABSENT}\nCVE-2026-12345\tcrates/atomos-b\t2026-12-22\ttaken\tabcdef0\t0123456789abcdef0123456789abcdef01234567\ta reason\n"))
                .expect("read");
            assert_eq!(rows.len(), 3);
            assert_eq!(
                rows[&("RUSTSEC-2099-0001".to_owned(), "crates/atomos-a".to_owned())],
                Exemption {
                    advisory: "RUSTSEC-2099-0001".to_owned(),
                    directory: "crates/atomos-a".to_owned(),
                    read: "2026-12-22".to_owned(),
                    way: Way::Taken,
                    upstream: "1.0.1".to_owned(),
                    ours: "abc1234".to_owned(),
                    reason: "the length checked as 1.0.1 does".to_owned(),
                }
            );
            assert_eq!(
                rows[&(
                    "GHSA-ab12-cd34-ef56".to_owned(),
                    "crates/atomos-a".to_owned()
                )]
                    .way,
                Way::Absent
            );
        }

        /// Decision table of a row's faults (the coordinator's decision of
        /// 2026-12-22: no free-text ignore): each one refuses the table,
        /// naming the fault.
        #[test]
        fn a_row_that_says_nothing_checkable_is_refused_naming_why() {
            let cases = [
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\tabc1234",
                    "has no column `why`: write it, a tab before it",
                ),
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\ttaken\t\tabc1234\tr",
                    "has the column `upstream` empty: every row writes every column",
                ),
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\tabc123\tr",
                    "names no upstream release or commit, or no commit of atomos's, for a fix taken over",
                ),
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\tABC1234\tr",
                    "names no upstream release or commit, or no commit of atomos's, for a fix taken over",
                ),
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\tabsent\t../a.rs\t-\tr",
                    "names no upstream file, a path from its root, with `-` for atomos's commit, for a file left out",
                ),
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\tabsent\tsrc/a.rs\tabc1234\tr",
                    "names no upstream file, a path from its root, with `-` for atomos's commit, for a file left out",
                ),
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\tignored\t1.0.1\t-\tr",
                    "says \"ignored\", neither `taken` nor `absent`",
                ),
                (
                    "RUSTSEC-99-0001\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\tabc1234\tr",
                    "names \"RUSTSEC-99-0001\", no advisory's identifier",
                ),
                (
                    "GHSA-AB12-cd34-ef56\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\tabc1234\tr",
                    "names \"GHSA-AB12-cd34-ef56\", no advisory's identifier",
                ),
                (
                    "CVE-2026-123\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\tabc1234\tr",
                    "names \"CVE-2026-123\", no advisory's identifier",
                ),
                (
                    "OSV-2026-1\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\tabc1234\tr",
                    "names \"OSV-2026-1\", no advisory's identifier",
                ),
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t22.12.2026\ttaken\t1.0.1\tabc1234\tr",
                    "dates it \"22.12.2026\", no date",
                ),
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-2\ttaken\t1.0.1\tabc1234\tr",
                    "dates it \"2026-12-2\", no date",
                ),
                (
                    "RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\tabc1234\t  ",
                    "has the column `why` empty: every row writes every column",
                ),
            ];
            for (line, why) in cases {
                assert_eq!(
                    exemptions(line).expect_err(line).to_string(),
                    format!("ci/adopted-advisories.tsv: {line:?} {why}")
                );
            }
            assert_eq!(
                exemptions(&format!("{TAKEN}\n{TAKEN}\n"))
                    .expect_err("twice")
                    .to_string(),
                format!(
                    "ci/adopted-advisories.tsv: {TAKEN:?} is a second row for RUSTSEC-2099-0001 and crates/atomos-a"
                )
            );
            assert_eq!(
                exemptions(&format!(
                    "# kind: data\n# columns:\tadvisory\tcrate\twhy\n{TAKEN}\n"
                ))
                .expect_err("other columns")
                .to_string(),
                "ci/adopted-advisories.tsv does not declare the columns its rows are read by"
            );
        }
    }

    mod the_advisories {
        use std::collections::BTreeMap;
        use std::path::Path;

        use super::{
            Error, Exemption, Finding, Kept, Row, Way, advisories, digest, fail, note, report, row,
        };

        /// A report of cargo audit's with `vulnerabilities` and `warnings`
        /// (JSON), read against a database of `count` advisories.
        fn audited(count: u64, vulnerabilities: &str, warnings: &str) -> super::super::Report {
            report(
                &format!(
                    "{{\"database\":{{\"advisory-count\":{count},\"last-commit\":null}},\
                     \"lockfile\":{{\"dependency-count\":1}},\
                     \"vulnerabilities\":{{\"found\":true,\"count\":1,\"list\":[{vulnerabilities}]}},\
                     \"warnings\":{{{warnings}}}}}"
                ),
                Path::new("report.json"),
            )
            .expect("a report")
        }

        /// An advisory of cargo audit's report: `id` and `title` (JSON, or
        /// `null`) against `package` `version`, patched in `patched`.
        fn finding(id: &str, package: &str, version: &str, patched: &str) -> String {
            format!(
                "{{\"advisory\":{id},\"package\":{{\"name\":\"{package}\",\"version\":\"{version}\"}},\"versions\":{{\"patched\":{patched},\"unaffected\":[]}},\"kind\":\"x\"}}"
            )
        }

        fn advisory(id: &str, title: &str) -> String {
            format!("{{\"id\":\"{id}\",\"title\":\"{title}\",\"date\":\"2099-01-01\"}}")
        }

        fn exemption(
            advisory: &str,
            way: Way,
            upstream: &str,
            ours: &str,
        ) -> ((String, String), Exemption) {
            (
                (advisory.to_owned(), "crates/atomos-a".to_owned()),
                Exemption {
                    advisory: advisory.to_owned(),
                    directory: "crates/atomos-a".to_owned(),
                    read: "2026-12-22".to_owned(),
                    way,
                    upstream: upstream.to_owned(),
                    ours: ours.to_owned(),
                    reason: "a reason".to_owned(),
                },
            )
        }

        fn rows() -> Vec<Row> {
            vec![row("crates/atomos-a", "upstream", "1.0.0")]
        }

        fn kept() -> Kept {
            BTreeMap::from([(
                "upstream".to_owned(),
                BTreeMap::from([("src/a.rs".to_owned(), digest('1'))]),
            )])
        }

        /// A commit every row names landed: the history is another
        /// requirement's, asked of Git in its own test.
        fn landed() -> impl FnMut(&str, &str) -> Result<Option<String>, Error> {
            |_: &str, _: &str| Ok(None)
        }

        /// The oracle of the checked-in table: no advisory, no row, a
        /// database read -- a pass with the count said.
        #[test]
        fn no_advisory_against_a_version_followed_passes_saying_what_was_read() {
            let report = super::super::report(
                "{\"database\":{\"advisory-count\":1673},\"vulnerabilities\":{\"list\":[]},\"warnings\":{}}",
                Path::new("report.json"),
            )
            .expect("a report");
            assert_eq!(
                advisories(&rows(), &report, &BTreeMap::new(), &kept(), &mut landed())
                    .expect("judged"),
                [note(
                    "1673 advisories read, 0 against the versions adopted code follows"
                )]
            );
        }

        /// Decision table of decision 0125 §6 as changed 2026-12-22: by the
        /// advisory's kind and the row that reads it, a failure or a note.
        #[test]
        fn a_vulnerability_or_unsoundness_fails_unless_a_row_holds_and_the_rest_are_notes() {
            let said = |id: &str, kind: &str| {
                format!(
                    "crates/atomos-a follows upstream 1.0.0, which {id} names ({kind}: t; patched: >= 1.0.1)"
                )
            };
            let report = audited(
                5,
                &[
                    finding(
                        &advisory("RUSTSEC-2099-0001", "t"),
                        "upstream",
                        "1.0.0",
                        "[\">= 1.0.1\"]",
                    ),
                    finding(
                        &advisory("RUSTSEC-2099-0002", "t"),
                        "upstream",
                        "1.0.0",
                        "[\">= 1.0.1\"]",
                    ),
                    finding(
                        &advisory("RUSTSEC-2099-0003", "t"),
                        "upstream",
                        "1.0.0",
                        "[\">= 1.0.1\"]",
                    ),
                ]
                .join(","),
                &format!(
                    "\"unmaintained\":[{}],\"notice\":[{}],\"unsound\":[{}]",
                    finding(
                        &advisory("RUSTSEC-2099-0004", "t"),
                        "upstream",
                        "1.0.0",
                        "[\">= 1.0.1\"]"
                    ),
                    finding(
                        &advisory("RUSTSEC-2099-0005", "t"),
                        "upstream",
                        "1.0.0",
                        "[\">= 1.0.1\"]"
                    ),
                    finding(
                        &advisory("RUSTSEC-2099-0006", "t"),
                        "upstream",
                        "1.0.0",
                        "[\">= 1.0.1\"]"
                    ),
                ),
            );
            let rows_read = BTreeMap::from([
                exemption("RUSTSEC-2099-0002", Way::Taken, "1.0.1", "abc1234"),
                exemption("RUSTSEC-2099-0003", Way::Absent, "src/gone.rs", "-"),
                exemption("RUSTSEC-2099-0006", Way::Absent, "src/a.rs", "-"),
                exemption("RUSTSEC-2099-0009", Way::Absent, "src/old.rs", "-"),
            ]);
            assert_eq!(
                advisories(&rows(), &report, &rows_read, &kept(), &mut landed()).expect("judged"),
                [
                    fail(&format!(
                        "{}: take over its fix and follow a patched release, or record how it was read in ci/adopted-advisories.tsv",
                        said("RUSTSEC-2099-0001", "vulnerability")
                    )),
                    note(&format!(
                        "{}: read on 2026-12-22, its fix (1.0.1) taken over in abc1234: a reason",
                        said("RUSTSEC-2099-0002", "vulnerability")
                    )),
                    note(&format!(
                        "{}: read on 2026-12-22, src/gone.rs is not in the copy: a reason",
                        said("RUSTSEC-2099-0003", "vulnerability")
                    )),
                    note(&format!(
                        "{}: adopted code is atomos's own and maintained here",
                        said("RUSTSEC-2099-0005", "notice")
                    )),
                    note(&format!(
                        "{}: adopted code is atomos's own and maintained here",
                        said("RUSTSEC-2099-0004", "unmaintained")
                    )),
                    fail(
                        "ci/adopted-advisories.tsv's row for RUSTSEC-2099-0006 and crates/atomos-a does not hold: crates/atomos-a follows upstream's src/a.rs"
                    ),
                    note(
                        "ci/adopted-advisories.tsv's row for RUSTSEC-2099-0009 and crates/atomos-a clears no advisory of this snapshot: remove it once the version followed has moved past it"
                    ),
                    note("5 advisories read, 6 against the versions adopted code follows"),
                ]
            );
        }

        /// Decision 0125 §6 with the snapshot's index entries (laneuids,
        /// 2026-12-22): a version followed that upstream yanked fails, and a
        /// row naming it clears nothing, for a yanked release carries no
        /// advisory a row could read.
        #[test]
        fn a_version_followed_that_upstream_yanked_fails_whatever_a_row_says() {
            let report = audited(
                1,
                "",
                &format!(
                    "\"yanked\":[{}]",
                    finding("null", "upstream", "1.0.0", "null")
                ),
            );
            let rows_read = BTreeMap::from([exemption(
                "an advisory without an identifier",
                Way::Absent,
                "src/gone.rs",
                "-",
            )]);
            assert_eq!(
                advisories(&rows(), &report, &rows_read, &kept(), &mut landed()).expect("judged"),
                [
                    fail(
                        "crates/atomos-a follows upstream 1.0.0, which upstream yanked: read why, take over what matters, and follow a release that is not yanked"
                    ),
                    note(
                        "ci/adopted-advisories.tsv's row for an advisory without an identifier and crates/atomos-a clears no advisory of this snapshot: remove it once the version followed has moved past it"
                    ),
                    note("1 advisories read, 1 against the versions adopted code follows"),
                ]
            );
        }

        /// Verifies: REQ-CI-636 (an upstream followed at a Git commit judged
        /// by its release nearest below). Technique: partition, a
        /// vulnerability and a yank against that release. Oracle:
        /// specification (the vulnerability fails as against any release
        /// judged; a yank withdraws the release, not the commit followed,
        /// and is said).
        #[test]
        fn a_release_nearest_below_a_commit_fails_on_an_advisory_and_notes_a_yank() {
            let at_commit = [Row {
                commit: Some("c1328901".to_owned()),
                ..row("crates/atomos-w", "smithay", "0.7.0")
            }];
            let report = audited(
                2,
                &finding(
                    &advisory("RUSTSEC-2099-0007", "a socket overrun"),
                    "smithay",
                    "0.7.0",
                    "[\">= 0.7.1\"]",
                ),
                &format!(
                    "\"yanked\":[{}]",
                    finding("null", "smithay", "0.7.0", "null")
                ),
            );
            assert_eq!(
                advisories(
                    &at_commit,
                    &report,
                    &BTreeMap::new(),
                    &Kept::new(),
                    &mut landed()
                )
                .expect("judged"),
                [
                    fail(
                        "crates/atomos-w follows smithay at c1328901, its release 0.7.0 the nearest below, which RUSTSEC-2099-0007 names (vulnerability: a socket overrun; patched: >= 0.7.1): take over its fix and follow a patched release, or record how it was read in ci/adopted-advisories.tsv"
                    ),
                    note(
                        "crates/atomos-w follows smithay at c1328901, its release 0.7.0 the nearest below, which upstream yanked: the commit followed is not withdrawn with it; read why"
                    ),
                    note("2 advisories read, 2 against the versions adopted code follows"),
                ]
            );
        }

        /// A row whose commit did not land in this history clears nothing:
        /// what the history says of it is the failure.
        #[test]
        fn a_row_whose_fix_did_not_land_fails_with_what_the_history_says() {
            let report = audited(
                1,
                &finding(
                    &advisory("RUSTSEC-2099-0001", "t"),
                    "upstream",
                    "1.0.0",
                    "[]",
                ),
                "",
            );
            let rows_read = BTreeMap::from([exemption(
                "RUSTSEC-2099-0001",
                Way::Taken,
                "1.0.1",
                "abc1234",
            )]);
            let mut asked = Vec::new();
            let found = advisories(
                &rows(),
                &report,
                &rows_read,
                &kept(),
                &mut |commit: &str, directory: &str| {
                    asked.push((commit.to_owned(), directory.to_owned()));
                    Ok(Some(format!("{commit} is not in the history up to HEAD")))
                },
            )
            .expect("judged");
            assert_eq!(
                asked,
                [("abc1234".to_owned(), "crates/atomos-a".to_owned())]
            );
            assert_eq!(
                found[0],
                fail(
                    "ci/adopted-advisories.tsv's row for RUSTSEC-2099-0001 and crates/atomos-a does not hold: abc1234 is not in the history up to HEAD"
                )
            );
        }

        /// What the history could not say is no verdict: the question fails
        /// unanswered, never passes.
        #[test]
        fn a_history_that_cannot_be_asked_leaves_the_question_unanswered() {
            let report = audited(
                1,
                &finding(
                    &advisory("RUSTSEC-2099-0001", "t"),
                    "upstream",
                    "1.0.0",
                    "[]",
                ),
                "",
            );
            let rows_read = BTreeMap::from([exemption(
                "RUSTSEC-2099-0001",
                Way::Taken,
                "1.0.1",
                "abc1234",
            )]);
            let unanswered = advisories(
                &rows(),
                &report,
                &rows_read,
                &kept(),
                &mut |_: &str, _: &str| {
                    Err(Error::NoReport {
                        path: "history".into(),
                    })
                },
            );
            assert!(
                matches!(unanswered, Err(Error::NoReport { .. })),
                "{unanswered:?}"
            );
        }

        /// The boundaries of what a report may leave out: an advisory with
        /// no identifier, title or patched release, a package no row
        /// follows, and an empty database, which judges nothing.
        #[test]
        fn what_a_report_leaves_out_is_said_and_an_empty_database_fails() {
            let report = audited(
                0,
                &[
                    finding("null", "upstream", "1.0.0", "null"),
                    finding(&advisory("RUSTSEC-2099-0002", "t"), "other", "2.0.0", "[]"),
                ]
                .join(","),
                "",
            );
            let found = advisories(&rows(), &report, &BTreeMap::new(), &kept(), &mut landed())
                .expect("judged");
            assert_eq!(
                found,
                [
                    fail(
                        "crates/atomos-a follows upstream 1.0.0, which an advisory without an identifier names (vulnerability: no title; patched: none): take over its fix and follow a patched release, or record how it was read in ci/adopted-advisories.tsv"
                    ),
                    fail(
                        "no crate the register names follows other 2.0.0, which RUSTSEC-2099-0002 names (vulnerability: t; patched: none): take over its fix and follow a patched release, or record how it was read in ci/adopted-advisories.tsv"
                    ),
                    fail("the advisory database holds no advisory: no version followed was judged"),
                    note("0 advisories read, 2 against the versions adopted code follows"),
                ]
            );
            let rows_two = [
                row("crates/atomos-a", "upstream", "1.0.0"),
                row("crates/atomos-b", "upstream", "1.0.0"),
            ];
            let report = audited(
                1,
                &finding(
                    &advisory("RUSTSEC-2099-0001", "t"),
                    "upstream",
                    "1.0.0",
                    "[]",
                ),
                "",
            );
            let found = advisories(
                &rows_two,
                &report,
                &BTreeMap::new(),
                &Kept::new(),
                &mut landed(),
            )
            .expect("judged");
            assert_eq!(
                found
                    .iter()
                    .filter(|line| matches!(line, Finding::Fail(_)))
                    .count(),
                2,
                "each crate that follows it"
            );
        }

        /// A report that is none: cargo audit wrote nothing, or what it
        /// wrote is not its report.
        #[test]
        fn a_report_that_is_none_cannot_be_judged() {
            let empty = report(" \n", Path::new("r.json")).expect_err("empty");
            assert_eq!(
                empty.to_string(),
                "r.json is empty: cargo audit wrote no report (its error is above)"
            );
            let other = report("{\"vulnerabilities\":{}}", Path::new("r.json"))
                .expect_err("not cargo audit's");
            assert!(matches!(other, Error::Report { .. }), "{other:?}");
            assert_eq!(other.to_string(), "r.json is no cargo audit JSON report");
            // The fault under it is said by kind and place, never by what
            // the file held (CONTRIBUTING §6).
            let held = report("{\"vulnerabilities\":\"hunter2\"}", Path::new("r.json"))
                .expect_err("a value of another kind");
            let said = atomos_error::said(&held);
            assert!(
                said.starts_with("r.json is no cargo audit JSON report")
                    && said.contains("a value is not what the document holds there, at line 1")
                    && !said.contains("hunter2"),
                "{said}"
            );
        }
    }

    mod what_is_not_judged {
        use super::{Finding, row, skipped, unjudged, written};

        /// Decision 0125 §6, as the coordinator ruled on 2026-12-23: with
        /// no current advisory snapshot nothing is judged, and the stage
        /// says so, naming each crate followed -- a skip, never a pass.
        #[test]
        fn a_snapshot_that_is_not_current_judges_nothing_and_names_every_crate() {
            let rows = [
                row("crates/atomos-a", "upstream", "1.0.0"),
                row("crates/atomos-b", "other", "2.0.0"),
                row("crates/atomos-c", "upstream", "1.0.0"),
            ];
            assert_eq!(
                skipped(&rows, None),
                [Finding::Skip(
                    "the advisories against adopted code: not judged, the advisory snapshot is \
                     not current, for other, upstream"
                        .to_owned()
                )]
            );
            assert_eq!(skipped(&[], None), []);
            // Said as a line of its own kind: a skip, never a pass.
            assert_eq!(
                Finding::Skip("a reason".to_owned()).to_string(),
                "SKIP\ta reason"
            );
        }

        /// The same ruling: where the snapshot keeps no index entry of a
        /// crate followed, or one without the version followed, whether
        /// upstream yanked that version is not judged, and the stage names
        /// the crate and the version -- each other crate, kept where cargo
        /// keeps it for its name's length, judged.
        ///
        /// Verifies: REQ-CI-648. Technique: equivalence partitioning over
        /// an entry -- missing, holding the version, holding others only,
        /// in another layout, in a second registry -- and boundary values
        /// over a name's length. Oracle: specification -- each version no
        /// entry holds named, with the entry's fault where it is no
        /// cargo's.
        #[test]
        fn a_version_whose_index_entry_the_snapshot_does_not_keep_is_named_unjudged() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let index = directory.path();
            let kept = "index/index.crates.io-1949cf8c6b5b557f/.cache";
            let other = "index/index.crates.io-0000000000000000/.cache";
            let upstream = entry(&["0.9.0", "1.0.0"]);
            let rug = entry(&["0.9.0"]);
            let one = entry(&["1.0.0"]);
            written(
                index,
                &[
                    (&format!("{kept}/up/st/upstream"), &upstream),
                    (&format!("{kept}/3/r/rug"), &rug),
                    (&format!("{other}/3/r/rug"), &one),
                    (&format!("{kept}/2/ab"), &one),
                    (&format!("{kept}/1/a"), &one),
                    (&format!("{kept}/ru/st/rustix"), &rug),
                    (&format!("{kept}/ca/ll/calloop"), "\u{4}\0\0\0\0r\0"),
                ],
            );
            let rows = [
                row("crates/atomos-a", "upstream", "1.0.0"),
                row("crates/atomos-b", "rug", "1.0.0"),
                row("crates/atomos-c", "ab", "1.0.0"),
                row("crates/atomos-d", "rustix", "1.0.0"),
                row("crates/atomos-e", "calloop", "1.0.0"),
                row("crates/atomos-g", "gone", "1.0.0"),
            ];
            let calloop = index.join(format!("{kept}/ca/ll/calloop"));
            assert_eq!(
                skipped(&rows, Some(index)),
                [Finding::Skip(format!(
                    "the yanked versions adopted code follows: not judged, the advisory snapshot \
                     keeps no index entry of calloop 1.0.0 ({} is no entry cargo wrote: it is \
                     written in layout 4, not 3), gone 1.0.0, rustix 1.0.0; the refresh of the \
                     snapshot's owner keeps them once given this checkout (cargo xtask schedule \
                     run --checkout . advisory-snapshot, as that user; a gate host does so \
                     before a gate)",
                    calloop.display()
                ))]
            );
            // Held in one of two registries: kept.
            assert_eq!(skipped(&rows[..3], Some(index)), []);
            // A name of one letter, kept in lower case beneath `1`.
            assert_eq!(
                skipped(&[row("crates/atomos-f", "A", "1.0.0")], Some(index)),
                []
            );
            // A snapshot with no registry at all keeps none of them.
            let none =
                crate::snapshot::index::unkept([("upstream", "1.0.0")], &index.join("absent"));
            assert_eq!(crate::snapshot::index::said(&none), "upstream 1.0.0");
        }

        /// An index entry as cargo caches it, holding `versions`.
        fn entry(versions: &[&str]) -> String {
            let mut entry = String::from("\u{3}\u{2}\0\0\0etag: \"0\"\0");
            for version in versions {
                entry.extend([version, "\0{\"vers\":\"", version, "\"}\0"]);
            }
            entry
        }

        /// Verifies: REQ-CI-636. Technique: partition, a Git upstream that
        /// names its release nearest below the commit followed and one that
        /// names none, beside a crates.io one, with no snapshot and with
        /// one. Oracle: specification (decision 0125 §6 as amended on
        /// 2026-12-24: no advisory database names a commit, so the first is
        /// judged by its release, the second by nothing, each said in a
        /// note; whether a release only nearest below a commit is yanked is
        /// not asked, so its missing index entry is no skip).
        #[test]
        fn an_upstream_followed_at_a_commit_is_judged_by_its_published_release_or_said_not_judged()
        {
            let commit = "c132890145517efe8a114767357afa392b7862dc";
            let adoptions = atomos_conformance::origin::adoptions([
                (
                    "crates/atomos-w/Cargo.toml",
                    format!("[package]\nname = \"atomos-w\"\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n[[package.metadata.atomos.origin.upstream]]\nchecksum = \"{}\"\nfollows = \"{commit}\"\nlicence = \"MIT\"\nname = \"smithay\"\npublished = \"0.7.0\"\nsource = \"git+https://github.com/Smithay/smithay\"\nversion = \"{commit}\"\n\n[[package.metadata.atomos.origin.upstream]]\nfollows = \"1.26.0\"\nlicence = \"MIT\"\nname = \"wayland\"\nsource = \"git+https://git.example/wayland/wayland\"\nversion = \"1.26.0\"\n", "1".repeat(64)).as_str(),
                ),
                (
                    "crates/atomos-a/Cargo.toml",
                    format!("[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n[[package.metadata.atomos.origin.upstream]]\nchecksum = \"{}\"\nfollows = \"1.0.0\"\nlicence = \"MIT\"\nname = \"upstream\"\nsource = \"crates.io\"\nversion = \"1.0.0\"\n", "0".repeat(64)).as_str(),
                ),
            ])
            .expect("declared");
            let notes = [
                Finding::Note(format!(
                    "the advisories against smithay, which crates/atomos-w follows at {commit} of \
                     https://github.com/Smithay/smithay: judged by its release nearest below that \
                     commit, 0.7.0, since no advisory database names a commit -- a fix the commit \
                     has is cleared by a row of ci/adopted-advisories.tsv, and the upstream watch \
                     reads its repository for what came after"
                )),
                Finding::Note(
                    "the advisories against wayland, which crates/atomos-w follows at 1.26.0 of \
                     https://git.example/wayland/wayland: not judged, no advisory database names \
                     a commit and it names no crates.io release; the upstream watch reads its \
                     repository"
                        .to_owned(),
                ),
            ];
            let mut no_snapshot = notes.to_vec();
            no_snapshot.push(Finding::Skip(
                "the advisories against adopted code: not judged, the advisory snapshot is not \
                 current, for smithay, upstream"
                    .to_owned(),
            ));
            assert_eq!(unjudged(&adoptions, None), no_snapshot);
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            // The release followed kept, in cargo's layout; smithay's 0.7.0 never asked.
            written(
                directory.path(),
                &[(
                    "index/index.crates.io-1949cf8c6b5b557f/.cache/up/st/upstream",
                    &entry(&["1.0.0"]),
                )],
            );
            assert_eq!(unjudged(&adoptions, Some(directory.path())), notes);
            // Said as a line of its own kind: a note, which fails nothing.
            assert_eq!(Finding::Note("a".to_owned()).to_string(), "NOTE\ta");
        }
    }

    mod the_history {
        use std::path::Path;

        use crate::repository::landed;

        /// Git asked in `root`, by a person of the test's own; what it said.
        fn git(root: &Path, arguments: &[&str]) -> String {
            let said = atomos_testkit::run::Run::new("git")
                .args(arguments)
                .current_dir(root)
                // The machine's own configuration left out: a signing key or
                // a hook of the developer's would make the history another;
                // and a hook's repository, where the tests run inside one.
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "atomos")
                .env("GIT_AUTHOR_EMAIL", "atomos@invalid")
                .env("GIT_COMMITTER_NAME", "atomos")
                .env("GIT_COMMITTER_EMAIL", "atomos@invalid")
                .env_remove("GIT_DIR")
                .env_remove("GIT_INDEX_FILE")
                .timeout(atomos_testkit::timeout::Timeout::Start)
                .output()
                .expect("asked");
            assert!(
                said.status.success(),
                "git {arguments:?}: {}",
                String::from_utf8_lossy(&said.stderr)
            );
            String::from_utf8_lossy(&said.stdout).trim().to_owned()
        }

        /// A row's commit holds only as a commit of the history up to HEAD
        /// that changes the adopting crate; each other case says why not.
        #[test]
        fn a_commit_holds_only_in_the_history_up_to_head_and_changing_the_crate() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            atomos_testkit::repository::made(root, &["-b", "main"]);
            std::fs::create_dir_all(root.join("crates/atomos-a")).expect("made");
            std::fs::write(root.join("crates/atomos-a/lib.rs"), "a").expect("written");
            git(root, &["add", "."]);
            git(root, &["commit", "-q", "-m", "the fix taken over"]);
            let fix = git(root, &["rev-parse", "HEAD"]);
            std::fs::write(root.join("other"), "b").expect("written");
            git(root, &["add", "."]);
            git(root, &["commit", "-q", "-m", "elsewhere"]);
            let elsewhere = git(root, &["rev-parse", "HEAD"]);
            git(root, &["checkout", "-q", "-b", "aside"]);
            std::fs::write(root.join("crates/atomos-a/lib.rs"), "c").expect("written");
            git(root, &["commit", "-q", "-am", "never landed"]);
            let aside = git(root, &["rev-parse", "HEAD"]);
            git(root, &["checkout", "-q", "main"]);
            assert_eq!(
                landed(root, &fix[..12], "crates/atomos-a").expect("asked"),
                None
            );
            assert_eq!(
                landed(root, &elsewhere, "crates/atomos-a").expect("asked"),
                Some(format!("{elsewhere} changes nothing in crates/atomos-a"))
            );
            assert_eq!(
                landed(root, &aside, "crates/atomos-a").expect("asked"),
                Some(format!("{aside} is not in the history up to HEAD"))
            );
            assert_eq!(
                landed(
                    root,
                    "0123456789abcdef0123456789abcdef01234567",
                    "crates/atomos-a"
                )
                .expect("asked"),
                Some(
                    "0123456789abcdef0123456789abcdef01234567 is no commit of this history"
                        .to_owned()
                )
            );
        }
    }

    mod the_comparison {
        use super::{Error, Finding, compare, digest, fail};

        /// Verifies: REQ-CI-635 (a release that changes a file the code
        /// follows is read before it is followed). Technique: partition, a
        /// studied file as kept, changed and gone in a release beside a
        /// file kept by none. Oracle: specification (each kept file held to
        /// the release by its SHA-256; a change or a loss fails, naming the
        /// file and its record's line).
        #[test]
        fn a_changed_studied_file_fails_and_one_as_kept_passes() {
            let kept = format!(
                "{}  protocol/wayland.dtd\n{}  src/scanner.c\n{}  src/gone.c\n",
                digest('1'),
                digest('2'),
                digest('3')
            );
            let release = format!(
                "{}  protocol/wayland.dtd\n{}  src/scanner.c\n{}  src/new.c\n",
                digest('1'),
                digest('4'),
                digest('5')
            );
            assert_eq!(
                compare("wayland", &kept, &release, "wayland-1.27.0.sha256").expect("compared"),
                [
                    fail(
                        "wayland-1.27.0.sha256 has no wayland's src/gone.c, which ci/adopted/wayland.sha256 keeps on line 3: read what changed and take over what matters before the release is followed"
                    ),
                    fail(
                        "wayland-1.27.0.sha256 changes wayland's src/scanner.c, which ci/adopted/wayland.sha256 keeps on line 2: read what changed and take over what matters before the release is followed"
                    ),
                    Finding::Note(
                        "1 of the 3 files of wayland ci/adopted/wayland.sha256 keeps are as wayland-1.27.0.sha256 has them"
                            .to_owned()
                    ),
                ]
            );
            assert_eq!(
                compare("wayland", &kept, &kept, "same.sha256").expect("compared"),
                [Finding::Note(
                    "3 of the 3 files of wayland ci/adopted/wayland.sha256 keeps are as same.sha256 has them"
                        .to_owned()
                )]
            );
        }

        /// Verifies: REQ-CI-635 (a kept file is a path beneath the
        /// upstream's root). Technique: partition, a path outside the root
        /// in the record and in the release, and an upstream of no name.
        /// Oracle: specification (refused before anything is compared, an
        /// error naming the record and its line).
        #[test]
        fn a_file_outside_the_root_is_refused_before_anything_is_compared() {
            let inside = format!("{}  src/scanner.c\n", digest('1'));
            let outside = format!("{}  ../../etc/passwd\n", digest('1'));
            for (kept, release, record) in [
                (&outside, &inside, "ci/adopted/wayland.sha256"),
                (&inside, &outside, "release.sha256"),
            ] {
                let refused =
                    compare("wayland", kept, release, "release.sha256").expect_err("outside");
                assert_eq!(
                    atomos_error::said(&refused),
                    format!(
                        "{record} is out of its form: line 1 keeps ../../etc/passwd, which is no \
                         file beneath the upstream's root: no / before it, no segment .., . or \
                         empty"
                    )
                );
            }
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            for name in ["", "../x", "Wayland"] {
                let refused = super::super::compared(
                    directory.path(),
                    name,
                    &directory.path().join("release.sha256"),
                )
                .expect_err("no name");
                assert!(
                    matches!(&refused, Error::Unnamed(said) if said == name),
                    "{refused:?}"
                );
            }
            assert_eq!(
                Error::Unnamed("../x".to_owned()).to_string(),
                "\"../x\" is no upstream's name: lower-case letters, digits, - and _"
            );
        }
    }

    mod the_command {
        use std::ffi::OsString;
        use std::path::PathBuf;
        use std::process::ExitCode;

        use atomos_arguments::{Environment, Refusal};
        use atomos_output::Output;

        use super::super::{Asked, Error, answered, asked};
        use super::{whole, written};

        /// `line`'s words, the program's name left out, read by the
        /// driver's tree: what the reader refuses, or what is asked.
        fn read(line: &str) -> Result<Asked, atomos_arguments::Error> {
            let words: Vec<OsString> = line.split(' ').map(OsString::from).collect();
            match atomos_arguments::read(
                &crate::task::grammar::PROGRAM,
                &words,
                &Environment::default(),
            )? {
                atomos_arguments::Asked::Run(invocation) => {
                    Ok(asked(&invocation).expect("read as the tree declares it"))
                }
                other => panic!("{line}: {other:?}"),
            }
        }

        /// What the reader refuses `line` with, at the usage status.
        fn refused(line: &str) -> Refusal {
            let error = read(line).expect_err(line);
            assert_eq!(error.status, crate::task::USAGE, "{line}");
            error.refusal
        }

        /// Verifies: REQ-CI-636, REQ-CI-6, CLI-035. Technique: equivalence
        /// partitioning over each command -- its operands and flags given,
        /// each missing, one too many -- and the former spellings. Oracle:
        /// specification -- the grammar of `docs/cli/standard.md` (decision
        /// 0285) as the statics declare it: the person's commands read the
        /// repository found upward and name the upstream by flags, the
        /// stage's internal ones keep their operands; a refusal at the
        /// usage status, 3.
        #[test]
        fn the_command_line_is_read_as_the_tree_declares_it() {
            let asked = |line: &str| read(line).expect(line);
            for line in [
                "component verify --upstream rustix --checksums /r.sha256",
                "component verify --checksums=/r.sha256 --upstream=rustix",
                "component verify --up rustix --check /r.sha256",
            ] {
                assert_eq!(
                    asked(line),
                    Asked::Compare {
                        upstream: "rustix".to_owned(),
                        release: PathBuf::from("/r.sha256"),
                    },
                    "{line}"
                );
            }
            assert_eq!(asked("__adopted lock /t"), Asked::Lock("/t".into()));
            assert_eq!(
                asked("__adopted unjudged /t"),
                Asked::Unjudged("/t".into(), None)
            );
            assert_eq!(
                asked("__adopted unjudged /t /i"),
                Asked::Unjudged("/t".into(), Some("/i".into()))
            );
            assert_eq!(
                asked("__adopted advisories /t /r.json"),
                Asked::Advisories("/t".into(), "/r.json".into())
            );
            assert_eq!(
                refused("component verify --upstream rustix"),
                Refusal::Missing(vec!["--checksums".to_owned()])
            );
            assert_eq!(
                refused("component verify --checksums /r.sha256"),
                Refusal::Missing(vec!["--upstream".to_owned()])
            );
            assert_eq!(refused("__adopted lock"), Refusal::MissingOperand("ROOT"));
            assert_eq!(
                refused("__adopted unjudged /t /i /j"),
                Refusal::ExtraOperand("/j".into())
            );
            assert_eq!(
                refused("__adopted advisories /t"),
                Refusal::MissingOperand("REPORT")
            );
            assert!(matches!(
                refused("component verify --upstream rustix --checksums /r --all"),
                Refusal::Scan(_)
            ));
            for (line, word) in [
                ("adopted register /t", "adopted"),
                ("component register", "register"),
                ("component list", "list"),
                ("component compare /t a /r", "compare"),
                ("__adopted register /t", "register"),
                ("__adopted watch /t", "watch"),
            ] {
                assert!(
                    matches!(
                        refused(line),
                        Refusal::UnknownCommand { word: said, .. } if said == word
                    ),
                    "{line}"
                );
            }
        }

        /// Verifies: REQ-CI-636. Technique: equivalence partitioning over
        /// each question and its verdicts, the stage's through the driver's
        /// own entry as the stage starts it. Oracle: specification -- each
        /// status: 0 nothing failed, 1 a failure said, 2 what is judged
        /// unreadable, the working directory's repository among it.
        #[test]
        fn the_command_answers_each_question_with_its_status() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let (output, kept) = Output::kept(false);
            let answer = |asked: Asked| answered(&asked, || Ok(root.to_owned()), &output);
            let unreadable = ExitCode::from(super::super::UNREADABLE);
            assert_eq!(answer(Asked::Lock(root.to_owned())), unreadable);
            // No repository found upward: unreadable, and said.
            assert_eq!(
                answered(
                    &Asked::Compare {
                        upstream: "rustix".to_owned(),
                        release: root.join("r.sha256"),
                    },
                    || Err(Error::Here(std::io::Error::other("gone"))),
                    &output
                ),
                unreadable
            );
            whole(root);
            let at = root.display().to_string();
            assert_eq!(
                crate::task::dispatch(
                    ["xtask", "__adopted", "lock", at.as_str()]
                        .map(OsString::from)
                        .to_vec(),
                    &output
                ),
                ExitCode::SUCCESS
            );
            assert_eq!(answer(Asked::Lock(root.to_owned())), ExitCode::SUCCESS);
            // What is not judged is said, and fails nothing: with no
            // snapshot, and with one that keeps no registry.
            assert_eq!(
                answer(Asked::Unjudged(root.to_owned(), None)),
                ExitCode::SUCCESS
            );
            assert_eq!(
                answer(Asked::Unjudged(root.to_owned(), Some(root.to_owned()))),
                ExitCode::SUCCESS
            );
            let report = root.join("report.json");
            std::fs::write(
                &report,
                "{\"database\":{\"advisory-count\":9},\"vulnerabilities\":{\"list\":[]},\"warnings\":{}}",
            )
            .expect("written");
            assert_eq!(
                answer(Asked::Advisories(root.to_owned(), report)),
                ExitCode::SUCCESS
            );
            // A snapshot that holds no advisory judges nothing: a failure.
            let empty = root.join("empty.json");
            std::fs::write(
                &empty,
                "{\"database\":{\"advisory-count\":0},\"vulnerabilities\":{\"list\":[]},\"warnings\":{}}",
            )
            .expect("written");
            assert_eq!(
                answer(Asked::Advisories(root.to_owned(), empty)),
                ExitCode::FAILURE
            );
            assert!(
                kept.answered()
                    .contains("FAIL\tthe advisory database holds no advisory"),
                "{}",
                kept.answered()
            );
            assert_eq!(
                answer(Asked::Advisories(root.to_owned(), root.join("none.json"))),
                unreadable
            );
            // A release held to the kept files: as kept, changed, and an
            // upstream of no name.
            let release = root.join("release.sha256");
            let compare = |upstream: &str| Asked::Compare {
                upstream: upstream.to_owned(),
                release: release.clone(),
            };
            std::fs::write(&release, format!("{}  src/a.rs\n", super::digest('1')))
                .expect("written");
            assert_eq!(answer(compare("upstream")), ExitCode::SUCCESS);
            std::fs::write(&release, format!("{}  src/a.rs\n", super::digest('2')))
                .expect("written");
            assert_eq!(answer(compare("upstream")), ExitCode::FAILURE);
            assert!(
                kept.answered().contains(&format!(
                    "FAIL\t{} changes upstream's src/a.rs, which \
                     ci/adopted/upstream.sha256 keeps on line 1",
                    release.display()
                )),
                "{}",
                kept.answered()
            );
            assert_eq!(answer(compare("../ci/adopted/upstream")), unreadable);
        }

        /// The advisories over a tree whose row names a commit, asked of
        /// the tree's own history: a fix in no repository fails.
        #[test]
        fn the_advisories_are_judged_against_the_tree_s_own_history() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            whole(root);
            written(
                root,
                &[(
                    "ci/adopted-advisories.tsv",
                    "# kind: data\n# columns:\tadvisory\tcrate\tread\tkind\tupstream\tcommit\twhy\n\
                     RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\t0123456789abcdef0123456789abcdef01234567\ta reason\n",
                )],
            );
            let report = root.join("report.json");
            std::fs::write(
                &report,
                "{\"database\":{\"advisory-count\":9},\"vulnerabilities\":{\"list\":[{\"advisory\":{\"id\":\"RUSTSEC-2099-0001\",\"title\":\"t\"},\"package\":{\"name\":\"upstream\",\"version\":\"1.0.0\"},\"versions\":{\"patched\":[]}}]},\"warnings\":{}}",
            )
            .expect("written");
            let judged = super::super::judged_advisories(root, &report).expect("judged");
            assert_eq!(
                judged[0],
                super::fail(
                    "ci/adopted-advisories.tsv's row for RUSTSEC-2099-0001 and crates/atomos-a does not hold: 0123456789abcdef0123456789abcdef01234567 is no commit of this history"
                )
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Any text, as a table or a report, is read or refused, never a
        /// panic: what the stage reads comes from any commit.
        #[test]
        fn any_text_is_read_or_refused_never_panicking(text in "\\PC{0,200}", tabs in proptest::collection::vec("[a-z0-9./`-]{0,12}", 0..9)) {
            let line = tabs.join("\t");
            let _ = kept(&text, "x.sha256");
            let _ = exemptions(&text);
            let _ = exemptions(&line);
            let _ = report(&text, Path::new("r.json"));
        }

    }
}

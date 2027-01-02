// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask build golden` and `validate golden`: golden files written
//! again by a test's own run, and every file the run wrote said, so that a
//! run on a build VM can bring back exactly those (decision 0252).
//!
//! - `cargo xtask build golden [--ignored] --package <CRATE> --test <TEST>
//!   [--only <TEST>]` runs `cargo test --package <CRATE> --all-features` of
//!   the test target `<TEST>` -- `lib` for the unit tests; its ignored tests
//!   alone with `--ignored`, an oracle's -- with `ATOMOS_BLESS=1`
//!   (CONTRIBUTING §5d rule 32), and lists every file of the work tree the
//!   run changed, made or took away: a line each, its Git object and its
//!   path, or `deleted` and its path, written to `target/bless/written.tsv`
//!   and said.
//! - `cargo xtask build golden --package <CRATE>`, with no `--test`, runs
//!   every test of the package so, a target at a time, at the release's
//!   tier with its ignored tests (`--include-ignored`,
//!   `ATOMOS_TIER=release`), its library with its documentation's examples
//!   (`--doc`), and takes away each of its golden files no test read: what
//!   a test target that needs a machine of QEMU's (`qemu`) holds is held by
//!   the path its source declares, and a run where a test failed or was
//!   skipped, or of a package whose benchmark or example Cargo tests, takes
//!   nothing away and says so ([`whole`]).
//! - `cargo xtask validate golden --list <FILE>` holds the files of a list
//!   where they arrived: each holds the object the list names, or is not
//!   there where the list says it was taken away.
//!
//! What the run changed is told by the work tree before and after it, as
//! Git sees each path: a file Git calls unchanged, and every other with its
//! object then. A file changed before the run and again by it is the run's
//! too; one the run left as it found it is not.
//!
//! Each run names a record to its tests (`ATOMOS_GOLDEN_RECORD`), a file
//! out of the work tree in which `atomos_testkit::golden` writes each
//! golden it holds an output to, and writes every golden file read into
//! the register of goldens, `ci/goldens.tsv`, with the test that read it;
//! a row whose golden is gone goes (C-GOLDEN-2,
//! `atomos_conformance::blessing`). A tree without a register, and without
//! a golden of a crate's, is given none. A run of one test target that is
//! not its whole word -- below the release's tier, filtered, of its
//! ignored tests alone, with a test failed or skipped, or reading no
//! golden -- drops none of its rows, and names each whose golden it did
//! not read as kept, with why, for review to see.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_arguments::Invocation;
use atomos_conformance::blessing::{
    GENERATED, QEMU, REGISTER, declared, generated, held_by_declaration, is_generated, is_golden,
    modules_and_unread, register, registered,
};
use atomos_output::{Outcome, Output};
use atomos_task_grammar::bless::{LIST_FLAG, PACKAGE, TEST, VALIDATE_GOLDEN};

use crate::admission::TIER;
use crate::deps::metadata;
use crate::model::Tier;
use crate::process::Program;
use crate::repository;
use crate::task::grammar::{IGNORED, ONLY};
use crate::task::{Misread, required};

/// How long a test's run may take.
const RUNNING: Duration = Duration::from_secs(3600);

/// The directory the list of what a run wrote is kept in, from the
/// repository's root.
const KEPT: &str = "target/bless";

/// Where the list of what a run wrote is kept, from the repository's root.
pub const LIST: &str = "target/bless/written.tsv";

/// What a list says of a path taken away.
const DELETED: &str = "deleted";

/// The variable a test is told the file to record each golden it reads in
/// by, `atomos_testkit::golden::RECORD`.
const RECORD: &str = "ATOMOS_GOLDEN_RECORD";

/// A test that writes its goldens under `ATOMOS_BLESS=1`, as `bless`
/// names it: the command a row of `ci/generated.tsv` names for each file
/// such a test writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Test {
    /// The package.
    pub package: String,
    /// Its test target; `lib` for its unit tests.
    pub test: String,
    /// Which of its tests, by libtest's filter (`--only`); every one where
    /// none.
    pub filters: Vec<String>,
    /// Its ignored tests alone: an oracle's.
    pub ignored: bool,
}

impl Test {
    /// The test's run, in the repository at `root`: with `ATOMOS_BLESS=1`
    /// where `blessed`, writing its goldens, and otherwise holding the
    /// files to what it would write.
    #[must_use]
    pub fn program(&self, root: &Path, blessed: bool) -> Program {
        let mut program = Program::cargo()
            .args(["test", "--package", &self.package, "--all-features"])
            .current_dir(root);
        if blessed {
            program = program.env("ATOMOS_BLESS", "1");
        }
        program = if self.test == "lib" {
            program.arg("--lib")
        } else {
            program.args(["--test", &self.test])
        };
        if self.ignored || !self.filters.is_empty() {
            program = program.arg("--");
        }
        if self.ignored {
            program = program.arg("--ignored");
        }
        program.args(&self.filters)
    }

    /// The command that runs it with its golden files written, as a row
    /// of `ci/generated.tsv` names it.
    #[must_use]
    pub fn command(&self) -> String {
        let mut words = vec!["cargo xtask build golden"];
        if self.ignored {
            words.push("--ignored");
        }
        words.extend(["--package", &self.package, "--test", &self.test]);
        for filter in &self.filters {
            words.extend(["--only", filter]);
        }
        words.join(" ")
    }
}

/// What `build golden` or `validate golden` asks, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// Run a test with its golden files written.
    Update(Test),
    /// Run every test of a package with its goldens written, and take away
    /// each of its goldens no test read.
    Whole {
        /// The package.
        package: String,
    },
    /// Hold the files of a list where they arrived.
    Verify {
        /// The list.
        list: PathBuf,
    },
}

/// What the command `invocation` names asks: `build golden` -- of one
/// test target, or with no `--test` of every test of the package -- or
/// `validate golden`.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading of it disagree.
pub fn asked(invocation: &Invocation) -> Result<Asked, Misread> {
    if std::ptr::eq(invocation.command(), &raw const VALIDATE_GOLDEN) {
        return Ok(Asked::Verify {
            list: required(invocation, &LIST_FLAG)?,
        });
    }
    let package = required(invocation, &PACKAGE)?;
    let Some(test) = crate::task::optional::<String>(invocation, &TEST)? else {
        return Ok(Asked::Whole { package });
    };
    Ok(Asked::Update(Test {
        package,
        test,
        filters: crate::task::optional::<String>(invocation, &ONLY)?
            .into_iter()
            .collect(),
        ignored: invocation.flag(&IGNORED),
    }))
}

/// Why a bless could not be made or verified.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Git could not be asked, or refused.
    #[error(transparent)]
    Repository(#[from] repository::Error),
    /// The test could not be run.
    #[error(transparent)]
    Program(#[from] atomos_syscall_process::supervision::Error),
    /// A path Git cannot be handed a line at a time.
    #[error("{0:?} holds a line's end, which `git hash-object --stdin-paths` cannot be given")]
    Unhashable(String),
    /// The list could not be read or written.
    #[error("{} could not be read or written", path.display())]
    List {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A path written that no line of the list may hold.
    #[error("a path written is no line of the list of what a bless wrote")]
    Unlistable(#[source] atomos_tsv::Unwritable),
    /// A list that is none.
    #[error("{} is no list of what a bless wrote", path.display())]
    Malformed {
        /// It.
        path: PathBuf,
        /// Its first line that is no entry.
        #[source]
        source: Unlisted,
    },
    /// The record of the goldens read, or the register, could not be read
    /// or written, or a golden file taken away.
    #[error("{} could not be read, written or taken away", path.display())]
    Goldens {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// No directory for the records of the goldens a run read could be
    /// made.
    #[error("no directory for the records of the goldens a run reads could be made")]
    Records(#[source] std::io::Error),
    /// Cargo could not say the workspace's members.
    #[error(transparent)]
    Metadata(#[from] metadata::Error),
    /// A package the workspace does not hold.
    #[error("the workspace holds no package {0}")]
    Unknown(String),
    /// A test target whose gate cannot be read: what the rule of the
    /// targets' gates found.
    #[error("{0}")]
    Gated(atomos_conformance::Finding),
}

/// A line of a bless's list that is no entry of one, by its number.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unlisted {
    /// No object and a path, a tab between: a column missing, empty or
    /// one too many.
    #[error(transparent)]
    Row(atomos_tsv::Refused),
    /// A path that leaves the tree, or names none of its files.
    #[error("line {0}: a path that is not one of the tree's")]
    Outside(usize),
    /// What stands for the object is no object's name and not `deleted`.
    #[error("line {0}: no object and not deleted")]
    Unnamed(usize),
}

/// Every path of the work tree Git does not call unchanged, with what it
/// holds: its object, or nothing where it is gone.
///
/// # Errors
///
/// Git could not be asked, or a path cannot be hashed.
pub fn changed(root: &Path) -> Result<BTreeMap<String, Option<String>>, Error> {
    let said = repository::asked(
        root,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--no-renames",
        ],
        None,
    )?;
    let paths: Vec<String> = said
        .split(|byte| *byte == 0)
        .filter(|entry| entry.len() > 3)
        .map(|entry| String::from_utf8_lossy(&entry[3..]).into_owned())
        .collect();
    let present: Vec<String> = paths
        .iter()
        .filter(|path| root.join(path).exists())
        .cloned()
        .collect();
    let mut input = String::new();
    for path in &present {
        if path.contains('\n') {
            return Err(Error::Unhashable(path.clone()));
        }
        input.push_str(path);
        input.push('\n');
    }
    let hashed = if present.is_empty() {
        Vec::new()
    } else {
        repository::asked(
            root,
            &["hash-object", "--stdin-paths"],
            Some(input.into_bytes()),
        )?
    };
    let objects: Vec<String> = String::from_utf8_lossy(&hashed)
        .lines()
        .map(str::to_owned)
        .collect();
    let objects: BTreeMap<String, String> = present.into_iter().zip(objects).collect();
    Ok(paths
        .into_iter()
        .map(|path| {
            let object = objects.get(&path).cloned();
            (path, object)
        })
        .collect())
}

/// What a run wrote: every path whose state after it -- unchanged, an
/// object, or gone -- is not its state before, with what it holds after.
#[must_use]
pub fn written(
    before: &BTreeMap<String, Option<String>>,
    after: &BTreeMap<String, Option<String>>,
    unchanged_object: &dyn Fn(&str) -> Option<String>,
) -> BTreeMap<String, Option<String>> {
    let mut written = BTreeMap::new();
    for path in before.keys().chain(after.keys()) {
        let then = before.get(path);
        let now = after.get(path);
        if then == now {
            continue;
        }
        // A path the run left unchanged as Git sees it holds what the
        // index holds.
        let holds = match now {
            Some(object) => object.clone(),
            None => unchanged_object(path),
        };
        written.insert(path.clone(), holds);
    }
    written
}

/// The columns of a line of the list: the object a path holds, or
/// `deleted`, and the path.
const LIST_FORM: atomos_tsv::Form<2> = atomos_tsv::Form::new(["object", "path"]);

/// The list of `written`, a line a path.
///
/// # Errors
///
/// [`atomos_tsv::Unwritable`]: a path no line may hold -- one with a tab
/// in it.
pub fn listed(
    written: &BTreeMap<String, Option<String>>,
) -> Result<String, atomos_tsv::Unwritable> {
    let mut list = String::new();
    for (path, object) in written {
        list.push_str(&LIST_FORM.write([object.as_deref().unwrap_or(DELETED), path])?);
        list.push('\n');
    }
    Ok(list)
}

/// A list of what a bless wrote, read: each path, and the object it holds,
/// or nothing where it was taken away.
///
/// # Errors
///
/// A line that is not an object or `deleted`, a tab and a path; a path
/// that leaves the tree.
pub fn read(text: &str) -> Result<Vec<(String, Option<String>)>, Unlisted> {
    let mut read = Vec::new();
    for row in LIST_FORM.rows(text) {
        let row = row.map_err(Unlisted::Row)?;
        let ([object, path], number) = (row.values, row.line);
        if path.starts_with('/') || path.split('/').any(|part| part == ".." || part.is_empty()) {
            return Err(Unlisted::Outside(number));
        }
        let object = if object == DELETED {
            None
        } else if object.chars().all(|c| c.is_ascii_hexdigit()) {
            Some(object.to_owned())
        } else {
            return Err(Unlisted::Unnamed(number));
        };
        read.push((path.to_owned(), object));
    }
    Ok(read)
}

/// Each file of `list` that does not hold what it names, said.
///
/// # Errors
///
/// The list cannot be read, or Git asked.
pub fn verify(root: &Path, list: &Path) -> Result<Vec<String>, Error> {
    let text = std::fs::read_to_string(list).map_err(|source| Error::List {
        path: list.to_owned(),
        source,
    })?;
    let entries = read(&text).map_err(|source| Error::Malformed {
        path: list.to_owned(),
        source,
    })?;
    let mut wrong = Vec::new();
    let mut present = Vec::new();
    for (path, object) in &entries {
        match (object, root.join(path).exists()) {
            (None, true) => wrong.push(format!("{path} is there, and the list took it away")),
            (Some(_), false) => wrong.push(format!("{path} is not there")),
            (Some(object), true) => present.push((path.clone(), object.clone())),
            (None, false) => {}
        }
    }
    if !present.is_empty() {
        let input: String = present
            .iter()
            .flat_map(|(path, _)| [path.as_str(), "\n"])
            .collect();
        let hashed = repository::asked(
            root,
            &["hash-object", "--stdin-paths"],
            Some(input.into_bytes()),
        )?;
        for ((path, object), held) in present.iter().zip(String::from_utf8_lossy(&hashed).lines()) {
            if held != object {
                wrong.push(format!("{path} holds {held}, the list names {object}"));
            }
        }
    }
    Ok(wrong)
}

/// The object the index holds at `path`, if any.
fn staged_object(root: &Path, path: &str) -> Option<String> {
    let said = repository::asked(
        root,
        &["rev-parse", "--verify", "--quiet", &format!(":0:{path}")],
        None,
    )
    .ok()?;
    Some(String::from_utf8_lossy(&said).trim().to_owned())
}

/// The test run with its goldens written, and what it wrote listed: the
/// list, and whether the test passed.
///
/// # Errors
///
/// Git could not be asked, the test not run, or the list not written.
pub fn bless(
    root: &Path,
    test: &Test,
    output: &Output,
) -> Result<(BTreeMap<String, Option<String>>, bool), Error> {
    let before = changed(root)?;
    let identity = if test.test == "lib" {
        format!("{}/lib/{}", test.package, test.package.replace('-', "_"))
    } else {
        format!("{}/test/{}", test.package, test.test)
    };
    let records = records()?;
    let record = fresh_record(records.path(), &identity)?;
    // A bless asked at the release's tier runs its test at that tier: the
    // driver hands no caller's `ATOMOS_` variable on by itself.
    let release = Tier::Release.word();
    let released = std::env::var(TIER).is_ok_and(|tier| tier == release);
    let program = test.program(root, true).env(RECORD, &record);
    let (program, tier) = if released {
        (program.env(TIER, release), format!(" {TIER}={release}"))
    } else {
        (program, String::new())
    };
    output.note(&format!("ATOMOS_BLESS=1{tier} {}", program.said()));
    let (mut passed, said) = ran(&program, output)?;
    // A run of every test of the target at the release's tier, which leaves
    // out no test a lower tier does, that passed, skipped none and read
    // goldens is the target's whole word: the rows it held for goldens it
    // no longer read go. At another tier a test may hold a golden it did
    // not compare. A library's word holds its documentation's examples,
    // which `--lib` leaves out: such a run runs them too.
    let whole = released && test.filters.is_empty() && !test.ignored;
    if whole && test.test == "lib" {
        let program = documentation(root, &test.package, &record);
        output.note(&program.said());
        passed &= ran(&program, output)?.0;
    }
    let read = goldens_read(root, &record, &identity)?;
    let kept = kept_because(released, test, passed, skipped(&said), &read);
    registered_anew(
        root,
        &read,
        &BTreeSet::new(),
        false,
        kept.is_none().then_some(identity.as_str()),
    )?;
    // A run that is no whole word keeps each row of its target whose golden
    // it did not read: each is named with why, so that a golden its test no
    // longer holds is seen in review (B4-414).
    if let Some(reason) = kept {
        for golden in kept_unread(root, &identity, &read)? {
            output.note(&format!("{golden}: kept, as {reason}"));
        }
    }
    Ok((listed_since(root, &before)?, passed))
}

/// Why a run of `test` is no whole word of its target, and so keeps each
/// row whose golden it did not read: the first of not at the release's
/// tier (`released`), a filter, its ignored tests alone, a test that failed
/// (`passed`), a test it `skipped`, or no golden `read`. None where it is
/// the target's whole word, whose rows for goldens it did not read go.
fn kept_because(
    released: bool,
    test: &Test,
    passed: bool,
    skipped: usize,
    read: &BTreeMap<String, String>,
) -> Option<&'static str> {
    if !released {
        Some("the run was not at the release's tier")
    } else if !test.filters.is_empty() {
        Some("the run was filtered to some of its tests")
    } else if test.ignored {
        Some("the run ran its ignored tests alone")
    } else if !passed {
        Some("a test of the run failed")
    } else if skipped > 0 {
        Some("the run skipped a test")
    } else if read.is_empty() {
        Some("the run read no golden")
    } else {
        None
    }
}

/// The goldens the register of the repository at `root` gives the test
/// target `identity` that its run did not read, `read`.
fn kept_unread(
    root: &Path,
    identity: &str,
    read: &BTreeMap<String, String>,
) -> Result<Vec<String>, Error> {
    Ok(registered(&text_of(root, REGISTER)?)
        .into_iter()
        .filter(|(_, golden, test)| test == identity && !read.contains_key(golden))
        .map(|(_, golden, _)| golden)
        .collect())
}

/// A directory for the records of a run's goldens, out of the work tree,
/// whose every change a bless lists, and removed when the run ends.
fn records() -> Result<tempfile::TempDir, Error> {
    tempfile::Builder::new()
        .prefix("atomos-bless-")
        .tempdir()
        .map_err(Error::Records)
}

/// The record of the test target `identity` in `directory`: a directory
/// of its own, made empty for its run, in which each golden read is a file.
fn fresh_record(directory: &Path, identity: &str) -> Result<PathBuf, Error> {
    let record = directory.join(identity.replace('/', "."));
    std::fs::create_dir(&record).map_err(at(&record))?;
    Ok(record)
}

/// What a file or directory at `path` that could not be read or made is
/// said as: [`Error::Goldens`], naming it.
fn at(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Goldens {
        path: path.to_owned(),
        source,
    }
}

/// Each golden file of the repository at `root` its `record` names, from
/// the repository's root, read by the test target `identity`.
fn goldens_read(
    root: &Path,
    record: &Path,
    identity: &str,
) -> Result<BTreeMap<String, String>, Error> {
    let mut text = Vec::new();
    for entry in std::fs::read_dir(record).map_err(at(record))? {
        let path = entry.map_err(at(record))?.path();
        text.extend(std::fs::read(&path).map_err(at(&path))?);
        text.push(b'\n');
    }
    let root = std::fs::canonicalize(root).map_err(at(root))?;
    Ok(read_of(&root, &text)
        .into_iter()
        .map(|golden| (golden, identity.to_owned()))
        .collect())
}

/// The golden files of the repository at `root`, a whole path, that a
/// record's `text` names, from the root: a line each -- a file of the
/// record's each --, a path read again through its links where its file is
/// there.
fn read_of(root: &Path, text: &[u8]) -> BTreeSet<String> {
    text.split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .filter_map(|line| {
            let named = PathBuf::from(std::str::from_utf8(line).ok()?);
            let whole = std::fs::canonicalize(&named).unwrap_or(named);
            let within = whole.strip_prefix(root).ok()?.to_str()?.to_owned();
            is_golden(&within).then_some(within)
        })
        .collect()
}

/// The file `name` of the repository at `root`, as its text: none where it
/// is not there (yet).
fn text_of(root: &Path, name: &str) -> Result<String, Error> {
    let path = root.join(name);
    match std::fs::read_to_string(&path) {
        Ok(text) => Ok(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(source) => Err(Error::Goldens { path, source }),
    }
}

/// The register of goldens of the repository at `root` written again:
/// each golden of `read` a row, with the test that read it -- where none
/// names it yet, or every one where a run of `whole` packages read it --
/// and each of `taken`, every golden that is not there and, where a test
/// is `renewed`, each golden of its rows it did not read, without its row.
fn registered_anew(
    root: &Path,
    read: &BTreeMap<String, String>,
    taken: &BTreeSet<String>,
    whole: bool,
    renewed: Option<&str>,
) -> Result<(), Error> {
    let text = text_of(root, REGISTER)?;
    let mut rows: BTreeMap<String, String> = registered(&text)
        .into_iter()
        .map(|(_, golden, test)| (golden, test))
        .filter(|(golden, test)| renewed != Some(test.as_str()) || read.contains_key(golden))
        .collect();
    for (golden, test) in read {
        if whole {
            rows.insert(golden.clone(), test.clone());
        } else {
            rows.entry(golden.clone()).or_insert_with(|| test.clone());
        }
    }
    rows.retain(|golden, _| !taken.contains(golden) && root.join(golden).is_file());
    if text.is_empty() && rows.is_empty() {
        return Ok(());
    }
    let written = register(&rows);
    if written != text {
        let path = root.join(REGISTER);
        std::fs::write(&path, written).map_err(|source| Error::Goldens { path, source })?;
    }
    Ok(())
}

/// How many of a test program's tests it skipped, by libtest's summaries
/// in `said`: those it ignored and those a filter left out.
fn skipped(said: &str) -> usize {
    said.lines()
        .filter_map(|line| line.trim().strip_prefix("test result:"))
        .flat_map(|summary| summary.split(';'))
        .filter_map(|part| {
            let mut words = part.split_whitespace().rev();
            let last = words.next()?;
            let counted = match last {
                "ignored" => words.next(),
                "out" if words.next() == Some("filtered") => words.next(),
                _ => None,
            }?;
            counted.parse::<usize>().ok()
        })
        .sum()
}

/// The golden files beneath `crate_directory`, from the repository's root
/// `root`, a crate's own build directory passed over.
fn goldens_of(root: &Path, crate_directory: &Path) -> Result<BTreeSet<String>, Error> {
    let mut found = BTreeSet::new();
    let mut waiting = vec![crate_directory.to_owned()];
    while let Some(directory) = waiting.pop() {
        for entry in std::fs::read_dir(&directory).map_err(at(&directory))? {
            let entry = entry.map_err(at(&directory))?;
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                if entry.file_name() != "target" {
                    waiting.push(path);
                }
                continue;
            }
            let within = path
                .strip_prefix(root)
                .ok()
                .and_then(Path::to_str)
                .map(str::to_owned);
            if let Some(within) = within.filter(|within| is_golden(within)) {
                found.insert(within);
            }
        }
    }
    Ok(found)
}

/// The kinds of a library's target, as Cargo's metadata says them -- its
/// `crate-type`s, or `proc-macro` -- each of which `cargo test --lib`
/// tests.
const LIBRARIES: [&str; 6] = ["lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"];

/// A test target of a package, as `cargo test` names it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    /// `lib`, `bin` or `test`.
    kind: &'static str,
    /// Its name.
    name: String,
    /// Its root source file.
    source: PathBuf,
    /// The features it is gated on, by its manifest or its file.
    gate: BTreeSet<String>,
    /// Whether it is a library whose documentation's examples `cargo test`
    /// runs, `--doc`, apart from its unit tests.
    doctest: bool,
}

/// The targets of `package` that `cargo test` runs: its library, its
/// programs and its tests that Cargo tests, each with its gate; and, said
/// as "the bench target speed", each target of another kind that Cargo
/// tests too, which a bless does not run.
fn targets_of(package: &metadata::Package) -> Result<(Vec<Target>, Vec<String>), Error> {
    let (mut found, mut passed_over) = (Vec::new(), Vec::new());
    for target in package.targets.iter().filter(|target| target.test) {
        let kind = if target
            .kind
            .iter()
            .any(|kind| LIBRARIES.contains(&kind.as_str()))
        {
            "lib"
        } else if target.kind.iter().any(|kind| kind == "bin") {
            "bin"
        } else if target.kind.iter().any(|kind| kind == "test") {
            "test"
        } else {
            passed_over.push(format!(
                "the {} target {}",
                target.kind.join(" "),
                target.name
            ));
            continue;
        };
        let bytes = std::fs::read(&target.src_path).map_err(at(Path::new(&target.src_path)))?;
        let mut gate = atomos_conformance::target_gates::of_file(&target.src_path, &bytes)
            .map_err(Error::Gated)?;
        gate.extend(target.required_features.iter().cloned());
        found.push(Target {
            kind,
            name: target.name.clone(),
            source: PathBuf::from(&target.src_path),
            gate,
            doctest: kind == "lib" && target.doctest,
        });
    }
    Ok((found, passed_over))
}

/// The lists' identity of `target` of `package`: `<package>/<kind>/<name>`,
/// a library by its package's name, as a run of its unit tests alone names
/// it ([`bless`]).
fn identity_of(package: &str, target: &Target) -> String {
    let name = if target.kind == "lib" {
        package.replace('-', "_")
    } else {
        target.name.clone()
    };
    format!("{package}/{}/{name}", target.kind)
}

/// What the sources of `target`, a test target that needs a machine of
/// QEMU's, declare of `goldens` -- its root file and the modules it takes
/// in, by `mod` and `#[path]` ([`modules_and_unread`]): the goldens they
/// name by their paths, and whether they could not all be read whole. A
/// source that cannot be read or does not lex, or one that includes a file
/// (`include!`, in its code or its comments alike), which no walk here
/// follows, is not read whole. A module a `cfg_attr` moves is looked for
/// where `mod` alone puts it, and where it is not there, it is not read.
fn declared_of(target: &Target, goldens: &BTreeSet<String>) -> (BTreeSet<String>, bool) {
    let read = |path: &str| std::fs::read(path).ok();
    let root = target.source.to_string_lossy();
    let (sources, unread) = modules_and_unread(&root, &read);
    let mut partly = !unread.is_empty();
    let mut places = BTreeSet::new();
    for source in &sources {
        let named = read(source).and_then(|bytes| {
            let text = String::from_utf8_lossy(&bytes);
            declared(&text).map(|named| (named, text.contains("include!")))
        });
        match named {
            Some((named, included)) => {
                places.extend(named);
                partly |= included;
            }
            None => partly = true,
        }
    }
    let named = goldens
        .iter()
        .filter(|golden| held_by_declaration(golden, &places))
        .cloned()
        .collect();
    (named, partly)
}

/// The blessing run of `target` of `package` in the repository at `root`:
/// every feature, the release's tier, its ignored tests too, recording the
/// goldens it reads in `record`.
fn blessing(root: &Path, package: &str, target: &Target, record: &Path) -> Program {
    let program = Program::cargo()
        .args(["test", "--package", package, "--all-features"])
        .current_dir(root)
        .env("ATOMOS_BLESS", "1")
        .env(TIER, Tier::Release.word())
        .env(RECORD, record);
    let program = match target.kind {
        "lib" => program.arg("--lib"),
        kind => program.args([format!("--{kind}"), target.name.clone()]),
    };
    program.args(["--", "--include-ignored"])
}

/// The run of the examples in the documentation of `package`'s library in
/// the repository at `root`, `cargo test --doc`, at the release's tier,
/// recording the goldens they read in `record`. An example marked `ignore`
/// runs in no stage, and so is asked of none here.
fn documentation(root: &Path, package: &str, record: &Path) -> Program {
    Program::cargo()
        .args(["test", "--package", package, "--all-features", "--doc"])
        .current_dir(root)
        .env("ATOMOS_BLESS", "1")
        .env(TIER, Tier::Release.word())
        .env(RECORD, record)
}

/// Why a run of every test of a package keeps the goldens no test read:
/// a test failed, `skips` tests were skipped, Cargo tests the targets
/// `passed_over` that the run does not, or a source of each QEMU test of
/// `partly` is not read whole, and may name any golden; none where it takes
/// them away.
fn kept_for(
    passed: bool,
    skips: usize,
    passed_over: &[String],
    partly: &[String],
) -> Option<String> {
    if !passed {
        Some("a test failed".to_owned())
    } else if skips > 0 {
        Some(format!("{skips} test(s) were skipped"))
    } else if !passed_over.is_empty() {
        Some(format!(
            "cargo test runs {}, which this run does not",
            passed_over.join(", ")
        ))
    } else if partly.is_empty() {
        None
    } else {
        Some(format!(
            "a source of {} is not read whole",
            partly.join(" and of ")
        ))
    }
}

/// `program` run, with what it said relayed where it failed: whether it
/// passed, and its standard output.
fn ran(program: &Program, output: &Output) -> Result<(bool, String), Error> {
    let said = program.output(RUNNING)?;
    let passed = said.exit.success();
    if !passed {
        output.relayed(&said.output);
        output.relayed(&said.errors);
    }
    Ok((passed, String::from_utf8_lossy(&said.output).into_owned()))
}

/// What a run of every test of a package found of its goldens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Whole {
    /// Every file the run wrote, as [`written`] says it.
    pub written: BTreeMap<String, Option<String>>,
    /// Whether every test ran and passed.
    pub passed: bool,
    /// The package's goldens no test read: taken away where every test
    /// ran and none was skipped, and kept otherwise.
    pub unread: BTreeSet<String>,
    /// Why they were kept, where they were.
    pub kept: Option<String>,
}

/// Every test of `package` in the repository at `root` run with its
/// goldens written, a target at a time, at the release's tier with its
/// ignored tests, its library's documentation's examples with its unit
/// tests, each recording the goldens it read; the goldens of the package
/// no test read taken away, where every test ran and passed -- those a
/// QEMU test's source declares, and those the register says another
/// package's test reads, are read -- and kept where Cargo tests a target
/// of another kind, a benchmark or an example, which this run does not, or
/// a QEMU test's source is not read whole; and the register written again.
///
/// # Errors
///
/// Cargo, Git or a file could not be asked, read or written.
pub fn whole(root: &Path, package: &str, output: &Output) -> Result<Whole, Error> {
    let before = changed(root)?;
    let members = metadata::members(root, "the workspace", &Program::cargo())?;
    let found = members
        .members()
        .find(|member| member.name == package)
        .ok_or_else(|| Error::Unknown(package.to_owned()))?;
    let whole_path = |path: &Path| std::fs::canonicalize(path).map_err(at(path));
    let crate_directory = whole_path(Path::new(&found.manifest_path).parent().unwrap_or(root))?;
    let canonical = whole_path(root)?;
    let goldens = goldens_of(&canonical, &crate_directory)?;
    let mut read = BTreeMap::new();
    let records = records()?;
    let (mut tested, mut reading) = (BTreeSet::new(), BTreeSet::new());
    let (mut declared, mut partly) = (BTreeMap::new(), Vec::new());
    let (mut passed, mut skips) = (true, 0);
    let (targets, passed_over) = targets_of(found)?;
    for target in targets {
        let identity = identity_of(package, &target);
        if target.gate.contains(QEMU) {
            let (named, not_whole) = declared_of(&target, &goldens);
            for golden in named {
                declared.entry(golden).or_insert_with(|| identity.clone());
            }
            output.note(&format!(
                "{identity} needs a machine of QEMU's: its goldens are those its source declares"
            ));
            // A source not read whole may name any golden: each no test read
            // is named and kept, and given no row it did not name (fail
            // closed).
            if not_whole {
                partly.push(identity);
            }
            continue;
        }
        let record = fresh_record(records.path(), &identity)?;
        tested.insert(identity.clone());
        let program = blessing(root, package, &target, &record);
        output.note(&program.said());
        let (target_passed, said) = ran(&program, output)?;
        passed &= target_passed;
        skips += skipped(&said);
        // Its library's examples read into the same record: the ones they
        // ignore run in no stage, and so are no skip.
        if target.doctest {
            let program = documentation(root, package, &record);
            output.note(&program.said());
            passed &= ran(&program, output)?.0;
        }
        for (golden, test) in goldens_read(root, &record, &identity)? {
            reading.insert(identity.clone());
            read.entry(golden).or_insert(test);
        }
    }
    // The goldens the register gives a test that ran and read none through
    // the compare in this run are held, as are another package's: such a
    // test replays its goldens as inputs, or skipped itself as it ran,
    // which no summary of libtest's says.
    let others: BTreeSet<String> = registered(&text_of(root, REGISTER)?)
        .into_iter()
        .filter(|(_, _, test)| {
            test.split('/').next() != Some(package)
                || (tested.contains(test) && !reading.contains(test))
        })
        .map(|(_, golden, _)| golden)
        .collect();
    // A golden a QEMU test names is its, where no test that ran read it.
    for (golden, test) in declared {
        read.entry(golden).or_insert(test);
    }
    // A golden a generator of `ci/generated.tsv` writes is its generator's.
    let made = generated(&text_of(root, GENERATED)?);
    let unread: BTreeSet<String> = goldens
        .into_iter()
        .filter(|golden| {
            !read.contains_key(golden) && !others.contains(golden) && !is_generated(golden, &made)
        })
        .collect();
    let kept = kept_for(passed, skips, &passed_over, &partly);
    let taken = if kept.is_none() {
        for golden in &unread {
            let path = root.join(golden);
            std::fs::remove_file(&path).map_err(|source| Error::Goldens { path, source })?;
        }
        unread.clone()
    } else {
        BTreeSet::new()
    };
    registered_anew(root, &read, &taken, true, None)?;
    Ok(Whole {
        written: listed_since(root, &before)?,
        passed,
        unread,
        kept,
    })
}

/// What changed in the work tree at `root` since it was as `before` says,
/// as [`written`] finds it, listed in [`LIST`]: what a run wrote.
///
/// # Errors
///
/// Git could not be asked, or the list not written.
pub fn listed_since(
    root: &Path,
    before: &BTreeMap<String, Option<String>>,
) -> Result<BTreeMap<String, Option<String>>, Error> {
    let after = changed(root)?;
    let written = written(before, &after, &|path| staged_object(root, path));
    let list = root.join(LIST);
    let unwritten = |source| Error::List {
        path: list.clone(),
        source,
    };
    let text = listed(&written).map_err(Error::Unlistable)?;
    std::fs::create_dir_all(root.join(KEPT)).map_err(unwritten)?;
    std::fs::write(&list, text).map_err(unwritten)?;
    Ok(written)
}

/// `cargo xtask build golden` and `validate golden`, run in the repository
/// the working directory is in: 0 where the test passed or every file
/// holds, 1 otherwise.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let asked = asked(invocation)?;
    let here = std::env::current_dir().unwrap_or_default();
    let root = match repository::root(&here) {
        Ok(root) => root,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return Ok(ExitCode::FAILURE);
        }
    };
    let held = match asked {
        Asked::Update(test) => bless(&root, &test, output).and_then(|(written, passed)| {
            output.outcome(
                if passed {
                    Outcome::Held
                } else {
                    Outcome::Failed
                },
                &format!("{}'s {}, blessed", test.package, test.test),
                if passed { "" } else { "the test failed" },
            );
            output.note(&format!(
                "{} file(s) written, listed in {LIST}",
                written.len()
            ));
            output.answer(&listed(&written).map_err(Error::Unlistable)?);
            Ok(passed)
        }),
        Asked::Whole { package } => whole(&root, &package, output).and_then(|whole| {
            for golden in &whole.unread {
                match &whole.kept {
                    None => output.note(&format!(
                        "{golden}: taken away, as no test of {package} read it"
                    )),
                    Some(why) => output.note(&format!(
                        "{golden}: no test of {package} read it, and it is kept, as {why}"
                    )),
                }
            }
            output.outcome(
                if whole.passed {
                    Outcome::Held
                } else {
                    Outcome::Failed
                },
                &format!("every test of {package}, blessed"),
                if whole.passed { "" } else { "a test failed" },
            );
            output.note(&format!(
                "{} file(s) written, listed in {LIST}",
                whole.written.len()
            ));
            output.answer(&listed(&whole.written).map_err(Error::Unlistable)?);
            Ok(whole.passed)
        }),
        Asked::Verify { list } => verify(&root, &list).map(|wrong| {
            for wrong in &wrong {
                output.outcome(Outcome::Failed, wrong, "");
            }
            if wrong.is_empty() {
                output.outcome(
                    Outcome::Held,
                    &format!("every file of {}", list.display()),
                    "",
                );
            }
            wrong.is_empty()
        }),
    };
    Ok(match held {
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
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::path::PathBuf;

    use atomos_arguments::{Asked as Read, Environment, Refusal};
    use atomos_tsv::{Misfit, Refused};
    use proptest::prelude::*;

    use super::{Asked, Test, Unlisted, asked, listed, read, written};

    /// The words of `line`, read by the driver's tree: what `build golden`'s
    /// or `validate golden`'s handler reads of them, or the reader's refusal.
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

    /// The refusal of `line`, with the usage status.
    fn refused(line: &str) -> Refusal {
        let error = command(line).expect_err(line);
        assert_eq!(error.status, crate::task::USAGE, "{line}");
        error.refusal
    }

    /// Verifies: REQ-CI-516, CLI-020, CLI-021, CLI-024. Technique:
    /// partition (each command; a test or every test of the package; a
    /// filter or none; `--ignored` or not; the flags in any order) and a
    /// refusal per kind (no package, a filter or `--ignored` with no test, no
    /// list, an option the command does not take, a former spelling).
    /// Oracle: specification (the grammar of `build golden` and `validate
    /// golden` as the module declares it, decision 0285).
    #[test]
    fn a_command_line_of_golden_names_a_package_s_test_or_a_list() {
        assert_eq!(
            command(
                "build golden --package atomos-calculator --test translations --only catalogue"
            )
            .expect("read"),
            Asked::Update(Test {
                package: "atomos-calculator".to_owned(),
                test: "translations".to_owned(),
                filters: vec!["catalogue".to_owned()],
                ignored: false,
            })
        );
        assert_eq!(
            command(
                "build golden --only the_table --test oracle --ignored --package atomos-places"
            )
            .expect("read"),
            Asked::Update(Test {
                package: "atomos-places".to_owned(),
                test: "oracle".to_owned(),
                filters: vec!["the_table".to_owned()],
                ignored: true,
            })
        );
        assert_eq!(
            command("validate golden --list target/bless/written.tsv").expect("read"),
            Asked::Verify {
                list: PathBuf::from("target/bless/written.tsv")
            }
        );
        assert_eq!(
            refused("build golden --test lib"),
            Refusal::Missing(vec!["--package".to_owned()])
        );
        // No test names every test of the package; a filter or the ignored
        // tests alone are one test's.
        assert_eq!(
            command("build golden --package atomos-ci").expect("read"),
            Asked::Whole {
                package: "atomos-ci".to_owned()
            }
        );
        for one in [
            "build golden --package atomos-ci --only the_table",
            "build golden --package atomos-ci --ignored",
        ] {
            assert!(matches!(refused(one), Refusal::Requires(..)), "{one}");
        }
        assert_eq!(
            refused("validate golden"),
            Refusal::Missing(vec!["--list".to_owned()])
        );
        assert!(matches!(
            refused("build golden --package atomos-ci --test lib --features qemu"),
            Refusal::Scan(_)
        ));
        assert!(matches!(
            refused("validate golden --list a b"),
            Refusal::ExtraOperand(_)
        ));
        // A filter is the flag's, never an operand.
        assert!(matches!(
            refused("build golden --package atomos-ci --test lib the_table"),
            Refusal::ExtraOperand(_)
        ));
        for former in [
            "bless atomos-ci lib",
            "golden regenerate --package atomos-ci --test lib",
            "golden verify --list target/bless/written.tsv",
        ] {
            assert!(
                matches!(refused(former), Refusal::UnknownCommand { .. }),
                "{former}"
            );
        }
    }

    /// Verifies: REQ-CI-516. Technique: partition (blessed or not, its
    /// ignored tests alone or not, filtered or not, the unit tests or a
    /// target). Oracle: specification (cargo test's own options, and the
    /// command a row of the registry names, read back as the same test).
    #[test]
    fn a_test_is_run_as_cargo_is_told_and_named_as_its_row_names_it() {
        let said = |test: &Test, blessed: bool| {
            let program = test.program(std::path::Path::new("/r"), blessed);
            let words = program.said();
            words[words.find(" test ").expect("cargo test")..].to_owned()
        };
        let oracle = Test {
            package: "atomos-places".to_owned(),
            test: "oracle".to_owned(),
            filters: vec!["the_table".to_owned()],
            ignored: true,
        };
        assert_eq!(
            said(&oracle, false),
            " test --package atomos-places --all-features --test oracle -- --ignored \
             the_table"
        );
        let units = Test {
            package: "atomos-ci".to_owned(),
            test: "lib".to_owned(),
            filters: Vec::new(),
            ignored: false,
        };
        assert_eq!(
            said(&units, true),
            " test --package atomos-ci --all-features --lib"
        );
        assert_eq!(
            oracle.command(),
            "cargo xtask build golden --ignored --package atomos-places --test oracle --only \
             the_table"
        );
        for test in [oracle, units] {
            let line = test.command();
            assert_eq!(
                command(
                    line.strip_prefix("cargo xtask ")
                        .expect("the program's name")
                )
                .expect("read"),
                Asked::Update(test),
                "{line}"
            );
        }
    }

    #[test]
    fn what_a_run_changed_made_or_took_away_is_what_it_wrote() {
        let state = |entries: &[(&str, Option<&str>)]| -> BTreeMap<String, Option<String>> {
            entries
                .iter()
                .map(|(path, object)| ((*path).to_owned(), object.map(str::to_owned)))
                .collect()
        };
        let before = state(&[
            ("mine.rs", Some("aa")),
            ("again.txt", Some("bb")),
            ("reset.txt", Some("cc")),
        ]);
        let after = state(&[
            ("mine.rs", Some("aa")),
            ("again.txt", Some("dd")),
            ("new.txt", Some("ee")),
            ("gone.txt", None),
        ]);
        let staged = |path: &str| (path == "reset.txt").then(|| "ff".to_owned());
        let written = written(&before, &after, &staged);
        assert_eq!(
            written,
            state(&[
                ("again.txt", Some("dd")),
                ("gone.txt", None),
                ("new.txt", Some("ee")),
                ("reset.txt", Some("ff")),
            ])
        );
        let list = listed(&written).expect("listed");
        assert_eq!(
            list,
            "dd\tagain.txt\ndeleted\tgone.txt\nee\tnew.txt\nff\treset.txt\n"
        );
        assert_eq!(read(&list).map(|read| read.len()), Ok(4));
        // A path no line may hold is refused, never listed as another.
        assert_eq!(
            listed(&state(&[("a\tb", Some("aa"))])),
            Err(atomos_tsv::Unwritable::Separator("path"))
        );
    }

    #[test]
    fn a_list_that_is_none_is_refused_by_its_line() {
        assert_eq!(read(""), Ok(Vec::new()));
        let untabbed = read("aa").expect_err("refused");
        assert_eq!(
            untabbed,
            Unlisted::Row(Refused {
                line: 1,
                misfit: Misfit::Missing("path")
            })
        );
        assert_eq!(
            untabbed.to_string(),
            "line 1 has no column `path`: write it, a tab before it"
        );
        for (line, why) in [
            ("aa\t/etc/passwd", Unlisted::Outside(2)),
            ("aa\ta/../../b", Unlisted::Outside(2)),
            (
                "aa\t",
                Unlisted::Row(Refused {
                    line: 2,
                    misfit: Misfit::Empty("path"),
                }),
            ),
            ("aa\ta//b", Unlisted::Outside(2)),
            ("zz\ta", Unlisted::Unnamed(2)),
            (
                "\ta",
                Unlisted::Row(Refused {
                    line: 2,
                    misfit: Misfit::Empty("object"),
                }),
            ),
        ] {
            assert_eq!(read(&format!("ab\tok\n{line}\n")), Err(why), "{line}");
        }
        assert_eq!(
            Unlisted::Outside(2).to_string(),
            "line 2: a path that is not one of the tree's"
        );
        assert_eq!(
            Unlisted::Unnamed(3).to_string(),
            "line 3: no object and not deleted"
        );
    }

    /// Verifies: REQ-CI-6261. Technique: example. Oracle: the harness's
    /// own name of the variable.
    #[test]
    fn the_record_is_named_to_a_test_as_the_harness_reads_it() {
        assert_eq!(super::RECORD, atomos_testkit::golden::RECORD);
    }

    /// Verifies: REQ-CI-6251. Technique: partition over libtest's
    /// summaries -- none skipped, ignored, filtered out, two targets' lines,
    /// no summary. Oracle: libtest's summary line.
    #[test]
    fn a_test_skipped_by_its_mark_or_a_filter_is_counted() {
        let said = "running 3 tests\n\
                    test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; \
                    finished in 0.01s\n\
                    test result: ok. 1 passed; 0 failed; 2 ignored; 0 measured; 4 filtered out; \
                    finished in 0.01s\n";
        assert_eq!(super::skipped(said), 6);
        assert_eq!(super::skipped("running 0 tests\n"), 0);
    }

    /// Verifies: REQ-CI-6261. Technique: decision table -- each condition
    /// of a whole word broken alone, and none. Oracle: specification: a
    /// run that is no whole word keeps its rows and says why, the first
    /// reason its conditions give; the whole word keeps none.
    #[test]
    fn a_run_that_is_no_whole_word_is_told_why_it_keeps_its_rows() {
        let read = BTreeMap::from([("g".to_owned(), "t".to_owned())]);
        let none = BTreeMap::new();
        let test = |filters: &[&str], ignored| Test {
            package: "atomos-alpha".to_owned(),
            test: "answers".to_owned(),
            filters: filters.iter().map(|&filter| filter.to_owned()).collect(),
            ignored,
        };
        let every = test(&[], false);
        let cases = [
            (
                false,
                &every,
                true,
                0,
                &read,
                Some("the run was not at the release's tier"),
            ),
            (
                true,
                &test(&["answer"], false),
                true,
                0,
                &read,
                Some("the run was filtered to some of its tests"),
            ),
            (
                true,
                &test(&[], true),
                true,
                0,
                &read,
                Some("the run ran its ignored tests alone"),
            ),
            (
                true,
                &every,
                false,
                0,
                &read,
                Some("a test of the run failed"),
            ),
            (true, &every, true, 1, &read, Some("the run skipped a test")),
            (true, &every, true, 0, &none, Some("the run read no golden")),
            (true, &every, true, 0, &read, None),
        ];
        for (released, test, passed, skipped, read, why) in cases {
            assert_eq!(
                super::kept_because(released, test, passed, skipped, read),
                why,
                "{released} {test:?} {passed} {skipped} {read:?}"
            );
        }
    }

    /// Verifies: REQ-CI-6261. Technique: fault-injection -- a record made
    /// where one is, a register that is a directory, a record or a root
    /// that is not there. Oracle: specification: each refused, naming the
    /// path.
    #[test]
    fn a_record_or_register_that_cannot_be_made_or_read_is_refused_by_its_path() {
        fn place<T>(refused: Result<T, super::Error>) -> Option<PathBuf> {
            match refused {
                Err(super::Error::Goldens { path, .. }) => Some(path),
                _ => None,
            }
        }
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let record = super::fresh_record(root, "a/test/t").expect("a record");
        assert_eq!(
            place(super::fresh_record(root, "a/test/t")),
            Some(record.clone())
        );
        std::fs::create_dir_all(root.join(super::REGISTER)).expect("a directory in its place");
        assert_eq!(
            place(super::text_of(root, super::REGISTER)),
            Some(root.join(super::REGISTER))
        );
        assert_eq!(
            super::text_of(root, "ci/none.tsv").ok(),
            Some(String::new())
        );
        assert_eq!(place(super::text_of(root, "ci/none.tsv")), None);
        let gone = root.join("gone");
        assert_eq!(
            place(super::goldens_read(root, &gone, "a/test/t")),
            Some(gone.clone())
        );
        assert_eq!(
            place(super::goldens_read(&gone, &record, "a/test/t")),
            Some(gone)
        );
    }

    /// Verifies: REQ-CI-6251. Technique: partition over a QEMU test's root
    /// -- one that names a golden's directory, one whose module names it,
    /// one that does not lex, one whose module does not, one that includes
    /// a file, one whose module is not there, one that is not there.
    /// Oracle: specification: what it and its modules name is declared,
    /// and no more; and whether they could not be read whole (fail closed).
    #[test]
    fn a_qemu_test_declares_what_its_source_names_and_says_where_it_cannot_be_read() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let target = |name: &str| super::Target {
            kind: "test",
            name: name.to_owned(),
            source: directory.path().join(format!("{name}.rs")),
            gate: std::collections::BTreeSet::from([super::QEMU.to_owned()]),
            doctest: false,
        };
        let goldens: std::collections::BTreeSet<String> = ["screen/boot.png", "other/a.txt"]
            .map(|golden| format!("crates/a/tests/golden/{golden}"))
            .into_iter()
            .collect();
        let sources = [
            (
                "named.rs",
                "const SHOWN: &str = \"tests/golden/screen/\";\n",
            ),
            ("unlexed.rs", "const OPEN: &str = \"\n"),
            ("moduled.rs", "mod shown;\n"),
            (
                "shown.rs",
                "const SHOWN: &str = \"tests/golden/screen/\";\n",
            ),
            ("broken.rs", "mod open;\n"),
            ("open.rs", "const OPEN: &str = \"\n"),
            (
                "including.rs",
                "include!(\"more.rs\");\nconst SHOWN: &str = \"tests/golden/screen/\";\n",
            ),
            ("absent.rs", "mod gone;\n"),
        ];
        for (path, text) in sources {
            std::fs::write(directory.path().join(path), text).expect("a source");
        }
        let screen =
            std::collections::BTreeSet::from(["crates/a/tests/golden/screen/boot.png".to_owned()]);
        let none = std::collections::BTreeSet::new();
        assert_eq!(
            super::declared_of(&target("named"), &goldens),
            (screen.clone(), false)
        );
        assert_eq!(
            super::declared_of(&target("moduled"), &goldens),
            (screen.clone(), false)
        );
        // Not read whole: what it names is still its own, and no more.
        assert_eq!(
            super::declared_of(&target("including"), &goldens),
            (screen, true)
        );
        for partly in ["unlexed", "broken", "absent", "missing"] {
            assert_eq!(
                super::declared_of(&target(partly), &goldens),
                (none.clone(), true),
                "{partly}"
            );
        }
    }

    /// Verifies: REQ-CI-6261. Technique: state-transition of the register
    /// over a run -- a golden read added, a row kept, a golden gone and one
    /// taken away dropped, and a test's whole word dropping its rows of the
    /// goldens it did not read -- and partition over a record's lines: a
    /// golden, a file of the crate that is none, a path outside the tree.
    /// Oracle: specification.
    #[test]
    fn the_goldens_read_are_registered_and_a_golden_gone_loses_its_row() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = std::fs::canonicalize(directory.path()).expect("its whole path");
        let golden = root.join("crates/a/tests/golden");
        std::fs::create_dir_all(&golden).expect("its goldens' directory");
        std::fs::create_dir_all(root.join("ci")).expect("ci");
        for name in ["read.txt", "kept.txt", "stale.txt", "taken.txt"] {
            std::fs::write(golden.join(name), "made\n").expect("a golden");
        }
        std::fs::write(root.join("crates/a/README.md"), "no golden\n").expect("a page");
        // A crate's own build directory holds no golden of its.
        let built = root.join("crates/a/target/tests/golden");
        std::fs::create_dir_all(&built).expect("a build directory");
        std::fs::write(built.join("copied.txt"), "built\n").expect("a built copy");
        let record = super::fresh_record(&root, "a/test/t").expect("a record");
        for (name, path) in [
            ("1-0", golden.join("read.txt")),
            ("1-1", root.join("crates/a/README.md")),
            ("2-0", PathBuf::from("/elsewhere/tests/golden/x.txt")),
        ] {
            std::fs::write(record.join(name), path.display().to_string()).expect("a read");
        }
        let read = super::goldens_read(&root, &record, "a/test/t").expect("read");
        assert_eq!(
            read,
            BTreeMap::from([(
                "crates/a/tests/golden/read.txt".to_owned(),
                "a/test/t".to_owned()
            )])
        );
        assert_eq!(
            super::goldens_of(&root, &root.join("crates/a")).expect("found"),
            ["kept.txt", "read.txt", "stale.txt", "taken.txt"]
                .map(|name| format!("crates/a/tests/golden/{name}"))
                .into_iter()
                .collect()
        );
        std::fs::write(
            root.join(super::REGISTER),
            super::register(&BTreeMap::from([
                (
                    "crates/a/tests/golden/kept.txt".to_owned(),
                    "a/lib/a".to_owned(),
                ),
                (
                    "crates/a/tests/golden/gone.txt".to_owned(),
                    "a/lib/a".to_owned(),
                ),
                (
                    "crates/a/tests/golden/stale.txt".to_owned(),
                    "a/test/t".to_owned(),
                ),
            ])),
        )
        .expect("a register");
        let taken =
            std::collections::BTreeSet::from(["crates/a/tests/golden/taken.txt".to_owned()]);
        let rows = || -> Vec<(String, String)> {
            super::registered(
                &std::fs::read_to_string(root.join(super::REGISTER)).expect("the register"),
            )
            .into_iter()
            .map(|(_, golden, test)| (golden, test))
            .collect()
        };
        // A test's run that is not its whole word adds its rows alone.
        super::registered_anew(&root, &read, &taken, false, None).expect("written again");
        assert_eq!(
            rows(),
            [
                ("crates/a/tests/golden/kept.txt", "a/lib/a"),
                ("crates/a/tests/golden/read.txt", "a/test/t"),
                ("crates/a/tests/golden/stale.txt", "a/test/t"),
            ]
            .map(|(golden, test)| (golden.to_owned(), test.to_owned()))
        );
        // Its whole word drops its rows of the goldens it did not read,
        // and no other test's.
        super::registered_anew(&root, &read, &taken, false, Some("a/test/t"))
            .expect("written again");
        assert_eq!(
            rows(),
            [
                ("crates/a/tests/golden/kept.txt", "a/lib/a"),
                ("crates/a/tests/golden/read.txt", "a/test/t"),
            ]
            .map(|(golden, test)| (golden.to_owned(), test.to_owned()))
        );
    }

    #[test]
    fn the_list_is_kept_in_its_directory() {
        assert_eq!(
            std::path::Path::new(super::LIST).parent(),
            Some(std::path::Path::new(super::KEPT))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_list_written_is_read_as_it_was(
            entries in proptest::collection::btree_map("[a-z]{1,8}(/[a-z]{1,8}){0,2}", proptest::option::of("[0-9a-f]{40}"), 0..8),
        ) {
            let read = read(&listed(&entries).expect("listed")).expect("read");
            prop_assert_eq!(read.into_iter().collect::<BTreeMap<_, _>>(), entries);
        }

        #[test]
        fn any_text_is_read_or_refused_without_a_panic(text in "\\PC{0,200}") {
            let _ = read(&text);
        }
    }
}

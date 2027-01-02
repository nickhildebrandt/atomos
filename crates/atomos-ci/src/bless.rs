// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask build golden` and `validate golden`: golden files written
//! again by a test's own run, and every file the run wrote said, so that a
//! run on a build VM can bring back exactly those (decision 0252).
//!
//! - `cargo xtask build golden [--ignored] --package <CRATE> --test <TEST>
//!   [--only <TEST>]` runs the test target `<TEST>` of `<CRATE>` -- `lib`
//!   for the unit tests; its ignored tests alone with `--ignored`, an
//!   oracle's -- with `ATOMOS_BLESS=1` (CONTRIBUTING §5d rule 32), and lists
//!   every file of the work tree the run changed, made or took away: a line
//!   each, its Git object and its path, or `deleted` and its path, written
//!   to `target/bless/written.tsv` and said.
//! - `cargo xtask validate golden --list <FILE>` holds the files of a list
//!   where they arrived: each holds the object the list names, or is not
//!   there where the list says it was taken away.
//!
//! A test is run out of the one build of every test that writes files
//! ([`Selection`]): `cargo xtask build generated` names them, each by the
//! rows of `ci/generated.tsv` its files have, and builds them in one `cargo
//! test --all-features` of their packages, under one resolution of
//! features ([`built`]) -- never one `cargo test` a package, each of which
//! resolves the features of the crates they share anew and compiles them
//! again under another hash. The build is recorded as a stage's test step
//! records its own (decision 0144): the driver's `__programs record` is
//! cargo's runner, and notes how cargo starts each program and starts none
//! ([`crate::programs::recorded`]); cargo's artifact messages name the
//! target each was built from ([`crate::programs::targets`]). Each test's
//! program is then started as cargo would have started it -- in its
//! package's directory, with the environment cargo handed it, its
//! `CARGO_*` variables, the configuration's `[env]` and the libraries'
//! path -- handed `--ignored` and its filter ([`Test::started`]). A golden
//! is so written and held under the one resolution `cargo xtask validate
//! generated` holds it under (roadmap M0.242).
//!
//! What the run changed is told by the work tree before and after it, as
//! Git sees each path: a file Git calls unchanged, and every other with its
//! object then. A file changed before the run and again by it is the run's
//! too; one the run left as it found it is not.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_arguments::Invocation;
use atomos_conformance::lists::identity::TargetKind;
use atomos_output::{Outcome, Output};
use atomos_task_grammar::bless::{LIST_FLAG, PACKAGE, TEST, VALIDATE_GOLDEN};

use crate::process::Program;
use crate::programs::recorded::{self, Recorded};
use crate::programs::{pool, targets};
use crate::repository;
use crate::task::grammar::{IGNORED, ONLY};
use crate::task::{Misread, required};

/// How long a test's run may take.
pub const RUNNING: Duration = Duration::from_secs(3600);

/// How long the one build of the tests may take: the workspace's from
/// nothing, as the flakes stage bounds its own.
const BUILT_WITHIN: Duration = crate::flakes::BUILT_WITHIN;

/// The test target that names a package's unit tests.
const LIB: &str = "lib";

/// What is said of a test whose build failed: it did not run.
const UNBUILT: &str = "not run: the build of the tests failed";

/// How a test run out of the one build came out, as `build generated` and
/// `build golden` both say it ([`Ran::said`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ran {
    /// It ran and passed.
    Passed,
    /// It ran and failed.
    Failed,
    /// It was not started: the build of the tests failed.
    Unbuilt,
    /// It was not started, or was ended, for a cause of its own: a binary
    /// it starts built again since the build, or its run past its bound.
    /// Why, said whole.
    Stopped(String),
}

impl Ran {
    /// A test's program that ended, and passed or not.
    #[must_use]
    pub const fn of(passed: bool) -> Self {
        if passed { Self::Passed } else { Self::Failed }
    }

    /// `error`, where it is the test's own -- a binary it starts built
    /// again since ([`Error::Replaced`]), or its run past its bound -- as
    /// that test's failure, so that the tests after it still run and what
    /// the run wrote is still listed.
    ///
    /// # Errors
    ///
    /// `error` itself, where it is any other: one of the run's.
    pub fn stopped(error: Error) -> Result<Self, Error> {
        match error {
            Error::Replaced { .. }
            | Error::Program(atomos_syscall_process::supervision::Error::Overran { .. }) => {
                Ok(Self::Stopped(atomos_error::said(&error)))
            }
            error => Err(error),
        }
    }

    /// Whether it passed.
    #[must_use]
    pub const fn passed(&self) -> bool {
        matches!(self, Self::Passed)
    }

    /// The outcome it is said with, and the reason said beside it.
    #[must_use]
    pub fn said(&self) -> (Outcome, String) {
        match self {
            Self::Passed => (Outcome::Held, String::new()),
            Self::Failed => (Outcome::Failed, "the test failed".to_owned()),
            Self::Unbuilt => (Outcome::Failed, UNBUILT.to_owned()),
            Self::Stopped(why) => (Outcome::Failed, why.clone()),
        }
    }
}

/// The directory the list of what a run wrote is kept in, from the
/// repository's root.
const KEPT: &str = "target/bless";

/// Where the list of what a run wrote is kept, from the repository's root.
pub const LIST: &str = "target/bless/written.tsv";

/// What a list says of a path taken away.
const DELETED: &str = "deleted";

/// A test that writes its goldens under `ATOMOS_BLESS=1`, as `build golden`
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
    /// Whether `program` is this test's: built of its package from its test
    /// target, or from its library for `lib`, as cargo named both.
    #[must_use]
    pub fn is(&self, program: &Recorded) -> bool {
        program.package() == Some(self.package.as_str())
            && program.target.as_ref().is_some_and(|target| {
                if self.test == LIB {
                    target.kind == TargetKind::Lib
                } else {
                    target.kind == TargetKind::Test && target.name == self.test
                }
            })
    }

    /// Its program, `program` as cargo started it, started again: the
    /// arguments cargo handed it, then `--ignored` where it names it and its
    /// filter; in the directory and with the environment cargo gave it,
    /// the variables of the run's jobserver left out as a stage leaves them
    /// ([`pool::withheld`]) -- the jobserver was the build's -- and with
    /// `ATOMOS_BLESS=1` where `blessed`, writing its goldens, and otherwise
    /// holding the files to what it would write.
    #[must_use]
    pub fn started(&self, program: &Recorded, blessed: bool) -> Program {
        let mut environment: BTreeMap<&str, &str> = program
            .environment
            .iter()
            .filter(|(name, _)| !pool::withheld(name))
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        if blessed {
            environment.insert("ATOMOS_BLESS", "1");
        }
        Program::new(&program.program)
            .args(&program.arguments)
            .args(self.ignored.then_some("--ignored"))
            .args(&self.filters)
            .current_dir(&program.directory)
            .environment(environment)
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

/// The tests that write files built together: one `cargo test
/// --all-features` of every package they name, with the library's unit
/// tests where one names `lib` and each test target one names -- cargo
/// takes both for every package selected, so the build holds more programs
/// than the tests, of which each test's is picked by its package and its
/// target ([`picked`]). Each test once, in the order first named.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Selection {
    /// The tests.
    tests: Vec<Test>,
}

impl Selection {
    /// The selection of `tests`, each once.
    #[must_use]
    pub fn of(tests: impl IntoIterator<Item = Test>) -> Self {
        tests.into_iter().fold(Self::default(), Self::with)
    }

    /// It with `test` added where it is not among it.
    #[must_use]
    pub fn with(mut self, test: Test) -> Self {
        if !self.tests.contains(&test) {
            self.tests.push(test);
        }
        self
    }

    /// Its tests, in the order first named.
    #[must_use]
    pub fn tests(&self) -> &[Test] {
        &self.tests
    }

    /// What cargo is told after `test` for its one build -- cargo itself
    /// held to the lock by the driver ([`Program::cargo`]): every feature,
    /// artifact messages on standard output (their diagnostics rendered on
    /// standard error, as ever), each package once, `--lib` where a test
    /// names it, each other test target once.
    #[must_use]
    pub fn words(&self) -> Vec<String> {
        let mut words: Vec<String> = ["--all-features", "--message-format=json-render-diagnostics"]
            .map(str::to_owned)
            .to_vec();
        let mut packages: Vec<&str> = Vec::new();
        let mut targets: Vec<&str> = Vec::new();
        for test in &self.tests {
            if !packages.contains(&test.package.as_str()) {
                packages.push(&test.package);
            }
            if !targets.contains(&test.test.as_str()) {
                targets.push(&test.test);
            }
        }
        for package in packages {
            words.extend(["--package".to_owned(), package.to_owned()]);
        }
        if targets.contains(&LIB) {
            words.push("--lib".to_owned());
        }
        for target in targets.into_iter().filter(|target| *target != LIB) {
            words.extend(["--test".to_owned(), target.to_owned()]);
        }
        words
    }

    /// Its one build by `cargo` in the repository at `root`, `runner` --
    /// the configuration of a runner ([`recorded::runner`]) -- cargo's
    /// runner.
    #[must_use]
    pub fn build(&self, cargo: Program, root: &Path, runner: &str) -> Program {
        cargo
            .args(["--config", runner, "test"])
            .args(self.words())
            .current_dir(root)
    }
}

/// What `build golden` or `validate golden` asks, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// Run a test with its golden files written.
    Update(Test),
    /// Hold the files of a list where they arrived.
    Verify {
        /// The list.
        list: PathBuf,
    },
}

/// What the command `invocation` names asks: `build golden` or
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
    Ok(Asked::Update(Test {
        package: required(invocation, &PACKAGE)?,
        test: required(invocation, &TEST)?,
        filters: crate::task::optional::<String>(invocation, &ONLY)?
            .into_iter()
            .collect(),
        ignored: invocation.flag(&IGNORED),
    }))
}

atomos_error::error! {
    /// Why a bless could not be made or verified.
    #[derive(Debug)]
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
        /// `rustc -vV` named no host, whose runner records the programs.
        #[error("rustc -vV names no host, whose runner records the programs of the tests")]
        Hostless,
        /// The build's recording could not be made, read or written.
        #[error(transparent)]
        Recorded(#[from] recorded::Error),
        /// Cargo's artifact messages name no target of a program it started.
        #[error(transparent)]
        Targets(#[from] targets::Error),
        /// The build's recording could not be made.
        #[error("the recording of the programs of the tests could not be made")]
        Unrecordable(#[source] std::io::Error),
        /// Cargo ran test programs past the runner that records them.
        #[error(
            "cargo ran {} past the runner that records the programs of the tests: another runner \
             took them, and they ran where no test is run",
            .0.join(", ")
        )]
        Unrecorded(Vec<String>),
        /// The build holds no program of a test.
        #[error(
            "the build of the tests that write files holds no program of `{0}`: cargo built its \
             package's test target of that name, or its library's unit tests for lib, from none"
        )]
        Unbuilt(String),
        /// A binary a test's program starts was built again since the build
        /// recorded it.
        #[error(
            "`{test}` is not started: {} was built again since the build of the tests recorded it",
            binaries.join(", ")
        )]
        Replaced {
            /// The test, by the command that runs it.
            test: String,
            /// The binaries built again.
            binaries: Vec<String>,
        },
        /// A list that is none.
        #[error("{} is no list of what a bless wrote", path.display())]
        Malformed {
            /// It.
            path: PathBuf,
            /// Its first line that is no entry.
            #[source]
            source: Unlisted,
        },
    }
}

atomos_error::error! {
    /// A line of a bless's list that is no entry of one, by its number.
    #[derive(Debug, Clone, PartialEq, Eq)]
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

/// The programs of `selection` built by `cargo` in the repository at
/// `root` in its one `cargo test` ([`Selection::build`]), recorded and
/// none started: `driver`'s `__programs record` -- the driver's own program,
/// [`recorded::own_program`] -- cargo's runner, writing to a recording of
/// the run's own in its temporary directory, gone when it is read, and
/// each program given the target cargo's artifact messages say it was
/// built from; none where cargo failed, having said why on the caller's
/// standard error, where its progress is said. Cargo runs no doc tests
/// here, past the runner: it runs them only where it is told no target,
/// or `--doc`.
///
/// # Errors
///
/// `rustc` or cargo could not be started, or ran past its bound; `rustc`
/// named no host; the recording not made, or not read; a test program
/// cargo linked that the runner did not record ([`Error::Unrecorded`]); a
/// program cargo said no target of.
pub fn built(
    cargo: Program,
    root: &Path,
    selection: &Selection,
    driver: &Path,
) -> Result<Option<Vec<Recorded>>, Error> {
    let recording = tempfile::Builder::new()
        .prefix("atomos-bless-")
        .suffix(".recorded")
        .tempfile()
        .map_err(Error::Unrecordable)?;
    let host = recorded::host(root)?.ok_or(Error::Hostless)?;
    let said = selection
        .build(
            cargo,
            root,
            &recorded::runner(&host, driver, recording.path()),
        )
        .output_saying_errors(BUILT_WITHIN)?;
    if !said.exit.success() {
        return Ok(None);
    }
    let messages = String::from_utf8_lossy(&said.output);
    let programs = recorded::read(recording.path())?;
    let unrecorded = targets::unrecorded(&programs, &messages);
    if !unrecorded.is_empty() {
        return Err(Error::Unrecorded(unrecorded));
    }
    Ok(Some(targets::targeted(&programs, &messages)?))
}

/// The program of `test` among the `programs` of its selection's build
/// ([`Test::is`]); whether a binary it starts was built again since is
/// asked as it starts ([`unreplaced`]), a failure of that test alone.
///
/// # Errors
///
/// [`Error::Unbuilt`], naming the test, where none is its.
pub fn picked<'a>(programs: &'a [Recorded], test: &Test) -> Result<&'a Recorded, Error> {
    programs
        .iter()
        .find(|program| test.is(program))
        .ok_or_else(|| Error::Unbuilt(test.command()))
}

/// `program`, `test`'s, where no binary its tests start -- a crate's
/// `CARGO_BIN_EXE_<name>`, which cargo links every build of to one path --
/// was built again since the build recorded it ([`Recorded::replaced`]).
///
/// # Errors
///
/// [`Error::Replaced`], naming the test and each binary.
pub fn unreplaced<'a>(program: &'a Recorded, test: &Test) -> Result<&'a Recorded, Error> {
    let replaced = program.replaced();
    if replaced.is_empty() {
        Ok(program)
    } else {
        Err(Error::Replaced {
            test: test.command(),
            binaries: replaced.into_iter().map(str::to_owned).collect(),
        })
    }
}

/// The test run out of the one build of `selection` with its goldens
/// written, and what it wrote listed: the list, and how the test came out
/// ([`Ran`]) -- unbuilt where the build failed, stopped where a binary it
/// starts was built again since or it ran past [`RUNNING`].
///
/// # Errors
///
/// Git could not be asked, the tests not built or the test's program not
/// among them, the test not started for a cause of the run's, or the list
/// not written.
pub fn bless(
    root: &Path,
    selection: &Selection,
    test: &Test,
    output: &Output,
) -> Result<(BTreeMap<String, Option<String>>, Ran), Error> {
    let before = changed(root)?;
    output.note(&format!(
        "the tests that write files built together: cargo test {}",
        selection.words().join(" ")
    ));
    let driver = recorded::own_program()?;
    let ran = match built(Program::cargo(), root, selection, &driver)? {
        Some(programs) => blessed(test, picked(&programs, test)?, RUNNING, output)?,
        None => Ran::Unbuilt,
    };
    Ok((listed_since(root, &before)?, ran))
}

/// `test`'s program, `program` as the one build recorded it, run as
/// [`Test::started`] starts it with its goldens written, where no binary
/// it starts was built again since ([`unreplaced`]), said to `output`
/// before it runs, held to `within`, and what it said relayed where it
/// failed: how it came out. A binary built again, or a run past `within`,
/// is the test's failure, said with its reason ([`Ran::stopped`]).
///
/// # Errors
///
/// It could not be started or waited for, or the driver was asked to end.
pub(crate) fn blessed(
    test: &Test,
    program: &Recorded,
    within: Duration,
    output: &Output,
) -> Result<Ran, Error> {
    let said = unreplaced(program, test).and_then(|program| {
        let program = test.started(program, true);
        output.note(&format!("ATOMOS_BLESS=1 {}", program.said()));
        Ok(program.output(within)?)
    });
    match said {
        Ok(said) => {
            if !said.exit.success() {
                output.relayed(&said.output);
                output.relayed(&said.errors);
            }
            Ok(Ran::of(said.exit.success()))
        }
        Err(error) => Ran::stopped(error),
    }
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
        Asked::Update(test) => {
            // The selection `build generated` builds, so that the golden is
            // written under the resolution `validate generated` holds it
            // under; a test no row names is built beside it, its package
            // among them.
            let selection = match crate::generate::selection(&root) {
                Ok(selection) => selection.with(test.clone()),
                Err(error) => {
                    output.error(&atomos_error::said(&error));
                    return Ok(ExitCode::FAILURE);
                }
            };
            bless(&root, &selection, &test, output).and_then(|(written, ran)| {
                let (outcome, said) = ran.said();
                output.outcome(
                    outcome,
                    &format!("{}'s {}, blessed", test.package, test.test),
                    &said,
                );
                output.note(&format!(
                    "{} file(s) written, listed in {LIST}",
                    written.len()
                ));
                output.answer(&listed(&written).map_err(Error::Unlistable)?);
                Ok(ran.passed())
            })
        }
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
    use atomos_output::Outcome;
    use atomos_tsv::{Misfit, Refused};
    use proptest::prelude::*;

    use super::{
        Asked, Error, RUNNING, Ran, Selection, Test, Unlisted, asked, built, listed, picked, read,
        written,
    };
    use crate::programs::recorded::Recorded;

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
    /// partition (each command; a filter or none; `--ignored` or
    /// not; the flags in any order) and a refusal per kind (no package, no
    /// test, no list, an option the command does not take, a former
    /// spelling). Oracle: specification (the grammar of `build golden` and
    /// `validate golden` as the module declares it, decision 0285).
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
        assert_eq!(
            refused("build golden --package atomos-ci"),
            Refusal::Missing(vec!["--test".to_owned()])
        );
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

    /// Verifies: REQ-CI-516. Technique: partition (its ignored tests alone
    /// or not, filtered or not, the unit tests or a target). Oracle:
    /// specification (the command a row of the registry names, read back
    /// as the same test).
    #[test]
    fn a_test_is_named_as_its_row_names_it() {
        let oracle = Test {
            package: "atomos-places".to_owned(),
            test: "oracle".to_owned(),
            filters: vec!["the_table".to_owned()],
            ignored: true,
        };
        let units = Test {
            package: "atomos-ci".to_owned(),
            test: "lib".to_owned(),
            filters: Vec::new(),
            ignored: false,
        };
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

    /// Verifies: REQ-CI-6272. Technique: partition -- over how a test came
    /// out (passed, failed, unbuilt, stopped) and over the errors a run
    /// meets (a binary built again, a run past its bound, a program the
    /// build lacks, one that could not be started). Oracle: specification
    /// -- one outcome and reason for each, the same in `build generated`
    /// and `build golden`; only a passed test passes; the test's own stops
    /// are its failure, every other error the run's.
    #[test]
    fn a_test_s_outcome_is_said_one_way_and_only_its_own_stop_is_its_failure() {
        assert_eq!(Ran::of(true), Ran::Passed);
        assert_eq!(Ran::of(false), Ran::Failed);
        let stopped = Ran::Stopped("why".to_owned());
        for (ran, passed, outcome, said) in [
            (&Ran::Passed, true, Outcome::Held, ""),
            (&Ran::Failed, false, Outcome::Failed, "the test failed"),
            (
                &Ran::Unbuilt,
                false,
                Outcome::Failed,
                "not run: the build of the tests failed",
            ),
            (&stopped, false, Outcome::Failed, "why"),
        ] {
            assert_eq!(ran.passed(), passed, "{ran:?}");
            assert_eq!(ran.said(), (outcome, said.to_owned()), "{ran:?}");
        }
        let replaced = Error::Replaced {
            test: "a window".to_owned(),
            binaries: vec!["/t/atomos".to_owned()],
        };
        assert_eq!(
            Ran::stopped(replaced).ok(),
            Some(Ran::Stopped(
                "`a window` is not started: /t/atomos was built again since the build of the \
                 tests recorded it"
                    .to_owned()
            ))
        );
        let overran = Error::Program(atomos_syscall_process::supervision::Error::Overran {
            program: "/t/window".to_owned(),
            within: RUNNING,
            said: Vec::new(),
        });
        assert_eq!(
            Ran::stopped(overran).ok(),
            Some(Ran::Stopped(
                "/t/window ran past its deadline of 3600 s and was ended".to_owned()
            ))
        );
        for the_run_s in [
            Error::Unbuilt("a window".to_owned()),
            Error::Program(atomos_syscall_process::supervision::Error::Start {
                program: "/t/window".to_owned(),
                source: std::io::Error::other("gone"),
            }),
        ] {
            let said = atomos_error::said(&the_run_s);
            assert!(Ran::stopped(the_run_s).is_err(), "{said}");
        }
    }

    /// A test of `package`'s target `test`, its ignored tests alone where
    /// `ignored`, filtered by `filters`.
    fn test_of(package: &str, test: &str, ignored: bool, filters: &[&str]) -> Test {
        Test {
            package: package.to_owned(),
            test: test.to_owned(),
            filters: filters.iter().map(|filter| (*filter).to_owned()).collect(),
            ignored,
        }
    }

    /// A program of `package` built from `target` -- none where `target`
    /// is empty, as a recording holds it before cargo's messages are read.
    fn recorded_of(package: &str, target: &str) -> Recorded {
        let mut program = Recorded::new(
            format!("/t/{package}-{}", target.replace('/', "-")),
            Vec::new(),
            format!("/t/{package}"),
            BTreeMap::from([("CARGO_PKG_NAME".to_owned(), package.to_owned())]),
        );
        program.target = atomos_conformance::lists::identity::Target::of(target);
        program
    }

    /// Verifies: REQ-CI-6272. Technique: partition -- over what the tests
    /// name -- one package twice, a library's unit tests, a target two
    /// packages share, a test named twice. Oracle: specification -- one
    /// `cargo test`, every package once, `--lib` once where any names it,
    /// each other target once, in the order first named.
    #[test]
    fn a_selection_is_one_build_of_every_package_and_target_its_tests_name() {
        let selection = Selection::of([
            test_of("atomos-calculator", "translations", false, &[]),
            test_of(
                "atomos-calculator",
                "window",
                true,
                &["the_compiled_resource"],
            ),
            test_of("atomos-ci", "lib", false, &["binding::probe"]),
            test_of("atomos-clocks", "window", true, &[]),
            test_of("atomos-calculator", "translations", false, &[]),
        ]);
        assert_eq!(selection.tests().len(), 4, "each test once");
        assert_eq!(
            selection.words().join(" "),
            "--all-features --message-format=json-render-diagnostics --package \
             atomos-calculator --package atomos-ci --package atomos-clocks --lib --test \
             translations --test window"
        );
        let built = selection.build(
            crate::process::Program::new("cargo"),
            std::path::Path::new("/r"),
            "target.h.runner = [\"r\"]",
        );
        assert!(
            built
                .said()
                .starts_with("cargo --config target.h.runner = [\"r\"] test --all-features"),
            "{}",
            built.said()
        );
        // Without a test of a library's, no library's unit tests.
        let without = Selection::of([test_of("a", "confined", false, &[])]);
        assert!(!without.words().contains(&"--lib".to_owned()));
        assert_eq!(
            without.clone().with(test_of("a", "confined", false, &[])),
            without
        );
        assert_eq!(Selection::default().tests(), &[]);
    }

    /// Verifies: REQ-CI-6272. Technique: partition -- over the programs of
    /// a build -- its package's library and test target, another package's
    /// of the same name, one without a target said. Oracle: specification
    /// -- a test's program is its package's target of its name, its
    /// library's for `lib`; none is refused by its name.
    #[test]
    fn a_test_s_program_is_its_package_s_target_and_none_is_refused_by_its_name() {
        let programs = [
            recorded_of("b", "test/window"),
            recorded_of("a", "bin/a"),
            recorded_of("a", "lib/a"),
            recorded_of("a", "test/window"),
            recorded_of("c", ""),
        ];
        let window = test_of("a", "window", true, &["the_table"]);
        assert_eq!(
            picked(&programs, &window)
                .map(|program| program.program.clone())
                .ok(),
            Some("/t/a-test-window".to_owned())
        );
        assert_eq!(
            picked(&programs, &test_of("a", "lib", false, &[]))
                .map(|program| program.program.clone())
                .ok(),
            Some("/t/a-lib-a".to_owned())
        );
        for unbuilt in [
            test_of("b", "lib", false, &[]),
            test_of("c", "lib", false, &[]),
            test_of("d", "window", false, &[]),
        ] {
            let refused = picked(&programs, &unbuilt).expect_err("none built");
            assert!(
                matches!(&refused, Error::Unbuilt(said) if *said == unbuilt.command()),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-CI-6272, REQ-CI-796. Technique: state-transition -- a
    /// planted test program held, then blessed. Oracle: specification -- it
    /// runs in its package's directory, with exactly the environment cargo
    /// handed it but the run's jobserver, handed what cargo handed it and
    /// then `--ignored` and its filters; it writes its golden under
    /// `ATOMOS_BLESS=1` alone.
    #[test]
    fn a_program_is_started_as_cargo_started_it_and_writes_its_golden_only_blessed() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        // Its path as the kernel names it, as a program's working directory
        // is said, whatever links the temporary directory's path holds.
        let place = std::fs::canonicalize(directory.path()).expect("its own path");
        let package = place.join("crates/p");
        std::fs::create_dir_all(&package).expect("made");
        let program = Recorded::new(
            "/bin/sh".to_owned(),
            vec![
                "-c".to_owned(),
                "[ \"${ATOMOS_BLESS:-}\" = 1 ] || exit 0; printf '%s|%s|%s|%s|%s\\n' \"$PWD\" \
                 \"$PLANTED\" \"${MAKEFLAGS:-none}\" \"${HOME:-none}\" \"$*\" > golden.txt"
                    .to_owned(),
                "sh".to_owned(),
            ],
            package.display().to_string(),
            BTreeMap::from([
                ("PLANTED".to_owned(), "as cargo gave it".to_owned()),
                ("MAKEFLAGS".to_owned(), "-j --jobserver-auth=3,4".to_owned()),
            ]),
        );
        let test = test_of("p", "window", true, &["the_table", "--exact"]);
        let golden = package.join("golden.txt");
        let held = test
            .started(&program, false)
            .output(atomos_testkit::timeout::Timeout::Start.duration())
            .expect("ran");
        assert!(held.exit.success());
        assert!(!golden.exists(), "held, nothing written");
        let blessed = test
            .started(&program, true)
            .output(atomos_testkit::timeout::Timeout::Start.duration())
            .expect("ran");
        assert!(blessed.exit.success());
        assert_eq!(
            std::fs::read_to_string(&golden).expect("written"),
            format!(
                "{}|as cargo gave it|none|none|--ignored the_table --exact\n",
                package.display()
            )
        );
    }

    /// A runner of a test's own at `path`, cargo's in place of `__programs
    /// record`: a shell of the lines `noted`, each a line [`noting`]
    /// writes, or none.
    fn runner_of(path: &std::path::Path, noted: &[String]) {
        atomos_testkit::executable::write(path, format!("#!/bin/sh\n{}", noted.concat()), 0o755);
    }

    /// The line of a shell that writes `line` -- a `printf` format given
    /// the program's file, its directory and its package -- to the
    /// recording the runner is handed, as `__programs record` notes a
    /// program.
    fn noting(line: &str) -> String {
        format!("printf '{line}\\n' \"$4\" \"$PWD\" \"$CARGO_PKG_NAME\" >>\"$3\"\n")
    }

    /// The line a runner of [`runner_of`] notes a program by: its file,
    /// its directory and its package ([`noting`]).
    const NOTED: &str = "{\"program\":\"%s\",\"arguments\":[],\"directory\":\"%s\",\
                         \"environment\":{\"CARGO_PKG_NAME\":\"%s\"}}";

    /// A workspace of two packages planted in `place`, locked: `a`, a
    /// library with a unit test, and `b`, whose test `golden` writes its
    /// package and directory to `golden.txt` where it is asked to bless;
    /// and the cargo that built these tests, handed none of the flags of
    /// the build that runs them, into a directory of the test's own.
    fn two_packages(place: &std::path::Path) -> (PathBuf, crate::process::Program) {
        let root = place.join("workspace");
        for (path, text) in [
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"a\", \"b\"]\nresolver = \"2\"\n",
            ),
            (
                "a/Cargo.toml",
                "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            ("a/src/lib.rs", "#[test]\nfn holds() {}\n"),
            (
                "b/Cargo.toml",
                "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            ("b/src/lib.rs", "//! b.\n"),
            (
                "b/tests/golden.rs",
                "#[test]\nfn written() {\n    if std::env::var_os(\"ATOMOS_BLESS\").is_some() {\n        \
                 let said = format!(\"{}|{}\\n\", std::env::var(\"CARGO_PKG_NAME\").expect(\"named\"), \
                 std::env::current_dir().expect(\"a directory\").display());\n        \
                 std::fs::write(\"golden.txt\", said).expect(\"written\");\n    }\n}\n",
            ),
        ] {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, text).expect("written");
        }
        let cargo = atomos_cargo::environment::UNINHERITED
            .iter()
            .fold(
                crate::process::Program::cargo(),
                crate::process::Program::env_remove,
            )
            .env("CARGO_TARGET_DIR", place.join("target"));
        // The lock, written by the one call that writes one, which cargo's
        // global `--locked` would refuse ([`crate::process::Program::cargo`]).
        let locked = crate::process::Program::new(
            std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()),
        )
        .env("CARGO_TARGET_DIR", place.join("target"))
        .args(["generate-lockfile", "--offline"])
        .current_dir(&root)
        .output(atomos_testkit::timeout::Timeout::Build.duration())
        .expect("cargo ran");
        assert!(locked.exit.success());
        (root, cargo)
    }

    /// Verifies: REQ-CI-6272. Technique: differential, state-transition --
    /// one real `cargo test` of a planted workspace of two packages, its
    /// test's golden written by cargo's own run and out of the one build;
    /// built, each test's program picked; a runner that records nothing,
    /// one that names another program, a package that does not compile.
    /// Oracle: reference, cargo itself -- the golden the one build's
    /// program writes is the bytes `cargo test` writes, in the same
    /// directory; every test program cargo linked recorded with the target
    /// its messages name; a program cargo ran past the runner, or one it
    /// said no target of, refuses the build; a build that failed is none.
    #[test]
    fn the_one_build_records_every_program_and_a_test_writes_as_cargo_test_writes() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let place = std::fs::canonicalize(directory.path()).expect("its own path");
        let (root, cargo) = two_packages(&place);
        let within = atomos_testkit::timeout::Timeout::Build.duration();
        let runner = place.join("record");
        runner_of(&runner, &[noting(NOTED)]);
        let golden_file = root.join("b/golden.txt");
        // The golden as cargo's own run of the test writes it.
        let by_cargo = cargo
            .clone()
            .env("ATOMOS_BLESS", "1")
            .args([
                "test",
                "--package",
                "b",
                "--all-features",
                "--test",
                "golden",
            ])
            .current_dir(&root)
            .output(within)
            .expect("cargo ran");
        assert!(by_cargo.exit.success());
        let as_cargo_writes = std::fs::read(&golden_file).expect("written by cargo's run");
        std::fs::remove_file(&golden_file).expect("removed");
        let golden = test_of("b", "golden", false, &[]);
        let unit = test_of("a", "lib", false, &[]);
        let selection = Selection::of([golden.clone(), unit.clone()]);
        let programs = built(cargo.clone(), &root, &selection, &runner)
            .expect("built")
            .expect("cargo passed");
        // Both libraries' unit tests, as `--lib` takes every package's, and
        // the test target.
        assert_eq!(programs.len(), 3, "{programs:?}");
        let of_a = picked(&programs, &unit).expect("a's unit tests");
        assert_eq!(
            of_a.target.as_ref().map(ToString::to_string).as_deref(),
            Some("lib/a")
        );
        let program = picked(&programs, &golden).expect("b's golden test");
        let ran = golden.started(program, true).output(within).expect("ran");
        assert!(ran.exit.success());
        assert_eq!(
            std::fs::read(&golden_file).expect("written out of the one build"),
            as_cargo_writes
        );
        // A runner that records nothing: cargo's programs ran past it.
        let nothing = place.join("record-nothing");
        runner_of(&nothing, &[]);
        let refused = built(cargo.clone(), &root, &selection, &nothing).expect_err("refused");
        assert!(
            matches!(&refused, Error::Unrecorded(programs) if programs.len() == 3),
            "{}",
            atomos_error::said(&refused)
        );
        // A runner that notes each program, and one cargo did not link
        // beside it: no target said of that one.
        let elsewhere = place.join("record-elsewhere");
        runner_of(
            &elsewhere,
            &[
                noting(NOTED),
                noting(&NOTED.replacen("%s", "%s.elsewhere", 1)),
            ],
        );
        let refused = built(cargo.clone(), &root, &selection, &elsewhere).expect_err("refused");
        assert!(
            matches!(
                &refused,
                Error::Targets(crate::programs::targets::Error::Unsaid(unsaid)) if unsaid.len() == 3
            ),
            "{}",
            atomos_error::said(&refused)
        );
        // A package that does not compile: cargo fails, and the build is
        // none.
        std::fs::write(root.join("a/src/lib.rs"), "fn (\n").expect("written");
        assert_eq!(
            built(cargo, &root, &selection, &runner).expect("asked"),
            None
        );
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

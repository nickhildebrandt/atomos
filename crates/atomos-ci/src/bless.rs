// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask bless`: golden files written again by a test's own run,
//! and every file the run wrote said, so that a run on a build VM can bring
//! back exactly those (decision 0252).
//!
//! - `cargo xtask bless [--ignored] <package> <test> [<filter>...]` runs
//!   `cargo test --package <package> --all-features` of the test target
//!   `<test>` -- `lib` for the unit tests; its ignored tests alone with
//!   `--ignored`, an oracle's -- with `ATOMOS_BLESS=1` (CONTRIBUTING §5d
//!   rule 32), and lists every file of the work tree the run changed, made
//!   or took away: a line each, its Git object and its path, or `deleted`
//!   and its path, written to `target/bless/written.tsv` and said.
//! - `cargo xtask bless --verify <list>` holds the files of a list where
//!   they arrived: each holds the object the list names, or is not there
//!   where the list says it was taken away.
//!
//! What the run changed is told by the work tree before and after it, as
//! Git sees each path: a file Git calls unchanged, and every other with its
//! object then. A file changed before the run and again by it is the run's
//! too; one the run left as it found it is not.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_output::{Outcome, Output};

use crate::process::Program;
use crate::repository;

/// How long a test's run may take.
const RUNNING: Duration = Duration::from_secs(3600);

/// The directory the list of what a run wrote is kept in, from the
/// repository's root.
const KEPT: &str = "target/bless";

/// Where the list of what a run wrote is kept, from the repository's root.
pub const LIST: &str = "target/bless/written.tsv";

/// What a list says of a path taken away.
const DELETED: &str = "deleted";

/// A test that writes its goldens under `ATOMOS_BLESS=1`, as `bless`
/// names it: the command a row of `ci/generated.tsv` names for each file
/// such a test writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Test {
    /// The package.
    pub package: String,
    /// Its test target; `lib` for its unit tests.
    pub test: String,
    /// Which of its tests, by libtest's filters; every one where none.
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
            .args([
                "test",
                "--locked",
                "--package",
                &self.package,
                "--all-features",
            ])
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
}

/// A command line of `bless`, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Run a test with its goldens written.
    Bless(Test),
    /// Hold the files of a list where they arrived.
    Verify {
        /// The list.
        list: PathBuf,
    },
}

/// What is wrong with a command line of `bless`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// Too little named.
    #[error(
        "bless takes a package and its test target -- lib for its unit tests -- or --verify and a list"
    )]
    Unnamed,
    /// A word that is an option where a name was asked.
    #[error("bless takes no option {0}: a package and its test target, then libtest's filters")]
    Option(String),
}

/// A command line of `bless`, read.
///
/// # Errors
///
/// What is wrong with it.
pub fn read_command(arguments: &[String]) -> Result<Command, Misused> {
    match arguments {
        [flag, list] if flag == "--verify" => Ok(Command::Verify {
            list: PathBuf::from(list),
        }),
        _ => {
            let (ignored, named) = match arguments.split_first() {
                Some((flag, named)) if flag == "--ignored" => (true, named),
                _ => (false, arguments),
            };
            let [package, test, filters @ ..] = named else {
                return Err(Misused::Unnamed);
            };
            if let Some(option) = [package, test]
                .into_iter()
                .chain(filters)
                .find(|word| word.starts_with('-'))
            {
                return Err(Misused::Option(option.clone()));
            }
            Ok(Command::Bless(Test {
                package: package.clone(),
                test: test.clone(),
                filters: filters.to_vec(),
                ignored,
            }))
        }
    }
}

/// Why a bless could not be made or verified.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Git could not be asked, or refused.
    #[error(transparent)]
    Repository(#[from] repository::Error),
    /// The test could not be run.
    #[error(transparent)]
    Program(#[from] crate::process::Error),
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
    let program = test.program(root, true);
    output.note(&format!("ATOMOS_BLESS=1 {}", program.said()));
    let said = program.output(RUNNING)?;
    if !said.exit.success() {
        output.relayed(&said.output);
        output.relayed(&said.errors);
    }
    Ok((listed_since(root, &before)?, said.exit.success()))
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

/// `cargo xtask bless ...`.
pub fn task(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    let command = match read_command(arguments) {
        Ok(command) => command,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return ExitCode::from(crate::task::USAGE);
        }
    };
    let here = std::env::current_dir().unwrap_or_default();
    let root = match repository::root(&here) {
        Ok(root) => root,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return ExitCode::FAILURE;
        }
    };
    let held = match command {
        Command::Bless(test) => bless(&root, &test, &output).and_then(|(written, passed)| {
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
            atomos_output::answer(&listed(&written).map_err(Error::Unlistable)?);
            Ok(passed)
        }),
        Command::Verify { list } => verify(&root, &list).map(|wrong| {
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
    match held {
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
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use atomos_text_location::Location;
    use atomos_tsv::{Misfit, Refused};
    use proptest::prelude::*;

    use super::{Command, Misused, Test, Unlisted, listed, read, read_command, written};

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn the_command_line_names_a_test_or_a_list() {
        assert_eq!(
            read_command(&words("atomos-calculator translations catalogue")),
            Ok(Command::Bless(Test {
                package: "atomos-calculator".to_owned(),
                test: "translations".to_owned(),
                filters: vec!["catalogue".to_owned()],
                ignored: false,
            }))
        );
        assert_eq!(
            read_command(&words("--ignored atomos-places oracle the_table")),
            Ok(Command::Bless(Test {
                package: "atomos-places".to_owned(),
                test: "oracle".to_owned(),
                filters: vec!["the_table".to_owned()],
                ignored: true,
            }))
        );
        assert_eq!(
            read_command(&words("--ignored atomos-ci")),
            Err(Misused::Unnamed)
        );
        // The test's run, as cargo is told it: blessed or not, its ignored
        // tests alone or not, filtered or not.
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
            " test --locked --package atomos-places --all-features --test oracle -- --ignored \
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
            " test --locked --package atomos-ci --all-features --lib"
        );
        assert_eq!(
            read_command(&words("--verify target/bless/written.tsv")),
            Ok(Command::Verify {
                list: PathBuf::from("target/bless/written.tsv")
            })
        );
        assert_eq!(read_command(&words("atomos-ci")), Err(Misused::Unnamed));
        assert_eq!(read_command(&[]), Err(Misused::Unnamed));
        assert_eq!(
            read_command(&words("atomos-ci --features qemu")),
            Err(Misused::Option("--features".to_owned()))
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
                at: Location::new(1, 3, 2),
                misfit: Misfit::Missing("path".to_owned())
            })
        );
        assert_eq!(
            untabbed.to_string(),
            "line 1, column 3 has no column `path`: write it, a tab before it"
        );
        for (line, why) in [
            ("aa\t/etc/passwd", Unlisted::Outside(2)),
            ("aa\ta/../../b", Unlisted::Outside(2)),
            (
                "aa\t",
                Unlisted::Row(Refused {
                    at: Location::new(2, 4, 9),
                    misfit: Misfit::Empty("path".to_owned()),
                }),
            ),
            ("aa\ta//b", Unlisted::Outside(2)),
            ("zz\ta", Unlisted::Unnamed(2)),
            (
                "\ta",
                Unlisted::Row(Refused {
                    at: Location::new(2, 1, 6),
                    misfit: Misfit::Empty("object".to_owned()),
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

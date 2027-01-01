// SPDX-License-Identifier: Apache-2.0

//! The failing cases a run's property tests kept (CONTRIBUTING.md §5d rule
//! 51), named in the run's record.
//!
//! A property test that fails keeps the seed of its case, shrunk, in
//! `<file>.proptest-regressions` beside its own `<file>.rs`, where every
//! later run tries it first (`atomos_testkit::properties`). A run on a
//! gate's virtual machine writes that file into the machine's copy of the
//! tree, which the next run's copy replaces: a case found there and kept
//! nowhere else returns, unexplained, in another block's run. So the
//! driver reads every such file under the crates as a run starts and again
//! as it ends, and names each case a run added -- a new file's, or the
//! lines added to one -- in the run's `events.jsonl`, which comes home with
//! every gate's run, red or green, and says it in the run's output: the
//! case is in the record, to be committed with the change that mends what
//! it found. A run writes none into its checkout: its jobs' tests keep a
//! case in the run's own directory ([`KEPT`], handed to every job as
//! [`crate::inputs::KEPT_CASES`]), whose files are read at the run's end
//! as the checkout's are ([`joined`]). A place under the crates that cannot be read is named as well,
//! and fails the run (fail closed), but never takes the jobs' outcomes with
//! it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The extension of a file of kept cases: the testkit's
/// `atomos_testkit::properties::EXTENSION`, which a test of this crate
/// holds it to.
pub const EXTENSION: &str = "proptest-regressions";

/// The directory of a run's own, in the run's directory, where its jobs'
/// property tests keep the cases they find ([`crate::inputs::KEPT_CASES`]):
/// read as the run ends, at the tests' files' paths, as the crates are.
pub const KEPT: &str = "kept-cases";

/// Where the crates lie, from the repository's root: what is read.
const CRATES: &str = "crates";

/// A build's directory, never read: no test keeps its cases there.
const BUILD: &str = "target";

/// How a line that keeps a case begins: proptest's `cc` and the seed.
const CASE: &str = "cc ";

/// What a reading of the crates of the repository at `root` found.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Found {
    /// Every file of kept cases, by its path from the root, with its text.
    pub files: BTreeMap<String, String>,
    /// Each directory under the crates that could not be read to its end,
    /// from the root, with why: what it keeps is not known.
    pub unread: Vec<String>,
}

/// The cases a run added to one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// The file, from the repository's root.
    pub file: String,
    /// Each line it gained that keeps a case, in its order.
    pub cases: Vec<String>,
}

impl Kept {
    /// What a run's output says of the cases: a line for each, with its
    /// file and what is to be done with it.
    #[must_use]
    pub fn said(&self) -> Vec<String> {
        self.cases
            .iter()
            .map(|case| {
                format!(
                    "a property test kept a failing case in {}: {case}; commit it with the \
                     change that mends what it found (\u{a7}5d rule 51)",
                    self.file
                )
            })
            .collect()
    }
}

/// Every file of kept cases under the crates of the repository at `root`
/// -- none where it has no `crates/` -- and each directory under them that
/// could not be read, with what the file system answered.
#[must_use]
pub fn found(root: &Path) -> Found {
    let mut found = Found::default();
    let crates = root.join(CRATES);
    let mut open = vec![crates.clone()];
    while let Some(directory) = open.pop() {
        match read(root, &directory, &mut open, &mut found.files) {
            Err(error) if directory == crates && error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => found.unread.push(format!(
                "{}: {}",
                from_root(root, &directory),
                atomos_error::said(&error)
            )),
            Ok(()) => {}
        }
    }
    found
}

/// The entries of `directory`: each directory but a build's put in `open`,
/// each file of kept cases read into `files`.
fn read(
    root: &Path,
    directory: &Path,
    open: &mut Vec<PathBuf>,
    files: &mut BTreeMap<String, String>,
) -> Result<(), std::io::Error> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() && entry.file_name() != BUILD {
            open.push(path);
        } else if kind.is_file() && path.extension().is_some_and(|found| found == EXTENSION) {
            let text = String::from_utf8_lossy(&std::fs::read(&path)?).into_owned();
            files.insert(from_root(root, &path), text);
        }
    }
    Ok(())
}

/// `path`, from the repository's `root`.
fn from_root(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

/// What the checkout `after` holds at a run's end, joined by what the run
/// kept in its own directory, `kept` ([`KEPT`]): each file's cases there
/// added to the checkout's file of the same path.
#[must_use]
pub fn joined(mut after: Found, kept: Found) -> Found {
    for (file, text) in kept.files {
        after
            .files
            .entry(file)
            .and_modify(|had| {
                if !had.ends_with('\n') && !had.is_empty() {
                    had.push('\n');
                }
                had.push_str(&text);
            })
            .or_insert(text);
    }
    after.unread.extend(kept.unread);
    after
}

/// The cases each file of `after` gained over `before`, in the order of
/// the files' paths: every case of a file `before` did not have, and the
/// lines that keep a case a file gained. A file that gained none is not
/// named.
#[must_use]
pub fn added(before: &Found, after: &Found) -> Vec<Kept> {
    after
        .files
        .iter()
        .filter_map(|(file, text)| {
            let had = before.files.get(file).map_or("", String::as_str);
            let cases: Vec<String> = text
                .lines()
                .filter(|line| line.starts_with(CASE) && !had.lines().any(|old| old == *line))
                .map(str::to_owned)
                .collect();
            (!cases.is_empty()).then(|| Kept {
                file: file.clone(),
                cases,
            })
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use super::{EXTENSION, Kept};

    /// `text` written to `path` under `root`, its directories made.
    pub(crate) fn written(root: &Path, path: &str, text: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    /// proptest's header of a new file of kept cases.
    const HEADER: &str = "# Seeds for failure cases proptest has generated in the past.\n#\n";

    /// Verifies: REQ-CI-593.
    ///
    /// §5d rule 51. Technique: state transition (the
    /// tree as a run starts, and as it ends). Oracle: specification -- a
    /// run names every case a property test added under the crates, a new
    /// file's and the lines added to one, and nothing else.
    #[test]
    fn every_case_a_run_added_under_the_crates_is_named_and_nothing_else() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let root = root.path();
        let old = "cc 01 # shrinks to x = 1\n";
        written(
            root,
            "crates/a/tests/search.proptest-regressions",
            &format!("{HEADER}{old}"),
        );
        written(
            root,
            "crates/c/src/lib.proptest-regressions",
            &format!("{HEADER}{old}"),
        );
        written(root, "crates/a/src/lib.rs", "");
        let before = super::found(root);
        assert_eq!(before.files.len(), 2, "{before:?}");
        assert_eq!(before.unread, [] as [String; 0]);
        // The run: a case added to a file, a new file in a module's
        // directory, a file of the same text unchanged, and what is not a
        // case or not the crates'.
        let added = "cc 02 # shrinks to x = 2";
        written(
            root,
            "crates/a/tests/search.proptest-regressions",
            &format!("{HEADER}{old}{added}\n"),
        );
        let new = "cc 03 # shrinks to (a, b) = (1, 2)";
        written(
            root,
            "crates/b/src/page/mod.proptest-regressions",
            &format!("{HEADER}{new}\n"),
        );
        written(root, "crates/b/src/page/notes.txt", "cc 04\n");
        written(root, "crates/b/target/lib.proptest-regressions", "cc 05\n");
        written(root, "fuzz/lib.proptest-regressions", "cc 06\n");
        written(root, "crates/d/tests/empty.proptest-regressions", HEADER);
        // A case whose shrunk value is no UTF-8, read as far as it is.
        std::fs::create_dir_all(root.join("crates/e/tests")).expect("made");
        std::fs::write(
            root.join("crates/e/tests/bytes.proptest-regressions"),
            b"cc \xff 07\n",
        )
        .expect("written");
        let after = super::found(root);
        assert_eq!(
            super::added(&before, &after),
            [
                Kept {
                    file: "crates/a/tests/search.proptest-regressions".to_owned(),
                    cases: vec![added.to_owned()],
                },
                Kept {
                    file: "crates/b/src/page/mod.proptest-regressions".to_owned(),
                    cases: vec![new.to_owned()],
                },
                Kept {
                    file: "crates/e/tests/bytes.proptest-regressions".to_owned(),
                    cases: vec!["cc \u{fffd} 07".to_owned()],
                },
            ]
        );
        assert_eq!(super::added(&after, &after), []);
        // What the run says of them: each case with its file.
        assert_eq!(
            super::added(&before, &after)[0].said(),
            [format!(
                "a property test kept a failing case in \
                 crates/a/tests/search.proptest-regressions: {added}; commit it with the change \
                 that mends what it found (\u{a7}5d rule 51)"
            )]
        );
    }

    /// Verifies: REQ-CI-593.
    ///
    /// §5d rule 51. Technique: boundary (a tree
    /// without crates, and one whose crates cannot be read). Oracle:
    /// specification -- nothing is kept where there are no crates, and what
    /// cannot be read is said with the file system's answer, never passed
    /// over, beside what could be read.
    #[test]
    fn a_tree_without_crates_keeps_nothing_and_an_unreadable_one_is_said() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        assert_eq!(super::found(root.path()), super::Found::default());
        // crates/ a file, not a directory: the file system's answer.
        written(root.path(), "crates", "");
        let refused = super::found(root.path());
        assert_eq!(refused.files, super::Found::default().files);
        let answer = std::fs::read_dir(root.path().join("crates")).expect_err("no directory");
        assert_eq!(answer.kind(), std::io::ErrorKind::NotADirectory);
        assert_eq!(
            refused.unread,
            [format!("crates: {}", atomos_error::said(&answer))]
        );
    }

    /// Verifies: REQ-CI-593.
    ///
    /// §5d rule 51. Technique: specification
    /// (one name in two crates). Oracle: the testkit's extension, which
    /// every property test keeps its cases by.
    #[test]
    fn the_extension_read_is_the_one_the_testkit_keeps_cases_by() {
        assert_eq!(EXTENSION, atomos_testkit::properties::EXTENSION);
    }

    /// Verifies: archreview-r104 R104-4 (ii) and §5d rule 51 -- a case a
    /// run's tests kept in the run's own directory is named as a case of
    /// the checkout's file of the same path, and the variable the driver
    /// hands its jobs is the testkit's. Technique: state transition (the
    /// checkout as a run starts; the run's directory as it ends), with a
    /// file the checkout has and one it has not. Oracle: specification --
    /// the cases named are the ones the run added, wherever they lie.
    #[test]
    fn a_case_kept_in_the_run_s_directory_is_named_as_the_checkout_s() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let run = tempfile::tempdir().expect("a directory of the test's own");
        let old = "cc 01 # shrinks to x = 1";
        let new = "cc 02 # shrinks to x = 2";
        let other = "cc 03 # shrinks to y = 3\n";
        let file = "crates/a/tests/search.proptest-regressions";
        written(root.path(), file, &format!("{HEADER}{old}"));
        // A file of the checkout's that ends its last line.
        written(root.path(), "crates/b/src/x.proptest-regressions", HEADER);
        let before = super::found(root.path());
        written(run.path(), file, &format!("{HEADER}{new}\n"));
        written(
            run.path(),
            "crates/b/src/x.proptest-regressions",
            &format!("{HEADER}{other}"),
        );
        let after = super::joined(super::found(root.path()), super::found(run.path()));
        assert_eq!(
            super::added(&before, &after),
            [
                Kept {
                    file: file.to_owned(),
                    cases: vec![new.to_owned()]
                },
                Kept {
                    file: "crates/b/src/x.proptest-regressions".to_owned(),
                    cases: vec![other.trim_end().to_owned()]
                },
            ]
        );
        assert_eq!(
            super::found(root.path()).files[file],
            format!("{HEADER}{old}")
        );
        assert_eq!(crate::inputs::KEPT_CASES, atomos_testkit::properties::KEPT);
    }
}

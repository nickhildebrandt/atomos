// SPDX-License-Identifier: Apache-2.0

//! The words the coverage stage leaves the property tests out by
//! (CONTRIBUTING §7; REQ-CI-416; `atomos_conformance::coverage::properties`):
//! `cargo xtask __properties ROOT`
//! ([`atomos_task_grammar::coverage::PROPERTIES`]) reads the crates of the
//! repository's index at `ROOT`, as the coverage stage measures them, and
//! answers each
//! property test's name, a line each. A tree in which such a name would
//! leave out another test too is measured by no run: the task refuses it,
//! naming each property test with what it would leave out, as stage 1's
//! rule C-TESTCODE-23 does -- the same reading of the same tree, so that
//! a landing that joins a property test's name to another's, each block
//! passing alone, is stopped before the measurement and never after it.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_arguments::Invocation;
use atomos_conformance::coverage::properties::{clashes, names};
use atomos_conformance::obsolete::inventory::Inventory;
use atomos_output::Output;

use crate::repository;
use crate::task::{Misread, operand};

/// The places of the index the command reads: the crates.
const PLACES: &[&str] = &["crates/"];

/// Why the names cannot be given.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Git could not say the index.
    #[error("the index could not be read")]
    Repository(#[from] repository::Error),
    /// A property test's name would leave out other tests too, each said
    /// at its place, a line each.
    #[error(
        "a property test's name would leave out other tests too, and coverage measures no \
         tree where it does (C-TESTCODE-23):\n{said}"
    )]
    Clashing {
        /// Each clash, said at its place, a line each.
        said: String,
    },
}

/// `cargo xtask __properties ROOT`: the property tests' names of the
/// index at the root its operand names, a line each; or why there are none
/// to give.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let root: PathBuf = operand(invocation, 0)?;
    Ok(answered(given(&root), output))
}

/// What [`run`] exits with, `given` said: the names, or why there are none.
fn answered(given: Result<String, Error>, output: &Output) -> ExitCode {
    match given {
        Ok(names) => {
            output.answer(&names);
            ExitCode::SUCCESS
        }
        Err(why) => {
            output.error(&atomos_error::said(&why));
            ExitCode::FAILURE
        }
    }
}

/// The property tests' names of the index at `root`, a line each, each
/// line ended.
///
/// # Errors
///
/// Git could not say the index, or a property test's name would leave out
/// another test too.
pub fn given(root: &Path) -> Result<String, Error> {
    let tree = repository::index(root, PLACES)?;
    let inventory = Inventory::names(&tree);
    let clashing = clashes(&inventory);
    if !clashing.is_empty() {
        let said: Vec<String> = clashing
            .iter()
            .map(|clash| {
                format!(
                    "{}:{}:{}: {}",
                    clash.written.file,
                    clash.written.line,
                    clash.written.column,
                    clash.said()
                )
            })
            .collect();
        return Err(Error::Clashing {
            said: said.join("\n"),
        });
    }
    let mut given = String::new();
    for name in names(&inventory) {
        given.push_str(&name);
        given.push('\n');
    }
    Ok(given)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::ExitCode;

    use atomos_output::Output;

    use super::{answered, given};

    /// `text` written at `path` under `root`, and staged.
    fn staged(root: &Path, path: &str, text: &str) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(at, text).expect("written");
        crate::repository::asked(root, &["add", "--", path], None).expect("staged");
    }

    /// What the task said of the repository at `root`: its exit, its
    /// answer and its status.
    fn asked(root: &Path) -> (ExitCode, String, String) {
        let (output, kept) = Output::kept(false);
        let exit = answered(given(root), &output);
        (exit, kept.answered(), kept.status())
    }

    /// Verifies: REQ-CI-416. Technique: state transition of the index --
    /// property tests whose names nothing else holds, then a test staged
    /// whose name holds one, then a file written and not staged. Oracle:
    /// specification -- the names the coverage stage hands are the index's
    /// property tests', and a name that would leave out another test is
    /// refused at its place, as C-TESTCODE-23 says it.
    #[test]
    fn the_index_s_property_tests_are_named_and_a_name_another_test_holds_is_refused() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &[]);
        staged(
            root,
            "crates/atomos-a/src/lib.rs",
            "#[cfg(test)]\nmod tests {\n    proptest! {\n        #[test]\n        \
             fn a_value_reads_back(x in 0_u8..) {}\n        #[test]\n        \
             fn a_frame_reads_back(x in 0_u8..) {}\n    }\n}\n",
        );
        let (exit, answered, _) = asked(root);
        assert_eq!(exit, ExitCode::SUCCESS);
        assert_eq!(answered, "a_frame_reads_back\na_value_reads_back\n");
        // A test written but not staged is no test of the index.
        std::fs::create_dir(root.join("crates/atomos-a/tests")).expect("made");
        std::fs::write(
            root.join("crates/atomos-a/tests/unstaged.rs"),
            "#[test]\nfn a_value_reads_back_unstaged() {}\n",
        )
        .expect("written");
        assert_eq!(asked(root).0, ExitCode::SUCCESS);
        staged(
            root,
            "crates/atomos-b/tests/held.rs",
            "#[test]\nfn a_value_reads_back_by_hand() {}\n",
        );
        let (exit, answered, status) = asked(root);
        assert_eq!(exit, ExitCode::FAILURE);
        assert_eq!(answered, "");
        assert!(
            status.contains(
                "coverage measures no tree where it does (C-TESTCODE-23):\n  \
                 crates/atomos-a/src/lib.rs:5:12: atomos-a/lib/atomos_a \
                 tests::a_value_reads_back, a property test the coverage stage leaves out by \
                 its name, would leave out atomos-b/test/held a_value_reads_back_by_hand too"
            ),
            "{status}"
        );
    }

    /// Verifies: REQ-CI-416. Technique: error guessing -- the driver's
    /// command named with no root, and a root that is not there. Oracle:
    /// specification -- a usage error exits with the driver's usage code,
    /// and an unread index fails.
    #[test]
    fn a_command_without_one_root_or_on_no_repository_gives_no_names() {
        let (output, kept) = Output::kept(false);
        assert_eq!(
            crate::task::dispatch(
                ["xtask", atomos_task_grammar::coverage::PROPERTIES.name]
                    .map(std::ffi::OsString::from)
                    .to_vec(),
                &output
            ),
            ExitCode::from(crate::task::USAGE)
        );
        assert!(
            kept.status().contains("missing root operand"),
            "the reader's refusal, said through the display: {}",
            kept.status()
        );
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (exit, answered, status) = asked(&directory.path().join("absent"));
        assert_eq!(exit, ExitCode::FAILURE);
        assert_eq!(answered, "");
        assert!(status.contains("the index could not be read"), "{status}");
    }
}

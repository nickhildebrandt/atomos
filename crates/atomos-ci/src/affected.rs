// SPDX-License-Identifier: Apache-2.0

//! The crates a change affects: the affected stage's selection of the
//! tests a change runs (F11, the owner's decision of 2026-12-08; roadmap
//! M0.27) -- the crate each changed path lies in, each crate whose
//! sources name it, and every crate that depends on one whose library or
//! build reads it; every crate where the change is one every build reads
//! (the manifest, the lock, the toolchain); none where it is prose no test
//! reads.
//!
//! The rule is `ci/affected.py`'s, which asks itself its fixed cases before
//! it answers; this module hands it the change, as the one reading of what
//! a change is gives it ([`crate::repository::changed`]), and reads its
//! answer. The affected stage's shell (`ci/legacy.sh`) asks the same
//! helper until 01-cirust6b ports the stage and the rule into the driver
//! (roadmap M0.87): the port replaces [`reached`]'s body, and its callers
//! -- the first answer ([`crate::first_answer`]) through [`selected`] and
//! the counts stage ([`crate::counts`]) among them -- stay as they are. Until then the two hand it a rename otherwise: the driver's
//! reading at its old path as at its new (`git diff --no-renames`), the
//! shell's at its new path alone (docs/ci.md, the first answer).

use std::path::Path;
use std::time::Duration;

use crate::process::{self, Program};

/// The helper that holds the rule, from the repository's root.
pub const HELPER: &str = "ci/affected.py";

/// How long the helper may take: it reads every crate's sources once and
/// asks cargo for the workspace's members, a few seconds on the workspace.
pub const WITHIN: Duration = Duration::from_mins(5);

/// What a change affects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// Every crate: the change is one every build reads, or lies under
    /// `crates/` in no crate.
    Every,
    /// These crates, by their package names, in order; none where nothing
    /// changed that a crate's test reads.
    Crates(Vec<String>),
}

/// Why the crates could not be said.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// What changed could not be read from Git.
    #[error("what changed could not be read")]
    Changed(#[from] crate::repository::Error),
    /// The helper could not be started, or ran past its bound.
    #[error("{HELPER} could not be asked")]
    Asked(#[from] process::Error),
    /// The helper failed.
    #[error("{HELPER} failed with status {status}: {said}")]
    Failed {
        /// Its status.
        status: i32,
        /// What it said on its errors.
        said: String,
    },
    /// The helper refused to answer: a case of its own it answers wrongly,
    /// or a crate that names the repository's root, each a line.
    #[error("{HELPER} refused to answer: {}", .0.join("; "))]
    Refused(Vec<String>),
}

/// The selection `text`, the helper's answer, says: `*` alone for every
/// crate, otherwise a crate a line, none for nothing. The answer of the
/// driver's own helper, read within the driver, and so no parser of input
/// from outside (§5d rule 17).
///
/// # Errors
///
/// [`Error::Refused`] with each line that begins `FAIL` and a tab.
fn selection(text: &str) -> Result<Selection, Error> {
    let lines: Vec<&str> = text.lines().filter(|line| !line.is_empty()).collect();
    let refused: Vec<String> = lines
        .iter()
        .filter_map(|line| line.strip_prefix("FAIL\t"))
        .map(str::to_owned)
        .collect();
    if !refused.is_empty() {
        return Err(Error::Refused(refused));
    }
    Ok(if lines == ["*"] {
        Selection::Every
    } else {
        let mut crates: Vec<String> = lines.into_iter().map(str::to_owned).collect();
        crates.sort();
        Selection::Crates(crates)
    })
}

/// What the change of the repository at `root` since the commit `base`
/// affects, judged by the helper, and the paths of the change it judged
/// ([`crate::repository::changed`]).
///
/// # Errors
///
/// What changed could not be read, or the helper could not be asked,
/// failed or refused.
pub fn selected(root: &Path, base: &str) -> Result<(Selection, Vec<String>), Error> {
    let changed = crate::repository::changed(root, base)?;
    Ok((reached(root, &changed)?, changed))
}

/// What the paths `changed` of the repository at `root` affect, judged by
/// the helper: the selection of a change its caller has read already --
/// the counts stage's, which reads it for its own words too
/// ([`crate::counts`]).
///
/// # Errors
///
/// The helper could not be asked, failed or refused.
pub fn reached(root: &Path, changed: &[String]) -> Result<Selection, Error> {
    let said = Program::new("python3")
        .arg("-I")
        .arg(root.join(HELPER))
        .arg(root)
        .current_dir(root)
        .input(changed.join("\n"))
        .output(WITHIN)?;
    if !said.exit.success() {
        return Err(Error::Failed {
            status: said.exit.status(),
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        });
    }
    selection(&String::from_utf8_lossy(&said.output))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Error, Selection, selected, selection};

    /// Git asked in `root`, which must agree.
    fn git(root: &Path, arguments: &[&str]) {
        let said = crate::process::Program::new("git")
            .args([
                "-c",
                "user.name=test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(arguments)
            .current_dir(root)
            .output(super::WITHIN)
            .expect("git ran");
        assert!(said.exit.success(), "git {arguments:?}: {said:?}");
    }

    /// A repository whose helper is `helper`, a stand-in of Python's, with
    /// a first commit and then a file changed and a file not tracked yet.
    fn repository(helper: &str) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::write(root.join(super::HELPER), helper).expect("written");
        std::fs::write(root.join("a.md"), "a").expect("written");
        atomos_testkit::repository::made(root, &[]);
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "--no-verify", "-m", "first"]);
        std::fs::write(root.join("a.md"), "changed").expect("written");
        std::fs::write(root.join("new.md"), "new").expect("written");
        directory
    }

    /// Verifies: REQ-CI-6126. Technique: scenario with fault injection --
    /// a helper that answers with what it was handed, one that fails, and a
    /// base that names no commit. Oracle: the one reading of what a change
    /// is, handed to the helper a path a line, and its status.
    #[test]
    fn the_helper_is_handed_the_change_and_its_failure_is_said() {
        // It answers the paths it was handed, as crates' names.
        let echoes = repository("import sys\nsys.stdout.write(sys.stdin.read() + \"\\n\")\n");
        let (answered, changed) = selected(echoes.path(), "HEAD").expect("answered");
        assert_eq!(changed, ["a.md", "new.md"]);
        assert_eq!(
            answered,
            Selection::Crates(vec!["a.md".to_owned(), "new.md".to_owned()])
        );
        let fails = repository("import sys\nsys.stderr.write(\"broken\\n\")\nsys.exit(3)\n");
        let failed = selected(fails.path(), "HEAD");
        assert!(
            matches!(&failed, Err(Error::Failed { status: 3, said }) if said == "broken"),
            "{failed:?}"
        );
        assert!(matches!(
            selected(fails.path(), "no-such-commit"),
            Err(Error::Changed(_))
        ));
    }

    /// Verifies: REQ-CI-6126. Technique: equivalence partitioning of the
    /// helper's answer -- every crate, crates in any order, none, and a
    /// refusal among names. Oracle: `ci/affected.py`'s statement of its
    /// output.
    #[test]
    fn the_helper_s_answer_reads_as_every_crate_some_or_none() {
        assert_eq!(selection("*\n").expect("read"), Selection::Every);
        assert_eq!(
            selection("b\na\n\n").expect("read"),
            Selection::Crates(vec!["a".to_owned(), "b".to_owned()])
        );
        assert_eq!(selection("").expect("read"), Selection::Crates(Vec::new()));
        let refused = selection("a\nFAIL\tone\nFAIL\ttwo\n");
        assert!(
            matches!(&refused, Err(Error::Refused(lines)) if lines == &["one", "two"]),
            "{refused:?}"
        );
    }
}

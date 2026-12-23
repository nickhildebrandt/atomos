// SPDX-License-Identifier: Apache-2.0

//! The `contract` stage's job of the toolchain's currency (CONTRIBUTING §2:
//! the MSRV is current stable): the pin `rust-toolchain.toml` names, read
//! from the index, the tree the next commit would be (defect D9 of the CI
//! research), against the current stable release as the toolchain snapshot
//! this machine keeps says it ([`crate::snapshot`]), never asked of the
//! network (decision 0200, Q3). The driver judges the snapshot before the
//! run's first job and refreshes it first in the release tier; a snapshot
//! not current fails the job, saying how to refresh it.
//!
//! The pin is read by the workspace's one reader of it,
//! `atomos-toolchain-file`, which the `deps` stage holds it to before any
//! job starts a program: a concrete stable release, which refuses
//! `#![feature]` itself (E0554). This job compares the release it names.

use std::fs::File;
use std::path::Path;

use crate::repository;
use crate::run::Outcome;
use crate::snapshot::{Current, NotCurrent};

/// The toolchain's pin, from the repository's root.
pub const PIN: &str = "rust-toolchain.toml";

/// The pin of the repository at `root` against `stable`, the toolchain
/// snapshot as the run found it, what was found written to `log`, and how
/// the job came out.
#[must_use]
pub fn run(root: &Path, log: File, stable: &Result<Current, NotCurrent>) -> Outcome {
    let (lines, outcome) = judged(root, stable);
    crate::run::written(log, &lines);
    outcome
}

/// What [`run`] writes and how the job comes out.
fn judged(root: &Path, stable: &Result<Current, NotCurrent>) -> (Vec<String>, Outcome) {
    let failed = |why: String, action: &str| {
        (
            vec![
                format!("  FAIL  {why}"),
                format!("        \u{2192} {action}"),
            ],
            Outcome::Failed(why),
        )
    };
    let latest = match stable {
        Ok(current) => &current.held,
        Err(refused) => {
            return failed(
                format!(
                    "toolchain currency: {} (\u{a7}2)",
                    atomos_error::said(refused)
                ),
                "cargo xtask schedule run toolchain-snapshot, and cargo xtask schedule install \
                 for its timer",
            );
        }
    };
    let channel = match pinned(root) {
        Ok(channel) => channel,
        Err(unpinned) => {
            return failed(
                format!(
                    "toolchain currency: {} (\u{a7}2)",
                    atomos_error::said(&unpinned)
                ),
                "pin the toolchain to the current stable release: [toolchain] channel = \
                 \"<version>\" in rust-toolchain.toml",
            );
        }
    };
    if channel == *latest {
        return (
            vec![format!(
                "        the pin, {latest}, is the current stable release, as the toolchain \
                 snapshot says"
            )],
            Outcome::Passed,
        );
    }
    failed(
        format!(
            "pinned to {channel} but current stable is {latest} (\u{a7}2: the MSRV is current \
             stable)"
        ),
        "rustup update stable, then raise the pin in its own commit",
    )
}

/// Why the index's [`PIN`] names no channel the job can compare.
#[derive(Debug, thiserror::Error)]
enum Unpinned {
    /// Git could not read the index.
    #[error("the index could not be read")]
    Index(#[source] repository::Error),
    /// The index holds no pin.
    #[error("{PIN} is not in the index, and the job reads its pin")]
    Unindexed,
    /// The pin is no UTF-8.
    #[error("{PIN} is no UTF-8")]
    Encoding,
    /// The pin is refused by the workspace's one reader of it.
    #[error("{PIN} is refused")]
    Malformed(#[source] atomos_toolchain_file::Malformed),
}

/// The release the index's [`PIN`] names, read by the workspace's one
/// reader of it ([`atomos_toolchain_file::read`]).
///
/// # Errors
///
/// [`Unpinned`] where the index cannot be read, holds no pin, or holds one
/// that is no UTF-8 or that the reader refuses.
fn pinned(root: &Path) -> Result<String, Unpinned> {
    let tree = repository::index(root, &[PIN]).map_err(Unpinned::Index)?;
    let text = tree.file(PIN).ok_or(Unpinned::Unindexed)?;
    let text = std::str::from_utf8(text).map_err(|_| Unpinned::Encoding)?;
    atomos_toolchain_file::read(text).map_err(Unpinned::Malformed)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{PIN, judged, run};
    use crate::run::Outcome;
    use crate::snapshot::{Current, Kind, NotCurrent};

    /// Git asked in `root`.
    fn git(root: &Path, arguments: &[&str]) {
        let said = atomos_testkit::run::Run::new("git")
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(
            said.status.success(),
            "{}",
            String::from_utf8_lossy(&said.stderr)
        );
    }

    /// A repository at `root` whose index holds `pin` as [`PIN`].
    fn pinned(root: &Path, pin: &str) {
        std::fs::write(root.join(PIN), pin).expect("written");
        git(root, &["add", PIN]);
    }

    /// The snapshot, current, saying `version`.
    fn current(version: &str) -> Current {
        Current {
            held: version.to_owned(),
            said: "1 hour".to_owned(),
        }
    }

    /// Verifies: REQ-CI-590. Technique: equivalence partitioning. Oracle:
    /// specification (the shell's `check_toolchain`, its messages kept). The
    /// pin the current stable release passes, saying so; a pin behind it
    /// fails, saying what to do; the job writes what it found to its log.
    #[test]
    fn the_pin_passes_where_it_is_the_snapshot_s_stable_release() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q"]);
        pinned(root, "[toolchain]\nchannel = \"1.99.0\"\n");
        assert_eq!(
            judged(root, &Ok(current("1.99.0"))),
            (
                vec![
                    "        the pin, 1.99.0, is the current stable release, as the toolchain \
                     snapshot says"
                        .to_owned()
                ],
                Outcome::Passed
            )
        );
        let behind = "pinned to 1.99.0 but current stable is 1.100.0 (\u{a7}2: the MSRV is \
                      current stable)";
        assert_eq!(
            judged(root, &Ok(current("1.100.0"))),
            (
                vec![
                    format!("  FAIL  {behind}"),
                    "        \u{2192} rustup update stable, then raise the pin in its own commit"
                        .to_owned()
                ],
                Outcome::Failed(behind.to_owned())
            )
        );
        // The index's pin, not the working tree's.
        std::fs::write(root.join(PIN), "[toolchain]\nchannel = \"1.100.0\"\n").expect("written");
        assert!(judged(root, &Ok(current("1.100.0"))).1.failure().is_some());
        let log = directory.path().join("log");
        let outcome = run(
            root,
            std::fs::File::create(&log).expect("made"),
            &Ok(current("1.99.0")),
        );
        assert_eq!(outcome, Outcome::Passed);
        assert!(
            std::fs::read_to_string(&log)
                .expect("written")
                .contains("the pin, 1.99.0, is the current stable release"),
        );
    }

    /// Verifies: REQ-CI-590, REQ-CI-13. Technique: fault-injection. Oracle:
    /// specification. What the job cannot judge fails it, saying what: a
    /// snapshot not current, a pin the index lacks, one that is no UTF-8 or
    /// that the one reader of it refuses, a directory that is no
    /// repository.
    #[test]
    fn what_the_job_cannot_judge_fails_it_saying_what() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let failure = |stable: &Result<Current, NotCurrent>| {
            judged(root, stable).1.failure().unwrap_or_default()
        };
        // The snapshot: never asked for the pin where it is not current.
        let (lines, outcome) = judged(root, &Err(NotCurrent::Placeless(Kind::Toolchain)));
        let why = format!(
            "toolchain currency: {} (\u{a7}2)",
            atomos_error::said(&NotCurrent::Placeless(Kind::Toolchain))
        );
        assert_eq!(
            (lines, outcome),
            (
                vec![
                    format!("  FAIL  {why}"),
                    "        \u{2192} cargo xtask schedule run toolchain-snapshot, and cargo \
                     xtask schedule install for its timer"
                        .to_owned()
                ],
                Outcome::Failed(why)
            )
        );
        // A repository whose Git directory is not there: Git says why, and
        // looks no further up for another.
        std::fs::write(
            root.join(".git"),
            format!("gitdir: {}\n", root.join("absent").display()),
        )
        .expect("written");
        assert!(
            failure(&Ok(current("1.99.0")))
                .starts_with("toolchain currency: the index could not be read: "),
        );
        std::fs::remove_file(root.join(".git")).expect("removed");
        git(root, &["init", "-q"]);
        assert_eq!(
            failure(&Ok(current("1.99.0"))),
            "toolchain currency: rust-toolchain.toml is not in the index, and the job reads its \
             pin (\u{a7}2)"
        );
        for (pin, why) in [
            (
                "[toolchain\n",
                "rust-toolchain.toml is refused: line 1, \"[toolchain\", is no setting",
            ),
            (
                "[toolchain]\n",
                "rust-toolchain.toml is refused: it names no release of Rust's",
            ),
            (
                "[toolchain]\nchannel = \"stable\"\n",
                "rust-toolchain.toml is refused: line 2: the channel \"stable\" is no release",
            ),
        ] {
            pinned(root, pin);
            let said = failure(&Ok(current("1.99.0")));
            assert!(
                said.starts_with(&format!("toolchain currency: {why}")),
                "{said}"
            );
        }
        std::fs::write(root.join(PIN), b"\xff\n").expect("written");
        git(root, &["add", PIN]);
        assert_eq!(
            failure(&Ok(current("1.99.0"))),
            "toolchain currency: rust-toolchain.toml is no UTF-8 (\u{a7}2)"
        );
    }
}

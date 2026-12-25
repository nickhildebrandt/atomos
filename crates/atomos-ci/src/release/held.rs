// SPDX-License-Identifier: Apache-2.0

//! Whether a commit may be signed yet: the publication's precondition (the
//! coordinator, 2026-12-22 14:50).
//!
//! The programs of a release are built in one cargo invocation, whose
//! feature set none of the roots of the epoch generator's file records
//! (decision 0159's gap, archreview-r9 R9-3): a feature a release program
//! turns on beneath an epoch could change the shipped command line with no
//! row of the file changing. So no release is signed until the release set
//! is a root of that file. The precondition is read positively, from the
//! commit to be signed: its `resolved-features.tsv` holds a row of the root
//! [`ROOT`]. Where the commit holds no such file, one its reader refuses,
//! or no such row, the signature is held, and the refusal says why -- an
//! unread file with the reader's refusal as its cause, never as a missing
//! root.

use std::path::Path;

use crate::repository;

/// The epoch generator's file, as the commit holds it.
pub const FEATURES: &str = "crates/atomos-epoch/data/resolved-features.tsv";

/// The root the release set is recorded under.
pub const ROOT: &str = "release";

/// Why a commit is not signed yet.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Held {
    /// The commit holds no file of the generator's.
    #[error(
        "{commit} holds no {FEATURES}: the release set is no root of the epoch generator yet, and no release is signed until it is (decision 0159's gap; the coordinator, 2026-12-22)"
    )]
    NoFile {
        /// The commit.
        commit: String,
    },
    /// The file names no release root.
    #[error(
        "{FEATURES} at {commit} records no root `{ROOT}`: the release set is no root of the epoch generator yet, and no release is signed until it is (decision 0159's gap; the coordinator, 2026-12-22)"
    )]
    NoRoot {
        /// The commit.
        commit: String,
    },
    /// The file is out of its form: whether it records the root is not
    /// known, and nothing is signed until it is read.
    #[error(
        "{FEATURES} at {commit} cannot be read, so whether it records the root `{ROOT}` is not known, and no release is signed until it is"
    )]
    Unread {
        /// The commit.
        commit: String,
        /// The file's reader's refusal.
        #[source]
        source: atomos_cargo::Error,
    },
}

/// Whether the generator's file `text` records the release set as a root:
/// a root's row whose root is [`ROOT`], as the file's one reader reads it
/// ([`atomos_cargo::resolved::read`]).
///
/// # Errors
///
/// The reader's refusal of a file out of its form, which says nothing of
/// its roots.
pub fn rooted(text: &str) -> Result<bool, atomos_cargo::Error> {
    atomos_cargo::resolved::read(text)
        .map(|resolved| resolved.roots.iter().any(|(root, _)| root == ROOT))
}

/// Whether `commit`, of the repository at `root`, may be signed.
///
/// # Errors
///
/// Why it is held.
pub fn signable(root: &Path, commit: &str) -> Result<(), Held> {
    let Ok(text) = repository::asked(root, &["show", &format!("{commit}:{FEATURES}")], None) else {
        return Err(Held::NoFile {
            commit: commit.to_owned(),
        });
    };
    let rooted = rooted(&String::from_utf8_lossy(&text)).map_err(|source| Held::Unread {
        commit: commit.to_owned(),
        source,
    })?;
    if rooted {
        Ok(())
    } else {
        Err(Held::NoRoot {
            commit: commit.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{FEATURES, Held, rooted, signable};

    /// The inputs line every file the generator writes begins its rows
    /// with.
    const INPUTS: &str = "inputs\t0123456789abcdef\n";

    #[test]
    fn this_tree_s_generator_file_records_the_release_set_as_a_root() {
        // Requirement: the publication's precondition holds on this tree
        // (the coordinator, 2026-12-22; archreview-r16 R16-4): the epoch
        // generator records the release set as its root `release`.
        // Technique: consistency check against the repository. Oracle: the
        // generator's own file, as `signable` reads it from a commit.
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../atomos-epoch/data/resolved-features.tsv"
        );
        assert!(
            FEATURES
                .strip_prefix("crates")
                .is_some_and(|within| path.ends_with(within)),
            "{path} is {FEATURES}"
        );
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|error| panic!("{FEATURES}: {}", atomos_error::said(&error)));
        assert!(
            rooted(&text)
                .unwrap_or_else(|error| panic!("{FEATURES}: {}", atomos_error::said(&error))),
            "{FEATURES} records no root release"
        );
    }

    #[test]
    fn the_release_set_is_a_root_where_a_row_s_first_field_names_it() {
        // Partition: a row of the root, of another root, a comment.
        assert_eq!(
            rooted(&format!(
                "# release\tcomment\n{INPUTS}release\tserde 1.0.0\tstd\n"
            )),
            Ok(true)
        );
        assert_eq!(
            rooted(&format!("{INPUTS}workspace\tserde 1.0.0\tstd\n")),
            Ok(false)
        );
        assert_eq!(
            rooted(&format!("{INPUTS}# release\tserde 1.0.0\tstd\n")),
            Ok(false)
        );
        assert_eq!(
            rooted(&format!("{INPUTS}releases\tserde 1.0.0\tstd\n")),
            Ok(false)
        );
        assert_eq!(rooted(INPUTS), Ok(false));
    }

    /// Verifies: REQ-CI-6087. Technique: partition (an inputs line out of
    /// its form beside a row of the root, a file of no inputs line).
    /// Oracle: specification (a file its one reader refuses says nothing
    /// of its roots: the refusal, never a missing root).
    #[test]
    fn a_file_its_reader_refuses_is_said_apart_from_a_missing_root() {
        let refused = rooted("inputs\tabc\nrelease\tserde 1.0.0\tstd\n").expect_err("refused");
        assert_eq!(refused.line, 1);
        assert!(rooted("").is_err());
    }

    /// `arguments` asked of Git in `root`, which must answer.
    fn git(root: &Path, arguments: &[&str]) {
        let said = atomos_testkit::run::Run::new("git")
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env("GIT_AUTHOR_NAME", "a")
            .env("GIT_AUTHOR_EMAIL", "a@example.invalid")
            .env("GIT_COMMITTER_NAME", "a")
            .env("GIT_COMMITTER_EMAIL", "a@example.invalid")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(said.status.success(), "{arguments:?}: {said:?}");
    }

    /// Verifies: REQ-CI-6087. Technique: partition over the commit's file
    /// (none, out of its form, without the root, with it). Oracle:
    /// specification (each held for its own reason, the reader's refusal
    /// said as the cause of an unread file).
    #[test]
    fn a_commit_is_held_for_no_file_an_unread_file_or_no_root() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q"]);
        let committed = |text: Option<&str>| {
            let path = root.join(FEATURES);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(root.join("a"), format!("{text:?}")).expect("written");
            if let Some(text) = text {
                std::fs::write(&path, text).expect("written");
            }
            git(root, &["add", "-A"]);
            git(root, &["commit", "-q", "-m", "a"]);
            "HEAD"
        };
        assert!(matches!(
            signable(root, committed(None)),
            Err(Held::NoFile { .. })
        ));
        let unread = signable(root, committed(Some("inputs\tabc\n"))).expect_err("unread");
        assert!(matches!(unread, Held::Unread { .. }), "{unread:?}");
        let said = atomos_error::said(&unread);
        assert!(
            said.contains("cannot be read") && said.contains("line 1, \"inputs\\tabc\""),
            "{said}"
        );
        assert!(matches!(
            signable(root, committed(Some(INPUTS))),
            Err(Held::NoRoot { .. })
        ));
        assert_eq!(
            signable(
                root,
                committed(Some(&format!("{INPUTS}release\tserde 1.0.0\tstd\n")))
            ),
            Ok(())
        );
    }

    /// The form engineepoch's generator writes (its
    /// `crates/atomos-epoch/data/resolved-features.tsv`): a commented head,
    /// the inputs line, then `<root>\t<crate> <version>\t<features>` rows
    /// under the roots it records today.
    const GENERATED: &str = "\
# What cargo resolves: the features each build root turns on in each crate
# it builds, which cargo unifies across the root (decision 0159,
# CONTRIBUTING.md section 13). The roots: the workspace, the
# workspace with its tests' dependencies, and each program whose build
# works out a cache epoch.
inputs\ta184abdabdb5d054
workspace\tadler2 2.0.1\t-
workspace\taho-corasick 1.1.5\tperf-literal,std
workspace-tests\tanyhow 1.0.104\tdefault,std
atomos-cli\tatomos-release 0.1.0\t-
atomos-manual-build\tserde 1.0.228\tderive,std
";

    #[test]
    fn the_generator_s_own_form_holds_the_release_set_only_once_a_row_names_the_root() {
        // Oracle: the generator's form; the release root is what 05-releaseroot
        // adds. A crate named like the root, the roots of today and the
        // comments mentioning releases are no release row.
        assert_eq!(rooted(GENERATED), Ok(false));
        assert_eq!(
            rooted(&format!(
                "{GENERATED}atomos-manual-build\trelease 1.0.0\t-\n"
            )),
            Ok(false)
        );
        assert_eq!(
            rooted(&format!("{GENERATED}release\tatomos-cli 0.1.0\t-\n")),
            Ok(true)
        );
    }
}

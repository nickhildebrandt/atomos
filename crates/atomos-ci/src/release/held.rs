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
//! [`ROOT`]. Where the commit holds no such file, or no such row, the
//! signature is held, and the refusal says why.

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
}

/// Whether the generator's file `text` records the release set as a root:
/// a row, not a comment, whose first field is [`ROOT`].
#[must_use]
pub fn rooted(text: &str) -> bool {
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .any(|line| line.split('\t').next() == Some(ROOT))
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
    if rooted(&String::from_utf8_lossy(&text)) {
        Ok(())
    } else {
        Err(Held::NoRoot {
            commit: commit.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{FEATURES, rooted};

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
        assert!(rooted(&text), "{FEATURES} records no root release");
    }

    #[test]
    fn the_release_set_is_a_root_where_a_row_s_first_field_names_it() {
        // Partition: a row of the root, of another root, a comment, nothing.
        assert!(rooted(
            "# release\tcomment\ninputs\tabc\nrelease\tserde 1.0.0\tstd\n"
        ));
        assert!(!rooted("inputs\tabc\nworkspace\tserde 1.0.0\tstd\n"));
        assert!(!rooted("# release\tserde 1.0.0\tstd\n"));
        assert!(!rooted("releases\tserde 1.0.0\tstd\n"));
        assert!(!rooted(""));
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
        assert!(!rooted(GENERATED));
        assert!(!rooted(&format!(
            "{GENERATED}workspace\trelease 1.0.0\t-\n"
        )));
        assert!(rooted(&format!(
            "{GENERATED}release\tatomos-cli 0.1.0\t-\n"
        )));
    }
}

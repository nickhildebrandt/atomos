// SPDX-License-Identifier: Apache-2.0

//! The exact atomos a program is: the workspace's version and the commit it
//! was built from, said one way by every program
//! ([decision 0068](../../../docs/decisions/0068-every-program-names-its-commit.md)).
//!
//! `atomos --version` and each program beside it -- `atomos-testd`,
//! `atomos-keyring`, `atomos-dyndns`, `atomos-pools`, `atomos-installer`,
//! `atomos-update`, and `atomos-init` in the first line it writes to the
//! journal -- say the same line, through [`Identity`]:
//!
//! ```text
//! atomos 0.1.0 (7d6ca9a5fba5136ca01cf9e01841ccc61f334bbf 2026-12-13)
//! ```
//!
//! The commit is the one built, `-dirty` after it where the tree was not
//! shown to be that commit, and the day it was committed, at UTC; or
//! `unknown`, where no revision was stated -- the version is said either
//! way, so the line is never empty. Both come from the build script, which
//! reads them from `ATOMOS_COMMIT` and `ATOMOS_COMMIT_DATE` as the tooling
//! states them, computed with Git itself (`ci/revision.py`) -- never from
//! the moment it ran, so that a build of the same commit says the same on
//! any machine.
//!
//! What a release expects of the line is one pattern,
//! `ci/release-identity.ere`, which the pipeline holds the built program to.
//! It depends on nothing of this project, so that every program may say it.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// The release of atomos, the workspace's version every atomos crate
/// shares: `0.1.0`. What [`STATED`] begins with, and what an app's about
/// dialog shows alone.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// What a program says after its name: the version, and in brackets the
/// commit and its day, or `unknown`.
pub const STATED: &str = env!("ATOMOS_VERSION_STATED");

/// The commit the build is made from, as a program says it -- forty
/// hexadecimal digits, `-dirty` after them where the tree could not be shown
/// to be that commit -- where it is known.
pub const COMMIT: Option<&str> = {
    let commit = env!("ATOMOS_VERSION_COMMIT");
    if commit.is_empty() {
        None
    } else {
        Some(commit)
    }
};

/// The day the commit was made, `YYYY-MM-DD` at UTC, where it is known: the
/// date of the manual pages `atomos __manual` writes, so that the pages of a
/// build carry its commit's day and no moment of their own.
pub const DAY: Option<&str> = {
    let day = env!("ATOMOS_VERSION_DAY");
    if day.is_empty() { None } else { Some(day) }
};

/// Whether a program was asked for its version: `--version`, its one
/// argument after its name. A program inside an image takes nothing else
/// that begins with two dashes, so the word asks nothing else of it.
#[must_use]
pub fn asked(arguments: &[String]) -> bool {
    matches!(arguments, [only] if only == "--version")
}

/// The one line a program says to `--version`: its name, then [`STATED`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    /// The program's name, as it is installed.
    program: &'static str,
}

impl Identity {
    /// The identity of the program installed as `program`.
    #[must_use]
    pub const fn of(program: &'static str) -> Self {
        Self { program }
    }
}

impl std::fmt::Display for Identity {
    /// `<program> <version> (<commit>[-dirty] <YYYY-MM-DD>)`, or
    /// `<program> <version> (unknown)`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} {STATED}", self.program)
    }
}

#[cfg(test)]
mod tests {
    use super::{COMMIT, DAY, Identity, STATED, VERSION, asked};

    /// Whether `commit` is one as a program says it: forty hexadecimal
    /// digits in lower case, and `-dirty` after them or nothing.
    fn a_commit(commit: &str) -> bool {
        let named = commit.strip_suffix("-dirty").unwrap_or(commit);
        named.len() == 40
            && named
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }

    #[test]
    fn the_version_is_the_workspace_s() {
        assert!(STATED.starts_with(&format!("{VERSION} (")), "{STATED}");
    }

    #[test]
    fn what_is_stated_is_the_commit_and_its_day_or_unknown() {
        let inside = STATED
            .strip_prefix(&format!("{VERSION} ("))
            .and_then(|rest| rest.strip_suffix(')'))
            .expect("the commit in brackets");
        match COMMIT {
            None => {
                assert_eq!(inside, "unknown");
                assert_eq!(DAY, None, "no day without its commit");
            }
            Some(commit) => {
                assert!(a_commit(commit), "{commit}");
                let (said, day) = inside.split_once(' ').expect("a commit and its day");
                assert_eq!(said, commit);
                assert_eq!(DAY, Some(day), "the day stated is the day said");
                let shaped = day.len() == 10
                    && day.bytes().enumerate().all(|(at, byte)| {
                        if at == 4 || at == 7 {
                            byte == b'-'
                        } else {
                            byte.is_ascii_digit()
                        }
                    });
                assert!(shaped, "{day}");
            }
        }
    }

    #[test]
    fn only_the_one_argument_asks_for_the_version() {
        let words = |words: &[&str]| {
            words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        assert!(asked(&words(&["--version"])));
        assert!(!asked(&words(&[])));
        assert!(!asked(&words(&["-V"])));
        assert!(!asked(&words(&["--version", "more"])));
        assert!(!asked(&words(&["early", "--version"])));
    }

    #[test]
    fn a_program_says_its_name_and_then_what_is_stated() {
        assert_eq!(
            Identity::of("atomos-testd").to_string(),
            format!("atomos-testd {STATED}")
        );
    }
}

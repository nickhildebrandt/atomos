// SPDX-License-Identifier: Apache-2.0

//! The exact atomos a program is: the workspace's version and the commit it
//! was built from, said one way by every program
//! ([decision 0068](../../../docs/decisions/0068-every-program-names-its-commit.md)).
//!
//! `atomos --version` and each program beside it -- `atomos-testd`,
//! `atomos-keyring`, `atomos-dyndns`, `atomos-pools`, `atomos-update`, and
//! `atomos-init` in the first line it writes to the journal -- say the same
//! line, through [`Identity`]:
//!
//! ```text
//! atomos 0.1.0 (7d6ca9a5fba5136ca01cf9e01841ccc61f334bbf 2026-12-13T08:15:42Z)
//! ```
//!
//! The commit is the one built, `-dirty` after it where the tree was not
//! shown to be that commit, and the time it was committed, at UTC to the
//! second; or
//! `unknown`, where no revision was stated -- the version is said either
//! way, so the line is never empty. Both come from the build script, which
//! reads them from `ATOMOS_COMMIT` and `ATOMOS_COMMIT_DATE` as the tooling
//! states them, computed with Git itself (`ci/revision.py`) -- never from
//! the moment it ran, so that a build of the same commit says the same on
//! any machine. The line says the time as `ATOMOS_COMMIT_DATE` states it;
//! [`COMMITTED`] keeps it too, the moment a project's lock list gives the
//! atomos that builds it, and [`DAY`] its day.
//!
//! Beside the line, and said by no program, is what a build from a record
//! holds the atomos that builds to beside its commit (Q-328, roadmap M2.7):
//! [`TOOLCHAIN`], the compiler, where the tooling stated it.
//!
//! What a release expects of the line is one pattern,
//! `ci/release-identity.ere`, which the pipeline holds the built program to.
//! It depends on nothing of this project, so that every program may say it.

#![forbid(unsafe_code)]

/// The release of atomos, the workspace's version every atomos crate
/// shares: `0.1.0`. What [`STATED`] begins with, and what an app's about
/// dialog shows alone.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// What a program says after its name: the version, and in brackets the
/// commit and its time, or `unknown`.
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

/// The compiler a build is made with, as `rustc -vV` says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Toolchain {
    /// The stable Rust release, `1.101.0`.
    pub release: &'static str,
    /// The compiler's own commit, forty hexadecimal digits.
    pub commit: &'static str,
}

/// The compiler this build is made with, where it is stated.
pub const TOOLCHAIN: Option<Toolchain> = {
    let release = env!("ATOMOS_VERSION_TOOLCHAIN_RELEASE");
    let commit = env!("ATOMOS_VERSION_TOOLCHAIN_COMMIT");
    if release.is_empty() {
        None
    } else {
        Some(Toolchain { release, commit })
    }
};

/// The time the commit was made, at UTC to the second --
/// `YYYY-MM-DDTHH:MM:SSZ` (RFC 3339 with `Z`) -- where it is known: the
/// moment a project's lock list gives the atomos that builds it
/// (decision 0068 as amended 2026-12-27). Its first ten characters are
/// [`DAY`].
pub const COMMITTED: Option<&str> = {
    let committed = env!("ATOMOS_VERSION_COMMITTED");
    if committed.is_empty() {
        None
    } else {
        Some(committed)
    }
};

/// Whether a program was asked for its version: `--version`, its one
/// argument after its name. A program inside an image takes nothing else
/// that begins with two dashes, so the word asks nothing else of it.
fn asked(arguments: &[String]) -> bool {
    matches!(arguments, [only] if only == "--version")
}

/// The answer of the program installed as `program` to `--version`, the
/// one place any program of atomos's says it: where `arguments`, those
/// after its name, are `--version` alone, its one line
/// ([`Identity`]) said on standard output, and the status it exits with
/// then -- 0, or 1 where standard output did not take the line. Nothing
/// where they do not ask for it: the program goes on.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "a program inside an image answers `--version` on its own standard output, the stream the unit or the person that asked reads it from, never through atomos-output (CONTRIBUTING.md §6b)"
)]
pub fn answered(arguments: &[String], program: &'static str) -> Option<u8> {
    asked(arguments).then(|| said(&mut std::io::stdout().lock(), program))
}

/// The line `program` says to `--version`, written to `out`: the status
/// [`answered`] gives.
fn said(out: &mut impl std::io::Write, program: &'static str) -> u8 {
    let written = writeln!(out, "{}", Identity::of(program)).and_then(|()| out.flush());
    u8::from(written.is_err())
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
    use super::{COMMIT, COMMITTED, DAY, Identity, STATED, VERSION, answered, asked, said};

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

    /// Verifies: decision 0068 as amended 2026-12-27 -- the line says the
    /// commit and its time as stated, whole, the time compiled in beside it
    /// and its day too. Technique: partition (a revision stated, or none).
    /// Oracle: relation to [`COMMITTED`], [`DAY`] and [`COMMIT`], and the
    /// specification's form.
    #[test]
    fn what_is_stated_is_the_commit_and_its_time_or_unknown() {
        let inside = STATED
            .strip_prefix(&format!("{VERSION} ("))
            .and_then(|rest| rest.strip_suffix(')'))
            .expect("the commit in brackets");
        match COMMIT {
            None => {
                assert_eq!(inside, "unknown");
                assert_eq!(DAY, None, "no day without its commit");
                assert_eq!(COMMITTED, None, "no time without its commit");
            }
            Some(commit) => {
                assert!(a_commit(commit), "{commit}");
                let (said, committed) = inside.split_once(' ').expect("a commit and its time");
                assert_eq!(said, commit);
                assert_eq!(
                    COMMITTED,
                    Some(committed),
                    "the time stated is the time said"
                );
                assert_eq!(committed.get(..10), DAY, "{committed}");
                let shaped = committed.len() == 20
                    && committed
                        .bytes()
                        .zip(b"0000-00-00T00:00:00Z")
                        .all(|(byte, form)| {
                            if *form == b'0' {
                                byte.is_ascii_digit()
                            } else {
                                byte == *form
                            }
                        });
                assert!(shaped, "{committed}");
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

    /// Standard output that takes nothing.
    struct Closed;

    impl std::io::Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }

    #[test]
    fn the_answer_is_the_one_line_and_its_status_whether_it_was_taken() {
        // Requirement: a program asked for its version says its one line
        // and exits 0, and 1 where standard output did not take it.
        // Technique: the line written to a buffer, and to output that
        // refuses every byte. Oracle: the identity's own line.
        let mut taken = Vec::new();
        assert_eq!(said(&mut taken, "atomos-wake"), 0);
        assert_eq!(
            String::from_utf8(taken).expect("UTF-8"),
            format!("{}\n", Identity::of("atomos-wake"))
        );
        assert_eq!(said(&mut Closed, "atomos-wake"), 1);
    }

    #[test]
    fn a_program_not_asked_for_its_version_goes_on() {
        // Requirement: anything but `--version` alone is no question of
        // the version, and the program goes on saying nothing. Technique:
        // equivalence classes -- nothing, another word, the word with
        // another after it. Oracle: no answer.
        for words in [
            &[][..],
            &["--help".to_owned()],
            &["--version".to_owned(), "x".to_owned()],
        ] {
            assert_eq!(answered(words, "atomos-wake"), None, "{words:?}");
        }
    }
}

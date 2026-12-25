// SPDX-License-Identifier: Apache-2.0

//! The revision a build is made from, as the tooling states it -- read and
//! checked for the build script of `atomos-version`, which every atomos
//! program says its version through
//! ([decision 0068](../../../docs/decisions/0068-every-program-names-its-commit.md)).
//!
//! ## Stated, never read
//!
//! A build path runs no external command and reads no repository (§3). The
//! tooling that starts a build -- the CI's driver, its one build of the
//! release programs (`cargo xtask release programs`), the release scripts
//! -- computes the revision with Git itself
//! (`ci/revision.py`) and states it in two variables: [`COMMIT`], forty
//! hexadecimal digits in lower case and `-dirty` after them where the tree
//! was not shown to be the commit, and [`DATE`], the day it was committed,
//! `YYYY-MM-DD` at UTC. Both or neither: neither is a build nobody stated a
//! revision for -- a plain `cargo build`, an editor's check, a fuzz build --
//! and says `unknown`; one without the other, or either written otherwise,
//! stops the build.
//!
//! ## What the check is for
//!
//! The statement's truth is the tooling's to vouch for: it computes the
//! revision itself and refuses a differing one already set, and a release
//! is held by two independent rebuilds that must agree (decision 0115). What
//! the build holds a statement to is its form -- the shape the release's
//! pattern, `ci/release-identity.ere`, takes -- so that no value can end a
//! directive to Cargo early, reach the terminal, or put into the line every
//! program says anything but a commit and a day.

#![forbid(unsafe_code)]

/// The variable that states the commit a build is made from.
pub const COMMIT: &str = "ATOMOS_COMMIT";

/// The variable that states the day that commit was committed.
pub const DATE: &str = "ATOMOS_COMMIT_DATE";

/// What `atomos-version` is compiled with: the version and the revision in
/// brackets, the line after a program's name.
pub const STATED: &str = "ATOMOS_VERSION_STATED";

/// What `atomos-version` is compiled with: the commit, or nothing.
pub const STATED_COMMIT: &str = "ATOMOS_VERSION_COMMIT";

/// What `atomos-version` is compiled with: the commit's day, or nothing.
pub const STATED_DAY: &str = "ATOMOS_VERSION_DAY";

/// The marker after a commit whose tree was not shown to be it.
const DIRTY: &str = "-dirty";

/// How many hexadecimal digits name a commit: SHA-1's forty.
const DIGITS: usize = 40;

/// What a revision stated is not.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A commit without its date, or a date without its commit.
    #[error("{COMMIT} and {DATE} state a revision together: one is set without the other")]
    Half,
    /// No commit's name.
    #[error(
        "{0:?} is no commit's name: forty hexadecimal digits in lower case, and `-dirty` after \
         them where the tree was not the commit"
    )]
    Commit(String),
    /// No date.
    #[error("{0:?} is no date: YYYY-MM-DD, four digits, a hyphen, two, a hyphen, two")]
    Date(String),
}

/// A commit as a build states it: its name, and whether the tree built was
/// not shown to be it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    /// Forty hexadecimal digits in lower case.
    name: String,
    /// Whether the tree was not shown to be the commit.
    dirty: bool,
}

impl Commit {
    /// Whether the tree built was not shown to be the commit.
    #[must_use]
    pub fn dirty(&self) -> bool {
        self.dirty
    }
}

impl std::str::FromStr for Commit {
    type Err = Error;

    /// Forty hexadecimal digits in lower case, and `-dirty` after them or
    /// nothing.
    fn from_str(written: &str) -> Result<Self, Error> {
        let (name, dirty) = written
            .strip_suffix(DIRTY)
            .map_or((written, false), |name| (name, true));
        let lower = |byte: &u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte);
        if name.len() != DIGITS || !name.as_bytes().iter().all(lower) {
            return Err(Error::Commit(written.to_owned()));
        }
        Ok(Self {
            name: name.to_owned(),
            dirty,
        })
    }
}

impl std::fmt::Display for Commit {
    /// `<forty hexadecimal digits>[-dirty]`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let marker = if self.dirty { DIRTY } else { "" };
        write!(formatter, "{}{marker}", self.name)
    }
}

/// The day a commit was committed, as a build states it: `YYYY-MM-DD`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Date(String);

impl std::str::FromStr for Date {
    type Err = Error;

    /// Four digits, a hyphen, two digits, a hyphen, two digits: the form
    /// the release's pattern takes. Which day it is, is the tooling's to
    /// vouch for, as the commit is.
    fn from_str(written: &str) -> Result<Self, Error> {
        let bytes = written.as_bytes();
        let shaped = bytes.len() == 10
            && bytes.iter().enumerate().all(|(at, byte)| {
                if at == 4 || at == 7 {
                    *byte == b'-'
                } else {
                    byte.is_ascii_digit()
                }
            });
        if !shaped {
            return Err(Error::Date(written.to_owned()));
        }
        Ok(Self(written.to_owned()))
    }
}

impl std::fmt::Display for Date {
    /// `YYYY-MM-DD`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A commit and the day it was committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revision {
    /// The commit.
    commit: Commit,
    /// The day it was committed, at UTC.
    date: Date,
}

impl std::fmt::Display for Revision {
    /// `<commit>[-dirty] <YYYY-MM-DD>`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} {}", self.commit, self.date)
    }
}

/// What a build is made from, as far as it is stated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuiltFrom {
    /// A revision stated.
    Revision(Revision),
    /// Nothing stated.
    Unknown,
}

impl BuiltFrom {
    /// The commit as a program says it, where it is stated.
    #[must_use]
    pub fn commit(&self) -> Option<&Commit> {
        match self {
            Self::Revision(revision) => Some(&revision.commit),
            Self::Unknown => None,
        }
    }

    /// The day the commit was made, where it is stated: what a manual page
    /// made from the build is dated by.
    #[must_use]
    pub fn date(&self) -> Option<&Date> {
        match self {
            Self::Revision(revision) => Some(&revision.date),
            Self::Unknown => None,
        }
    }

    /// What the build script of `atomos-version` says to Cargo, a line each:
    /// the variables it compiles the crate with -- [`STATED`], `version`
    /// and the revision in brackets, never empty; [`STATED_COMMIT`] and
    /// [`STATED_DAY`], empty where nothing is stated.
    #[must_use]
    pub fn directives(&self, version: &str) -> [String; 3] {
        let commit = self.commit().map_or_default(Commit::to_string);
        let day = self.date().map_or_default(Date::to_string);
        [
            format!("cargo:rustc-env={STATED}={version} ({self})"),
            format!("cargo:rustc-env={STATED_COMMIT}={commit}"),
            format!("cargo:rustc-env={STATED_DAY}={day}"),
        ]
    }
}

impl std::fmt::Display for BuiltFrom {
    /// The revision, or `unknown`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Revision(revision) => revision.fmt(formatter),
            Self::Unknown => formatter.write_str("unknown"),
        }
    }
}

/// What `commit` and `date` -- the values of [`COMMIT`] and [`DATE`], where
/// each is set -- state: a revision, both set; nothing known, neither.
///
/// # Errors
///
/// [`Error::Half`] for one without the other, [`Error::Commit`] or
/// [`Error::Date`] for either written otherwise than its [`FromStr`] reads.
///
/// [`FromStr`]: std::str::FromStr
pub fn stated(commit: Option<&str>, date: Option<&str>) -> Result<BuiltFrom, Error> {
    match (commit, date) {
        (Some(commit), Some(date)) => Ok(BuiltFrom::Revision(Revision {
            commit: commit.parse()?,
            date: date.parse()?,
        })),
        (None, None) => Ok(BuiltFrom::Unknown),
        _ => Err(Error::Half),
    }
}

#[cfg(test)]
mod tests {
    use super::{Commit, Date, Error};

    /// A commit's name.
    const NAME: &str = "7d6ca9a5fba5136ca01cf9e01841ccc61f334bbf";

    #[test]
    fn a_commit_is_forty_lower_hexadecimal_digits_and_the_marker_or_nothing() {
        let clean = NAME.parse::<Commit>().expect("a commit");
        assert!(!clean.dirty());
        assert_eq!(clean.to_string(), NAME);
        let dirty = format!("{NAME}-dirty")
            .parse::<Commit>()
            .expect("a dirty commit");
        assert!(dirty.dirty());
        assert_eq!(dirty.to_string(), format!("{NAME}-dirty"));
    }

    #[test]
    fn no_other_spelling_of_a_commit_is_one() {
        for written in [
            String::new(),
            "-dirty".to_owned(),
            NAME[..39].to_owned(),
            format!("{NAME}0"),
            NAME.to_uppercase(),
            NAME.replacen('7', "g", 1),
            format!("{NAME}-DIRTY"),
            format!("{NAME}-dirty-dirty"),
            format!("{NAME} "),
            format!("{NAME}\n"),
            format!("-dirty{NAME}"),
        ] {
            assert_eq!(
                written.parse::<Commit>(),
                Err(Error::Commit(written.clone())),
                "{written:?}"
            );
        }
    }

    #[test]
    fn a_date_is_four_digits_two_and_two_between_hyphens() {
        let date = "2026-12-20".parse::<Date>().expect("a date");
        assert_eq!(date.to_string(), "2026-12-20");
        for written in [
            "",
            "2026-12-2",
            "2026-12-200",
            "2026/12/20",
            "2026-1a-20",
            "20261220",
            " 2026-12-20",
            "2026-12-20\n",
            "\u{661}026-12-20",
        ] {
            assert_eq!(
                written.parse::<Date>(),
                Err(Error::Date(written.to_owned())),
                "{written:?}"
            );
        }
    }
}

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
//! was not shown to be the commit, and [`DATE`], the time it was committed,
//! at UTC to the second: `YYYY-MM-DDTHH:MM:SSZ` (RFC 3339 with `Z`). Both or
//! neither: neither is a build nobody stated a
//! revision for -- a plain `cargo build`, an editor's check, a fuzz build --
//! and says `unknown`; one without the other, or either written otherwise,
//! stops the build.
//!
//! One more statement names what a build from a record holds the atomos
//! that builds to (Q-328, roadmap M2.7), and is said by no program's
//! `--version`: [`TOOLCHAIN`], the compiler a build is made with -- the Rust
//! release and the compiler's own commit, as `rustc -vV` says them,
//! `1.101.0 <forty hexadecimal digits>`, stated by `ci/release-flags.sh`
//! where it asks the compiler for the release's build. A stable release
//! only (CONTRIBUTING §2): never a beta, a nightly or a compiler that does
//! not know its commit. It may be stated or not, as the commit may; what is
//! stated is held to its form. It changes only with the compiler, which
//! builds every program anew whatever is stated: an edit to the working
//! tree still builds none (decision 0068).
//!
//! ## What the check is for
//!
//! The statement's truth is the tooling's to vouch for: it computes the
//! revision itself and refuses a differing one already set, and a release
//! is signed only as the one build stage 3 tested (decision 0115). What
//! the build holds a statement to is its form -- the shape the release's
//! pattern, `ci/release-identity.ere`, takes -- so that no value can end a
//! directive to Cargo early, reach the terminal, or put into the line every
//! program says anything but a commit and its time. The line says the
//! commit's time whole, as it is stated, so that what a program says is
//! what the tooling stated; it is compiled in beside it too
//! ([`STATED_COMMITTED`]), the moment a project's lock list gives the atomos
//! that builds it, and its day ([`STATED_DAY`]), which a manual page is
//! dated by (decision 0068 as amended 2026-12-27).

#![forbid(unsafe_code)]

/// The variable that states the commit a build is made from.
pub const COMMIT: &str = "ATOMOS_COMMIT";

/// The variable that states the time that commit was committed, at UTC to
/// the second: `YYYY-MM-DDTHH:MM:SSZ`.
pub const DATE: &str = "ATOMOS_COMMIT_DATE";

/// What `atomos-version` is compiled with: the version and the revision in
/// brackets, the line after a program's name.
pub const STATED: &str = "ATOMOS_VERSION_STATED";

/// What `atomos-version` is compiled with: the commit, or nothing.
pub const STATED_COMMIT: &str = "ATOMOS_VERSION_COMMIT";

/// What `atomos-version` is compiled with: the commit's day, or nothing.
pub const STATED_DAY: &str = "ATOMOS_VERSION_DAY";

/// The variable that states the compiler a build is made with: its release
/// and its commit.
pub const TOOLCHAIN: &str = "ATOMOS_TOOLCHAIN";

/// What `atomos-version` is compiled with: the compiler's release, or
/// nothing.
pub const STATED_TOOLCHAIN_RELEASE: &str = "ATOMOS_VERSION_TOOLCHAIN_RELEASE";

/// What `atomos-version` is compiled with: the compiler's commit, or
/// nothing.
pub const STATED_TOOLCHAIN_COMMIT: &str = "ATOMOS_VERSION_TOOLCHAIN_COMMIT";

/// What `atomos-version` is compiled with: the commit's time, at UTC to the
/// second, or nothing.
pub const STATED_COMMITTED: &str = "ATOMOS_VERSION_COMMITTED";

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
    /// No time of a commit.
    #[error("{0:?} is no commit's time: YYYY-MM-DDTHH:MM:SSZ, at UTC to the second (RFC 3339)")]
    Date(String),
    /// No toolchain.
    #[error(
        "{0:?} is no toolchain: a stable Rust release, `1.101.0`, a space, and the compiler's \
         commit, forty hexadecimal digits in lower case, as `rustc -vV` says them"
    )]
    Toolchain(String),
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
        if !hexadecimal(name) {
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

/// Whether `name` is forty hexadecimal digits in lower case: SHA-1's, a
/// Git object's name.
fn hexadecimal(name: &str) -> bool {
    let lower = |byte: &u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte);
    name.len() == DIGITS && name.as_bytes().iter().all(lower)
}

/// The compiler a build is made with, as a build states it: a stable Rust
/// release and the compiler's own commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toolchain {
    /// The release, `1.101.0`: three numbers between dots.
    release: String,
    /// The compiler's commit in the Rust project's repository.
    commit: String,
}

impl Toolchain {
    /// The release, `1.101.0`.
    #[must_use]
    pub fn release(&self) -> &str {
        &self.release
    }

    /// The compiler's commit, forty hexadecimal digits.
    #[must_use]
    pub fn commit(&self) -> &str {
        &self.commit
    }
}

impl std::str::FromStr for Toolchain {
    type Err = Error;

    /// A stable release -- three numbers of ASCII digits between dots, none
    /// empty -- a space, and forty hexadecimal digits in lower case.
    fn from_str(written: &str) -> Result<Self, Error> {
        let refused = || Error::Toolchain(written.to_owned());
        let (release, commit) = written.split_once(' ').ok_or_else(refused)?;
        let numbers: Vec<&str> = release.split('.').collect();
        let stable = numbers.len() == 3
            && numbers.iter().all(|number| {
                !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
            });
        if !stable || !hexadecimal(commit) {
            return Err(refused());
        }
        Ok(Self {
            release: release.to_owned(),
            commit: commit.to_owned(),
        })
    }
}

impl std::fmt::Display for Toolchain {
    /// `<release> <commit>`, as it is stated.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} {}", self.release, self.commit)
    }
}

/// The form of a commit's time, a byte each: a digit where `0`, else the
/// byte itself -- `YYYY-MM-DDTHH:MM:SSZ`.
const FORM: &[u8; 20] = b"0000-00-00T00:00:00Z";

/// How long the day part of a commit's time is: `YYYY-MM-DD`.
const DAY: usize = 10;

/// The time a commit was committed, as a build states it: at UTC to the
/// second, `YYYY-MM-DDTHH:MM:SSZ` (RFC 3339 with `Z`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Date(String);

impl Date {
    /// The day part, `YYYY-MM-DD`: what a manual page made from the build
    /// is dated by.
    #[must_use]
    pub fn day(&self) -> &str {
        self.0.get(..DAY).unwrap_or(&self.0)
    }
}

impl std::str::FromStr for Date {
    type Err = Error;

    /// `YYYY-MM-DDTHH:MM:SSZ`: the form `ci/revision.py` states, whose day
    /// part is what the release's pattern takes. Which time it is, is the
    /// tooling's to vouch for, as the commit is.
    fn from_str(written: &str) -> Result<Self, Error> {
        let bytes = written.as_bytes();
        let shaped = bytes.len() == FORM.len()
            && bytes.iter().zip(FORM).all(|(byte, form)| {
                if *form == b'0' {
                    byte.is_ascii_digit()
                } else {
                    byte == form
                }
            });
        if !shaped {
            return Err(Error::Date(written.to_owned()));
        }
        Ok(Self(written.to_owned()))
    }
}

impl std::fmt::Display for Date {
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A commit and the time it was committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revision {
    /// The commit.
    commit: Commit,
    /// The time it was committed, at UTC to the second.
    date: Date,
}

impl std::fmt::Display for Revision {
    /// `<commit>[-dirty] <YYYY-MM-DDTHH:MM:SSZ>`: the commit and its time,
    /// as every program says it.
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

    /// The time the commit was made, where it is stated: its day is what a
    /// manual page made from the build is dated by.
    #[must_use]
    pub fn date(&self) -> Option<&Date> {
        match self {
            Self::Revision(revision) => Some(&revision.date),
            Self::Unknown => None,
        }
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

/// What the tooling stated: the value of each variable that is set --
/// [`COMMIT`], [`DATE`] and [`TOOLCHAIN`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Statement<'a> {
    /// [`COMMIT`]'s value.
    pub commit: Option<&'a str>,
    /// [`DATE`]'s value.
    pub date: Option<&'a str>,
    /// [`TOOLCHAIN`]'s value.
    pub toolchain: Option<&'a str>,
}

/// What a build is stated to be made from and with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stated {
    /// The revision, or nothing known.
    pub built_from: BuiltFrom,
    /// The compiler, where it is stated.
    pub toolchain: Option<Toolchain>,
}

impl Stated {
    /// What the build script of `atomos-version` says to Cargo, a line each:
    /// the variables it compiles the crate with -- [`STATED`], `version`
    /// and the revision in brackets, never empty; [`STATED_COMMIT`],
    /// [`STATED_DAY`], [`STATED_TOOLCHAIN_RELEASE`],
    /// [`STATED_TOOLCHAIN_COMMIT`] and [`STATED_COMMITTED`], each empty
    /// where nothing is stated.
    #[must_use]
    pub fn directives(&self, version: &str) -> [String; 6] {
        let built_from = &self.built_from;
        let commit = built_from.commit().map_or_default(Commit::to_string);
        let day = built_from
            .date()
            .map_or_default(|date| date.day().to_owned());
        let committed = built_from.date().map_or_default(Date::to_string);
        let (release, compiler) = self
            .toolchain
            .as_ref()
            .map_or_default(|toolchain| (toolchain.release.clone(), toolchain.commit.clone()));
        [
            format!("cargo:rustc-env={STATED}={version} ({built_from})"),
            format!("cargo:rustc-env={STATED_COMMIT}={commit}"),
            format!("cargo:rustc-env={STATED_DAY}={day}"),
            format!("cargo:rustc-env={STATED_TOOLCHAIN_RELEASE}={release}"),
            format!("cargo:rustc-env={STATED_TOOLCHAIN_COMMIT}={compiler}"),
            format!("cargo:rustc-env={STATED_COMMITTED}={committed}"),
        ]
    }
}

/// What `statement` states: a revision, its commit and its date both set;
/// nothing known, neither -- and the toolchain where it is stated.
///
/// # Errors
///
/// [`Error::Half`] for a commit without its date or the other way round;
/// [`Error::Commit`], [`Error::Date`] or [`Error::Toolchain`] for one
/// written otherwise than its [`FromStr`] reads.
///
/// [`FromStr`]: std::str::FromStr
pub fn stated(statement: Statement<'_>) -> Result<Stated, Error> {
    let built_from = match (statement.commit, statement.date) {
        (Some(commit), Some(date)) => BuiltFrom::Revision(Revision {
            commit: commit.parse()?,
            date: date.parse()?,
        }),
        (None, None) => BuiltFrom::Unknown,
        _ => return Err(Error::Half),
    };
    let toolchain = statement.toolchain.map(str::parse).transpose()?;
    Ok(Stated {
        built_from,
        toolchain,
    })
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

    /// Verifies: decision 0068 as amended 2026-12-27 (the commit's time to
    /// the second). Technique: syntax -- the form taken, and each of its
    /// places written otherwise, short, long or with a zone of another
    /// spelling. Oracle: specification (RFC 3339 with `Z`).
    #[test]
    fn a_date_is_the_commit_s_time_at_utc_to_the_second() {
        for written in [
            "2026-12-20T14:02:51Z",
            "2026-01-01T00:00:00Z",
            "2026-12-31T23:59:59Z",
        ] {
            let date = written.parse::<Date>().expect("a time");
            assert_eq!(date.to_string(), written);
            assert_eq!(date.day(), &written[..10]);
        }
        for written in [
            "",
            "2026-12-20",
            "2026-12-20T14:02:51",
            "2026-12-20T14:02Z",
            "2026-12-20T14:02:51.5Z",
            "2026-12-20T14:02:51+00:00",
            "2026-12-20 14:02:51Z",
            "2026-12-20t14:02:51z",
            "2026/12/20T14:02:51Z",
            "2026-1a-20T14:02:51Z",
            " 2026-12-20T14:02:51Z",
            "2026-12-20T14:02:51Z\n",
            "\u{661}026-12-20T14:02:51Z",
        ] {
            assert_eq!(
                written.parse::<Date>(),
                Err(Error::Date(written.to_owned())),
                "{written:?}"
            );
        }
    }
}

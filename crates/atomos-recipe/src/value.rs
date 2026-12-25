// SPDX-License-Identifier: Apache-2.0

//! The value types a recipe is written in, each read from its text and
//! refused there when it is not one: a recipe's name, an HTTPS address, a
//! SHA-256, a git object's name, a citation of a release's build file, an
//! SPDX licence expression, a path of the image, a path inside the release
//! and a moment of time.
//!
//! Each is a type with its invariant: a value of it has been read, so a
//! recipe that holds one never holds a malformed one.

use std::fmt;

use serde::Deserialize;

/// Why a text is not the value it is written as: each a sentence that
/// names the text and what the type takes, for the reader to place at its
/// line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// No [`Name`].
    #[error(
        "{0:?} is no name: lower-case letters, digits and single hyphens, beginning with a \
         letter, at most 64 characters"
    )]
    Name(String),
    /// No [`Https`] address.
    #[error("{0:?} is no HTTPS address: https://, a host's name, and a path of printable ASCII")]
    Https(String),
    /// No [`Sha256`].
    #[error("{0:?} is no SHA-256: sixty-four lower-case hexadecimal digits")]
    Sha256(String),
    /// No [`GitObject`].
    #[error("{0:?} is no git object's name: forty lower-case hexadecimal digits")]
    GitObject(String),
    /// No [`Citation`].
    #[error(
        "{0:?} is no citation: a path in the release, a colon, and its lines -- one, or a range \
         a-b, apart by commas, rising"
    )]
    Citation(String),
    /// No [`Citations`]: an empty list.
    #[error("it says nowhere where the release says it: verified_in names one file:lines at least")]
    Uncited,
    /// No [`Licence`].
    #[error(
        "{0:?} is no SPDX licence expression: identifiers such as Apache-2.0 or \
         LGPL-2.1-or-later, joined by AND, OR or WITH, grouped by parentheses"
    )]
    Licence(String),
    /// No [`ImagePath`].
    #[error("{0:?} is no path of the image: absolute, normalised, of printable ASCII")]
    ImagePath(String),
    /// No [`ReleasePath`].
    #[error(
        "{0:?} is no path inside the release: a word, relative, no empty or .. part, not \
         beginning with -"
    )]
    ReleasePath(String),
    /// No [`Timestamp`].
    #[error("{0:?} is no moment of time: YYYY-MM-DDTHH:MM:SSZ, a day of the calendar, in UTC")]
    Timestamp(String),
    /// No [`Word`].
    #[error(
        "{0:?} is no word a build takes: printable ASCII, at most 256 characters, without a \
         space, a quote, a backslash, a backquote or a $"
    )]
    Word(String),
}

/// A recipe's name, and so a name another recipe or the watch refers to it
/// by: lower-case letters, digits and single hyphens, beginning with a
/// letter, at most 64 characters -- the grammar of atomos's names
/// (`docs/schema/rules.md`, N2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Name(String);

impl Name {
    /// The name as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Name {
    type Error = Malformed;

    fn try_from(text: String) -> Result<Self, Malformed> {
        let well_formed = !text.is_empty()
            && text.len() <= 64
            && text.starts_with(|first: char| first.is_ascii_lowercase())
            && !text.ends_with('-')
            && !text.contains("--")
            && text
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if well_formed {
            Ok(Self(text))
        } else {
            Err(Malformed::Name(text))
        }
    }
}

impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// An HTTPS address: where a release, its signature or its project's
/// releases are. Never plain HTTP: what is fetched is held to a pin, but a
/// name a person reads is held to TLS too.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Https(String);

impl Https {
    /// The last part of its path: the file it names, if it names one.
    #[must_use]
    pub fn file(&self) -> Option<&str> {
        self.0.rsplit('/').next().filter(|file| !file.is_empty())
    }
}

impl TryFrom<String> for Https {
    type Error = Malformed;

    fn try_from(text: String) -> Result<Self, Malformed> {
        let host = text.strip_prefix("https://").unwrap_or_default();
        let host = host.split('/').next().unwrap_or_default();
        let well_formed = !host.is_empty()
            && host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
            && text.bytes().all(|byte| byte.is_ascii_graphic());
        if well_formed {
            Ok(Self(text))
        } else {
            Err(Malformed::Https(text))
        }
    }
}

impl fmt::Display for Https {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A SHA-256, written as sixty-four lower-case hexadecimal digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Sha256([u8; 32]);

impl Sha256 {
    /// The digest of `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(atomos_cryptography::digest::sha256(bytes))
    }

    /// Its thirty-two bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl TryFrom<String> for Sha256 {
    type Error = Malformed;

    fn try_from(text: String) -> Result<Self, Malformed> {
        let mut bytes = [0; 32];
        let lower = text.bytes().all(|byte| !byte.is_ascii_uppercase());
        match hex::decode_to_slice(&text, &mut bytes) {
            Ok(()) if lower => Ok(Self(bytes)),
            _ => Err(Malformed::Sha256(text)),
        }
    }
}

impl fmt::Display for Sha256 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&hex::encode(self.0))
    }
}

/// A git object's name: forty lower-case hexadecimal digits, SHA-1, as a
/// repository of git's first object format names a tag, a commit or a tree.
/// A name, recorded so that whoever pins the source again proves the same
/// identity -- never a protection: SHA-1 names, it does not vouch (the
/// cryptography standard of 2026-12-13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct GitObject([u8; 20]);

impl TryFrom<String> for GitObject {
    type Error = Malformed;

    fn try_from(text: String) -> Result<Self, Malformed> {
        let mut bytes = [0; 20];
        let lower = text.bytes().all(|byte| !byte.is_ascii_uppercase());
        match hex::decode_to_slice(&text, &mut bytes) {
            Ok(()) if lower => Ok(Self(bytes)),
            _ => Err(Malformed::GitObject(text)),
        }
    }
}

impl fmt::Display for GitObject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&hex::encode(self.0))
    }
}

/// Where a release's own build file says what a recipe relies on: a path
/// inside the release and the lines, `configure.ac:1357,1379-1383`. The
/// release's tag is the recipe's, written once there, so a citation reads
/// `file:lines@tag` (decision 0300: every switch read in that version's own
/// build file).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Citation {
    file: String,
    lines: Vec<(u32, u32)>,
}

impl Citation {
    /// The citation as `file:lines@tag`.
    #[must_use]
    pub fn at(&self, tag: &str) -> String {
        format!("{self}@{tag}")
    }
}

impl TryFrom<String> for Citation {
    type Error = Malformed;

    fn try_from(text: String) -> Result<Self, Malformed> {
        let refused = || Malformed::Citation(text.clone());
        let (file, lines) = text.rsplit_once(':').ok_or_else(refused)?;
        let file_well_formed = !file.is_empty()
            && !file.starts_with('/')
            && file.split('/').all(|part| !part.is_empty() && part != "..")
            && file.bytes().all(|byte| byte.is_ascii_graphic());
        if !file_well_formed {
            return Err(refused());
        }
        let mut ranges = Vec::new();
        for part in lines.split(',') {
            let (first, last) = part.split_once('-').unwrap_or((part, part));
            let number = |digits: &str| {
                digits
                    .parse::<u32>()
                    .ok()
                    .filter(|line| *line > 0 && !digits.starts_with('0'))
            };
            let (Some(first), Some(last)) = (number(first), number(last)) else {
                return Err(refused());
            };
            let after_the_last = ranges.last().is_none_or(|&(_, before)| first > before);
            if last < first || !after_the_last {
                return Err(refused());
            }
            ranges.push((first, last));
        }
        Ok(Self {
            file: file.to_owned(),
            lines: ranges,
        })
    }
}

impl fmt::Display for Citation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:", self.file)?;
        for (at, (first, last)) in self.lines.iter().enumerate() {
            if at > 0 {
                formatter.write_str(",")?;
            }
            if first == last {
                write!(formatter, "{first}")?;
            } else {
                write!(formatter, "{first}-{last}")?;
            }
        }
        Ok(())
    }
}

/// Where a release says something: one [`Citation`] or more. A recipe's
/// every claim about its release -- a switch, its licence, a constraint, a
/// platform, the install's targets, a library's link -- carries one; an
/// empty list does not parse.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Vec<Citation>")]
pub struct Citations(Vec<Citation>);

impl Citations {
    /// Each citation, in the order written.
    pub fn iter(&self) -> std::slice::Iter<'_, Citation> {
        self.into_iter()
    }
}

impl<'a> IntoIterator for &'a Citations {
    type Item = &'a Citation;
    type IntoIter = std::slice::Iter<'a, Citation>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl TryFrom<Vec<Citation>> for Citations {
    type Error = Malformed;

    fn try_from(citations: Vec<Citation>) -> Result<Self, Malformed> {
        if citations.is_empty() {
            return Err(Malformed::Uncited);
        }
        Ok(Self(citations))
    }
}

/// An SPDX licence expression (SPDX specification 3.0, annex "SPDX License
/// Expressions"): identifiers joined by `AND`, `OR` and `WITH`, grouped by
/// parentheses -- what a release's own files say it is licensed under.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Licence(String);

impl Licence {
    /// The expression as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Licence {
    type Error = Malformed;

    fn try_from(text: String) -> Result<Self, Malformed> {
        if spdx_expression(&text) {
            Ok(Self(text))
        } else {
            Err(Malformed::Licence(text))
        }
    }
}

/// Whether `text` is an SPDX licence expression: a compound expression of
/// simple ones, as the specification's grammar has it, spaced by single
/// spaces.
fn spdx_expression(text: &str) -> bool {
    let spaced = text.replace('(', " ( ").replace(')', " ) ");
    let tokens: Vec<&str> = spaced.split_whitespace().collect();
    let mut at = 0;
    compound(&tokens, &mut at) && at == tokens.len()
}

/// A compound expression from `tokens[*at]`: terms joined by `AND` or `OR`.
fn compound(tokens: &[&str], at: &mut usize) -> bool {
    if !term(tokens, at) {
        return false;
    }
    while matches!(tokens.get(*at), Some(&("AND" | "OR"))) {
        *at += 1;
        if !term(tokens, at) {
            return false;
        }
    }
    true
}

/// A term: a parenthesised compound, or an identifier, with an exception
/// after `WITH`.
fn term(tokens: &[&str], at: &mut usize) -> bool {
    match tokens.get(*at) {
        Some(&"(") => {
            *at += 1;
            let inner = compound(tokens, at);
            let closed = tokens.get(*at) == Some(&")");
            *at += 1;
            inner && closed
        }
        Some(identifier) if spdx_identifier(identifier) => {
            *at += 1;
            if tokens.get(*at) == Some(&"WITH") {
                *at += 1;
                let exception = tokens.get(*at).is_some_and(|word| spdx_identifier(word));
                *at += 1;
                exception
            } else {
                true
            }
        }
        _ => false,
    }
}

/// Whether `word` is an SPDX licence or exception identifier: letters,
/// digits, `-` and `.`, with a `+` only at its end; not an operator.
fn spdx_identifier(word: &str) -> bool {
    let body = word.strip_suffix('+').unwrap_or(word);
    !body.is_empty()
        && !matches!(word, "AND" | "OR" | "WITH")
        && body
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
}

/// An absolute path of the image a recipe installs into: normalised, one
/// spelling per path -- no `.` or `..`, no empty part, no trailing slash --
/// of printable ASCII.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct ImagePath(String);

impl TryFrom<String> for ImagePath {
    type Error = Malformed;

    fn try_from(text: String) -> Result<Self, Malformed> {
        let well_formed = text.len() > 1
            && text.starts_with('/')
            && text[1..]
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != "..")
            && text.bytes().all(|byte| byte.is_ascii_graphic());
        if well_formed {
            Ok(Self(text))
        } else {
            Err(Malformed::ImagePath(text))
        }
    }
}

impl fmt::Display for ImagePath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A word a build system takes as one argument -- an option's name, a
/// feature, a Kconfig symbol, a value, a relative path inside the release:
/// printable ASCII without a space, a quote, a backslash or a `$`, so that
/// no word is read twice by anything that splits or expands it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Word(String);

impl Word {
    /// The word as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Word {
    type Error = Malformed;

    fn try_from(text: String) -> Result<Self, Malformed> {
        let well_formed = !text.is_empty()
            && text.len() <= 256
            && text
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && !b"'\"\\$`".contains(&byte));
        if well_formed {
            Ok(Self(text))
        } else {
            Err(Malformed::Word(text))
        }
    }
}

impl fmt::Display for Word {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A path inside the release, relative to its top or to the directory a
/// build names: a [`Word`] whose parts are none empty and none `..`, not
/// absolute and not beginning with `-` -- so that what a build is given as
/// a path neither leaves the release (`../../destination`) nor is read as
/// one of its options (`-toolexec=/x`). `.` names the directory itself, as
/// `go build` takes `./cmd/server`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct ReleasePath(Word);

impl ReleasePath {
    /// The path as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<String> for ReleasePath {
    type Error = Malformed;

    fn try_from(text: String) -> Result<Self, Malformed> {
        let inside = !text.starts_with(['/', '-'])
            && text.split('/').all(|part| !part.is_empty() && part != "..");
        match Word::try_from(text.clone()) {
            Ok(word) if inside => Ok(Self(word)),
            _ => Err(Malformed::ReleasePath(text)),
        }
    }
}

impl fmt::Display for ReleasePath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// A moment of time to the second, in UTC, as RFC 3339 writes it with `Z`:
/// `2026-12-10T20:42:59Z` -- a day the calendar has, an hour, a minute and
/// a second as a clock shows them (no leap second, which no archive's
/// time holds). Written so it is read, kept and given on as written.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Timestamp(String);

impl Timestamp {
    /// The seconds since the Unix epoch it is, as a tar archive's member
    /// gives its time: the days since 1970-01-01 of the proleptic Gregorian
    /// calendar, by the civil-to-days count of Howard Hinnant's
    /// `days_from_civil`, and the time of that day.
    #[must_use]
    pub fn seconds(&self) -> i64 {
        // Read when made: fourteen ASCII digits in their places, so each
        // field parses.
        let field = |from: usize, to: usize| -> i64 {
            self.0
                .get(from..to)
                .and_then(|digits| digits.parse().ok())
                .unwrap_or_default()
        };
        let (month, day) = (field(5, 7), field(8, 10));
        // The year counted from March, so that a leap day ends it.
        let year = field(0, 4) - i64::from(month <= 2);
        let era = year.div_euclid(400);
        let of_era = year - era * 400;
        let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
        let of_era_days = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
        let days = era * 146_097 + of_era_days - 719_468;
        days * 86_400 + field(11, 13) * 3_600 + field(14, 16) * 60 + field(17, 19)
    }
}

impl TryFrom<String> for Timestamp {
    type Error = Malformed;

    fn try_from(text: String) -> Result<Self, Malformed> {
        let bytes = text.as_bytes();
        let shape = bytes.len() == 20
            && bytes.iter().enumerate().all(|(at, byte)| match at {
                4 | 7 => *byte == b'-',
                10 => *byte == b'T',
                13 | 16 => *byte == b':',
                19 => *byte == b'Z',
                _ => byte.is_ascii_digit(),
            });
        let number = |from: usize, to: usize| {
            text.get(from..to)
                .and_then(|digits| digits.parse::<u32>().ok())
        };
        let read = shape
            .then(|| {
                Some((
                    number(0, 4)?,
                    number(5, 7)?,
                    number(8, 10)?,
                    number(11, 13)?,
                    number(14, 16)?,
                    number(17, 19)?,
                ))
            })
            .flatten();
        match read {
            Some((year, month, day, hour, minute, second))
                if (1..=12).contains(&month)
                    && (1..=days_of(year, month)).contains(&day)
                    && hour < 24
                    && minute < 60
                    && second < 60 =>
            {
                Ok(Self(text))
            }
            _ => Err(Malformed::Timestamp(text)),
        }
    }
}

/// The days of `month` of `year` in the Gregorian calendar.
fn days_of(year: u32, month: u32) -> u32 {
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Citation, GitObject, Https, ImagePath, Licence, Name, ReleasePath, Sha256, Timestamp, Word,
    };

    /// Requirement: a path a build is given inside the release stays in it
    /// and is never read as an option (k3srecipe review, finding 4).
    /// Technique: equivalence partitioning with boundary values. Oracle:
    /// the type's grammar.
    #[test]
    fn a_path_inside_the_release_neither_leaves_it_nor_reads_as_an_option() {
        let path = |text: &str| ReleasePath::try_from(text.to_owned()).map(|path| path.to_string());
        for read in [
            ".",
            "./cmd/server",
            "pkg/deploy/embed",
            "a.b/c-d",
            "libz-rs-sys-cdylib",
        ] {
            assert_eq!(path(read).as_deref(), Ok(read));
        }
        for refused in [
            "-toolexec=/x",
            "-o",
            "../../destination",
            "a/../../b",
            "..",
            "/destination",
            "a//b",
            "a/",
            "a b",
            "",
        ] {
            assert!(path(refused).is_err(), "{refused:?}");
        }
    }

    /// Requirement: a release's date is a moment in UTC to the second, a
    /// day the calendar has (k3srecipe review, finding 2). Technique:
    /// boundary values of each field. Oracle: RFC 3339's `date-time` with
    /// `Z`, and the Gregorian calendar.
    #[test]
    fn a_moment_is_a_day_the_calendar_has_in_utc() {
        let moment = |text: &str| Timestamp::try_from(text.to_owned()).map(|at| at.to_string());
        // The seconds since the epoch, as Python's calendar.timegm counts
        // them.
        let seconds = |text: &str| Timestamp::try_from(text.to_owned()).map(|at| at.seconds());
        assert_eq!(seconds("1970-01-01T00:00:00Z"), Ok(0));
        assert_eq!(seconds("2000-02-29T00:00:00Z"), Ok(951_782_400));
        assert_eq!(seconds("2026-12-10T20:42:59Z"), Ok(1_796_935_379));
        assert_eq!(seconds("1969-12-31T23:59:59Z"), Ok(-1));
        assert_eq!(seconds("2024-03-01T00:00:00Z"), Ok(1_709_251_200));
        for read in [
            "2026-12-10T20:42:59Z",
            "2024-02-29T00:00:00Z",
            "2000-02-29T23:59:59Z",
            "2026-04-30T00:00:00Z",
            "2026-01-31T00:00:00Z",
        ] {
            assert_eq!(moment(read).as_deref(), Ok(read));
        }
        for refused in [
            "2026-12-10 20:42:59Z",
            "2026-12-10T20:42:59",
            "2026-12-10T20:42:59+00:00",
            "2026-12-10T20:42:5Z",
            "2026-13-10T20:42:59Z",
            "2026-00-10T20:42:59Z",
            "2026-12-00T20:42:59Z",
            "2026-12-32T20:42:59Z",
            "2026-04-31T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2026-12-10T24:00:00Z",
            "2026-12-10T20:60:00Z",
            "2026-12-10T20:42:60Z",
            "2026-12-10T2a:42:59Z",
            "+026-12-10T20:42:59Z",
        ] {
            assert!(moment(refused).is_err(), "{refused:?}");
        }
    }

    /// Requirement: a recipe's values are read or refused by their grammar
    /// (decision 0282, S1 and E1). Technique: equivalence partitioning with
    /// boundary values. Oracle: each type's grammar as its documentation
    /// states it.
    #[test]
    fn each_value_type_reads_its_grammar_and_refuses_the_rest() {
        let name = |text: &str| Name::try_from(text.to_owned()).is_ok();
        assert!(name("util-linux-libraries") && name("zlib-rs") && name(&"a".repeat(64)));
        for refused in ["", "-a", "a-", "a--b", "Zlib", "1a", "a_b", &"a".repeat(65)] {
            assert!(!name(refused), "{refused:?}");
        }
        let https = |text: &str| Https::try_from(text.to_owned());
        let release = https("https://www.kernel.org/pub/a.tar.xz").expect("an address");
        assert_eq!(release.file(), Some("a.tar.xz"));
        assert_eq!(
            https("https://example.org/").expect("a directory").file(),
            None
        );
        for refused in [
            "http://a.org/x",
            "https://",
            "https://a b/",
            "https://a.org/x y",
        ] {
            assert!(https(refused).is_err(), "{refused:?}");
        }
        let digest = "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03";
        assert_eq!(
            Sha256::try_from(digest.to_owned())
                .expect("a digest")
                .to_string(),
            digest
        );
        for refused in [&digest[1..], &digest.to_uppercase(), &format!("{digest}00")] {
            assert!(Sha256::try_from(refused.to_owned()).is_err(), "{refused:?}");
        }
        let object = "42b1a7583a2825f8f218ca7b1968d381fa5df939";
        assert_eq!(
            GitObject::try_from(object.to_owned())
                .expect("an object")
                .to_string(),
            object
        );
        assert!(GitObject::try_from(object.to_uppercase()).is_err());
        assert!(GitObject::try_from(digest.to_owned()).is_err());
        let word = |text: &str| Word::try_from(text.to_owned()).is_ok();
        assert!(word("ec_nistp_64_gcc_128") && word("/etc/ssl") && word("a=b,c"));
        for refused in [
            "",
            "a b",
            "a$b",
            "a'b",
            "a\"b",
            "a\\b",
            "a`b",
            &"a".repeat(257),
        ] {
            assert!(!word(refused), "{refused:?}");
        }
        let path = |text: &str| ImagePath::try_from(text.to_owned()).is_ok();
        assert!(path("/usr/lib/libz.so.1"));
        for refused in [
            "/",
            "usr/lib",
            "/usr//lib",
            "/usr/lib/",
            "/usr/./lib",
            "/usr/../x",
        ] {
            assert!(!path(refused), "{refused:?}");
        }
    }

    /// Requirement: a citation names a release's file and rising lines,
    /// and is said with the release's tag (decision 0300). Technique:
    /// round trip and boundary values. Oracle: the `file:lines@tag` form.
    #[test]
    fn a_citation_is_a_file_and_rising_lines_said_with_the_release_s_tag() {
        let read = |text: &str| Citation::try_from(text.to_owned());
        let cited = read("configure.ac:1297,1357-1361").expect("a citation");
        assert_eq!(cited.to_string(), "configure.ac:1297,1357-1361");
        assert_eq!(cited.at("v2.42.4"), "configure.ac:1297,1357-1361@v2.42.4");
        assert_eq!(
            read("README.md:5").expect("one line").at("v0.6.10"),
            "README.md:5@v0.6.10"
        );
        for refused in [
            "configure.ac",
            ":12",
            "/etc/x:1",
            "a/../b:1",
            "a:0",
            "a:01",
            "a:5-3",
            "a:5,5",
            "a:7,3",
            "a:",
            "a:1,",
            "a:x",
        ] {
            assert!(read(refused).is_err(), "{refused:?}");
        }
    }

    /// Requirement: a licence is an SPDX expression (addendum item 1).
    /// Technique: grammar-based partitioning. Oracle: the SPDX
    /// specification's expression grammar.
    #[test]
    fn a_licence_is_an_spdx_expression() {
        let licence = |text: &str| Licence::try_from(text.to_owned()).is_ok();
        for read in [
            "Apache-2.0",
            "Zlib",
            "LGPL-2.1-or-later",
            "GPL-2.0+",
            "MIT OR Apache-2.0",
            "(MIT OR Apache-2.0) AND BSD-3-Clause",
            "GPL-2.0-only WITH Linux-syscall-note",
        ] {
            assert!(licence(read), "{read:?}");
        }
        for refused in [
            "",
            "MIT OR",
            "AND MIT",
            "(MIT",
            "MIT)",
            "MIT WITH",
            "MIT and BSD",
            "GPL+2.0",
            "MIT, BSD",
        ] {
            assert!(!licence(refused), "{refused:?}");
        }
    }
}

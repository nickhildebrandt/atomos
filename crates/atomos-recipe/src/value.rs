// SPDX-License-Identifier: Apache-2.0

//! The value types a recipe is written in, each read from its text and
//! refused there when it is not one: a recipe's name, an HTTPS address, a
//! SHA-256, a git object's name, a citation of a release's build file, an
//! SPDX licence expression, a path of the image, a release's version, and
//! a moment.
//!
//! Each is a type with its invariant: a value of it has been read, so a
//! recipe that holds one never holds a malformed one.

use std::fmt;

use atomos_objects::{RecipeName, RecipeVersion};
use atomos_uri::{Host, Reference};
use serde::{Deserialize, Serialize};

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
    /// No [`Https`] address, though atomos-uri reads it as a URI reference:
    /// said as [`Reference::said`] says it, without user information, a
    /// query or a fragment, any of which can hold a token or a password.
    #[error(
        "{text:?} is no HTTPS address: https://, a host's name or an IPv4 address without a \
         port or a user, and a path of printable ASCII"
    )]
    Https {
        /// The address as [`Reference::said`] says it.
        text: String,
    },
    /// No URI reference at all, so no [`Https`] address: the text is never
    /// repeated, as any part of it can be a token or a password (the
    /// coordinator's ruling of 2026-12-30) -- only where atomos-uri stopped
    /// and why; the reader that holds the text says its place.
    #[error(
        "this is no HTTPS address: https://, a host's name or an IPv4 address without a port or \
         a user, and a path of printable ASCII"
    )]
    Unread {
        /// Why it is no URI reference, and at which byte.
        #[source]
        why: atomos_uri::Error,
    },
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
    /// No [`Word`].
    #[error(
        "{0:?} is no word a build takes: printable ASCII, at most 256 characters, without a \
         space, a quote, a backslash, a backquote or a $"
    )]
    Word(String),
    /// No [`Version`].
    #[error(
        "{0:?} is no version: ASCII letters, digits and . _ + ~ -, beginning with a letter or a \
         digit, at most 128 characters"
    )]
    Version(String),
    /// No [`Moment`].
    #[error(
        "{0:?} is no moment: RFC 3339 in UTC to the second, as 2026-12-01T14:25:36Z, not \
         before 1970"
    )]
    Moment(String),
    /// No [`Day`].
    #[error("{0:?} is no day: ISO 8601's calendar date, as 2026-12-31, not before 1970")]
    Day(String),
}

/// A recipe's name, and so a name another recipe or the watch refers to it
/// by: lower-case letters, digits and single hyphens, beginning with a
/// letter, at most 64 characters -- kebab-case, as atomos writes its
/// identifiers. It is not the project's name rule
/// (`atomos_dns::name::is_name`), whose bound of one DNS label is there
/// because a name the operator gives may become a host's, where a recipe
/// names an upstream release and never a host. Held as [`RecipeName`],
/// read by its one test, which the composition spells a recipe's name by
/// too.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Name(RecipeName);

impl Name {
    /// The name as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.text()
    }

    /// The name as what is laid from the recipe is named by it.
    #[must_use]
    pub fn recipe_name(&self) -> &RecipeName {
        &self.0
    }
}

impl TryFrom<String> for Name {
    type Error = Malformed;

    fn try_from(text: String) -> Result<Self, Malformed> {
        RecipeName::read(&text)
            .map(Self)
            .map_err(|_| Malformed::Name(text))
    }
}

impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// An HTTPS address: where a release, its signature or its project's
/// releases are. Never plain HTTP: what is fetched is held to a pin, but a
/// name a person reads is held to TLS too.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Https(String);

impl Https {
    /// The address as a message says it: as [`Reference::said`] says it,
    /// without its query and fragment, which can hold a token.
    #[must_use]
    pub fn said(&self) -> String {
        Reference::read(&self.0).map_or_else(|_| String::new(), |reference| reference.said())
    }

    /// Its host's name in atomos-uri's canonical form -- lower case, its
    /// trailing dot dropped -- so that no other spelling of a name passes a
    /// comparison with it; none where the host is an IPv4 address.
    #[must_use]
    pub fn host(&self) -> Option<String> {
        let reference = Reference::read(&self.0).ok()?;
        match reference.authority()?.host()? {
            Host::Name(name) => Some(name.as_str().to_owned()),
            _ => None,
        }
    }

    /// The last part of its path: the file it names, if it names one.
    #[must_use]
    pub fn file(&self) -> Option<&str> {
        self.0.rsplit('/').next().filter(|file| !file.is_empty())
    }
}

impl TryFrom<String> for Https {
    type Error = Malformed;

    /// `text`, read by atomos-uri's one reader of URI references (RFC
    /// 3986): of the scheme `https`, its host a name of letters, digits,
    /// `.` and `-` or an IPv4 address, with no port and no user. It is
    /// held as it is written.
    fn try_from(text: String) -> Result<Self, Malformed> {
        let reference = match Reference::read(&text) {
            Ok(reference) => reference,
            Err(why) => {
                return Err(Malformed::Unread { why });
            }
        };
        let well_formed = reference.scheme() == Some("https")
            && reference.authority().is_some_and(|authority| {
                let host = authority.host();
                authority.userinfo().is_none()
                    && authority.port().is_none()
                    && (matches!(host, Some(Host::Name(name)) if !name.as_str().contains('_'))
                        || matches!(host, Some(Host::V4(_))))
            });
        if well_formed {
            Ok(Self(text))
        } else {
            Err(Malformed::Https {
                text: reference.said(),
            })
        }
    }
}

impl fmt::Display for Https {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// An HTTPS address that names a file: a release's, whose name is the
/// address's last part, never empty. Made of an [`Https`] that names one,
/// and only of one, so that no reader of it has a case of none to answer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HttpsFile {
    /// The address.
    address: Https,
    /// The file it names.
    file: String,
}

impl HttpsFile {
    /// The file it names: the last part of its path.
    #[must_use]
    pub fn file(&self) -> &str {
        &self.file
    }
}

impl TryFrom<Https> for HttpsFile {
    /// The address, handed back: it names no file.
    type Error = Https;

    fn try_from(address: Https) -> Result<Self, Https> {
        match address.file().map(str::to_owned) {
            Some(file) => Ok(Self { address, file }),
            None => Err(address),
        }
    }
}

impl fmt::Display for HttpsFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.address.fmt(formatter)
    }
}

/// A SHA-256, written as sixty-four lower-case hexadecimal digits -- and
/// written so again where a plan that holds one is handed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sha256([u8; 32]);

impl Sha256 {
    /// The digest of `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(atomos_cryptography::digest::content(bytes))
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
        match atomos_hexadecimal::decode(&text) {
            Ok(bytes) => Ok(Self(bytes)),
            Err(_) => Err(Malformed::Sha256(text)),
        }
    }
}

impl From<Sha256> for String {
    fn from(sha256: Sha256) -> Self {
        sha256.to_string()
    }
}

impl fmt::Display for Sha256 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0))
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
        match atomos_hexadecimal::decode(&text) {
            Ok(bytes) => Ok(Self(bytes)),
            Err(_) => Err(Malformed::GitObject(text)),
        }
    }
}

impl GitObject {
    /// Its twenty bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8; 20] {
        &self.0
    }

    /// git's name of the tag object `object` -- the file the line carries,
    /// the object's content as `git cat-file tag` prints it -- as `git
    /// rev-parse <tag>` names it (`git hash-object -t tag` of the file): the
    /// SHA-1 of its header, `tag <length>` and a zero byte, and the object.
    /// It is the name a `tag:` source pins as its `object`, of which its
    /// release's Software Heritage identifier, `swh:1:rel:<name>`, is made.
    #[must_use]
    pub fn of_tag(object: &[u8]) -> Self {
        let mut named = format!("tag {}\0", object.len()).into_bytes();
        named.extend_from_slice(object);
        Self(atomos_cryptography::digest::git_object_name(&named))
    }
}

impl fmt::Display for GitObject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0))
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

/// An SPDX licence expression (SPDX specification 3.0.1, annex B, "SPDX license
/// expressions"): identifiers joined by `AND`, `OR` and `WITH`, grouped by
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

impl ImagePath {
    /// The path as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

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

/// Upstream's version of a release: ASCII letters, digits and `.`, `_`,
/// `+`, `~`, `-`, beginning with a letter or a digit, 1 to 128 bytes -- the
/// grammar a release index writes a version in (`atomos_release_index::
/// Word`), so that every version a recipe reads can be signed into its
/// line's index, and one that cannot is refused at its recipe's line, not
/// at the release. Held as [`RecipeVersion`], read by its one test, which
/// the composition spells a recipe's version by too.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Version(RecipeVersion);

impl Version {
    /// The version as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.text()
    }

    /// The version as what is laid from the recipe is named by it.
    #[must_use]
    pub fn recipe_version(&self) -> &RecipeVersion {
        &self.0
    }
}

impl TryFrom<String> for Version {
    type Error = Malformed;

    fn try_from(text: String) -> Result<Self, Malformed> {
        RecipeVersion::read(&text)
            .map(Self)
            .map_err(|_| Malformed::Version(text))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A word a build system takes as one argument -- an option's name, a
/// feature, a Kconfig symbol, a value, a relative path inside the release:
/// printable ASCII without a space, a quote, a backslash or a `$`, so that
/// no word is read twice by anything that splits or expands it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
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

impl From<Word> for String {
    fn from(word: Word) -> Self {
        word.0
    }
}

impl fmt::Display for Word {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A moment, to the second, written as RFC 3339 writes one in UTC
/// (`2026-12-01T14:25:36Z`) and in no other form, not before 1970: what a
/// recipe's release was signed at.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Moment {
    seconds: u64,
    day: u64,
    text: String,
}

impl Moment {
    /// Its seconds since 1970, as `SOURCE_DATE_EPOCH` writes them.
    #[must_use]
    pub fn seconds(&self) -> u64 {
        self.seconds
    }

    /// The first second of its day in UTC, in seconds since 1970: its date
    /// by jiff's calendar, the one calendar (decision 0107).
    #[must_use]
    pub fn day_began(&self) -> u64 {
        self.day
    }
}

impl TryFrom<String> for Moment {
    type Error = Malformed;

    fn try_from(text: String) -> Result<Self, Malformed> {
        // The one form: jiff reads RFC 3339's every form, and a moment is
        // taken only where it writes it back the same -- in UTC, to the
        // second, with no fraction.
        let read = text
            .parse::<jiff::Timestamp>()
            .ok()
            .filter(|moment| moment.subsec_nanosecond() == 0 && moment.to_string() == text)
            .and_then(|moment| {
                let date = jiff::tz::Offset::UTC.to_datetime(moment).date();
                let day = jiff::tz::Offset::UTC
                    .to_timestamp(date.to_datetime(jiff::civil::Time::midnight()))
                    .ok()?;
                let seconds = u64::try_from(moment.as_second()).ok()?;
                Some((seconds, u64::try_from(day.as_second()).ok()?))
            });
        match read {
            Some((seconds, day)) => Ok(Self { seconds, day, text }),
            None => Err(Malformed::Moment(text)),
        }
    }
}

impl fmt::Display for Moment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

/// A day, as ISO 8601 writes a calendar date (`2026-12-31`) and in no
/// other form, not before 1970: the day a page was read.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Day(String);

impl TryFrom<String> for Day {
    type Error = Malformed;

    fn try_from(text: String) -> Result<Self, Malformed> {
        // The one form: a day is taken only where jiff writes it back the
        // same.
        let read = text
            .parse::<jiff::civil::Date>()
            .ok()
            .filter(|day| day.year() >= 1970 && day.to_string() == text);
        match read {
            Some(_) => Ok(Self(text)),
            None => Err(Malformed::Day(text)),
        }
    }
}

impl fmt::Display for Day {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Citation, Day, GitObject, Https, HttpsFile, ImagePath, Licence, Malformed, Moment, Name,
        Sha256, Version, Word,
    };

    /// Requirement: a recipe's name and version are held as what the
    /// composition spells a recipe's package by, read by the one test of
    /// each (the coordinator's ruling of 2026-12-29 on the review of
    /// recipeaccounts, 1 (a)). Technique: equivalence partitioning -- a
    /// name of one letter and a version beginning with a letter and
    /// holding `_`, which the line's grammar takes and Debian Policy's
    /// does not. Oracle: the shared types' own texts.
    #[test]
    fn a_recipe_s_name_and_version_are_the_ones_the_composition_spells() {
        let name = Name::try_from("a".to_owned()).expect("a name");
        let version = Version::try_from("v2_1".to_owned()).expect("a version");
        assert_eq!(
            (name.recipe_name().text(), version.recipe_version().text()),
            ("a", "v2_1")
        );
        assert_eq!(
            (name.to_string(), version.to_string()),
            ("a".to_owned(), "v2_1".to_owned())
        );
        assert_eq!(
            Version::try_from("1:2".to_owned()),
            Err(super::Malformed::Version("1:2".to_owned()))
        );
    }

    /// Requirement: a recipe's release moment is RFC 3339 in UTC to the
    /// second, in that one form (M24.7: the recipe's `SOURCE_DATE_EPOCH`).
    /// Technique: equivalence partitioning with boundary values at 1970
    /// and the form's variants. Oracle: RFC 3339 section 5.6 and the
    /// seconds `date -u -d` gives for the same moment.
    #[test]
    fn a_moment_is_rfc_3339_in_utc_to_the_second_alone() {
        let moment = Moment::try_from("2026-12-01T14:25:36Z".to_owned()).expect("a moment");
        assert_eq!(moment.seconds(), 1_796_135_136);
        assert_eq!(moment.day_began(), 1_796_083_200, "2026-12-01T00:00:00Z");
        assert_eq!(moment.to_string(), "2026-12-01T14:25:36Z");
        assert_eq!(
            Moment::try_from("1970-01-01T00:00:00Z".to_owned()).map(|moment| moment.seconds()),
            Ok(0)
        );
        for refused in [
            "1969-12-31T23:59:59Z",
            "2026-12-01T15:25:36+01:00",
            "2026-12-01T14:25:36.5Z",
            "2026-12-01t14:25:36z",
            "2026-12-01 14:25:36Z",
            "2026-12-01",
            "1796135136",
            "2026-02-30T00:00:00Z",
        ] {
            assert_eq!(
                Moment::try_from(refused.to_owned()),
                Err(super::Malformed::Moment(refused.to_owned())),
                "{refused}"
            );
        }
    }

    /// Requirement: a refused address puts neither its user information nor
    /// its query into the refusal, or any of its cause; one atomos-uri
    /// cannot read puts no part of its text there at all, only where the
    /// reading stopped and why. Technique: partition -- an address
    /// atomos-uri reads and one it refuses, each with a user, a password and
    /// a token in its query. Oracle: the coordinator's ruling of 2026-12-30
    /// (a refused address is said by `Reference::said`, or not at all).
    #[test]
    fn a_refused_address_is_said_without_what_may_be_a_secret() {
        let said = |text: &str| {
            atomos_error::said(&Https::try_from(text.to_owned()).expect_err("refused"))
        };
        let secrets = ["ada", "hunter2", "tok3n", "fr4g"];
        for (read, shown) in [
            (
                "https://ada:hunter2@q7x.org/x?key=tok3n#fr4g",
                "\"https://q7x.org/x\"",
            ),
            (
                "http://ada:hunter2@q7x.org/x?key=tok3n#fr4g",
                "\"http://q7x.org/x\"",
            ),
            (
                "https://ada@q7x.org:443/x?tok3n",
                "\"https://q7x.org:443/x\"",
            ),
        ] {
            let said = said(read);
            assert!(said.starts_with(shown), "{said}");
            for secret in secrets {
                assert!(!said.contains(secret), "{secret} in {said}");
            }
        }
        for unread in [
            "https://ada:hunter2@q7x b.org/x?key=tok3n#fr4g",
            "https://ada:hunter2@[q7x/x?key=tok3n",
            "q7x b.org/x?hunter2",
        ] {
            let said = said(unread);
            assert!(said.starts_with("this is no HTTPS address"), "{said}");
            for part in unread.split(|c: char| !c.is_ascii_alphanumeric()) {
                assert!(
                    part.len() < 3 || part == "https" || !said.contains(part),
                    "{part} of {unread:?} in {said}"
                );
            }
        }
    }

    /// Requirement: the day a page was read is ISO 8601's calendar date,
    /// in that one form (the coordinator's ruling of 2026-12-31 on a
    /// release whose project keeps no repository). Technique: equivalence
    /// partitioning with boundary values at 1970 and the form's variants.
    /// Oracle: ISO 8601's calendar date, extended form.
    #[test]
    fn a_day_is_iso_8601_s_calendar_date_alone() {
        let day = Day::try_from("2026-12-31".to_owned()).expect("a day");
        assert_eq!(day.to_string(), "2026-12-31");
        assert!(Day::try_from("1970-01-01".to_owned()).is_ok());
        for refused in [
            "1969-12-31",
            "2026-12-31T00:00:00Z",
            "20261231",
            "2026-1-31",
            "2026-02-30",
            "31.12.2026",
            "",
        ] {
            assert_eq!(
                Day::try_from(refused.to_owned()),
                Err(super::Malformed::Day(refused.to_owned())),
                "{refused}"
            );
        }
    }

    /// Requirement: an address says its host in one form, so that a crate's
    /// tree is known to be fetched from a forge and not from the registry
    /// that serves the crate, however its name is spelled (M24.116).
    /// Technique: partition -- a name in lower case, in upper case, with a
    /// trailing dot, and an IPv4 address. Oracle: RFC 3986's host, case
    /// insensitive (3.2.2), and DNS's root label (RFC 1034 3.1).
    #[test]
    fn an_address_says_its_host_a_name_in_one_form() {
        let https = |text: &str| Https::try_from(text.to_owned()).expect("an address");
        for written in [
            "https://www.kernel.org/pub/a.tar.xz",
            "https://WWW.Kernel.ORG/pub/a.tar.xz",
            "https://www.kernel.org./pub/a.tar.xz",
        ] {
            assert_eq!(
                https(written).host().as_deref(),
                Some("www.kernel.org"),
                "{written}"
            );
        }
        assert_eq!(https("https://192.0.2.1/a.tar.xz").host(), None);
    }

    /// Verifies: M24.14, 0300. Technique: partition. Oracle: the SHA-1 of
    /// the same bytes computed apart (Python's hashlib, 2027-01-02).
    /// A tag object's name is git's: the SHA-1 of its header, `tag <length>`
    /// and a zero byte, and the object -- an empty object and one of nine
    /// bytes, each its own name.
    #[test]
    fn a_tag_object_is_named_as_git_names_it() {
        assert_eq!(
            GitObject::of_tag(b"object 0\n").to_string(),
            "f99758a37ff8b5a9f54170fd54c6ba8832b95c45"
        );
        assert_eq!(
            GitObject::of_tag(b"").to_string(),
            "d994c6bb648123a17e8f70a966857c546b2a6f94"
        );
    }

    /// Requirement: a recipe's values are read or refused by their grammar
    /// (decision 0282, S1 and E1); a release's address names its file. Technique: equivalence partitioning with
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
        // An address of a file is one only where it names one, and hands it
        // on; one that names none is handed back.
        let file = HttpsFile::try_from(release.clone()).expect("names a file");
        assert_eq!(file.file(), "a.tar.xz");
        assert_eq!(file.to_string(), "https://www.kernel.org/pub/a.tar.xz");
        let directory = https("https://example.org/").expect("a directory");
        assert_eq!(HttpsFile::try_from(directory.clone()), Err(directory));
        assert!(https("https://192.0.2.1/a.tar.xz").is_ok());
        for (refused, said) in [
            ("http://a.org/x", "http://a.org/x"),
            ("https:/a.org/x", "https:/a.org/x"),
            ("https://", "https://"),
            ("https://a_b.org/x", "https://a_b.org/x"),
            ("https://u@a.org/x", "https://a.org/x"),
            ("https://a.org:443/x", "https://a.org:443/x"),
            // An IPv6 literal, read as one: no host's name.
            ("https://[2001:db8::1]/x", "https://[2001:db8::1]/x"),
        ] {
            assert_eq!(
                https(refused),
                Err(Malformed::Https {
                    text: said.to_owned(),
                }),
                "{refused:?}"
            );
        }
        for (refused, at) in [
            ("https://a b/", 9),
            ("https://a.org/x y", 15),
            ("https://[2001:db8::1/x", 20),
        ] {
            assert!(
                matches!(https(refused), Err(Malformed::Unread { why }) if why.offset == at),
                "{refused:?}"
            );
        }
        let said = atomos_error::said(&https("https://a b/").expect_err("no URI"));
        assert!(
            said.ends_with(
                "and a path of printable ASCII: the host's name holds the byte 0x20, where only \
                 letters, digits, `-` and `_` stand, at byte 9"
            ),
            "{said}"
        );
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

    /// Requirement: a plan handed on to the recipe runner writes a digest
    /// and a word as the recipe wrote them, and reads them back by the same
    /// grammar (roadmap M24.4). Technique: round trip. Oracle: the text the
    /// value was read from.
    #[test]
    fn a_digest_and_a_word_are_handed_on_as_written() {
        let digest = "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03";
        let sha256 = Sha256::try_from(digest.to_owned()).expect("a digest");
        let written = atomos_json::to_string(&sha256).expect("written");
        assert_eq!(written, format!("\"{digest}\""));
        assert_eq!(
            atomos_json::from_str::<Sha256>(&written).expect("read back"),
            sha256
        );
        let word = Word::try_from("-Dfoo=bar".to_owned()).expect("a word");
        let written = atomos_json::to_string(&word).expect("written");
        assert_eq!(written, "\"-Dfoo=bar\"");
        assert_eq!(
            atomos_json::from_str::<Word>(&written).expect("read back"),
            word
        );
        assert!(atomos_json::from_str::<Word>("\"a b\"").is_err());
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

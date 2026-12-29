// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-document.c`, `src/editor-session.c`; ported to
//! Rust, each word a type that refuses what it may not hold.
//!
//! The words a session file holds, each a type that holds only what it
//! may: a draft's identifier, a document's URI, an encoding's name, a
//! language's identifier, a spelling dictionary's language, a draft's
//! title and the stamp of a draft's file.
//!
//! Upstream kept each as a bare string and trusted it: the draft identifier
//! read from `session.gvariant` became a path below the drafts directory
//! unchecked (`editor_document_get_draft_file`, src/editor-document.c:503,
//! fed by `editor_session_restore_v1_pages`, src/editor-session.c:1676), so
//! an identifier `../../.bashrc` made discarding that draft delete the
//! person's shell start-up file. Here a value is made only through
//! [`FromStr`], which refuses what its type may not hold, and every bound
//! is a named constant with its reason.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// The length of a draft identifier: a UUID's 32 hexadecimal digits and
/// its four hyphens.
const DRAFT_ID_LENGTH: usize = 36;

/// Where a draft identifier holds its hyphens: the canonical 8-4-4-4-12
/// grouping of RFC 9562, section 4.
const DRAFT_ID_HYPHENS: [usize; 4] = [8, 13, 18, 23];

/// The longest URI a session holds, in bytes: three times Linux's
/// `PATH_MAX` of 4096 bytes, since `g_file_get_uri` writes a byte of a path
/// as at most three (`%XX`), and 64 bytes for the scheme and the authority
/// of a remote location. No URI GIO gives for a path Linux can open is
/// longer.
pub const LONGEST_URI: usize = 3 * 4096 + 64;

/// The longest title of a draft, in bytes. Upstream's title is a file's
/// name -- at most `NAME_MAX`, 255 bytes, each byte that is no UTF-8 made a
/// three-byte replacement character -- or the first hundred characters of
/// the text (`TITLE_MAX_LEN`, src/editor-document.c:43), either followed by
/// the translated "[Read-Only]".
pub const LONGEST_TITLE: usize = 1024;

/// The longest name of an encoding, in bytes: RFC 2978, section 2.3,
/// limits a charset's name to 40 characters.
pub const LONGEST_ENCODING: usize = 40;

/// The longest identifier of a language or of a spelling dictionary's
/// language, in bytes. GtkSourceView's longest identifier is some twenty
/// bytes long, and a dictionary's code (`en_GB-ise`, `ca_ES-valencia`)
/// fewer; the bound keeps a damaged file from holding more.
pub const LONGEST_LANGUAGE: usize = 128;

/// The longest stamp of a file, in bytes: its entity tag -- a local
/// file's is its modification time, some 20 bytes; a remote backend's an
/// HTTP entity tag or a revision --, its size, and a local file's device
/// and inode, some 60 bytes more, with room to spare.
pub const LONGEST_STAMP: usize = 256;

/// Why a word is not a value of its type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// The word is empty.
    #[error("the value is empty")]
    Empty,
    /// The word is longer than its type allows.
    #[error("the value is longer than {longest} bytes")]
    TooLong {
        /// The most bytes the type allows.
        longest: usize,
    },
    /// The word holds a character its type does not allow.
    #[error("the value holds a character it may not hold, at byte {offset}")]
    Character {
        /// Where the character starts, in bytes.
        offset: usize,
    },
    /// The characters are allowed, but not in this order.
    #[error("the value is not of its type's form")]
    Form,
}

/// Holds a word to its length and to the characters it may hold.
fn checked(word: &str, longest: usize, allowed: fn(char) -> bool) -> Result<(), Malformed> {
    if word.is_empty() {
        return Err(Malformed::Empty);
    }
    if word.len() > longest {
        return Err(Malformed::TooLong { longest });
    }
    match word
        .char_indices()
        .find(|&(_, character)| !allowed(character))
    {
        Some((offset, _)) => Err(Malformed::Character { offset }),
        None => Ok(()),
    }
}

/// The identifier of a draft: a UUID in its canonical form, lowercase
/// hexadecimal digits grouped 8-4-4-4-12, as `g_uuid_string_random` writes
/// one. It is also the draft's file name in the drafts directory, and so
/// holds nothing but those 36 characters: no separator, no dot, nothing a
/// path could climb out with.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DraftId(String);

impl DraftId {
    /// The identifier as it is written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The draft's file name in the drafts directory
    /// ([`DRAFTS_DIRECTORY`](super::DRAFTS_DIRECTORY)): the identifier
    /// itself, which is a single path component by its form.
    #[must_use]
    pub fn file_name(&self) -> &str {
        &self.0
    }
}

impl FromStr for DraftId {
    type Err = Malformed;

    fn from_str(word: &str) -> Result<Self, Malformed> {
        if word.is_empty() {
            return Err(Malformed::Empty);
        }
        if word.len() > DRAFT_ID_LENGTH {
            return Err(Malformed::TooLong {
                longest: DRAFT_ID_LENGTH,
            });
        }
        for (offset, byte) in word.bytes().enumerate() {
            let fits = if DRAFT_ID_HYPHENS.contains(&offset) {
                byte == b'-'
            } else {
                matches!(byte, b'0'..=b'9' | b'a'..=b'f')
            };
            if !fits {
                return Err(Malformed::Character { offset });
            }
        }
        if word.len() < DRAFT_ID_LENGTH {
            return Err(Malformed::Form);
        }
        Ok(Self(word.to_owned()))
    }
}

impl TryFrom<String> for DraftId {
    type Error = Malformed;

    fn try_from(word: String) -> Result<Self, Malformed> {
        word.parse()
    }
}

impl From<DraftId> for String {
    fn from(identifier: DraftId) -> Self {
        identifier.0
    }
}

impl fmt::Display for DraftId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A document's location as GIO writes it (`g_file_get_uri`): a URI of
/// RFC 3986, a scheme and a colon followed by the characters a URI may hold,
/// every other byte percent-encoded. It is compared as written, as
/// upstream's `g_file_equal` compares two locations of one scheme.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Uri(String);

impl Uri {
    /// The URI as it is written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether a character may stand in a URI outside a percent-encoding: the
/// unreserved and the reserved characters of RFC 3986, section 2.
fn uri_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || "-._~:/?#[]@!$&'()*+,;=%".contains(character)
}

impl FromStr for Uri {
    type Err = Malformed;

    fn from_str(word: &str) -> Result<Self, Malformed> {
        checked(word, LONGEST_URI, uri_character)?;
        let bytes = word.as_bytes();
        // RFC 3986, section 3.1: a scheme is a letter, then letters, digits,
        // "+", "-" and "."; a colon ends it.
        let Some(colon) = word.find(':') else {
            return Err(Malformed::Form);
        };
        let scheme = &bytes[..colon];
        let scheme_fits = scheme.first().is_some_and(u8::is_ascii_alphabetic)
            && scheme
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'));
        if !scheme_fits {
            return Err(Malformed::Form);
        }
        // Section 2.1: a percent sign starts two hexadecimal digits, as the
        // one decoder reads them (decision 0366).
        atomos_uri::percent::read(bytes).map_err(|error| Malformed::Character {
            offset: error.offset,
        })?;
        Ok(Self(word.to_owned()))
    }
}

impl TryFrom<String> for Uri {
    type Error = Malformed;

    fn try_from(word: String) -> Result<Self, Malformed> {
        word.parse()
    }
}

impl From<Uri> for String {
    fn from(uri: Uri) -> Self {
        uri.0
    }
}

impl fmt::Display for Uri {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The name of a character encoding a document was read in, as
/// GtkSourceView names one (`gtk_source_encoding_get_charset`): `UTF-8`,
/// `ISO-8859-15`, `SHIFT_JIS`. Its characters are those RFC 2978, section
/// 2.3, allows a charset's name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Encoding(String);

impl Encoding {
    /// The name as it is written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether a character may stand in a charset's name (RFC 2978, section
/// 2.3, `mime-charset-chars`).
fn encoding_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || "!#$%&'+-^_`{}~".contains(character)
}

impl FromStr for Encoding {
    type Err = Malformed;

    fn from_str(word: &str) -> Result<Self, Malformed> {
        checked(word, LONGEST_ENCODING, encoding_character)?;
        Ok(Self(word.to_owned()))
    }
}

impl TryFrom<String> for Encoding {
    type Error = Malformed;

    fn try_from(word: String) -> Result<Self, Malformed> {
        word.parse()
    }
}

impl From<Encoding> for String {
    fn from(encoding: Encoding) -> Self {
        encoding.0
    }
}

impl fmt::Display for Encoding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The identifier of a GtkSourceView language: `c`, `python3`,
/// `gtk-doc`. Its characters are those GtkSourceView's own schema allows
/// an identifier (language2.rng: `[a-zA-Z0-9_\-]+`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LanguageId(String);

impl LanguageId {
    /// The identifier as it is written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether a character may stand in a GtkSourceView language identifier.
fn language_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_' || character == '-'
}

impl FromStr for LanguageId {
    type Err = Malformed;

    fn from_str(word: &str) -> Result<Self, Malformed> {
        checked(word, LONGEST_LANGUAGE, language_character)?;
        Ok(Self(word.to_owned()))
    }
}

impl TryFrom<String> for LanguageId {
    type Error = Malformed;

    fn try_from(word: String) -> Result<Self, Malformed> {
        word.parse()
    }
}

impl From<LanguageId> for String {
    fn from(identifier: LanguageId) -> Self {
        identifier.0
    }
}

impl fmt::Display for LanguageId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The language a document's spelling is checked in, as libspelling names
/// a dictionary (`spelling_checker_get_language`): `en_US`, `de_DE_frami`,
/// `ca_ES-valencia`, `sr_RS@latin`. Its characters are a locale name's:
/// letters, digits, `_`, `-`, `@` and `.`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SpellingLanguage(String);

impl SpellingLanguage {
    /// The code as it is written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether a character may stand in a spelling dictionary's code.
fn spelling_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || "_-@.".contains(character)
}

impl FromStr for SpellingLanguage {
    type Err = Malformed;

    fn from_str(word: &str) -> Result<Self, Malformed> {
        checked(word, LONGEST_LANGUAGE, spelling_character)?;
        Ok(Self(word.to_owned()))
    }
}

impl TryFrom<String> for SpellingLanguage {
    type Error = Malformed;

    fn try_from(word: String) -> Result<Self, Malformed> {
        word.parse()
    }
}

impl From<SpellingLanguage> for String {
    fn from(language: SpellingLanguage) -> Self {
        language.0
    }
}

impl fmt::Display for SpellingLanguage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The title a draft is listed under when its page is closed: upstream's
/// `editor_document_dup_title`, which the program computes. It is any
/// text, never empty -- a document without one has no title, and the
/// program says its own words for it -- and at most [`LONGEST_TITLE`]
/// bytes long.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Title(String);

impl Title {
    /// The title as it is written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Title {
    type Err = Malformed;

    fn from_str(word: &str) -> Result<Self, Malformed> {
        checked(word, LONGEST_TITLE, |_| true)?;
        Ok(Self(word.to_owned()))
    }
}

impl TryFrom<String> for Title {
    type Error = Malformed;

    fn try_from(word: String) -> Result<Self, Malformed> {
        word.parse()
    }
}

impl From<Title> for String {
    fn from(title: Title) -> Self {
        title.0
    }
}

impl fmt::Display for Title {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The highlighting a person chose for a document, where they chose one; a
/// document without a choice has its language guessed from its name and
/// its content, as upstream guesses it.
///
/// Upstream wrote the choice of no highlighting as an empty
/// `metadata::gte-syntax` (src/editor-document.c:214) and read an empty
/// one as no choice at all (src/editor-document.c:1565), so the choice was
/// forgotten: a file shown as plain text was highlighted again when it was
/// next opened. Here the choice of plain text is a value of its own.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    /// No highlighting: the document is shown as plain text.
    Plain,
    /// The language of this identifier.
    Id(LanguageId),
}

/// What a draft's file was when the person last read or saved it: the
/// stamp the program gives a file -- its entity tag, its size and a local
/// file's device and inode, as GIO says them -- which a restored draft is
/// compared with, so that a file changed since is told to the person
/// before a save writes over it (new in the port, roadmap M22.737;
/// upstream took the file as it found it at the restore). The program's
/// own text, opaque here: printable ASCII, never empty, at most
/// [`LONGEST_STAMP`] bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Stamp(String);

impl Stamp {
    /// The stamp as it is written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Stamp {
    type Err = Malformed;

    fn from_str(word: &str) -> Result<Self, Malformed> {
        checked(word, LONGEST_STAMP, |character| {
            character == ' ' || character.is_ascii_graphic()
        })?;
        Ok(Self(word.to_owned()))
    }
}

impl TryFrom<String> for Stamp {
    type Error = Malformed;

    fn try_from(word: String) -> Result<Self, Malformed> {
        word.parse()
    }
}

impl From<Stamp> for String {
    fn from(stamp: Stamp) -> Self {
        stamp.0
    }
}

impl fmt::Display for Stamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

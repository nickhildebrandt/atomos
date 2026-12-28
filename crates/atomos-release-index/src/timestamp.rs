// SPDX-License-Identifier: Apache-2.0

//! The timestamp's text: which index of a line is the newest, and until
//! when that is known.
//!
//! ```text
//! atomos release timestamp
//! line <line>
//! version <version>
//! expires <seconds>
//! index <version> <size> <sha512>
//! ```
//!
//! The index is named by its version, the size of its note and the SHA-512
//! of its note's bytes, so that a reader takes no other index beside it
//! (TUF's mix-and-match). Read strictly, in the one form
//! [`Timestamp::text`] writes.

use atomos_cryptography::digest::sha512;
use atomos_ledger::decimal;

use crate::Word;

/// The timestamp's first line: what the note is.
pub const HEADER: &str = "atomos release timestamp";

/// Which index of a line is the newest, and until when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timestamp {
    /// The line it is of.
    pub line: Word,
    /// Its version: one above the line's timestamp before it.
    pub version: u64,
    /// When it expires, in seconds since 1970.
    pub expires: u64,
    /// The index it names.
    pub index: Named,
}

/// An index as a timestamp names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// Its version.
    pub version: u64,
    /// Its note's size in bytes.
    pub size: u64,
    /// Its note's SHA-512.
    pub sha512: [u8; 64],
}

impl Named {
    /// The index note `note` of the version `version`, named.
    #[must_use]
    pub fn of(version: u64, note: &str) -> Self {
        Self {
            version,
            size: note.len() as u64,
            sha512: sha512(note.as_bytes()),
        }
    }

    /// Whether `note` is the note it names.
    #[must_use]
    pub fn names(&self, note: &str) -> bool {
        note.len() as u64 == self.size && sha512(note.as_bytes()) == self.sha512
    }
}

/// Why a text is not a timestamp.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the timestamp's line {line:?} is not its {what}")]
pub struct Unread {
    /// The line.
    pub line: String,
    /// What it should be.
    pub what: &'static str,
}

impl Timestamp {
    /// Its text, as its note carries it.
    #[must_use]
    pub fn text(&self) -> String {
        format!(
            "{HEADER}\nline {}\nversion {}\nexpires {}\nindex {} {} {}\n",
            self.line,
            self.version,
            self.expires,
            self.index.version,
            self.index.size,
            atomos_hexadecimal::encode(self.index.sha512)
        )
    }
}

/// The timestamp `text` is, in the one form [`Timestamp::text`] writes.
///
/// # Errors
///
/// [`Unread`], naming the first line that is not what the timestamp writes
/// there.
pub fn read(text: &str) -> Result<Timestamp, Unread> {
    let lines: Vec<&str> = text.split('\n').collect();
    let at = |number: usize| lines.get(number).copied().unwrap_or_default();
    let field = |number: usize, word: &str, what: &'static str| {
        at(number)
            .strip_prefix(word)
            .and_then(|rest| rest.strip_prefix(' '))
            .ok_or_else(|| unread(at(number), what))
    };
    if at(0) != HEADER {
        return Err(unread(at(0), "header"));
    }
    let line = Word::new(field(1, "line", "line")?).ok_or_else(|| unread(at(1), "line"))?;
    let version =
        decimal::read(field(2, "version", "version")?).ok_or_else(|| unread(at(2), "version"))?;
    let expires =
        decimal::read(field(3, "expires", "expiry")?).ok_or_else(|| unread(at(3), "expiry"))?;
    let index = named(field(4, "index", "index")?).ok_or_else(|| unread(at(4), "index"))?;
    if lines.len() != 6 || !at(5).is_empty() {
        return Err(unread(
            lines
                .get(5..)
                .map_or_default(|rest| rest.join("\n"))
                .as_str(),
            "end",
        ));
    }
    Ok(Timestamp {
        line,
        version,
        expires,
        index,
    })
}

/// A line's refusal.
fn unread(line: &str, what: &'static str) -> Unread {
    Unread {
        line: line.to_owned(),
        what,
    }
}

/// An index named: its version, size and SHA-512.
fn named(text: &str) -> Option<Named> {
    let mut fields = text.split(' ');
    let version = decimal::read(fields.next()?)?;
    let size = decimal::read(fields.next()?)?;
    let sha512 = atomos_hexadecimal::decode(fields.next()?).ok()?;
    fields.next().is_none().then_some(Named {
        version,
        size,
        sha512,
    })
}

#[cfg(test)]
mod tests {
    use super::{Named, Timestamp, Unread, read};
    use crate::Word;

    fn timestamp() -> Timestamp {
        Timestamp {
            line: Word::new("base").expect("a word"),
            version: 12,
            expires: 1_800_000_000,
            index: Named::of(7, "an index's note\n"),
        }
    }

    /// Requirement: a timestamp's text is one form, read back. Technique:
    /// example from the format. Oracle: the module's grammar.
    #[test]
    fn a_timestamp_is_written_in_its_form_and_read_back() {
        let timestamp = timestamp();
        let text = timestamp.text();
        assert!(text.starts_with(
            "atomos release timestamp\nline base\nversion 12\nexpires 1800000000\nindex 7 16 "
        ));
        assert_eq!(read(&text), Ok(timestamp.clone()));
        assert!(timestamp.index.names("an index's note\n"));
        assert!(!timestamp.index.names("an index's note.\n"));
        assert!(!timestamp.index.names("another index\n\n"));
    }

    /// Requirement: a timestamp is read in its one form alone. Technique:
    /// error guessing, one fault per text. Oracle: the refusal names what
    /// the line should be.
    #[test]
    fn a_text_of_any_other_form_is_refused_naming_its_line() {
        let good = timestamp().text();
        let what = |text: &str| match read(text) {
            Err(Unread { what, .. }) => what,
            Ok(read) => panic!("{read:?}"),
        };
        assert_eq!(what(&good.replace("timestamp\n", "index\n")), "header");
        assert_eq!(what(&good.replace("line base", "line ba se")), "line");
        assert_eq!(what(&good.replace("line base", "linebase")), "line");
        assert_eq!(what(&good.replace("version 12", "version 012")), "version");
        assert_eq!(
            what(&good.replace("expires 1800000000", "expires x")),
            "expiry"
        );
        assert_eq!(what(&good.replace("index 7 16", "index 7 16 1")), "index");
        assert_eq!(what(&good.replace("index 7 16", "index 7")), "index");
        assert_eq!(what(&good.replace("index 7", "indexes 7")), "index");
        assert_eq!(what(&format!("{good}\n")), "end");
        assert_eq!(what(&format!("{good}more")), "end");
        assert_eq!(what(good.trim_end_matches('\n')), "end");
    }
}

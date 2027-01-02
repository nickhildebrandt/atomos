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

use atomos_cryptography::digest::Pinned;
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
    /// Its note's SHA-512, as the timestamp pins it.
    pub sha512: Pinned,
}

impl Named {
    /// The index note `note` of the version `version`, named.
    #[must_use]
    pub fn of(version: u64, note: &str) -> Self {
        Self {
            version,
            size: note.len() as u64,
            sha512: pin(note),
        }
    }

    /// Whether `note` is the note it names.
    #[must_use]
    pub fn names(&self, note: &str) -> bool {
        note.len() as u64 == self.size && self.sha512.pins(note.as_bytes())
    }
}

/// The SHA-512 a timestamp pins the index note `note` by, which a build
/// pins an index by too and holds it to ([`crate::verify::pinned`]): the
/// one place a release index's pin is made.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "a signed statement's pin is made where the statement names its value, the release timestamp alone (REQ-SIGN-95, decision 0159)"
)]
pub fn pin(note: &str) -> Pinned {
    Pinned::of(note.as_bytes())
}

atomos_error::error! {
    /// Why a text is not a timestamp.
    #[error("the timestamp's line {line:?} is not its {what}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unread {
        /// The line.
        pub line: String,
        /// What it should be.
        pub what: &'static str,
    }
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
            atomos_hexadecimal::encode(self.index.sha512.bytes())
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
    let sha512 = Pinned::read(atomos_hexadecimal::decode(fields.next()?).ok()?);
    fields.next().is_none().then_some(Named {
        version,
        size,
        sha512,
    })
}

#[cfg(test)]
mod tests {
    use super::{Named, Timestamp, Unread, pin, read};
    use crate::Word;

    fn timestamp() -> Timestamp {
        Timestamp {
            line: Word::new("base").expect("a word"),
            version: 12,
            expires: 1_800_000_000,
            index: Named::of(7, "an index's note\n"),
        }
    }

    /// Requirement: REQ-SIGN-95, a pin is the SHA-512 of the note's bytes.
    /// Technique: known answer. Oracle: FIPS 180-2's example "abc" (C.1;
    /// 180-4 prints none).
    #[test]
    fn a_note_is_pinned_by_its_sha512() {
        assert_eq!(
            atomos_hexadecimal::encode(pin("abc").bytes()),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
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

// SPDX-License-Identifier: Apache-2.0

//! The JSON every object of the protocol travels in (RFC 8555 section 7,
//! RFC 8259), read by `serde_json` as atomos reads JSON everywhere, and a
//! refusal that names its place: the line and the column, in characters
//! (C-REFUSALS-1).

use atomos_yaml::{Lines, Location};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// A body that is not the JSON of the object it was read as.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{what}, at {at}: {why}")]
pub struct Malformed {
    /// What was read: "a problem document", "an order".
    pub what: &'static str,
    /// Where the reader stood when it refused.
    pub at: Location,
    /// What `serde_json` found there, in its words without its place.
    pub why: String,
}

/// `text` read as the JSON of `what`.
///
/// # Errors
///
/// [`Malformed`], where it is no JSON or not that object's.
pub fn read<T: DeserializeOwned>(what: &'static str, text: &str) -> Result<T, Malformed> {
    serde_json::from_str(text).map_err(|error| refusal(what, text, &error))
}

/// `bytes`, which must be UTF-8 (RFC 8259 section 8.1), read as [`read`]
/// reads its text.
///
/// # Errors
///
/// [`Malformed`], where it is not UTF-8, no JSON or not that object's; a
/// byte that is not UTF-8 is named at the place of the first.
pub fn read_bytes<T: DeserializeOwned>(what: &'static str, bytes: &[u8]) -> Result<T, Malformed> {
    match std::str::from_utf8(bytes) {
        Ok(text) => read(what, text),
        Err(error) => {
            let valid = bytes.get(..error.valid_up_to()).unwrap_or_default();
            let text = String::from_utf8_lossy(valid);
            Err(Malformed {
                what,
                at: Lines::of(&text).location(text.len()),
                why: "a byte that is not UTF-8".to_owned(),
            })
        }
    }
}

/// `value` written as JSON, on one line, its members in the order its type
/// declares them.
#[must_use]
pub fn write<T: Serialize>(value: &T) -> Vec<u8> {
    // serde_json refuses to write only a map whose keys are no strings and a
    // value whose own `Serialize` fails: every type written here is a struct
    // of strings, numbers, booleans, lists and maps keyed by strings, with
    // serde's derived `Serialize` alone, so nothing is ever refused.
    serde_json::to_vec(value).unwrap_or_default()
}

/// The refusal of `text` that `serde_json`'s `error` says, at its place.
fn refusal(what: &'static str, text: &str, error: &serde_json::Error) -> Malformed {
    let said = error.to_string();
    let why = match said.rfind(" at line ") {
        Some(end) => said.get(..end).unwrap_or(&said).to_owned(),
        None => said,
    };
    Malformed {
        what,
        at: place(text, error.line(), error.column()),
        why,
    }
}

/// The place of `serde_json`'s `line` and `column`, both counted from one,
/// the column in bytes, as a [`Location`] counts it: in characters.
fn place(text: &str, line: usize, column: usize) -> Location {
    let start: usize = text
        .split_inclusive('\n')
        .take(line.saturating_sub(1))
        .map(str::len)
        .sum();
    Lines::of(text).location(start + column.saturating_sub(1))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Malformed, read, read_bytes, write};

    /// Verifies: REQ-ACME-19. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_refusal_names_the_line_and_the_column_in_characters() {
        let refused = read::<BTreeMap<String, u8>>("a map", "{\n  \"\u{e9}t\u{e9}\": 300\n}")
            .expect_err("300 is no byte");
        assert_eq!(refused.at.line(), 2);
        assert_eq!(refused.at.column(), 12);
        assert_eq!(
            refused.to_string(),
            "a map, at line 2, column 12: invalid value: integer `300`, expected u8"
        );
        let ended = read::<BTreeMap<String, u8>>("a map", "{").expect_err("unended");
        // serde_json stands at the last character it read.
        assert_eq!((ended.at.line(), ended.at.column()), (1, 1));
        assert_eq!(ended.why, "EOF while parsing an object");
        // A carriage return alone ends a line, as an editor shows it.
        let after = read::<BTreeMap<String, u8>>("a map", "{\r\"a\":\r300}").expect_err("300");
        assert_eq!((after.at.line(), after.at.column()), (3, 3));
    }

    /// Verifies: REQ-ACME-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_body_that_is_not_utf_8_is_refused_at_its_first_foreign_byte() {
        assert_eq!(
            read_bytes::<String>("a text", b"\"ab\xff\""),
            Err(Malformed {
                what: "a text",
                at: atomos_yaml::Location::new(1, 4, 3),
                why: "a byte that is not UTF-8".to_owned(),
            })
        );
        assert_eq!(
            read_bytes::<String>("a text", b"\"ab\""),
            Ok("ab".to_owned())
        );
    }

    /// Verifies: REQ-ACME-19. Technique: partition. Oracle: relation.
    #[test]
    fn what_is_written_is_read_back() {
        let map = BTreeMap::from([("a".to_owned(), 1_u8)]);
        assert_eq!(write(&map), b"{\"a\":1}");
        assert_eq!(
            read_bytes::<BTreeMap<String, u8>>("a map", &write(&map)),
            Ok(map)
        );
    }
}

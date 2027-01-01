// SPDX-License-Identifier: Apache-2.0

//! The JSON every object of the protocol travels in (RFC 8555 section 7,
//! RFC 8259), read by `atomos-json` as atomos reads JSON everywhere, and a
//! refusal that names its place: the line and the column, in characters
//! (C-REFUSALS-1).
//!
//! A refusal names the kind of what it read, never the value or the word
//! (C-SECRET-1): `atomos-json` says a refused value by its kind alone, so
//! the problem document the server answers a request it could not read
//! with holds nothing the request held -- a key, a MAC or a token written
//! in a refused place stays unsaid.

use atomos_text_location::{Lines, Location};
use serde::Serialize;
use serde::de::DeserializeOwned;

atomos_error::error! {
    /// A body that is not the JSON of the object it was read as.
    #[error("{what}, at {at}: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Malformed {
        /// What was read: "a problem document", "an order".
        pub what: &'static str,
        /// Where the reader stood when it refused.
        pub at: Location,
        /// What `atomos-json` found there, in its words without its place.
        pub why: String,
    }
}

/// `text` read as the JSON of `what`.
///
/// # Errors
///
/// [`Malformed`], where it is no JSON or not that object's.
pub fn read<T: DeserializeOwned>(what: &'static str, text: &str) -> Result<T, Malformed> {
    atomos_json::from_str(text).map_err(|error| refusal(what, &error))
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
    // atomos-json refuses to write only a map whose keys are no strings and a
    // value whose own `Serialize` fails: every type written here is a struct
    // of strings, numbers, booleans, lists and maps keyed by strings, with
    // serde's derived `Serialize` alone, so nothing is ever refused.
    atomos_json::to_vec(value).unwrap_or_default()
}

/// The refusal of `text` that `atomos-json`'s `error` says, at its place,
/// said once: by [`Malformed::at`], never again in its words.
fn refusal(what: &'static str, error: &atomos_json::Error) -> Malformed {
    Malformed {
        what,
        at: error.location(),
        why: error.words().to_string(),
    }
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
            "a map, at line 2, column 12: invalid value: an integer, expected u8"
        );
        let ended = read::<BTreeMap<String, u8>>("a map", "{").expect_err("unended");
        // atomos-json stands at the last character it read.
        assert_eq!((ended.at.line(), ended.at.column()), (1, 1));
        assert_eq!(ended.why, "EOF while parsing an object");
        // A carriage return alone ends a line, as an editor shows it.
        let after = read::<BTreeMap<String, u8>>("a map", "{\r\"a\":\r300}").expect_err("300");
        assert_eq!((after.at.line(), after.at.column()), (3, 3));
    }

    /// A type's own refusal whose words end like a place.
    #[derive(Debug)]
    struct PlacedInWords;

    impl<'de> serde::Deserialize<'de> for PlacedInWords {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let _: u8 = serde::Deserialize::deserialize(deserializer)?;
            Err(serde::de::Error::custom("refused at line 7 column 9"))
        }
    }

    /// Verifies: REQ-ACME-19. Technique: error guessing. Oracle:
    /// specification.
    ///
    /// The place is said once, where the reader refused: a type's own words
    /// that end like a place are kept whole and move nothing (clarity-r23
    /// C23-a).
    #[test]
    fn a_place_in_a_type_s_own_words_is_neither_cut_nor_read() {
        let refused = read::<(PlacedInWords,)>("a list", "[\n 1]").expect_err("refused");
        // atomos-json stands where it read the refused value to: the list's
        // end, after its one item.
        assert_eq!((refused.at.line(), refused.at.column()), (2, 3));
        assert_eq!(refused.why, "refused at line 7 column 9");
        assert_eq!(
            refused.to_string(),
            "a list, at line 2, column 3: refused at line 7 column 9"
        );
    }

    /// Verifies: REQ-ACME-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_body_that_is_not_utf_8_is_refused_at_its_first_foreign_byte() {
        assert_eq!(
            read_bytes::<String>("a text", b"\"ab\xff\""),
            Err(Malformed {
                what: "a text",
                at: atomos_text_location::Location::new(1, 4, 3),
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

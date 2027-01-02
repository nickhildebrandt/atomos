// SPDX-License-Identifier: Apache-2.0

//! The JSON a response, the metadata and a token's claims travel in (RFC
//! 8259), read by `atomos-json` as atomos reads JSON everywhere, and a
//! refusal that names its place: the line and the column, in characters
//! (C-REFUSALS-1).
//!
//! A refusal names the kind of fault, never what was read there
//! (C-SECRET-1): a token, a secret or a code written in a refused place
//! stays unsaid.

use atomos_text_location::Location;
use serde::Serialize;
use serde::de::DeserializeOwned;

/// A text that is no JSON of the object it was read as.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{what}, at {at}: {why}")]
pub struct Malformed {
    /// What was read: "a token response", "a logout token's claims".
    pub what: &'static str,
    /// Where the reader stood when it refused.
    pub at: Location,
    /// The kind of fault, in the one wording of every reader of JSON
    /// ([`atomos_json::Error::fault`]), which names nothing read.
    pub why: &'static str,
}

/// `bytes`, which must be UTF-8 (RFC 8259 section 8.1), read as the JSON
/// of `what`.
///
/// # Errors
///
/// [`Malformed`], where it is not UTF-8, no JSON or not that object's.
pub fn read<T: DeserializeOwned>(what: &'static str, bytes: &[u8]) -> Result<T, Malformed> {
    atomos_json::from_slice(bytes).map_err(|error| Malformed {
        what,
        at: error.location(),
        why: error.fault(),
    })
}

/// `value` written as JSON, on one line, its members in the order its type
/// declares them.
#[must_use]
pub fn write<T: Serialize>(value: &T) -> Vec<u8> {
    // atomos-json refuses to write only a map whose keys are no strings and a
    // value whose own `Serialize` fails: every type written here is a struct
    // of strings, numbers, booleans, lists and maps keyed by strings, whose
    // own `Serialize` writes each as it is, so nothing is ever refused.
    atomos_json::to_vec(value).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{read, write};

    /// Verifies: REQ-IDENTITY-195. Technique: partition, boundary. Oracle: specification.
    /// C-REFUSALS-1: the line and the column in characters.
    #[test]
    fn a_refusal_names_its_line_and_column_and_nothing_read() {
        let refused = read::<BTreeMap<String, u8>>("a map", "{\n  \"\u{e9}\": 300\n}".as_bytes())
            .expect_err("300 is no byte");
        assert_eq!((refused.at.line(), refused.at.column()), (2, 10));
        assert_eq!(
            refused.to_string(),
            "a map, at line 2, column 10: a value is not what the document holds there"
        );
        let foreign = read::<String>("a text", b"\"ab\xff\"").expect_err("not UTF-8");
        assert_eq!((foreign.what, foreign.why), ("a text", "it is no JSON"));
        let mut map = BTreeMap::new();
        map.insert("a".to_owned(), 1_u8);
        assert_eq!(write(&map), b"{\"a\":1}");
        assert_eq!(read::<BTreeMap<String, u8>>("a map", &write(&map)), Ok(map));
    }
}

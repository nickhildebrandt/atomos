// SPDX-License-Identifier: Apache-2.0

//! A JSON document that does not parse, said by where and by what kind of
//! fault, never by what it held (CONTRIBUTING §6): `serde_json`'s own words
//! quote the value they stopped at, and a crate that reads the signer's
//! credentials keeps no error that could carry what it read into a log.
//! The form atomos-oci says a registry's document with.

use serde_json::error::Category;

/// Why a document is no JSON of the form asked, and where.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{why}, at line {line}, column {column}")]
pub struct Unparsed {
    /// The kind of fault, in words that name nothing read.
    pub why: &'static str,
    /// The line it was found on, from one.
    pub line: usize,
    /// The column, from one.
    pub column: usize,
}

impl Unparsed {
    /// What `source` says, without its words.
    #[must_use]
    pub fn of(source: &serde_json::Error) -> Self {
        Self {
            why: match source.classify() {
                Category::Data => "a value is not what the document holds there",
                Category::Eof => "it ends before it is whole",
                // Reading from memory fails at no input and output.
                Category::Syntax | Category::Io => "it is no JSON",
            },
            line: source.line(),
            column: source.column(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Unparsed;

    /// The fault parsing `text` as `T` gives.
    fn unparsed<T: serde::de::DeserializeOwned + std::fmt::Debug>(text: &str) -> Unparsed {
        Unparsed::of(&serde_json::from_str::<T>(text).expect_err("no such document"))
    }

    #[test]
    fn each_kind_of_fault_is_said_by_its_kind_and_place_and_never_by_what_was_read() {
        // Partition of serde_json's categories, each with a secret-like
        // value the message must not repeat.
        let data = unparsed::<u8>("\"hunter2\"");
        assert_eq!(
            data.to_string(),
            "a value is not what the document holds there, at line 1, column 9"
        );
        let end = unparsed::<Vec<String>>("[\"hunter2\"");
        assert_eq!(
            end.to_string(),
            "it ends before it is whole, at line 1, column 10"
        );
        let syntax = unparsed::<Vec<String>>("[hunter2]");
        assert_eq!(syntax.to_string(), "it is no JSON, at line 1, column 2");
        for fault in [data, end, syntax] {
            assert!(!fault.to_string().contains("hunter2"), "{fault}");
        }
    }
}

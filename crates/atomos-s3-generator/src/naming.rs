// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s`: `codegen/src/v1/dto.rs`; a variant named in upper camel case
//! by a conversion of its own, without `heck`.
//!
//! Names in Rust: a model's name as a type's or a variant's, and as an
//! identifier. s3s's `dto.rs` names a type by the shape's name
//! (`to_type_name`) and an enumeration's variant in shouty snake case with
//! `heck`; here the one conversion the generator needs, to upper camel
//! case, is written by hand.

use proc_macro2::{Ident, Span};

/// `name` in upper camel case, as a type or a variant is named: each run of
/// letters and digits between `_`, `-`, `.` or `:` begins with its letter
/// in upper case and goes on in lower case -- `GLACIER_IR` is `GlacierIr`,
/// `af-south-1` `AfSouth1` -- and a name already in camel case, with no
/// separator and a lower-case letter, is kept as it is (`InvalidURI`).
#[must_use]
pub(crate) fn camel(name: &str) -> String {
    let separated = name.contains(['_', '-', '.', ':']);
    let lower = name.bytes().any(|byte| byte.is_ascii_lowercase());
    if !separated && lower {
        let mut characters = name.chars();
        return characters.next().map_or_else(String::new, |first| {
            first.to_ascii_uppercase().to_string() + characters.as_str()
        });
    }
    name.split(['_', '-', '.', ':'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let lowered = part.to_ascii_lowercase();
            let mut letters = lowered.chars();
            letters.next().map_or_else(String::new, |first| {
                first.to_ascii_uppercase().to_string() + letters.as_str()
            })
        })
        .collect()
}

/// `text` as an identifier.
#[must_use]
pub(crate) fn ident(text: &str) -> Ident {
    Ident::new(text, Span::call_site())
}

/// Whether `text` is an identifier the generator may write as a type or a
/// variant: an ASCII letter, then letters and digits.
#[must_use]
pub(crate) fn is_identifier(text: &str) -> bool {
    text.bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic())
        && text.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::{camel, ident, is_identifier};

    /// Partition: the model's spellings of a member's name.
    #[test]
    fn every_spelling_of_the_model_becomes_upper_camel_case() {
        for (name, expected) in [
            ("STANDARD", "Standard"),
            ("GLACIER_IR", "GlacierIr"),
            ("af_south_1", "AfSouth1"),
            ("af-south-1", "AfSouth1"),
            ("aws:kms", "AwsKms"),
            ("AES256", "Aes256"),
            ("EU", "Eu"),
            ("CRC64NVME", "Crc64nvme"),
            ("InvalidURI", "InvalidURI"),
            ("AccessDenied", "AccessDenied"),
            ("pending", "Pending"),
            ("a__b", "AB"),
            ("", ""),
        ] {
            assert_eq!(camel(name), expected, "{name}");
        }
    }

    #[test]
    fn an_identifier_is_a_letter_then_letters_and_digits() {
        assert!(is_identifier("Aes256"));
        assert!(!is_identifier("256"));
        assert!(!is_identifier(""));
        assert!(!is_identifier("A-B"));
        assert_eq!(ident("Aes256").to_string(), "Aes256");
    }
}

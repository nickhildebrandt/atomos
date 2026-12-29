// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What a plain scalar is: YAML 1.2's core schema, narrowed to one spelling
//! for each kind.
//!
//! A quoted scalar and a block scalar are text whatever they hold. A plain
//! one is a null, a truth value, a whole number, a number with a fraction,
//! or text -- decided here, by its characters alone, the same for every
//! reader of the crate: the deserializer, the configuration editor deciding
//! whether a text must be quoted, the template placing a value.
//!
//! One spelling each, where YAML 1.2's core schema takes several:
//!
//! | Kind | Written | Not (text instead) |
//! | --- | --- | --- |
//! | null | nothing, `~`, `null` | `Null`, `NULL` |
//! | truth | `true`, `false` | `True`, `FALSE`, YAML 1.1's `yes`, `on` |
//! | whole number | `-?(0\|[1-9][0-9]*)` | `+5`, `007`, `0x1f`, `0o17`, `1_000` |
//! | fraction | JSON's: `-?(0\|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?` with a fraction or an exponent | `.5`, `5.`, `.inf`, `.nan` |
//!
//! Everything else is text. What is text to one reader and a number to
//! another is named as such where a field refuses it ([`crate::Trap`]).

/// What a plain scalar is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    /// No value.
    Null,
    /// A truth value.
    Boolean(bool),
    /// A whole number, in decimal digits; possibly past every integer type.
    Integer,
    /// A number with a fraction or an exponent.
    Float,
    /// Text.
    Text,
}

/// What the plain scalar `text` is.
#[must_use]
pub fn resolution(text: &str) -> Resolution {
    match text {
        "" | "~" | "null" => Resolution::Null,
        "true" => Resolution::Boolean(true),
        "false" => Resolution::Boolean(false),
        _ => number(text.as_bytes()).unwrap_or(Resolution::Text),
    }
}

/// A number in JSON's grammar: a whole number, or one with a fraction or an
/// exponent; none for anything else.
fn number(bytes: &[u8]) -> Option<Resolution> {
    let digits = |from: usize| {
        bytes[from..]
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count()
    };
    let mut at = usize::from(bytes.first() == Some(&b'-'));
    let whole = digits(at);
    if whole == 0 || (whole > 1 && bytes[at] == b'0') {
        return None;
    }
    at += whole;
    let mut kind = Resolution::Integer;
    if bytes.get(at) == Some(&b'.') {
        let fraction = digits(at + 1);
        if fraction == 0 {
            return None;
        }
        at += 1 + fraction;
        kind = Resolution::Float;
    }
    if matches!(bytes.get(at), Some(b'e' | b'E')) {
        at += 1;
        if matches!(bytes.get(at), Some(b'-' | b'+')) {
            at += 1;
        }
        let exponent = digits(at);
        if exponent == 0 {
            return None;
        }
        at += exponent;
        kind = Resolution::Float;
    }
    (at == bytes.len()).then_some(kind)
}

/// Whether `text`, read plain as text, is a word another reader of YAML
/// takes for a truth value: YAML 1.1's, and 1.2's in any case.
#[must_use]
pub fn is_truth_elsewhere(text: &str) -> bool {
    matches!(
        text.to_ascii_lowercase().as_str(),
        "true" | "false" | "yes" | "no" | "on" | "off" | "y" | "n"
    )
}

/// Whether `text`, read plain as text, is a number to another reader of
/// YAML: a sign before it, a leading nought, a base's prefix, separators.
#[must_use]
pub fn is_number_elsewhere(text: &str) -> bool {
    let unsigned = text.strip_prefix(['+', '-']).unwrap_or(text);
    let Some(first) = unsigned.bytes().next() else {
        return false;
    };
    if !first.is_ascii_digit() && first != b'.' {
        return false;
    }
    let lower = unsigned.to_ascii_lowercase();
    let body = lower
        .strip_prefix("0x")
        .or_else(|| lower.strip_prefix("0o"))
        .or_else(|| lower.strip_prefix("0b"))
        .unwrap_or(&lower);
    !body.is_empty()
        && body.bytes().all(|byte| {
            byte.is_ascii_hexdigit() || matches!(byte, b'_' | b'.' | b'e' | b'+' | b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::{Resolution, is_number_elsewhere, is_truth_elsewhere, resolution};

    #[test]
    fn a_null_is_written_three_ways() {
        for text in ["", "~", "null"] {
            assert_eq!(resolution(text), Resolution::Null, "{text:?}");
        }
        for text in ["Null", "NULL", "nil", "none"] {
            assert_eq!(resolution(text), Resolution::Text, "{text:?}");
        }
    }

    #[test]
    fn a_truth_value_is_true_or_false_alone() {
        assert_eq!(resolution("true"), Resolution::Boolean(true));
        assert_eq!(resolution("false"), Resolution::Boolean(false));
        for text in ["True", "FALSE", "yes", "no", "on", "off", "y", "n"] {
            assert_eq!(resolution(text), Resolution::Text, "{text:?}");
        }
    }

    #[test]
    fn a_whole_number_is_decimal_digits_alone() {
        for text in [
            "0",
            "7",
            "-7",
            "65535",
            "-0",
            "123456789012345678901234567890",
        ] {
            assert_eq!(resolution(text), Resolution::Integer, "{text:?}");
        }
        for text in [
            "+5", "007", "00", "0x1f", "0o17", "1_000", "-", "--1", "1-", "5 ", "five",
        ] {
            assert_eq!(resolution(text), Resolution::Text, "{text:?}");
        }
    }

    #[test]
    fn a_fraction_is_written_as_json_writes_it() {
        for text in ["1.5", "-0.5", "2026.12", "1e3", "1E-3", "1.5e+10", "0.0"] {
            assert_eq!(resolution(text), Resolution::Float, "{text:?}");
        }
        for text in [
            ".5", "5.", "1e", "1e+", ".inf", "-.inf", ".nan", "1.2.3", "01.5", "1.5x",
        ] {
            assert_eq!(resolution(text), Resolution::Text, "{text:?}");
        }
    }

    #[test]
    fn the_words_another_reader_takes_for_truth_are_known() {
        for text in ["yes", "No", "ON", "off", "True", "y", "N"] {
            assert!(is_truth_elsewhere(text), "{text:?}");
        }
        for text in ["yesterday", "online", "t", ""] {
            assert!(!is_truth_elsewhere(text), "{text:?}");
        }
    }

    #[test]
    fn the_spellings_another_reader_takes_for_numbers_are_known() {
        for text in [
            "+5", "007", "0x1F", "0o17", "0b101", "1_000", ".5", "-.5e3", "1e3",
        ] {
            assert!(is_number_elsewhere(text), "{text:?}");
        }
        for text in ["", "+", "x1", "-", "0x", "abc", "2026-12-20 x", "1.2.3a!"] {
            assert!(!is_number_elsewhere(text), "{text:?}");
        }
    }
}

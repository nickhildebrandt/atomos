// SPDX-License-Identifier: Apache-2.0

//! Numbers as the project file's documents write them: XML Schema's
//! `xsd:int` and `xsd:float` in the layer stack, SVG's numbers in a
//! drawing -- one grammar for the finite decimals of both -- and the
//! one way they are written, which reads back as the same value.

/// The integer `text` is as `xsd:int` writes one: an optional sign and
/// digits, whitespace around them collapsed away.
pub(crate) fn integer(text: &str) -> Option<i64> {
    let text = text.trim_matches(is_space);
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// The finite number `text` is as `xsd:float` and SVG write one: an
/// optional sign, digits with a decimal point among or before them, and
/// an exponent; whitespace around it collapsed away. Infinity and NaN,
/// which `xsd:float` spells too, are no value a project holds.
pub(crate) fn decimal(text: &str) -> Option<f64> {
    let text = text.trim_matches(is_space);
    let unsigned = text.strip_prefix(['+', '-']).unwrap_or(text);
    let (mantissa, exponent) = match unsigned.find(['e', 'E']) {
        Some(at) => (&unsigned[..at], Some(&unsigned[at + 1..])),
        None => (unsigned, None),
    };
    let (whole, fraction) = match mantissa.split_once('.') {
        Some((whole, fraction)) => (whole, fraction),
        None => (mantissa, ""),
    };
    let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    if (whole.is_empty() && fraction.is_empty()) || !digits(whole) || !digits(fraction) {
        return None;
    }
    if let Some(exponent) = exponent {
        let exponent = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
        if exponent.is_empty() || !digits(exponent) {
            return None;
        }
    }
    text.parse::<f64>().ok().filter(|value| value.is_finite())
}

/// Whether `character` is whitespace as XML says it: a space, a tab, a
/// line feed or a carriage return.
fn is_space(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\r')
}

/// `value` written as the shortest decimal that reads back as it, without
/// an exponent: Rust's own, which both grammars read.
pub(crate) fn written(value: f64) -> String {
    format!("{value}")
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{decimal, integer, written};

    #[test]
    fn an_integer_is_read_as_xml_schema_writes_it() {
        assert_eq!(integer("12"), Some(12));
        assert_eq!(integer(" -3\n"), Some(-3));
        assert_eq!(integer("+7"), Some(7));
        for refused in ["", "+", "1.0", "1e2", "0x10", "1 2", "--1", "\u{a0}1"] {
            assert_eq!(integer(refused), None, "{refused:?}");
        }
        assert_eq!(integer("99999999999999999999"), None);
    }

    #[test]
    fn a_decimal_is_read_as_xml_schema_and_svg_write_it() {
        for (text, value) in [
            ("1", 1.0),
            ("1.0", 1.0),
            ("1.", 1.0),
            (".5", 0.5),
            ("-0.25", -0.25),
            ("+2e1", 20.0),
            ("2E-1", 0.2),
            (" 3.5\t", 3.5),
        ] {
            assert_eq!(decimal(text), Some(value), "{text:?}");
        }
        for refused in [
            "", ".", "e1", "1e", "1e+", "INF", "NaN", "inf", "1.2.3", "1,5", "0x1", "1e999", "- 1",
        ] {
            assert_eq!(decimal(refused), None, "{refused:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_finite_value_written_reads_back_as_itself(value in any::<f64>().prop_filter("finite", |value| value.is_finite())) {
            prop_assert_eq!(decimal(&written(value)).map(f64::to_bits), Some(value.to_bits()));
        }
    }
}

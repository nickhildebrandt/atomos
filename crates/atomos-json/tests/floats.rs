// SPDX-License-Identifier: MIT OR Apache-2.0

//! The float reader's parts as the crate's own reader reaches them: a
//! number's text read by `atomos_json::from_str` as an `f64` and as an
//! `f32` gives the float Rust's own `str::parse` gives, the correctly
//! rounded one, or is refused as out of range exactly where that float is
//! infinite, and as nearer zero than a float holds exactly where it is zero
//! and the text writes a number other than zero. The texts are chosen to take each path of the parts: an
//! exact value, a halfway point between two floats -- the hardest case of
//! correct rounding, which the fast and the moderate paths hand on to the
//! comparison of big integers -- above and below one, a text longer than
//! the digits that decide, subnormals, and values past the greatest float.
//! Beyond upstream's tests, whose ports are the parts' own unit tests
//! (`src/lexical/<part>/tests.rs`): these reach the parts through the
//! crate's reader.
//!
//! Technique: example-based tests at the boundaries of correct rounding,
//! and a sweep of every text in a family that carries through every limb
//! of the big integer. Oracle: `str::parse::<f64>` and `str::parse::<f32>`
//! of the standard library, correctly rounded by IEEE 754's rule.

mod common;

use common::names_other_than_zero;

/// The exact decimal value of `numerator` times two to `exponent`: its
/// significant digits and the power of ten they are scaled by, from the
/// digits of `numerator` times five or two to the power, multiplied one
/// digit at a time.
fn exact_decimal(numerator: u64, exponent: i32) -> (String, i32) {
    // The digits, least significant first.
    let mut digits: Vec<u8> = numerator
        .to_string()
        .bytes()
        .rev()
        .map(|digit| digit - b'0')
        .collect();
    let factor = if exponent < 0 { 5 } else { 2 };
    for _ in 0..exponent.unsigned_abs() {
        let mut carry = 0;
        for digit in &mut digits {
            let product = *digit * factor + carry;
            *digit = product % 10;
            carry = product / 10;
        }
        if carry != 0 {
            digits.push(carry);
        }
    }
    let text = digits
        .iter()
        .rev()
        .map(|digit| char::from(b'0' + digit))
        .collect();
    (text, exponent.min(0))
}

/// The text of `numerator` times two to `exponent`, exactly, as its
/// digits and an exponent of ten.
fn exact_text(numerator: u64, exponent: i32) -> String {
    let (digits, scale) = exact_decimal(numerator, exponent);
    if scale == 0 {
        digits
    } else {
        format!("{digits}e{scale}")
    }
}

/// Asserts that `text` reads as the `f64` Rust's parser gives, or is
/// refused as out of range where that is infinite, or as nearer zero than
/// a float holds where that is zero and the text writes no zero.
fn assert_reads_as_f64_parses(text: &str) {
    let expected: f64 = text
        .parse()
        .unwrap_or_else(|error| panic!("{text} is no float: {}", atomos_error::said(&error)));
    match atomos_json::from_str::<f64>(text) {
        Ok(read) => assert_eq!(read.to_bits(), expected.to_bits(), "{text}"),
        Err(error) if expected.is_infinite() => assert!(
            atomos_error::said(&error).starts_with("number out of range"),
            "{text}: {}",
            atomos_error::said(&error)
        ),
        Err(error) => {
            assert!(expected == 0.0 && names_other_than_zero(text), "{text}");
            assert!(
                atomos_error::said(&error).starts_with("number nearer zero than a float holds"),
                "{text}: {}",
                atomos_error::said(&error)
            );
        }
    }
}

/// Asserts that `text` reads as the `f32` Rust's parser gives, or is
/// refused as out of range where that is infinite, or as nearer zero than
/// a float holds where that is zero and the text writes no zero.
fn assert_reads_as_f32_parses(text: &str) {
    let expected: f32 = text
        .parse()
        .unwrap_or_else(|error| panic!("{text} is no float: {}", atomos_error::said(&error)));
    match atomos_json::from_str::<f32>(text) {
        Ok(read) => assert_eq!(read.to_bits(), expected.to_bits(), "{text}"),
        Err(error) if expected.is_infinite() => assert!(
            atomos_error::said(&error).starts_with("number out of range"),
            "{text}: {}",
            atomos_error::said(&error)
        ),
        Err(error) => {
            assert!(expected == 0.0 && names_other_than_zero(text), "{text}");
            assert!(
                atomos_error::said(&error).starts_with("number nearer zero than a float holds"),
                "{text}: {}",
                atomos_error::said(&error)
            );
        }
    }
}

/// The helper's own oracle: the exact decimals of a few powers of two.
#[test]
fn the_exact_decimal_of_a_power_of_two_is_its_digits() {
    assert_eq!(exact_text(1, 0), "1");
    assert_eq!(exact_text(3, 4), "48");
    assert_eq!(exact_text(1, -3), "125e-3");
    assert_eq!(exact_text(3, -2), "75e-2");
    assert_eq!(exact_text(1, 64), "18446744073709551616");
}

/// A number the fast path takes reads exactly: with an exponent of
/// nought, scaled by a power of ten within a float's exact range, and a
/// subnormal, as an `f64` and as an `f32`.
#[test]
fn a_number_the_fast_path_takes_reads_exactly() {
    for text in ["1e0", "5E+0", "9007199254740991e0", "125e-3", "35e5"] {
        assert_reads_as_f64_parses(text);
        assert_reads_as_f32_parses(text);
    }
    for text in ["1e5", "3.5e7", "16777215e0", "1e-45", "1.4e-45"] {
        assert_reads_as_f32_parses(text);
    }
    for text in ["5e-324", "4.9406564584124654e-324", "1e-310"] {
        assert_reads_as_f64_parses(text);
    }
    assert_eq!(atomos_json::from_str::<f64>("1e0").ok(), Some(1.0));
    assert_eq!(atomos_json::from_str::<f32>("1e5").ok(), Some(1e5));
}

/// An integer at a halfway point between two floats reads rounded to the
/// even one, and one past a halfway point rounded up: of one limb, of two
/// whose top bit is set, and of three, as the big integer holds them.
#[test]
fn an_integer_at_a_halfway_point_reads_rounded_to_even() {
    // 2^54 + 2 and 2^54 + 6, halfway between floats four apart, in one
    // limb; and the same past the halfway point.
    for text in [
        "18014398509481986e0",
        "18014398509481990e0",
        "18014398509481987e0",
        "9223372036854776833e0",
        "9223372036854777856e0",
    ] {
        assert_reads_as_f64_parses(text);
    }
    // (2^53 + 1) * 2^74: two limbs, the upper one's top bit set.
    let two_limbs = exact_text((1 << 53) + 1, 74);
    assert_eq!(two_limbs, "170141183460469250621153235194464960512");
    assert_reads_as_f64_parses(&two_limbs);
    // (2^53 + 1) * 2^100: three limbs; and one more, past the halfway
    // point by the least bit below the top 64.
    let three_limbs = exact_text((1 << 53) + 1, 100);
    assert_eq!(
        three_limbs,
        "11417981541647680316116887983825362587765178368"
    );
    assert_reads_as_f64_parses(&three_limbs);
    assert_reads_as_f64_parses("11417981541647680316116887983825362587765178369");
    assert_eq!(
        atomos_json::from_str::<f64>("11417981541647680316116887983825362587765178369").ok(),
        Some(11_417_981_541_647_681_583_767_488_212_054_764_084_468_383_744.0)
    );
}

/// A fraction at a halfway point between two floats reads rounded to the
/// even one -- down from an even float, up from an odd one -- as an `f64`
/// and as an `f32`.
#[test]
fn a_fraction_at_a_halfway_point_reads_rounded_to_even() {
    // 1 + 2^-53, after an even float; 1 + 3 * 2^-53, after an odd one.
    let even = exact_text((1 << 53) + 1, -53);
    let odd = exact_text((1 << 53) + 3, -53);
    assert_reads_as_f64_parses(&even);
    assert_reads_as_f64_parses(&odd);
    assert_eq!(atomos_json::from_str::<f64>(&even).ok(), Some(1.0));
    assert_eq!(
        atomos_json::from_str::<f64>(&odd).ok(),
        Some(1.000_000_000_000_000_4)
    );
    // The same for an f32: 1 + 2^-24 and 1 + 3 * 2^-24.
    let even = exact_text((1 << 24) + 1, -24);
    let odd = exact_text((1 << 24) + 3, -24);
    assert_reads_as_f32_parses(&even);
    assert_reads_as_f32_parses(&odd);
    assert_eq!(atomos_json::from_str::<f32>(&even).ok(), Some(1.0));
    assert_eq!(atomos_json::from_str::<f32>(&odd).ok(), Some(1.000_000_2));
    // Written as a decimal fraction, the halfway point after 1.
    assert_reads_as_f64_parses("1.00000000000000011102230246251565404236316680908203125");
}

/// A fraction below one, with no integer digit before its point, reads
/// correctly at a halfway point: after 0.1, and after 0.001 behind zeros.
#[test]
fn a_fraction_below_one_at_a_halfway_point_reads_correctly() {
    // 0.1 + 2^-57 and 0.001 + 2^-63, each halfway after its float: the
    // float's significand doubled and one more, over two to one place
    // below its exponent.
    for (float, half_ulp) in [(0.1_f64, 57), (0.001_f64, 63)] {
        let bits = float.to_bits();
        let significand = (bits & ((1 << 52) - 1)) | (1 << 52);
        let biased = i32::try_from(bits >> 52).unwrap_or_default();
        assert_eq!(biased - 1075 - 1, -half_ulp);
        let (digits, scale) = exact_decimal(2 * significand + 1, -half_ulp);
        let places = usize::try_from(-scale).unwrap_or_default();
        let text = format!("0.{digits:0>places$}");
        assert_reads_as_f64_parses(&text);
        assert_reads_as_f64_parses(&format!("{text}1"));
    }
    assert_reads_as_f64_parses("0.100000000000000012490009027033011079765856266021728515625");
}

/// A subnormal at a halfway point reads rounded to the even one: half the
/// least subnormal to nought, one and a half of it to two of it, as an
/// `f64` and as an `f32`; and a value between a quarter and a half of the
/// least subnormal to nought.
#[test]
fn a_subnormal_at_a_halfway_point_reads_rounded_to_even() {
    for (numerator, exponent) in [(1, -1075), (3, -1075), (5, -1075)] {
        assert_reads_as_f64_parses(&exact_text(numerator, exponent));
    }
    assert!(atomos_json::from_str::<f64>(&exact_text(1, -1075)).is_err());
    assert_eq!(
        atomos_json::from_str::<f64>(&exact_text(3, -1075)).ok(),
        Some(1e-323)
    );
    for text in [
        "2e-324",
        "2.4703282292062327e-324",
        "2.4703282292062328e-324",
    ] {
        assert_reads_as_f64_parses(text);
    }
    for (numerator, exponent) in [(1, -150), (3, -150)] {
        assert_reads_as_f32_parses(&exact_text(numerator, exponent));
    }
    // Forty digits of the halfway point below 2^-1021: few digits for so
    // small a value, which the big integers scale the other way round.
    assert_reads_as_f64_parses("4.450147717014402519147642514041536040154e-308");
}

/// A value far below the least subnormal, yet within the powers of ten the
/// moderate path multiplies by (down to 10^-350), is refused as nearer
/// zero than a float holds: more than 65 bits would fall below the float's
/// last, which is an underflow, decided without the big integers, and
/// never read as zero (REQ-FORMAT-312).
#[test]
fn a_value_far_below_the_least_subnormal_is_refused() {
    for text in ["1e-340", "-1e-340", "9.99e-345", "123456789e-349"] {
        assert_reads_as_f64_parses(text);
        assert!(atomos_json::from_str::<f64>(text).is_err(), "{text}");
    }
    for text in ["1e-60", "-1e-60"] {
        assert_reads_as_f32_parses(text);
        assert!(atomos_json::from_str::<f32>(text).is_err(), "{text}");
    }
}

/// A text longer than the digits that can decide its float reads by them
/// and the fact that more follow: a halfway point with a last digit far
/// behind it rounds up, as an `f64` and as an `f32`.
#[test]
fn a_text_past_the_digits_that_decide_reads_by_them() {
    let f64_halfway = "1.00000000000000011102230246251565404236316680908203125";
    let past = format!("{f64_halfway}{}1", "0".repeat(800));
    assert_reads_as_f64_parses(&past);
    assert_eq!(
        atomos_json::from_str::<f64>(&past).ok(),
        Some(1.000_000_000_000_000_2)
    );
    let f32_halfway = "1.000000059604644775390625";
    let past = format!("{f32_halfway}{}1", "0".repeat(120));
    assert_reads_as_f32_parses(&past);
    assert_eq!(atomos_json::from_str::<f32>(&past).ok(), Some(1.000_000_1));
}

/// A number past the greatest float is refused as out of range, as Rust's
/// parser makes it infinite, also near a halfway point beyond the greatest
/// float, where the moderate path cannot decide and the float below it is
/// already infinite; the halfway point between the greatest float and the
/// next power of two rounds to it, a tie to even, and is refused too.
#[test]
fn a_number_past_the_greatest_float_is_refused_as_out_of_range() {
    for numerator in [(1 << 54) + 2, (1 << 54) + 6, (1 << 54) - 1] {
        let full = exact_text(numerator, 970);
        assert_reads_as_f64_parses(&full);
        for kept in [19, 20] {
            let prefix = &full[..kept];
            let scale = full.len() - kept;
            let above = prefix
                .parse::<u64>()
                .unwrap_or_else(|error| panic!("{prefix}: {}", atomos_error::said(&error)))
                + 1;
            assert_reads_as_f64_parses(&format!("{prefix}e{scale}"));
            assert_reads_as_f64_parses(&format!("{above}e{scale}"));
        }
    }
    assert!(atomos_json::from_str::<f64>(&exact_text((1 << 54) - 1, 970)).is_err());
    assert_reads_as_f64_parses("1.7976931348623157e308");
    assert_reads_as_f64_parses("1.7976931348623158e308");
    assert_reads_as_f32_parses("3.4028236e38");
    assert_reads_as_f32_parses("1e39");
}

/// Every text of a family whose digits carry through every limb of the
/// big integer as it is read -- 2^64 and 2^128 and a little more, each a
/// limb's whole range past its last digits -- reads as Rust parses it, at
/// every power of ten that keeps it a finite float.
#[test]
fn a_text_that_carries_through_every_limb_reads_as_rust_parses() {
    // 2^64 = 18446744073709551616 and 2^128, their last digits apart.
    let families = [
        ("184467440737095516", 16, 2, 0..84),
        ("340282366920938463463374607431768211", 456, 3, 0..64),
    ];
    for (head, tail, width, more) in families {
        for addend in more {
            let digits = format!("{head}{:0width$}", tail + addend);
            for scale in -343..=270 {
                assert_reads_as_f64_parses(&format!("{digits}e{scale}"));
            }
        }
    }
}

/// A fraction whose leading zeros come before a significand longer than
/// 64 bits reads as Rust parses it: the zeros, kept as a shift of the
/// exponent rather than written out as digits, scale the digits after
/// them, with an exponent or without, as an `f64` and as an `f32`.
#[test]
fn a_fraction_s_leading_zeros_before_a_long_significand_scale_it() {
    // Technique: boundary values of the zeros against the significand's
    // 20 digits, below and past the least subnormal. Oracle:
    // `str::parse`.
    let digits = "1234567890123456789012345";
    for zeros in [0, 1, 4, 19, 20, 21, 300, 330, 400] {
        let fraction = format!("0.{}{digits}", "0".repeat(zeros));
        for exponent in ["", "e0", "e-7", "e25", "e+300", "e-300"] {
            let text = format!("{fraction}{exponent}");
            assert_reads_as_f64_parses(&text);
            assert_reads_as_f32_parses(&text);
            assert_reads_as_f64_parses(&format!("1{}", &text[1..]));
        }
    }
}

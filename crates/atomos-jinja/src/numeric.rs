// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Every conversion between an integer and a float the engine makes.
//!
//! Rust has no `From` between the two, and an `as` cast between them is lossy
//! or saturating without a word. Here each cast is either exact -- the range
//! is checked first -- or rounds on purpose, the way Python does, and the
//! rest of the engine asks for the conversion by what it means.

use std::borrow::Cow;

/// 2^127: the first float past every `i128`, and the negative of the last.
const PAST_I128: f64 = f64::from_bits(0x47E0_0000_0000_0000);

/// 2^128: the first float past every `u128`.
const PAST_U128: f64 = f64::from_bits(0x47F0_0000_0000_0000);

/// The float nearest to `n`, as Python's `float(n)` gives it.
pub(crate) fn float(n: impl Into<i128>) -> f64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "the nearest float is the point: Python rounds as well"
    )]
    let nearest = n.into() as f64;
    nearest
}

/// The float nearest to `n`, as Python's `float(n)` gives it.
pub(crate) fn float_of_u128(n: u128) -> f64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "the nearest float is the point: Python rounds as well"
    )]
    let nearest = n as f64;
    nearest
}

/// `x` rounded toward zero, as Python's `int(x)` -- or `None` where no `i128`
/// holds that: not a number, infinite, or too large.
pub(crate) fn truncate(x: f64) -> Option<i128> {
    let whole = x.trunc();
    if !(-PAST_I128..PAST_I128).contains(&whole) {
        return None;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a whole number in range: exact"
    )]
    let exact = whole as i128;
    Some(exact)
}

/// `x` rounded toward zero, as Python's `int(x)` -- or `None` where no `u128`
/// holds that: negative, not a number, infinite, or too large.
pub(crate) fn truncate_unsigned(x: f64) -> Option<u128> {
    let whole = x.trunc();
    // -0.0, which is nought, is in the range: it compares equal to 0.0.
    if !(0.0..PAST_U128).contains(&whole) {
        return None;
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "whole, in range: exact"
    )]
    let exact = whole as u128;
    Some(exact)
}

/// `x` as an integer where it is a whole number an `i128` holds -- `2.0` is
/// `2` -- and `None` where it has a fraction or no `i128` holds it.
pub(crate) fn whole(x: f64) -> Option<i128> {
    if x.fract() == 0.0 { truncate(x) } else { None }
}

/// `n` as a float where one holds it exactly, and `None` where the nearest
/// float is another number.
pub(crate) fn exact_float(n: i128) -> Option<f64> {
    let x = float(n);
    (whole(x) == Some(n)).then_some(x)
}

/// `n` as a float where one holds it exactly, and `None` where the nearest
/// float is another number.
pub(crate) fn exact_float_of_u128(n: u128) -> Option<f64> {
    let x = float_of_u128(n);
    (x.fract() == 0.0 && truncate_unsigned(x) == Some(n)).then_some(x)
}

/// Text as Python takes it into a number: as it is where it is ASCII, and
/// otherwise a character below 127 as it is, any other space as a space and
/// a decimal digit of any script as its ASCII digit -- `None` where another
/// character is in it, which no number has. A space below 127 that is not
/// ASCII's own stays, and the number refuses it, as Python's does.
fn as_python_reads(text: &str) -> Option<Cow<'_, str>> {
    if text.is_ascii() {
        return Some(Cow::Borrowed(text));
    }
    text.chars()
        .map(|c| match c {
            c if u32::from(c) < 127 => Some(c),
            c if crate::unicode::is_space(c) => Some(' '),
            c => crate::unicode::decimal_value(c).and_then(|digit| char::from_digit(digit, 10)),
        })
        .collect::<Option<String>>()
        .map(Cow::Owned)
}

/// Text as Python's `int(text, base)` reads it: the whitespace around it
/// aside, a sign, a prefix the base allows (`0x` for 16, any for 0, which
/// takes the base from it), and digits of the base with an underscore
/// allowed between two -- and `None` for anything else, or past `i128`.
pub(crate) fn parse_int(text: &str, base: u32) -> Option<i128> {
    // Python refuses any other base, with the error Jinja2 catches.
    if base == 1 || base > 36 {
        return None;
    }
    let text = as_python_reads(text)?;
    let text = text.trim();
    let (negative, text) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let prefix = |radix: u32| match text.get(..2).map(str::to_ascii_lowercase).as_deref() {
        Some("0x") if radix == 16 => true,
        Some("0o") if radix == 8 => true,
        Some("0b") if radix == 2 => true,
        _ => false,
    };
    let (radix, digits) = if base == 0 {
        match text.get(..2).map(str::to_ascii_lowercase).as_deref() {
            Some("0x") => (16, &text[2..]),
            Some("0o") => (8, &text[2..]),
            Some("0b") => (2, &text[2..]),
            // A decimal with no prefix has no leading nought but nought.
            _ if text.starts_with('0') && text.bytes().any(|b| b.is_ascii_digit() && b != b'0') => {
                return None;
            }
            _ => (10, text),
        }
    } else if prefix(base) {
        (base, &text[2..])
    } else {
        (base, text)
    };
    // After a prefix an underscore may come first: `0x_ff`.
    let prefixed = digits.len() < text.len();
    let digits = if prefixed {
        digits.strip_prefix('_').unwrap_or(digits)
    } else {
        digits
    };
    let mut value: i128 = 0;
    let mut previous_digit = false;
    for c in digits.chars() {
        if c == '_' {
            if !previous_digit {
                return None;
            }
            previous_digit = false;
            continue;
        }
        let digit = c.to_digit(radix)?;
        value = value
            .checked_mul(i128::from(radix))?
            .checked_add(i128::from(digit))?;
        previous_digit = true;
    }
    if !previous_digit {
        return None;
    }
    Some(if negative {
        value.checked_neg()?
    } else {
        value
    })
}

/// Text as Python's `float()` reads it: the whitespace around it aside, a
/// decimal with an underscore allowed between two digits, or `inf`,
/// `infinity` and `nan` in any case, each with a sign or not.
pub(crate) fn parse_float(text: &str) -> Option<f64> {
    let text = as_python_reads(text)?;
    let text = text.trim();
    let bytes = text.as_bytes();
    let mut plain = String::with_capacity(text.len());
    for (index, &b) in bytes.iter().enumerate() {
        if b == b'_' {
            let between = index > 0
                && bytes[index - 1].is_ascii_digit()
                && bytes.get(index + 1).is_some_and(u8::is_ascii_digit);
            if !between {
                return None;
            }
            continue;
        }
        plain.push(char::from(b));
    }
    // Rust reads what Python does here, words and all, but for one thing
    // only Python refuses: nothing at all.
    if !text.is_ascii() || plain.is_empty() {
        return None;
    }
    plain.parse().ok()
}

/// `x` rounded to `digits` after the point -- before it, where negative --
/// as Python's `round(x, digits)`: ties to the even digit, judged on the
/// float's exact value, so that `2.675` is `2.67`.
pub(crate) fn round(x: f64, digits: i64) -> f64 {
    if !x.is_finite() {
        return x;
    }
    if digits >= 0 {
        // Past 340 digits every float is itself; Rust's fixed formatting
        // rounds ties to even on the exact value, as Python does.
        let digits = usize::try_from(digits.min(340)).unwrap_or(340);
        return format!("{x:.digits$}").parse().unwrap_or(x);
    }
    // Before the point: the exact decimal, rounded at its digit by hand.
    let places = usize::try_from(digits.unsigned_abs()).unwrap_or(usize::MAX);
    let exact = format!("{:.0}", x.abs().trunc());
    let fraction_is_zero = x.fract() == 0.0;
    let negative = x.is_sign_negative();
    if places > exact.len() {
        return if negative { -0.0 } else { 0.0 };
    }
    let (kept, dropped) = if places >= exact.len() {
        ("0", exact.as_str())
    } else {
        exact.split_at(exact.len() - places)
    };
    let half = dropped.as_bytes().first().copied().unwrap_or(b'0');
    let rest_is_zero = dropped.bytes().skip(1).all(|b| b == b'0') && fraction_is_zero;
    let kept_digit_odd = kept.bytes().last().is_some_and(|b| (b - b'0') % 2 == 1);
    let up = places <= exact.len()
        && (half > b'5' || (half == b'5' && (!rest_is_zero || kept_digit_odd)));
    let mut kept: String = kept.to_owned();
    if up {
        kept = increment(&kept);
    }
    let rounded = format!("{}{kept}e{places}", if negative { "-" } else { "" });
    rounded.parse().unwrap_or(x)
}

/// Decimal digits, one more.
fn increment(digits: &str) -> String {
    let mut bytes = digits.as_bytes().to_vec();
    for b in bytes.iter_mut().rev() {
        if *b == b'9' {
            *b = b'0';
        } else {
            *b += 1;
            return String::from_utf8(bytes).unwrap_or_default();
        }
    }
    let mut out = String::from("1");
    out.push_str(&String::from_utf8(bytes).unwrap_or_default());
    out
}

/// `x` rounded to `digits` with `f` -- `floor` or `ceil` -- as Jinja2 does
/// it: `f(x * 10**digits) / 10**digits`, in floats as Python's are.
pub(crate) fn round_with(x: f64, digits: i64, f: impl Fn(f64) -> f64) -> f64 {
    let scale: f64 = format!("1e{digits}").parse().unwrap_or(f64::INFINITY);
    f(x * scale) / scale
}

/// `n` rounded to `digits` before the point, where negative, as Python's
/// `round(n, digits)` does for an integer: ties to the even digit. `None`
/// past i128.
pub(crate) fn round_int(n: i128, digits: i64) -> Option<i128> {
    if digits >= 0 {
        return Some(n);
    }
    let Some(scale) = u32::try_from(digits.unsigned_abs())
        .ok()
        .and_then(|k| 10i128.checked_pow(k))
    else {
        // A scale past i128 is past every integer: they round to nought.
        return Some(0);
    };
    let quotient = n.div_euclid(scale);
    let remainder = n.rem_euclid(scale);
    // Twice the remainder against the scale, compared without doubling: a
    // remainder past half of i128 -- `-47` under a scale of `10**38` -- has
    // no double.
    let up = match remainder.cmp(&(scale - remainder)) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Equal => quotient % 2 != 0,
        std::cmp::Ordering::Less => false,
    };
    quotient.checked_add(i128::from(up))?.checked_mul(scale)
}

#[cfg(test)]
mod tests {
    use super::{
        PAST_I128, PAST_U128, exact_float, exact_float_of_u128, float, float_of_u128, parse_int,
        round_int, truncate, truncate_unsigned, whole,
    };

    #[test]
    fn a_base_s_own_prefix_is_read_as_python_reads_it_and_another_s_is_not() {
        // int("0o17", 8), int("0B101", 2), int("0x_ff", 16), as Python
        // answers them; a prefix of another base is a digit it refuses.
        assert_eq!(parse_int("0o17", 8), Some(15));
        assert_eq!(parse_int("0B101", 2), Some(5));
        assert_eq!(parse_int("0x_ff", 16), Some(255));
        assert_eq!(parse_int("-0o7", 8), Some(-7));
        assert_eq!(parse_int("0b1", 8), None);
        assert_eq!(parse_int("0o7", 2), None);
    }

    #[test]
    fn the_bounds_are_the_powers_of_two_they_say() {
        assert_eq!(PAST_I128, 2f64.powi(127));
        assert_eq!(PAST_U128, 2f64.powi(128));
    }

    #[test]
    fn a_float_is_the_nearest_one() {
        assert_eq!(float(3), 3.0);
        assert_eq!(float(-3i64), -3.0);
        assert_eq!(float(i128::MAX), PAST_I128);
        assert_eq!(float(i128::MIN), -PAST_I128);
        // 2^53 + 1 has no float; the nearest, rounding to even, is 2^53.
        assert_eq!(float((1i64 << 53) + 1), 2f64.powi(53));
        assert_eq!(float_of_u128(u128::MAX), PAST_U128);
        assert_eq!(float_of_u128(7), 7.0);
    }

    #[test]
    fn truncating_rounds_toward_zero() {
        assert_eq!(truncate(2.9), Some(2));
        assert_eq!(truncate(-2.9), Some(-2));
        assert_eq!(truncate(-0.5), Some(0));
        assert_eq!(truncate(-0.0), Some(0));
        assert_eq!(truncate_unsigned(2.9), Some(2));
        assert_eq!(truncate_unsigned(-0.5), Some(0));
        assert_eq!(truncate_unsigned(-0.0), Some(0));
    }

    #[test]
    fn truncating_refuses_what_no_integer_holds() {
        for x in [
            f64::NAN,
            -f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            PAST_I128,
            1e40,
        ] {
            assert_eq!(truncate(x), None, "{x}");
        }
        for x in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            PAST_U128,
            -1.0,
            1e40,
        ] {
            assert_eq!(truncate_unsigned(x), None, "{x}");
        }
    }

    #[test]
    fn truncating_reaches_both_ends_exactly() {
        assert_eq!(truncate(-PAST_I128), Some(i128::MIN));
        let last = f64::from_bits(PAST_I128.to_bits() - 1);
        assert_eq!(truncate(last), Some(i128::MAX - (1 << 74) + 1));
        assert_eq!(truncate_unsigned(PAST_I128), Some(1 << 127));
        let last = f64::from_bits(PAST_U128.to_bits() - 1);
        assert_eq!(truncate_unsigned(last), Some(u128::MAX - (1 << 75) + 1));
    }

    #[test]
    fn a_whole_float_is_an_integer_and_another_is_not() {
        assert_eq!(whole(2.0), Some(2));
        assert_eq!(whole(-2.0), Some(-2));
        assert_eq!(whole(-0.0), Some(0));
        assert_eq!(whole(2.5), None);
        assert_eq!(whole(f64::NAN), None);
        assert_eq!(whole(f64::INFINITY), None);
        assert_eq!(whole(1e40), None);
    }

    #[test]
    fn an_exact_float_is_one_that_holds_the_integer() {
        assert_eq!(exact_float(1 << 53), Some(2f64.powi(53)));
        assert_eq!(exact_float((1 << 53) + 1), None);
        assert_eq!(exact_float(i128::MIN), Some(-PAST_I128));
        // i128::MAX rounds up to 2^127, which is not it.
        assert_eq!(exact_float(i128::MAX), None);
        assert_eq!(exact_float_of_u128(1 << 127), Some(PAST_I128));
        assert_eq!(exact_float_of_u128(u128::MAX), None);
        assert_eq!(exact_float_of_u128(3), Some(3.0));
    }

    #[test]
    fn an_integer_rounds_as_python_rounds_it() {
        // Each expected value is Python's `round(n, digits)`, `None` where
        // that is past i128. A remainder past half of i128 -- `-47` under
        // `10**38` -- once had its double overflow and rounded the wrong way.
        let e37 = 10i128.pow(37);
        let e38 = 10i128.pow(38);
        let cases = [
            (47, 0, Some(47)),
            (47, 3, Some(47)),
            (15, -1, Some(20)),
            (25, -1, Some(20)),
            (-15, -1, Some(-20)),
            (-25, -1, Some(-20)),
            (150, -2, Some(200)),
            (250, -2, Some(200)),
            (-150, -2, Some(-200)),
            (-250, -2, Some(-200)),
            (1_234_567, -3, Some(1_235_000)),
            (-1_234_567, -3, Some(-1_235_000)),
            (47, -38, Some(0)),
            (-47, -38, Some(0)),
            (-1, -38, Some(0)),
            (5 * e37, -38, Some(0)),
            (-5 * e37, -38, Some(0)),
            (15 * e37, -38, None),
            (-15 * e37, -38, None),
            (e38, -38, Some(e38)),
            (-e38, -38, Some(-e38)),
            (47, -39, Some(0)),
            (-47, -39, Some(0)),
            (i128::MAX, -39, Some(0)),
            (i128::MIN, -100, Some(0)),
            (i128::MAX, -1, None),
            (i128::MIN, -1, None),
            (i128::MAX, -37, Some(17 * e37)),
            (i128::MIN, -37, Some(-17 * e37)),
            (i128::MAX, -38, None),
            (i128::MIN, -38, None),
            (i128::MAX, 0, Some(i128::MAX)),
            (i128::MIN, 0, Some(i128::MIN)),
        ];
        for (n, digits, rounded) in cases {
            assert_eq!(round_int(n, digits), rounded, "round({n}, {digits})");
        }
    }
}

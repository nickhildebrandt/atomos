// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/wutil/hex_float.rs`; its error named by its
//! condition, its parser cut into named steps, and its names, documentation and
//! tests by atomos's rules.

use std::iter::Peekable;

/*
 * Implementation of hex float parsing.
 * Floating suffixes (f/l/F/L) are not supported.
 *
 * Grammar:
 *
 * hexadecimal-floating-constant:
 *     hexadecimal-prefix hexadecimal-fractional-constant
 *         binary-exponent-part
 *
 *     hexadecimal-prefix hexadecimal-digit-sequence
 *         binary-exponent-part
 *
 *     hexadecimal-fractional-constant
 *         hexadecimal-digit-sequence_opt . hexadecimal-digit-sequence
 *         hexadecimal-digit-sequence .
 *
 *      binary-exponent-part:
 *            p sign_opt digit-sequence
 *            P sign_opt digit-sequence
 *
 *     hexadecimal-digit-sequence:
 *            hexadecimal-digit
 *            hexadecimal-digit-sequence hexadecimal-digit
 *
 * Note this omits an optional leading sign (+ or -).
 *
 * Hex digits may be lowercase or uppercase. The exponent is a power of 2.
 */

/// A text that is no hexadecimal floating-point number: the only way
/// reading one fails, as it is a matter of syntax alone.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Malformed;

/// Reads a hexadecimal floating-point number, with an optional sign, from
/// `chars`; `decimal_separator` is the character that separates the fraction
/// (a period, as a rule).
///
/// The number and how many characters it took, or [`Malformed`] where no
/// `0x` prefix, no hexadecimal digit or no digit after an exponent's `p`
/// stands.
pub(super) fn parse_hex_float(
    chars: impl Iterator<Item = char>,
    decimal_separator: char,
) -> Result<(f64, usize), Malformed> {
    let mut chars = chars.peekable();
    let mut consumed = 0;
    // Parse sign?
    let negative = match chars.peek().copied() {
        Some('+' | '-') => {
            consumed += 1;
            chars.next() == Some('-')
        }
        _ => false,
    };

    // Parse hex prefix.
    match (chars.next(), chars.next()) {
        (Some('0'), Some('x' | 'X')) => consumed += 2,
        _ => return Err(Malformed),
    }

    let mut mantissa = Mantissa {
        bits: 0,
        shift: 64,
        seen_digits: false,
    };

    // Skip leading 0s.
    while chars.next_if_eq(&'0').is_some() {
        consumed += 1;
        mantissa.seen_digits = true;
    }

    // Parse digits before the decimal.
    // Record the number of digits before the decimal to inform the exponent.
    let consumed_before_decimal = consumed;
    consumed += mantissa.read_digits(&mut chars);

    // Record the number of digits before the decimal (if any), saturating.
    let decimal_point_pos: i32 = (consumed - consumed_before_decimal)
        .try_into()
        .unwrap_or(i32::MAX);

    // Optionally parse a decimal and another sequence.
    // If we have no decimal, pretend it's here anyways.
    if chars.next_if_eq(&decimal_separator).is_some() {
        consumed += 1;
        consumed += mantissa.read_digits(&mut chars);
    }

    // Must have at least one.
    if !mantissa.seen_digits {
        return Err(Malformed);
    }

    // Try parsing the explicit exponent.
    // Saturate it - if it's huge we'll just end up returning inf.
    let mut explicit_exp: i32 = 0;
    if chars.next_if(|c| matches!(c, 'p' | 'P')).is_some() {
        consumed += 1;
        let (exponent, length) = read_exponent(&mut chars).ok_or(Malformed)?;
        explicit_exp = exponent;
        consumed += length;
    }

    Ok((
        compose(negative, mantissa.bits, decimal_point_pos, explicit_exp),
        consumed,
    ))
}

/// The mantissa of a hexadecimal float as its digits are read.
///
/// We move from most to least significant bits, and discard digits after we
/// have fully populated a u64. Note we don't distinguish between digits
/// before and after the decimal as that is handled by the exponent.
struct Mantissa {
    /// The digits read so far, from the most significant bit down.
    bits: u64,
    /// How many bits below the last digit are still free.
    shift: u32,
    /// Whether a digit was read: we must have at least one.
    seen_digits: bool,
}

impl Mantissa {
    /// Reads the hexadecimal digits at the start of `chars` into the
    /// mantissa, and says how many it took.
    fn read_digits<I: Iterator<Item = char>>(&mut self, chars: &mut Peekable<I>) -> usize {
        let mut consumed = 0;
        while let Some(digit) = chars.peek().and_then(|c| c.to_digit(16)) {
            consumed += 1;
            self.add_digit(digit);
            chars.next();
        }
        consumed
    }

    /// Adds one hexadecimal digit below the ones read before.
    fn add_digit(&mut self, digit: u32) {
        debug_assert!(digit < 16);
        self.seen_digits = true;
        // Ignore digits if we would shift them out of range; that indicates excess precision.
        if self.shift > 0 {
            self.shift -= 4;
            self.bits |= u64::from(digit) << self.shift;
        }
    }
}

/// Reads a binary exponent's optional sign and its decimal digits after its
/// `p` or `P`: the exponent, saturated, and how many characters it took, or
/// none where no digit stands.
fn read_exponent<I: Iterator<Item = char>>(chars: &mut Peekable<I>) -> Option<(i32, usize)> {
    let mut consumed = 0;
    // Exponent sign?
    let negative = match chars.peek() {
        Some('+' | '-') => {
            consumed += 1;
            chars.next() == Some('-')
        }
        _ => false,
    };
    // Decimal digit sequence.
    let before = consumed;
    let mut exponent: i32 = 0;
    while let Some(digit) = chars.peek().and_then(|c| c.to_digit(10)) {
        exponent = exponent
            .saturating_mul(10)
            .saturating_add(digit.cast_signed());
        consumed += 1;
        chars.next();
    }
    // Need at least one digit.
    if consumed == before {
        return None;
    }
    // Negating a non-negative value cannot overflow.
    Some((if negative { -exponent } else { exponent }, consumed))
}

/// The float of the sign `negative`, the mantissa's leading 64 bits
/// `mantissa`, the number of hexadecimal digits before the decimal
/// `decimal_point_pos` and the explicit binary exponent `explicit_exp`,
/// rounded half to even.
fn compose(negative: bool, mantissa: u64, decimal_point_pos: i32, mut explicit_exp: i32) -> f64 {
    const F64_EXP_BIAS: i32 = 1023;
    // Make a value of 1.0 or -1.0 for later.
    let sign = if negative { -1.0 } else { 1.0 };

    // Handle a zero mantissa.
    if mantissa == 0 {
        return 0.0f64.copysign(sign);
    }

    // Normalise to a leading 1.
    let zeros = mantissa.leading_zeros().cast_signed();
    let mut mantissa = mantissa << zeros;

    // Round the mantissa, halfways to even.
    // There are 53 bits in the mantissa (counting implicit 1, which we still have),
    // so look at the remaining bits to decide whether to round.
    let trim = 64 - 53;
    let halfway = 1 << (trim - 1);
    let rounding_bits = mantissa & ((1 << trim) - 1);
    mantissa ^= rounding_bits; // Clear the bits to trim.
    if rounding_bits > halfway || (rounding_bits == halfway && (mantissa & (1 << trim)) != 0) {
        // Round the mantissa up.
        // If it overflows, then increase the exponent's magnitude by 1, and set the mantissa to 1.
        mantissa = if let Some(rounded) = mantissa.checked_add(1 << trim) {
            rounded
        } else {
            explicit_exp = explicit_exp.saturating_add(1);
            1
        };
    }

    // Compute the exponent (base 2).
    // This has contributions from the explicit exponent,
    // hex digits (e.g. 0x1000p0 has an exponent of 8), and leading zeros, with a plus one
    // as hex 0001 should have an exponent of 0.
    let exponent = decimal_point_pos
        .saturating_mul(4)
        .saturating_add(explicit_exp)
        .saturating_sub(1 + zeros);

    // Handle infinity.
    if exponent > 1023 {
        return f64::INFINITY.copysign(sign);
    }

    // If the decimal is less than the minimum for normals, then record the
    // excess; we'll use it to scale the result later. Note remaining_exp is non-positive;
    // we are going to multiply by 2**remaining_exp.
    let remaining_exp = (1022 + exponent).min(0);
    let exponent = exponent.max(-1022);

    debug_assert!((-1022..=1023).contains(&exponent));
    debug_assert!(remaining_exp <= 0);
    // The exponent lies in -1022..=1023, so the biased one in 1..=2046.
    let biased_exp = u64::from((exponent + F64_EXP_BIAS).cast_unsigned());

    // Construct the float as sign, exponent, mantissa.
    // Trim implicit 1 and excess precision from mantissa.
    let bits = (u64::from(negative) << 63) | (biased_exp << 52) | ((mantissa << 1) >> (64 - 52));
    let mut f = f64::from_bits(bits);

    // Handle denormals by scaling via the remaining exponent.
    // Note this may zero out the result if it underflows.
    if remaining_exp < 0 {
        f *= 2.0f64.powi(remaining_exp);
    }

    f
}

#[cfg(test)]
mod tests {
    use super::{Malformed, parse_hex_float};

    /// Parse a float, expecting to succeed and consume the entire string.
    fn parse(input: &str) -> f64 {
        let parsed = parse_hex_float(input.chars(), '.').expect("the test's input is a hex float");
        // We expect to consume the entire string.
        assert_eq!(parsed.1, input.len());
        parsed.0
    }

    /// Verifies: REQ-SHELL-496. Technique: boundary (a mantissa past 53 bits, at and beside a
    /// half). Oracle: specification (C's `strtod`, `strtol` and `strtoul`, ISO C17 7.22.1).
    #[test]
    fn a_mantissa_beyond_53_bits_rounds_half_to_even() {
        // Helper to get the first float before a float.
        let nextbefore = |f: f64| f64::from_bits(f.to_bits() - 1);
        assert_eq!(parse("0x1.FFFFFFFFFFFFFp0"), nextbefore(2.0));
        assert_eq!(parse("0x1.FFFFFFFFFFFFF7p0"), nextbefore(2.0));
        assert_eq!(parse("0x1.FFFFFFFFFFFFF8p0"), 2.0); // halfway, should round up!
        assert_eq!(parse("0x1.FFFFFFFFFFFFF8p-4"), 0.125); // halfway, should round up!
        assert_eq!(parse("0x1.FFFFFFFFFFFFF9p0"), 2.0);
        assert_eq!(parse("0x1.FFFFFFFFFFFFFFp0"), 2.0);

        assert_eq!(parse("-0x1.FFFFFFFFFFFFFp0"), nextbefore(-2.0));
        assert_eq!(parse("-0x1.FFFFFFFFFFFFF7p0"), nextbefore(-2.0));
        assert_eq!(parse("-0x1.FFFFFFFFFFFFF8p0"), -2.0); // halfway, should round up!
        assert_eq!(parse("-0x1.FFFFFFFFFFFFF8p-4"), -0.125); // halfway, should round up!
        assert_eq!(parse("-0x1.FFFFFFFFFFFFF9p0"), -2.0);
        assert_eq!(parse("-0x1.FFFFFFFFFFFFFFp0"), -2.0);

        let nb2 = nextbefore(2.0);
        assert_eq!(parse("0x1.FFFFFFFFFFFFEp0"), nextbefore(nb2));
        assert_eq!(parse("0x1.FFFFFFFFFFFFE7p0"), nextbefore(nb2));
        assert_eq!(parse("0x1.FFFFFFFFFFFFE8p0"), nextbefore(nb2)); // halfway, should round down!
        assert_eq!(parse("0x1.FFFFFFFFFFFFE9p0"), nb2);
        assert_eq!(parse("0x1.FFFFFFFFFFFFEFp0"), nb2);

        let nb2 = nextbefore(-2.0);
        assert_eq!(parse("-0x1.FFFFFFFFFFFFEp0"), nextbefore(nb2));
        assert_eq!(parse("-0x1.FFFFFFFFFFFFE7p0"), nextbefore(nb2));
        assert_eq!(parse("-0x1.FFFFFFFFFFFFE8p0"), nextbefore(nb2)); // halfway, should round down!
        assert_eq!(parse("-0x1.FFFFFFFFFFFFE9p0"), nb2);
        assert_eq!(parse("-0x1.FFFFFFFFFFFFEFp0"), nb2);
    }

    /// Verifies: REQ-SHELL-496. Technique: partition (hexadecimal floats with and without a point
    /// and an exponent). Oracle: specification (C's `strtod`, `strtol` and `strtoul`, ISO C17
    /// 7.22.1).
    #[test]
    fn each_hex_float_reads_as_its_value() {
        assert_eq!(parse("0x0"), 0.0);
        assert_eq!(parse("0X0"), 0.0);
        assert_eq!(parse("0X000"), 0.0);
        assert_eq!(parse("0X0000.8"), 0.5);
        assert_eq!(parse("0x1"), 1.0);
        assert_eq!(parse("0x1p0"), 1.0);
        assert_eq!(parse("0x1P0"), 1.0);
        assert_eq!(parse("0x1.8p1"), 3.0);
        assert_eq!(parse("0x2p2"), 8.0);
        assert_eq!(parse("0x1.8"), 1.5);
        assert_eq!(parse("0x1.2p3"), 9.0);
        assert_eq!(parse("0x10p-1"), 8.0);
        assert_eq!(parse("0x1.p1"), 2.0);
        assert_eq!(parse("0x.8p0"), 0.5);
        assert_eq!(parse("0x.1p4"), 1.0);
        assert_eq!(parse("0x2"), 2.0);
        assert_eq!(parse("0x2P1"), 4.0);
        assert_eq!(parse("0x2.4"), 2.25);
        assert_eq!(parse("0x2.4p2"), 9.0);
        assert_eq!(parse("0x3p-2"), 0.75);
        assert_eq!(parse("0x4p-3"), 0.5);
        assert_eq!(parse("0x5"), 5.0);
        assert_eq!(parse("0x5p1"), 10.0);
        assert_eq!(parse("0x5.1p0"), 5.0625);
        assert_eq!(parse("0x5.1p1"), 10.125);
        assert_eq!(parse("0x8"), 8.0);
        assert_eq!(parse("0x8p0"), 8.0);
        assert_eq!(parse("0x8.8"), 8.5);
        assert_eq!(parse("0x9"), 9.0);
        assert_eq!(parse("0x9p-1"), 4.5);
        assert_eq!(parse("0xA"), 10.0);
        assert_eq!(parse("0xAp1"), 20.0);
        assert_eq!(parse("0xB"), 11.0);
        assert_eq!(parse("0xBp-1"), 5.5);
        assert_eq!(parse("0xC"), 12.0);
        assert_eq!(parse("0xCp2"), 48.0);
        assert_eq!(parse("0xF"), 15.0);
        assert_eq!(parse("0xFp-2"), 3.75);
        assert_eq!(parse("0x10"), 16.0);
        assert_eq!(parse("0x10p-4"), 1.0);
        assert_eq!(parse("0x1A"), 26.0);
        assert_eq!(parse("0x1Ap3"), 208.0);
        assert_eq!(parse("0x1F"), 31.0);
        assert_eq!(parse("0x1Fp1"), 62.0);
        assert_eq!(parse("0x20"), 32.0);
        assert_eq!(parse("0x20p-5"), 1.0);
    }

    /// Verifies: REQ-SHELL-496. Technique: partition (a hexadecimal float followed by other text).
    /// Oracle: specification (C's `strtod`, `strtol` and `strtoul`, ISO C17 7.22.1).
    #[test]
    fn a_hex_float_ends_before_its_first_foreign_character() {
        let parse_len = |input: &str| {
            let parsed =
                parse_hex_float(input.chars(), '.').expect("the test's input is a hex float");
            parsed.1
        };
        assert_eq!(parse_len("0x0ZZZ"), 3);
        assert_eq!(parse_len("0x1.p1ZZZZ"), 6);
        assert_eq!(parse_len("0x1234ZZZZZZZ"), 6);
    }

    /// Verifies: REQ-SHELL-496. Technique: error guessing (no `0x`, no digit). Oracle:
    /// specification (C's `strtod`, `strtol` and `strtoul`, ISO C17 7.22.1).
    #[test]
    fn a_text_without_prefix_or_digit_is_malformed() {
        assert_eq!(parse_hex_float("".chars(), '.'), Err(Malformed));
        assert_eq!(parse_hex_float("0xZ".chars(), '.'), Err(Malformed));
        assert_eq!(parse_hex_float("1A3P1.1p2".chars(), '.'), Err(Malformed));
        assert_eq!(parse_hex_float("1A3G.1p2".chars(), '.'), Err(Malformed));
    }

    /// Verifies: REQ-SHELL-496. Technique: boundary (a positive and a negative zero). Oracle:
    /// specification (C's `strtod`, `strtol` and `strtoul`, ISO C17 7.22.1).
    #[test]
    fn a_zero_keeps_its_sign() {
        let z1 = parse_hex_float("0x0p0".chars(), '.').unwrap().0;
        let z2 = parse_hex_float("-0x0p0".chars(), '.').unwrap().0;
        assert_eq!(z1, 0.0);
        assert_eq!(z2, 0.0);
        assert!(z1.is_sign_positive());
        assert!(!z2.is_sign_positive());
    }

    /// Verifies: REQ-SHELL-496. Technique: boundary (an exponent past the largest float). Oracle:
    /// specification (C's `strtod`, `strtol` and `strtoul`, ISO C17 7.22.1).
    #[test]
    fn an_exponent_beyond_the_range_saturates_to_infinity() {
        // Huge and positive (negative) exponents give us inf (-inf).
        assert_eq!(parse("0x1p999999"), f64::INFINITY);
        assert_eq!(parse("-0x1p999999"), -f64::INFINITY);

        // Test an exponent that would overflow i64. We don't care.
        assert_eq!(parse("0x1p36893488147419103232"), f64::INFINITY);
        assert_eq!(parse("-0x1p36893488147419103232"), -f64::INFINITY);

        // Test a mantissa that would overflow the exponent.
        // The max exponent is 1024; each hex digit is worth 4 (with a -1).
        assert_eq!(parse(&format!("0x1{:0<260}", "")), f64::INFINITY);
        assert_eq!(parse(&format!("-0x1{:0<260}", "")), -f64::INFINITY);

        // The mantissa and exponent can cancel each other out!
        assert_eq!(parse(&format!("0x1{:0<512}p-2000", "")), 2.0f64.powi(48));
        assert_eq!(
            parse(&format!("-0x1{:0<512}p-2000", "")),
            -(2.0f64.powi(48))
        );
    }

    /// Verifies: REQ-SHELL-496. Technique: boundary (an exponent below the smallest normal float).
    /// Oracle: specification (C's `strtod`, `strtol` and `strtoul`, ISO C17 7.22.1).
    #[test]
    fn an_exponent_below_the_normals_gives_a_subnormal() {
        assert_eq!(parse("0x1p-1022"), f64::MIN_POSITIVE);
        assert_eq!(parse("0x1p-1023"), f64::MIN_POSITIVE / 2.0);
        assert_eq!(parse("0x1p-1024"), f64::MIN_POSITIVE / 4.0);
        assert_eq!(parse("0x.8p-1024"), f64::MIN_POSITIVE / 8.0);
        assert_eq!(parse("0x.4p-1024"), f64::MIN_POSITIVE / 16.0);
        assert_eq!(parse("0x.4p-9999"), 0.0);
    }
}

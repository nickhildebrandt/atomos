// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: REQ-NUM-3, REQ-NUM-4. Technique: syntax, boundary, property.
//! Oracle: relation.
//! The texts `atomos-multiprecision` reads before GMP and MPFR do: an
//! integer in a radix, a fraction and a hexadecimal float (§7: every parser
//! boundary; the Calculator's store reads its files with the last two).
//! What is checked, and nothing more:
//!
//! - every text is read or refused, never with a panic or a fault in the
//!   libraries;
//! - an integer read is written in its radix and reads back to itself;
//! - a fraction read is in its lowest terms with a positive denominator, and
//!   its text reads back to itself;
//! - a float read is written in its hexadecimal form, which reads back to
//!   the same form at the same precision;
//! - a float's text is read as a second reading here works it out from the
//!   text alone, the grammar `mpfr_strtofr` reads whole in base 16 within
//!   the reader's alphabet: a text of no such form is refused as
//!   `Error::Float`; `@inf@` and `@nan@` read as themselves; a significand
//!   of zeros reads as the zero of its sign; and a significand with a digit
//!   other than zero reads as a finite float other than zero, the text's
//!   value rounded once, exactly where that value, rounded to the
//!   precision with the exponent unbounded, lies within MPFR's exponent
//!   range -- and is refused as `Error::FloatRange` exactly where it lies
//!   beyond, never read as the infinity or the zero MPFR would give
//!   (REQ-NUM-3). The verdict is worked out from the digits and the
//!   exponent: the value is `m 2^e` with `m` in `[1/2, 1)`, `e` the bits of
//!   its leading digit plus four times the hexadecimal places from the
//!   point and the exponent; past `emax` it overflows, and at `emax`
//!   exactly where its first `p + 1` bits are ones, which round up to
//!   `2^emax`; below `emin - 1` it underflows to zero, and at `emin - 1`
//!   exactly where it is `2^(emin - 2)`, the halfway case MPFR rounds to
//!   zero (MPFR's manual, "Exceptions").
//!
//! The first byte chooses the radix of an integer, 2 to 36; the next two,
//! little-endian, the precision of a float, 1 to 4096 bits. The rest is
//! the text.

use atomos_multiprecision::{Error, Float, Integer, Rational};

/// The least exponent of a float other than zero: MPFR's default `emin`,
/// `1 - 2^30`.
const EXPONENT_MIN: i128 = 1 - (1 << 30);

/// The greatest exponent of a finite float: MPFR's default `emax`,
/// `2^30 - 1`.
const EXPONENT_MAX: i128 = (1 << 30) - 1;

/// Where a decimal exponent's magnitude stops being counted: far beyond
/// the range in hexadecimal places, and far beyond what `strtol` saturates
/// at, so that every exponent past it gives the same verdict.
const EXPONENT_SATURATION: i128 = 1 << 100;

/// The most digits whose value is worked out again as an exact integer.
const MOST_VALUED_DIGITS: usize = 4096;

/// A float's text as this reading takes it.
enum Written {
    /// No text `mpfr_strtofr` reads whole within the reader's alphabet.
    Malformed,
    /// `@inf@` or `@nan@` of either case, after an optional sign.
    Special,
    /// An optional sign, hexadecimal digits with at most one point among
    /// them and at least one digit, and optionally `@` and a decimal
    /// exponent of sixteen with an optional sign.
    Number(Significand),
}

/// The number a text of digits writes: `(-1)^negative` times the digits
/// read as a hexadecimal integer, times `16^(exponent - fraction)`.
struct Significand {
    negative: bool,
    /// The digits' values, each below sixteen.
    digits: Vec<u8>,
    /// The digits before the point: all of them where there is none.
    integral: usize,
    /// The exponent of sixteen, its magnitude saturated at
    /// `EXPONENT_SATURATION`.
    exponent: i128,
}

/// What reading a text of digits must give.
#[derive(Debug, PartialEq, Eq)]
enum Expected {
    /// The zero of the text's sign.
    Zero,
    /// A finite float other than zero.
    Finite,
    /// `Error::FloatRange`.
    Beyond,
}

/// A decimal integer with an optional sign, as `strtol` reads all of it,
/// its magnitude saturated; none where it is anything else.
fn decimal_exponent(text: &str) -> Option<i128> {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let magnitude = digits.bytes().fold(0i128, |value, digit| {
        (value * 10 + i128::from(digit - b'0')).min(EXPONENT_SATURATION)
    });
    Some(if negative { -magnitude } else { magnitude })
}

/// The text read as `mpfr_strtofr` reads a whole text in base 16, within
/// the reader's alphabet: no `0x`, no `p`, no white space.
fn written(text: &str) -> Written {
    let (negative, unsigned) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if unsigned.eq_ignore_ascii_case("@inf@") || unsigned.eq_ignore_ascii_case("@nan@") {
        return Written::Special;
    }
    let (significand, exponent) = match unsigned.split_once('@') {
        Some((significand, exponent)) => {
            let Some(exponent) = decimal_exponent(exponent) else {
                return Written::Malformed;
            };
            (significand, exponent)
        }
        None => (unsigned, 0),
    };
    let mut digits = Vec::new();
    let mut integral = None;
    for character in significand.chars() {
        if character == '.' && integral.is_none() {
            integral = Some(digits.len());
            continue;
        }
        let Some(digit) = character
            .to_digit(16)
            .and_then(|digit| u8::try_from(digit).ok())
        else {
            return Written::Malformed;
        };
        digits.push(digit);
    }
    if digits.is_empty() {
        return Written::Malformed;
    }
    Written::Number(Significand {
        negative,
        integral: integral.unwrap_or(digits.len()),
        digits,
        exponent,
    })
}

impl Significand {
    /// The bits of the value from its leading one on, as many as the
    /// digits hold.
    fn bits(&self, leading: usize) -> impl Iterator<Item = bool> + '_ {
        self.digits
            .iter()
            .skip(leading)
            .enumerate()
            .flat_map(|(place, &digit)| {
                let width = if place == 0 {
                    u8::BITS - digit.leading_zeros()
                } else {
                    4
                };
                (0..width).rev().map(move |bit| (digit >> bit) & 1 == 1)
            })
    }

    /// Where the value lies at `precision` bits, the exponent unbounded,
    /// against MPFR's range: worked out from the digits alone.
    fn expected(&self, precision: u32) -> Expected {
        let Some(leading) = self.digits.iter().position(|&digit| digit != 0) else {
            return Expected::Zero;
        };
        let first = self.digits.get(leading).copied().unwrap_or(1);
        let width = i128::from(u8::BITS - first.leading_zeros());
        // The leading digit's place: 16^(integral - 1 - leading).
        let place = i128::try_from(self.integral).unwrap_or(i128::MAX)
            - 1
            - i128::try_from(leading).unwrap_or(i128::MAX);
        let exponent = width + 4 * (place + self.exponent);
        if !(EXPONENT_MIN - 1..=EXPONENT_MAX).contains(&exponent) {
            return Expected::Beyond;
        }
        let rounds_up = exponent == EXPONENT_MAX && {
            // p + 1 ones round up to 2^emax; fewer bits than that are
            // followed by zeros.
            let wanted = usize::try_from(precision)
                .unwrap_or(usize::MAX)
                .saturating_add(1);
            self.bits(leading).take(wanted).filter(|&bit| bit).count() == wanted
        };
        let halfway = exponent == EXPONENT_MIN - 1 && self.bits(leading).skip(1).all(|bit| !bit);
        if rounds_up || halfway {
            Expected::Beyond
        } else {
            Expected::Finite
        }
    }

    /// The value rounded once to `precision` bits, where its digits are
    /// few enough: their integer, exact at its bits, scaled by
    /// `16^(exponent - fraction)` -- one rounding.
    fn value(&self, precision: u32) -> Option<Float> {
        if self.digits.len() > MOST_VALUED_DIGITS {
            return None;
        }
        let text: String = self
            .digits
            .iter()
            .filter_map(|&digit| char::from_digit(u32::from(digit), 16))
            .collect();
        let integer = Integer::read(&text, 16).ok()?;
        let width = u32::try_from(integer.significant_bits()).ok()?.max(1);
        let fraction = i128::try_from(self.digits.len() - self.integral).ok()?;
        let scale = i64::try_from(4 * (self.exponent - fraction)).ok()?;
        let magnitude =
            Float::with_integer(width, &integer).scaled_by_power_of_two(scale, precision);
        Some(if self.negative { -magnitude } else { magnitude })
    }
}

/// REQ-NUM-3: a float's text read as the second reading says it must be.
fn check_float_text(text: &str, precision: u32) {
    let read = Float::read(text, precision);
    let said = format!("{text:?} at {precision} bits reads as {read:?}");
    match written(text) {
        Written::Malformed => assert_eq!(read.err(), Some(Error::Float), "{said}"),
        Written::Special => assert!(
            read.as_ref().is_ok_and(|float| !float.is_finite()),
            "{said}"
        ),
        Written::Number(significand) => match significand.expected(precision) {
            Expected::Beyond => assert_eq!(read.err(), Some(Error::FloatRange), "{said}"),
            Expected::Zero => assert!(
                read.as_ref().is_ok_and(|float| {
                    float.is_zero() && float.is_sign_negative() == significand.negative
                }),
                "{said}"
            ),
            Expected::Finite => {
                let Ok(float) = read else {
                    panic!("{said}, not a finite float");
                };
                assert!(
                    float.is_finite()
                        && !float.is_zero()
                        && float.is_sign_negative() == significand.negative
                        && float.precision() == precision,
                    "{said}, not a finite float of the text's sign"
                );
                if let Some(value) = significand.value(precision) {
                    assert_eq!(
                        float.to_hexadecimal(),
                        value.to_hexadecimal(),
                        "{said}, not the text's value rounded once"
                    );
                }
            }
        },
    }
}

/// One run: the text read as each kind of number, and what was read
/// written and read back.
fn exercise(data: &[u8]) {
    let [radix, low, high, rest @ ..] = data else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let radix = u32::from(*radix) % 35 + 2;
    let precision = u32::from(u16::from_le_bytes([*low, *high])) % 4096 + 1;
    if let Ok(integer) = Integer::read(text, radix) {
        let written = integer.to_string_radix(radix);
        assert_eq!(
            Integer::read(&written, radix).ok(),
            Some(integer),
            "{written}"
        );
    }
    if let Ok(fraction) = Rational::read(text) {
        assert!(!fraction.denominator().is_negative() && !fraction.denominator().is_zero());
        let written = fraction.to_string();
        assert_eq!(Rational::read(&written).ok(), Some(fraction), "{written}");
    }
    check_float_text(text, precision);
    if let Ok(float) = Float::read(text, precision) {
        let written = float.to_hexadecimal();
        let again = Float::read(&written, precision).map(|back| back.to_hexadecimal());
        assert_eq!(
            again.as_deref(),
            Ok(written.as_str()),
            "{text:?} at {precision} bits"
        );
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_multiprecision_numbers: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

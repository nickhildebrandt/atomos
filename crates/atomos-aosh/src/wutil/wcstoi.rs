// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/wutil/wcstoi.rs`; its names, errors,
//! documentation and tests by atomos's rules.

use std::iter::{Fuse, Peekable};

use num_traits::{NumCast, PrimInt};

use super::Error;
use crate::prelude::*;

/// An integer read: its magnitude, its sign, and how many characters it took.
#[derive(Debug, Clone, Copy)]
struct ParseResult {
    result: u64,
    negative: bool,
    consumed: usize,
}

/// How [`wcstoi_opts`] and [`wcstoi_partial`] read an integer: whether a
/// negative value of an unsigned type wraps, and the radix.
#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// If set, and the requested type is unsigned, then negative values are wrapped
    /// to positive, as `strtoul` does.
    /// For example, `strtoul("-2")` returns `ULONG_MAX - 1`.
    pub wrap_negatives: bool,

    /// The radix, or None to infer it.
    pub mradix: Option<u32>,
}

struct CharsIterator<Iter: Iterator<Item = char>> {
    chars: Peekable<Fuse<Iter>>,
    consumed: usize,
}

impl<Iter: Iterator<Item = char>> CharsIterator<Iter> {
    /// Get the current char, or \0.
    fn current(&mut self) -> char {
        self.peek().unwrap_or('\0')
    }

    /// Get the current char, or None.
    fn peek(&mut self) -> Option<char> {
        self.chars.peek().copied()
    }

    /// Get the next char, incrementing self.consumed.
    fn next(&mut self) -> Option<char> {
        let next = self.chars.next();
        self.consumed += <usize as From<bool>>::from(next.is_some());
        next
    }
}

/// Parse the given `src` as an integer.
/// If mradix is not None, it is used as the radix; otherwise the radix is inferred:
///   - Leading 0x or 0X means 16.
///   - Leading 0 means 8.
///   - Otherwise 10.
///
/// The parse result contains the number as a u64, and whether it was negative.
fn parse_radix<Iter: Iterator<Item = char>>(
    iter: Iter,
    mradix: Option<u32>,
    error_if_negative: bool,
) -> Result<ParseResult, Error> {
    if let Some(r) = mradix {
        assert!((2..=36).contains(&r), "parse_radix: invalid radix {r}");
    }

    // Construct a CharsIterator to keep track of how many we consume.
    let mut chars = CharsIterator {
        chars: iter.fuse().peekable(),
        consumed: 0,
    };

    // Skip leading whitespace.
    while chars.current().is_whitespace() {
        chars.next();
    }

    if chars.peek().is_none() {
        return Err(Error::Empty);
    }

    // Consume leading +/-.
    let mut negative;
    match chars.current() {
        '-' | '+' => {
            negative = chars.current() == '-';
            chars.next();
        }
        _ => negative = false,
    }

    if negative && error_if_negative {
        return Err(Error::InvalidChar);
    }

    // We eagerly attempt to parse "0" as octal and "0x" as hex, but
    // we may backtrack to just returning 0.
    let mut leading_zero_result: Option<ParseResult> = None;

    // Determine the radix.
    let radix = if let Some(radix) = mradix {
        radix
    } else if chars.current() == '0' {
        chars.next();
        let zero = ParseResult {
            result: 0,
            negative: false,
            consumed: chars.consumed,
        };
        leading_zero_result = Some(zero);
        match chars.current() {
            'x' | 'X' => {
                chars.next();
                16
            }
            c if c.is_ascii_digit() => 8,
            _ => {
                // Just a 0.
                return Ok(zero);
            }
        }
    } else {
        10
    };

    // Compute as u64.
    let start_consumed = chars.consumed;
    let mut result: u64 = 0;
    while let Some(digit) = chars.current().to_digit(radix) {
        result = result
            .checked_mul(radix.into())
            .and_then(|r| r.checked_add(digit.into()))
            .ok_or(Error::Overflow)?;
        chars.next();
    }

    // Did we consume at least one char after the prefix?
    // If not, but we also had a leading 0 (say 08 or 0x), then we just parsed a zero.
    let consumed = chars.consumed;
    if consumed == start_consumed {
        if let Some(leading_zero_result) = leading_zero_result {
            return Ok(leading_zero_result);
        }
        return Err(Error::InvalidChar);
    }

    // Do not return -0.
    if result == 0 {
        negative = false;
    }
    Ok(ParseResult {
        result,
        negative,
        consumed,
    })
}

/// Parse some iterator over Chars into some Integer type, optionally with a radix.
fn wcstoi_impl<Int, Chars>(
    src: Chars,
    options: Options,
    out_consumed: &mut usize,
) -> Result<Int, Error>
where
    Chars: Iterator<Item = char>,
    Int: PrimInt,
{
    let bits = Int::zero().count_zeros();
    assert!(bits <= 64, "wcstoi: Int must be <= 64 bits");
    let signed = Int::min_value() < Int::zero();

    let Options {
        wrap_negatives,
        mradix,
    } = options;

    let ParseResult {
        result,
        negative,
        consumed,
    } = parse_radix(src, mradix, !signed && !wrap_negatives)?;
    *out_consumed = consumed;

    assert!(!negative || result > 0, "Should never get negative zero");

    if !negative {
        match Int::from(result) {
            Some(r) => Ok(r),
            None => Err(Error::Overflow),
        }
    } else if !signed {
        // strtoul documents "if there was a leading minus sign, the negation of the result of the conversion".
        // However in practice it's modulo the base. For example strtoul("-1") returns ULONG_MAX.
        // We wish to check if `val + base` is in the range [0, base), where val is negative.
        // Rewrite this as `base - -val`; this will be in range iff val is at least 1 and less than base.
        assert!(result > 0, "Should never get negative zero");
        // Every type of at most 64 bits has its largest value in a u64.
        let max_val = Int::max_value().to_u64().ok_or(Error::Overflow)?;
        if result > max_val {
            Err(Error::Overflow)
        } else {
            // 1 <= max_val - result + 1 <= max_val: in range.
            Int::from(max_val - result + 1).ok_or(Error::Overflow)
        }
    } else {
        assert!(signed && negative);
        // Signed type, so convert to s64.
        // Careful of the most negative value.
        if bits == 64 && result == 1 << 63 {
            return Ok(Int::min_value());
        }
        <i64 as NumCast>::from(result)
            .and_then(i64::checked_neg)
            .and_then(|r| Int::from(r))
            .ok_or(Error::Overflow)
    }
}

/// Convert the given wide string to an integer.
/// The semantics here match `wcstol()`:
///  - Leading whitespace is skipped.
///  - 0 means octal, 0x means hex
///  - Leading + is supported.
///
/// # Errors
///
/// [`Error::Empty`] for an input of white space alone, [`Error::InvalidChar`]
/// where no digit follows, and [`Error::Overflow`] for a value beyond `Int`.
pub fn wcstoi<Int, Chars>(src: Chars) -> Result<Int, Error>
where
    Chars: IntoCharIter,
    Int: PrimInt,
{
    wcstoi_impl(src.chars(), Options::default(), &mut 0)
}

/// Convert the given wide string to an integer using the given radix.
/// Leading whitespace is skipped.
///
/// # Errors
///
/// As [`wcstoi`]'s; a negative value of an unsigned type is
/// [`Error::InvalidChar`] unless `options` asks it to wrap.
pub fn wcstoi_opts<Int, Chars>(src: Chars, options: Options) -> Result<Int, Error>
where
    Chars: IntoCharIter,
    Int: PrimInt,
{
    wcstoi_impl(src.chars(), options, &mut 0)
}

/// Convert the given wide string to an integer.
/// The semantics here match `wcstol()`:
///  - Leading whitespace is skipped.
///  - 0 means octal, 0x means hex
///  - Leading + is supported.
///
/// The number of consumed characters is returned in `out_consumed`.
///
/// # Errors
///
/// As [`wcstoi_opts`]'s.
pub fn wcstoi_partial<Int, Chars>(
    src: Chars,
    options: Options,
    out_consumed: &mut usize,
) -> Result<Int, Error>
where
    Chars: IntoCharIter,
    Int: PrimInt,
{
    wcstoi_impl(src.chars(), options, out_consumed)
}

/// A historic "enhanced" version of `wcstol`.
/// Leading whitespace is ignored (per `wcstol`).
/// Trailing whitespace is also ignored.
/// Trailing characters other than whitespace are errors.
///
/// # Errors
///
/// As [`wcstoi`]'s, and [`Error::InvalidChar`] for a character other than
/// white space after the number.
///
/// # Panics
///
/// If `radix` is 0, which no caller may pass (the radix is not inferred here), or outside
/// 2 to 36, which `parse_radix` refuses.
pub fn fish_wcstol_radix(mut src: &wstr, radix: u32) -> Result<i64, Error> {
    // Unlike wcstol, we do not infer the radix.
    assert!(radix > 0, "radix cannot be 0");
    let options: Options = Options {
        mradix: Some(radix),
        ..Default::default()
    };
    let mut consumed = 0;
    let result = wcstoi_partial(src, options, &mut consumed)?;
    // Skip trailing whitespace, erroring if we encounter a non-whitespace character.
    src = src.slice_from(consumed);
    while !src.is_empty() && src.char_at(0).is_whitespace() {
        src = src.slice_from(1);
    }
    if !src.is_empty() {
        return Err(Error::InvalidChar);
    }
    Ok(result)
}

/// Variant of [`fish_wcstol_radix`] which assumes base 10.
///
/// # Errors
///
/// As [`fish_wcstol_radix`]'s.
pub fn fish_wcstol(src: &wstr) -> Result<i64, Error> {
    fish_wcstol_radix(src, 10)
}

/// Variant of [`fish_wcstol`] for ints, erroring if it does not fit.
///
/// # Errors
///
/// As [`fish_wcstol`]'s, and [`Error::Overflow`] for a value beyond `i32`.
pub fn fish_wcstoi(src: &wstr) -> Result<i32, Error> {
    let value = fish_wcstol(src)?;
    i32::try_from(value).map_err(|_| Error::Overflow)
}

/// Historic "enhanced" version of `wcstoul`.
/// Leading minus is considered invalid.
/// Leading whitespace is ignored (per `wcstoul`).
/// Trailing whitespace is also ignored.
///
/// # Errors
///
/// As [`fish_wcstol_radix`]'s, and [`Error::InvalidChar`] for a leading
/// minus.
pub fn fish_wcstoul(mut src: &wstr) -> Result<u64, Error> {
    // Skip leading whitespace.
    while !src.is_empty() && src.char_at(0).is_whitespace() {
        src = src.slice_from(1);
    }
    // Disallow minus as the first character to avoid questionable wrap-around.
    if src.is_empty() || src.char_at(0) == '-' {
        return Err(Error::InvalidChar);
    }
    let options: Options = Options {
        mradix: Some(10),
        ..Default::default()
    };
    let mut consumed = 0;
    let result = wcstoi_partial(src, options, &mut consumed)?;
    // Skip trailing whitespace.
    src = src.slice_from(consumed);
    while !src.is_empty() && src.char_at(0).is_whitespace() {
        src = src.slice_from(1);
    }
    if !src.is_empty() {
        return Err(Error::InvalidChar);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use num_traits::PrimInt;

    use super::{
        Error, Options, fish_wcstoi, fish_wcstol, fish_wcstoul, wcstoi, wcstoi_opts, wcstoi_partial,
    };
    use crate::prelude::*;

    /// The unsigned value `strtoul` gives for the negative input `-x`: `x` wrapped modulo 2^64.
    fn negated_unsigned(x: u64) -> u64 {
        u64::MAX - x + 1
    }

    /// Assert that the decimal texts of `min` and `max` read back as themselves.
    fn min_and_max_read_back<Int: PrimInt + std::fmt::Display + std::fmt::Debug>(
        min: Int,
        max: Int,
    ) {
        assert_eq!(wcstoi(min.to_string().chars()), Ok(min));
        assert_eq!(wcstoi(max.to_string().chars()), Ok(max));
    }

    /// Verifies: REQ-SHELL-496. Technique: partition (each radix prefix and sign, each type's least
    /// and greatest value). Oracle: specification (C's `strtod`, `strtol` and `strtoul`, ISO C17
    /// 7.22.1).
    #[test]
    fn signed_integers_read_with_their_radix_prefix_and_sign() {
        let run1 = |s: &str| -> Result<i32, Error> { wcstoi(s.chars()) };
        let run1_rad = |s: &str, radix: u32| -> Result<i32, Error> {
            wcstoi_opts(
                s.chars(),
                Options {
                    mradix: Some(radix),
                    ..Default::default()
                },
            )
        };
        assert_eq!(run1(""), Err(Error::Empty));
        assert_eq!(run1("   \n   "), Err(Error::Empty));
        assert_eq!(run1("0"), Ok(0));
        assert_eq!(run1("-0"), Ok(0));
        assert_eq!(run1("+0"), Ok(0));
        assert_eq!(run1("+00"), Ok(0));
        assert_eq!(run1("-00"), Ok(0));
        assert_eq!(run1("+0x00"), Ok(0));
        assert_eq!(run1("-0x00"), Ok(0));
        assert_eq!(run1("+-0"), Err(Error::InvalidChar));
        assert_eq!(run1("-+0"), Err(Error::InvalidChar));
        assert_eq!(run1("5"), Ok(5));
        assert_eq!(run1("-5"), Ok(-5));
        assert_eq!(run1("123"), Ok(123));
        assert_eq!(run1("+123"), Ok(123));
        assert_eq!(run1("-123"), Ok(-123));
        assert_eq!(run1("123"), Ok(123));
        assert_eq!(run1("+0x123"), Ok(291));
        assert_eq!(run1("-0x123"), Ok(-291));
        assert_eq!(run1("+0X123"), Ok(291));
        assert_eq!(run1("-0X123"), Ok(-291));
        assert_eq!(run1("+0123"), Ok(83));
        assert_eq!(run1("-0123"), Ok(-83));
        assert_eq!(run1("  345  "), Ok(345));
        assert_eq!(run1("  -345  "), Ok(-345));
        assert_eq!(run1("  x345"), Err(Error::InvalidChar));
        assert_eq!(run1("456x"), Ok(456));
        assert_eq!(run1("456 x"), Ok(456));
        assert_eq!(run1("99999999999999999999999"), Err(Error::Overflow));
        assert_eq!(run1("-99999999999999999999999"), Err(Error::Overflow));
        // This is subtle. "567" in base 8 is "375" in base 10. The final "8" is not converted.
        assert_eq!(run1_rad("5678", 8), Ok(375));
        let wrapped_narrow = Options {
            wrap_negatives: true,
            mradix: None,
        };
        assert_eq!(wcstoi_opts::<u8, _>("-255", wrapped_narrow), Ok(1));
        assert_eq!(
            wcstoi_opts::<u8, _>("-300", wrapped_narrow),
            Err(Error::Overflow)
        );

        min_and_max_read_back(i8::MIN, i8::MAX);
        min_and_max_read_back(i16::MIN, i16::MAX);
        min_and_max_read_back(i32::MIN, i32::MAX);
        min_and_max_read_back(i64::MIN, i64::MAX);
        min_and_max_read_back(u8::MIN, u8::MAX);
        min_and_max_read_back(u16::MIN, u16::MAX);
        min_and_max_read_back(u32::MIN, u32::MAX);
        min_and_max_read_back(u64::MIN, u64::MAX);
    }

    /// Verifies: REQ-SHELL-496. Technique: partition (signs and radixes read as unsigned, wrapped).
    /// Oracle: specification (C's `strtod`, `strtol` and `strtoul`, ISO C17 7.22.1).
    #[test]
    fn a_negative_unsigned_integer_wraps_when_asked() {
        let run1 = |s: &str| -> Result<u64, Error> {
            wcstoi_opts(
                s.chars(),
                Options {
                    wrap_negatives: true,
                    mradix: None,
                },
            )
        };
        let run1_rad = |s: &str, radix: u32| -> Result<u64, Error> {
            wcstoi_opts(
                s.chars(),
                Options {
                    wrap_negatives: true,
                    mradix: Some(radix),
                },
            )
        };
        assert_eq!(run1("-5"), Ok(negated_unsigned(5)));
        assert_eq!(run1(""), Err(Error::Empty));
        assert_eq!(run1("   \n   "), Err(Error::Empty));
        assert_eq!(run1("0"), Ok(0));
        assert_eq!(run1("-0"), Ok(0));
        assert_eq!(run1("+0"), Ok(0));
        assert_eq!(run1("+00"), Ok(0));
        assert_eq!(run1("-00"), Ok(0));
        assert_eq!(run1("+0x00"), Ok(0));
        assert_eq!(run1("-0x00"), Ok(0));
        assert_eq!(run1("+-0"), Err(Error::InvalidChar));
        assert_eq!(run1("-+0"), Err(Error::InvalidChar));
        assert_eq!(run1("5"), Ok(5));
        assert_eq!(run1("-5"), Ok(negated_unsigned(5)));
        assert_eq!(run1("123"), Ok(123));
        assert_eq!(run1("+123"), Ok(123));
        assert_eq!(run1("-123"), Ok(negated_unsigned(123)));
        assert_eq!(run1("123"), Ok(123));
        assert_eq!(run1("+0x123"), Ok(291));
        assert_eq!(run1("-0x123"), Ok(negated_unsigned(291)));
        assert_eq!(run1("+0X123"), Ok(291));
        assert_eq!(run1("-0X123"), Ok(negated_unsigned(291)));
        assert_eq!(run1("+0123"), Ok(83));
        assert_eq!(run1("-0123"), Ok(negated_unsigned(83)));
        assert_eq!(run1("  345  "), Ok(345));
        assert_eq!(run1("  -345  "), Ok(negated_unsigned(345)));
        assert_eq!(run1("  x345"), Err(Error::InvalidChar));
        assert_eq!(run1("456x"), Ok(456));
        assert_eq!(run1("456 x"), Ok(456));
        assert_eq!(run1("99999999999999999999999"), Err(Error::Overflow));
        assert_eq!(run1("-99999999999999999999999"), Err(Error::Overflow));
        // This is subtle. "567" in base 8 is "375" in base 10. The final "8" is not converted.
        assert_eq!(run1_rad("5678", 8), Ok(375));
    }

    /// Verifies: REQ-SHELL-496. Technique: partition (a minus with and without wrapping). Oracle:
    /// specification (C's `strtod`, `strtol` and `strtoul`, ISO C17 7.22.1).
    #[test]
    fn a_negative_unsigned_integer_is_refused_unless_wrapping_is_asked() {
        let run1 = |s: &str, opts: Options| -> Result<u64, Error> { wcstoi_opts(s, opts) };
        let mut opts = Options::default();
        assert_eq!(run1("-123", opts), Err(Error::InvalidChar));
        assert_eq!(run1("-0x123", opts), Err(Error::InvalidChar));
        assert_eq!(run1("-0", opts), Err(Error::InvalidChar));

        opts.wrap_negatives = true;
        assert_eq!(run1("-123", opts), Ok(negated_unsigned(123)));
        assert_eq!(run1("-0x123", opts), Ok(negated_unsigned(0x123)));
        assert_eq!(run1("-0", opts), Ok(0));
    }

    /// Verifies: REQ-SHELL-496. Technique: partition (a number followed by other text). Oracle:
    /// specification (C's `strtod`, `strtol` and `strtoul`, ISO C17 7.22.1).
    #[test]
    fn a_partial_read_says_how_many_characters_it_took() {
        let run1 = |s: &str| -> (i32, usize) {
            let mut consumed = 0;
            let value = wcstoi_partial(s, Options::default(), &mut consumed)
                .expect("Should have parsed an int");
            (value, consumed)
        };

        assert_eq!(run1("0"), (0, 1));
        assert_eq!(run1("-0"), (0, 2));
        assert_eq!(run1(" -1  "), (-1, 3));
        assert_eq!(run1(" +1  "), (1, 3));
        assert_eq!(run1("  345  "), (345, 5));
        assert_eq!(run1(" -345  "), (-345, 5));
        assert_eq!(run1("  0345  "), (229, 6));
        assert_eq!(run1("  +0345  "), (229, 7));
        assert_eq!(run1("  -0345  "), (-229, 7));
        assert_eq!(run1(" 0x345  "), (0x345, 6));
        assert_eq!(run1(" -0x345  "), (-0x345, 7));
        assert_eq!(run1("08"), (0, 1));
        assert_eq!(run1("0x"), (0, 1));
        assert_eq!(run1("0xx"), (0, 1));
    }

    /// Verifies: REQ-SHELL-496. Technique: partition (space around a number, text after it).
    /// Oracle: specification (C's `strtod`, `strtol` and `strtoul`, ISO C17 7.22.1).
    #[test]
    fn fish_wcstol_takes_surrounding_space_and_refuses_trailing_text() {
        assert_eq!(fish_wcstol(L!("0")), Ok(0));
        assert_eq!(fish_wcstol(L!("10")), Ok(10));
        assert_eq!(fish_wcstol(L!("  10")), Ok(10));
        assert_eq!(fish_wcstol(L!("  10  ")), Ok(10));
        assert_eq!(fish_wcstol(L!("-10")), Ok(-10));
        assert_eq!(fish_wcstol(L!("  +10  ")), Ok(10));
        assert_eq!(fish_wcstol(L!("10foo")), Err(Error::InvalidChar));
        assert_eq!(fish_wcstol(L!("10.5")), Err(Error::InvalidChar));
        assert_eq!(fish_wcstol(L!("10   x  ")), Err(Error::InvalidChar));
    }

    /// Verifies: REQ-SHELL-496. Technique: boundary (the values just past `i32`'s range). Oracle:
    /// specification (C's `strtod`, `strtol` and `strtoul`, ISO C17 7.22.1).
    #[test]
    fn fish_wcstoi_refuses_a_value_beyond_i32() {
        assert_eq!(fish_wcstoi(L!("0")), Ok(0));
        assert_eq!(wcstoi::<i8, _>("127"), Ok(127));
        assert_eq!(wcstoi::<i8, _>("300"), Err(Error::Overflow));
        assert_eq!(fish_wcstoi(L!("10")), Ok(10));
        assert_eq!(fish_wcstoi(L!("  10")), Ok(10));
        assert_eq!(fish_wcstoi(L!("  10  ")), Ok(10));
        assert_eq!(fish_wcstoi(L!("-10")), Ok(-10));
        assert_eq!(fish_wcstoi(L!("  +10  ")), Ok(10));
        assert_eq!(fish_wcstoi(L!("  2147483647  ")), Ok(2_147_483_647));
        assert_eq!(fish_wcstoi(L!("  2147483648  ")), Err(Error::Overflow));
        assert_eq!(fish_wcstoi(L!("  -2147483647  ")), Ok(-2_147_483_647));
        assert_eq!(fish_wcstoi(L!("  -2147483648  ")), Ok(-2_147_483_648));
        assert_eq!(fish_wcstoi(L!("  -2147483649  ")), Err(Error::Overflow));
        assert_eq!(fish_wcstoi(L!("10foo")), Err(Error::InvalidChar));
        assert_eq!(fish_wcstoi(L!("10.5")), Err(Error::InvalidChar));
    }

    /// Verifies: REQ-SHELL-496. Technique: error guessing (a minus, text after the number). Oracle:
    /// specification (C's `strtod`, `strtol` and `strtoul`, ISO C17 7.22.1).
    #[test]
    fn fish_wcstoul_refuses_a_minus_and_trailing_text() {
        assert_eq!(fish_wcstoul(L!("0")), Ok(0));
        assert_eq!(fish_wcstoul(L!("10")), Ok(10));
        assert_eq!(fish_wcstoul(L!(" +10")), Ok(10));
        assert_eq!(fish_wcstoul(L!("  -10")), Err(Error::InvalidChar));
        assert_eq!(fish_wcstoul(L!("  10  ")), Ok(10));
        assert_eq!(fish_wcstoul(L!("10foo")), Err(Error::InvalidChar));
        assert_eq!(fish_wcstoul(L!("10.5")), Err(Error::InvalidChar));
        assert_eq!(fish_wcstoul(L!("18446744073709551615")), Ok(u64::MAX));
    }
}

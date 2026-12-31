// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `crates/printf/src/fmt_fp/mod.rs`; its
//! conversion handed in as a style that holds the floating conversions
//! alone, in place of the `assert_matches` crate's assertion and the arm
//! no conversion reached; its names by atomos's rules, its items
//! documented, each conversion by `From` or `try_from` where one cannot
//! fail, the rounding of `%a`'s mantissa a function of its own, its digits
//! written by the standard library's hexadecimal, the precision of `%g`
//! adjusted without `unwrap`, enough decimal digits computed beyond the
//! precision for its rounding (fish computed too few and rounded some small
//! values the wrong way; a fault fish has too, mended), and its test module
//! last.
//!
//! The floating conversions of printf (ISO C 7.21.6.1p8): `%a`, `%e`, `%f`
//! and `%g`, in either case, and infinities and NaNs.

use std::cmp::min;
use std::fmt::Write;

use self::decimal::{DIGIT_WIDTH, Decimal, DigitLimit};
use super::locale::Locale;
use super::printf_impl::{Error, ModifierFlags, pad};

mod decimal;

/// The style a floating conversion writes its value in (ISO C 7.21.6.1p8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FloatingStyle {
    /// `a` and `A`: in hexadecimal, one digit before the point, and the
    /// exponent of two after a `p`.
    Hexadecimal,
    /// `e`, `f` and `g`, and their capitals: in decimal, in the style given.
    Decimal(DecimalStyle),
}

/// The style a decimal floating conversion writes its digits in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecimalStyle {
    /// `e` and `E`: `d.ddde+dd`, the precision the digits after the point.
    Exponent,
    /// `f` and `F`: `ddd.ddd`, the precision the digits after the point.
    Fixed,
    /// `g` and `G`: the style of `f` or `e`, as the exponent asks, the
    /// precision the significant digits, the trailing zeros removed.
    General,
}

/// A floating conversion: the style it writes, and the case of its letter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FloatingConversion {
    /// The style.
    pub(crate) style: FloatingStyle,
    /// Whether the conversion's letter is lower case, which writes `inf`,
    /// `nan`, the exponent's letter and the hexadecimal digits in lower
    /// case too.
    pub(crate) lower: bool,
}

// Number of binary digits in the mantissa, including any implicit 1.
const MANTISSA_BITS: usize = f64::MANTISSA_DIGITS as usize;

// The number of hex digits in the mantissa after the decimal: -1 for the
// leading 1 bit (%a normalises to the range [1, 2)), then divided by 4,
// rounding up.
const MANTISSA_HEX_DIGITS: usize = (MANTISSA_BITS - 1).div_ceil(4);

/// 2 to the power of the mantissa's bits after the point, 52: the factor
/// that makes the fraction of a mantissa in [1, 2] the whole number of its
/// [`MANTISSA_HEX_DIGITS`] hexadecimal digits.
const TWO_TO_THE_FRACTION_BITS: f64 = 4_503_599_627_370_496.0;

/// The decimal digits computed beyond those a precision asks for, so that
/// the digits a shift cuts off cannot change the rounding: a third of the
/// mantissa's bits and eight more, musl's `fmt_fp` formula with a double's
/// 53 bits (musl counts its `long double`'s).
const GUARD_DIGITS: usize = MANTISSA_BITS / 3 + 8;

// Break a floating point number into a normalised fraction and a power of 2.
// The fraction's magnitude will either be 0, or in the range [1/2, 1).
// We have value = frac * 2^exp.
fn frexp(x: f64) -> (f64, i32) {
    const EXPLICIT_MANTISSA_BITS: u32 = f64::MANTISSA_DIGITS - 1;
    const EXPONENT_BIAS: i32 = 1023;
    let mut i = x.to_bits();
    let ee = ((i >> EXPLICIT_MANTISSA_BITS) & 0x7ff) as i32; // exponent
    if ee == 0 {
        if x == 0.0 {
            (x, 0)
        } else {
            // Subnormal. Scale up.
            let (fraction, exponent) = frexp(x * 2.0f64.powi(64));
            (fraction, exponent - 64)
        }
    } else if ee == 0x7ff {
        // Inf or NaN.
        (x, 0)
    } else {
        // Normal.
        // The mantissa is conceptually in the range [1, 2), but we want to
        // return it in the range [1/2, 1); remove the exponent bias but increase the
        // exponent by 1.
        let exponent = ee - (EXPONENT_BIAS - 1);
        // Set the exponent to -1, so we are in the range [1/2, 1).
        i &= 0x800f_ffff_ffff_ffff;
        i |= (EXPONENT_BIAS as u64 - 1) << EXPLICIT_MANTISSA_BITS;
        (f64::from_bits(i), exponent)
    }
}

// Return floor of log base 10 of an unsigned value.
// The log base 10 of 0 is treated as 0, for convenience.
fn log10u(x: u32) -> i32 {
    if x >= 1_000_000_000 {
        return 9;
    }
    let mut result = 0;
    let mut prod = 10;
    while prod <= x {
        result += 1;
        prod *= 10;
    }
    result
}

// Returns the number of trailing decimal zeros in the given value.
// If the value is 0, return 9.
fn trailing_decimal_zeros(mut d: u32) -> i32 {
    if d == 0 {
        return 9;
    }
    let mut zeros = 0;
    while d % 10 == 0 {
        zeros += 1;
        d /= 10;
    }
    zeros
}

/// A helper type to store common formatting parameters.
struct FormatParams<'a, W: Write> {
    // The receiver of formatted output.
    f: &'a mut W,

    // Width of the output.
    width: usize,

    // Precision of the output. This defaults to 6.
    prec: usize,

    // Whether the precision was explicitly set.
    had_prec: bool,

    // Flags to control formatting options.
    flags: ModifierFlags,

    // The locale to apply.
    locale: &'a Locale,

    // The initial prefix such as sign or space. Not used for hex.
    prefix: &'static str,

    // Whether our conversion specifier was lowercase.
    lower: bool,

    // A buffer to use for temporary storage.
    buffer: &'a mut String,
}

/// Formats a floating-point number `y` into a provided writer `f` with specified formatting options.
///
/// # Parameters
/// - `f`: The receiver of formatted output.
/// - `y`: The value to format.
/// - `width`: The minimum width of the formatted string. If the result is shorter, it will be padded.
/// - `prec`: The precision, i.e., the number of digits after the decimal point, or None if not given.
/// - `flags`: `ModifierFlags` to control formatting options.
/// - `locale`: The locale.
/// - `conversion`: The style and the case of the conversion: 'e', 'f', 'g', 'a', 'E', 'F', 'G', 'A'.
/// - `buffer`: A buffer to use for temporary storage.
///
/// # Returns
/// A `Result` which is `Ok` containing the number of bytes written on success, or an `Error`.
#[expect(
    clippy::too_many_arguments,
    reason = "a directive's parts, each handed on as printf read it: the value, its width, precision and flags, \
              the locale, the conversion and the storage the caller shares"
)]
pub(crate) fn format_float(
    f: &mut impl Write,
    y: f64,
    width: usize,
    prec: Option<usize>,
    flags: ModifierFlags,
    locale: &Locale,
    conversion: FloatingConversion,
    buffer: &mut String,
) -> Result<usize, Error> {
    let prefix = match (y.is_sign_negative(), flags.mark_pos, flags.pad_pos) {
        (true, _, _) => "-",
        (false, true, _) => "+",
        (false, false, true) => " ",
        (false, false, false) => "",
    };

    // "If the precision is missing, it is taken as 6" (except for %a and %A, which care about a missing precision).
    let had_prec = prec.is_some();
    let prec = prec.unwrap_or(6);

    let params = FormatParams {
        f,
        width,
        prec,
        had_prec,
        flags,
        locale,
        prefix,
        lower: conversion.lower,
        buffer,
    };

    // Handle infinities and NaNs.
    if !y.is_finite() {
        return format_nonfinite(y, params);
    }

    // Handle hex formatting.
    let style = match conversion.style {
        FloatingStyle::Hexadecimal => return format_a(y, params),
        FloatingStyle::Decimal(style) => style,
    };

    // As an optimisation, allow the precision to limit the number of digits we compute: the
    // digits the precision asks for and GUARD_DIGITS beyond them, in our base, rounded up, as
    // musl counts them. Each shift that cuts the digits off loses less than a unit of the last
    // one kept, so the guard keeps those losses below the digit the rounding reads (fish kept
    // one digit of our base beyond the precision, and rounded some values the wrong way).
    // For 'f'/'F', precision is after the decimal; for others it is total number of digits.
    let needed = prec.saturating_add(GUARD_DIGITS) / usize::from(DIGIT_WIDTH) + 1;
    let prec_limit = match style {
        DecimalStyle::Fixed => DigitLimit::Fractional(needed),
        DecimalStyle::Exponent | DecimalStyle::General => DigitLimit::Total(needed),
    };

    // Construct our digits.
    let mut decimal = Decimal::new(y, prec_limit);

    // Compute the number of desired fractional digits - possibly negative.
    let mut desired_frac_digits: i32 = prec.try_into().map_err(|_| Error::Overflow)?;
    if matches!(style, DecimalStyle::Exponent | DecimalStyle::General) {
        // For 'e' and 'E', the precision is the number of digits after the decimal point.
        // We are going to divide by 10^e, so adjust desired_frac_digits accordingly.
        // Note that e10 may be negative, so guard against overflow in the positive direction.
        let e10 = decimal.exponent();
        desired_frac_digits = desired_frac_digits.saturating_sub(e10);
    }
    if style == DecimalStyle::General && prec != 0 {
        desired_frac_digits -= 1;
    }
    decimal.round_to_fractional_digits(desired_frac_digits);

    match style {
        DecimalStyle::Exponent => format_e_f(&mut decimal, params, true),
        DecimalStyle::Fixed => format_e_f(&mut decimal, params, false),
        DecimalStyle::General => format_g(&mut decimal, params),
    }
}

// Format a non-finite float.
fn format_nonfinite(y: f64, params: FormatParams<'_, impl Write>) -> Result<usize, Error> {
    let FormatParams {
        f,
        width,
        flags,
        prefix,
        lower,
        ..
    } = params;
    let s = match (y.is_nan(), lower) {
        (true, true) => "nan",
        (true, false) => "NAN",
        (false, true) => "inf",
        (false, false) => "INF",
    };
    let unpadded_width = s.len() + prefix.len();
    if !flags.left_adj {
        pad(f, ' ', width, unpadded_width)?;
    }
    f.write_str(prefix)?;
    f.write_str(s)?;
    if flags.left_adj {
        pad(f, ' ', width, unpadded_width)?;
    }
    Ok(width.max(unpadded_width))
}

/// Formats a floating-point number `y` as hex (%a/%A).
///
/// # Parameters
/// - `y`: The value to format. This is always finite.
/// - `params`: Params controlling formatting.
///
/// # Returns
/// A `Result` which is `Ok` containing the number of bytes written on success, or an `Error`.
fn format_a(mut y: f64, params: FormatParams<'_, impl Write>) -> Result<usize, Error> {
    debug_assert!(y.is_finite());
    let negative = y.is_sign_negative();
    y = y.abs();

    let FormatParams {
        f,
        width,
        had_prec,
        prec,
        flags,
        locale,
        lower,
        buffer,
        ..
    } = params;

    let (mut y, mut e2) = frexp(y);

    // normalise to range [1, 2), or 0.0.
    if y != 0.0 {
        y *= 2.0;
        e2 -= 1;
    }

    let prefix = if lower {
        match (negative, flags.mark_pos, flags.pad_pos) {
            (true, _, _) => "-0x",
            (false, true, _) => "+0x",
            (false, false, true) => " 0x",
            (false, false, false) => "0x",
        }
    } else {
        match (negative, flags.mark_pos, flags.pad_pos) {
            (true, _, _) => "-0X",
            (false, true, _) => "+0X",
            (false, false, true) => " 0X",
            (false, false, false) => "0X",
        }
    };

    if had_prec && prec < MANTISSA_HEX_DIGITS {
        y = round_mantissa(y, negative, prec);
    }
    let estr = format!(
        "{}{}{}",
        if lower { 'p' } else { 'P' },
        if e2 < 0 { '-' } else { '+' },
        e2.unsigned_abs()
    );

    // The mantissa, 0 or in [1, 2] (rounding may carry it to 2), as its
    // leading digit and the 52 bits after the point, which are exact: a
    // double holds 53 bits. The digits after the point are those bits in
    // hexadecimal by the standard library, the zeros that end them cut.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "y lies in [0, 2], the mantissa made positive above: its whole part is 0, 1 or 2, and its fraction times 2^52 a whole number below 2^52"
    )]
    let (leading, fraction) = (y as u8, ((y - y.floor()) * TWO_TO_THE_FRACTION_BITS) as u64);
    let body = buffer;
    write!(body, "{leading}")?;
    let fraction_digits = if lower {
        format!("{fraction:0MANTISSA_HEX_DIGITS$x}")
    } else {
        format!("{fraction:0MANTISSA_HEX_DIGITS$X}")
    };
    let fraction_digits = fraction_digits.trim_end_matches('0');
    if !fraction_digits.is_empty() || (had_prec && prec > 0) || flags.alt_form {
        body.push(locale.decimal_point);
    }
    body.push_str(fraction_digits);

    let mut body_exp_len = body.len() + estr.len();
    if had_prec && prec > 0 {
        // +2 for leading digit and decimal.
        let len_with_prec = prec.checked_add(2 + estr.len()).ok_or(Error::Overflow)?;
        body_exp_len = body_exp_len.max(len_with_prec);
    }

    let prefix_len = prefix.len();
    let unpadded_width = prefix_len
        .checked_add(body_exp_len)
        .ok_or(Error::Overflow)?;

    // Pad on the left with spaces to the desired width?
    if !flags.left_adj && !flags.zero_pad {
        pad(f, ' ', width, unpadded_width)?;
    }

    // Output any prefix.
    f.write_str(prefix)?;

    // Pad after the prefix with zeros to the desired width?
    if !flags.left_adj && flags.zero_pad {
        pad(f, '0', width, unpadded_width)?;
    }

    // Output the actual value.
    f.write_str(body)?;

    // Pad the body with zeros on the right (reflecting precision)?
    pad(f, '0', body_exp_len - estr.len() - body.len(), 0)?;

    // Output the exponent.
    f.write_str(&estr)?;

    // Pad on the right with spaces to the desired width?
    if flags.left_adj {
        pad(f, ' ', width, prefix_len + body_exp_len)?;
    }
    Ok(width.max(unpadded_width))
}

/// The mantissa `y`, in [1, 2) or 0, rounded to `prec` hexadecimal digits after
/// the point -- fewer than it has -- as the rounding mode rounds a value
/// of its sign.
fn round_mantissa(mut y: f64, negative: bool, prec: usize) -> f64 {
    // Decide how many least-significant bits to round off the mantissa.
    let desired_bits = prec * 4;
    let bits_to_round = MANTISSA_BITS - 1 - desired_bits;
    debug_assert!(bits_to_round > 0 && bits_to_round < MANTISSA_BITS);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        reason = "fewer than the mantissa's 53 bits, as asserted the line before"
    )]
    let round = 2.0f64.powi(bits_to_round as i32);
    if negative {
        y = -y;
        y -= round;
        y += round;
        y = -y;
    } else {
        y += round;
        y -= round;
    }
    y
}

/// Formats a floating-point number in formats %e/%E/%f/%F.
///
/// # Parameters
/// - `digits`: The extracted digits of the value.
/// - `params`: Params controlling formatting.
/// - `is_e`: If true, the conversion specifier is 'e' or 'E', otherwise 'f' or 'F'.
fn format_e_f(
    decimal: &mut Decimal,
    params: FormatParams<'_, impl Write>,
    is_e: bool,
) -> Result<usize, Error> {
    let FormatParams {
        f,
        width,
        prec,
        flags,
        locale,
        prefix,
        lower,
        buffer,
        ..
    } = params;

    // Exponent base 10.
    let e10 = decimal.exponent();

    // Compute an exponent string for 'e' / 'E'.
    let estr = if is_e {
        // "The exponent always contains at least two digits."
        let sign = if e10 < 0 { '-' } else { '+' };
        let letter = if lower { 'e' } else { 'E' };
        format!("{}{}{:02}", letter, sign, e10.unsigned_abs())
    } else {
        // No exponent for 'f' / 'F'.
        String::new()
    };

    // Compute the body length.
    // For 'f' / 'F' formats, the precision is after the decimal point, so a positive exponent
    // will increase the body length. We also must consider insertion of separators.
    // Note the body length must be correct, as it is used to compute the width.
    let integer_len = if is_e {
        1
    } else {
        // The digits before the point: one, and as many more as a positive
        // exponent says.
        let mut len = 1 + usize::try_from(e10).unwrap_or(0);
        if flags.grouped {
            len += locale.separator_count(len);
        }
        len
    };
    let decimal_len = usize::from(prec > 0 || flags.alt_form);
    let body_len = integer_len + decimal_len + prec + estr.len();

    let prefix_len = prefix.len();
    // Emit the prefix and any padding.
    if !flags.left_adj && !flags.zero_pad {
        pad(f, ' ', width, prefix_len + body_len)?;
    }
    f.write_str(prefix)?;
    if !flags.left_adj && flags.zero_pad {
        pad(f, '0', width, prefix_len + body_len)?;
    }

    if is_e {
        format_mantissa_e(decimal, prec, flags, locale, f, buffer)?;
        // Emit the exponent.
        f.write_str(&estr)?;
    } else {
        format_mantissa_f(decimal, prec, flags, locale, f, buffer)?;
    }
    if flags.left_adj && !flags.zero_pad {
        pad(f, ' ', width, prefix_len + body_len)?;
    }
    Ok(width.max(prefix_len + body_len))
}

/// Formats a floating point number in "g" / "G" form.
///
/// # Parameters
/// - `digits`: The extracted digits of the value.
/// - `params`: Params controlling formatting.
fn format_g(
    decimal: &mut Decimal,
    mut params: FormatParams<'_, impl Write>,
) -> Result<usize, Error> {
    // "If the precision is zero, it is treated as 1."
    params.prec = params.prec.max(1);

    // "Style e is used if the exponent from its conversion is less than -4 or greater than or equal to the precision."
    let use_style_e;
    let e10 = decimal.exponent();
    let e10mag = e10.unsigned_abs() as usize;
    if e10 < -4 || (e10 >= 0 && e10mag >= params.prec) {
        use_style_e = true;
        params.prec -= 1;
    } else {
        use_style_e = false;
        params.prec -= 1;
        // prec -= e10. Neither bound is reached: the precision is at most
        // i32::MAX and a negative e10 at least -4 (added), and a positive
        // e10 is below the precision (subtracted).
        params.prec = if e10 < 0 {
            params.prec.saturating_add(e10mag)
        } else {
            params.prec.saturating_sub(e10mag)
        };
    }
    if !params.flags.alt_form {
        // Count trailing zeros in last place.
        let trailing_zeros = trailing_decimal_zeros(decimal.last().unwrap_or(0));
        let mut computed_prec = decimal.fractional_digit_count() - trailing_zeros;
        if use_style_e {
            computed_prec += e10;
        }
        // A negative count of digits is none.
        params.prec = params.prec.min(usize::try_from(computed_prec).unwrap_or(0));
    }
    format_e_f(decimal, params, use_style_e)
}

// Helper to format the mantissa of a floating point number in "e" / "E" form.
fn format_mantissa_e(
    decimal: &Decimal,
    prec: usize,
    flags: ModifierFlags,
    locale: &Locale,
    f: &mut impl Write,
    buffer: &mut String,
) -> Result<(), Error> {
    let mut prec_left = prec;
    // The decimal may be empty, so ensure we loop at least once.
    for d in 0..decimal.len_i32().max(1) {
        let digit = if d < decimal.len_i32() { decimal[d] } else { 0 };
        let min_width = if d > 0 { usize::from(DIGIT_WIDTH) } else { 1 };
        buffer.clear();
        write!(buffer, "{digit:0min_width$}")?;
        let mut s = buffer.as_str();
        if d == 0 {
            // First digit. Emit it, and likely also a decimal point.
            f.write_str(&s[..1])?;
            s = &s[1..];
            if prec_left > 0 || flags.alt_form {
                f.write_char(locale.decimal_point)?;
            }
        }
        let outlen = s.len().min(prec_left);
        f.write_str(&s[..outlen])?;
        prec_left -= outlen;
        if prec_left == 0 {
            break;
        }
    }
    // Emit trailing zeros for excess precision.
    pad(f, '0', prec_left, 0)?;
    Ok(())
}

// Helper to format the mantissa of a floating point number in "f" / "F" form.
fn format_mantissa_f(
    decimal: &mut Decimal,
    prec: usize,
    flags: ModifierFlags,
    locale: &Locale,
    f: &mut impl Write,
    buffer: &mut String,
) -> Result<(), Error> {
    // %f conversions (almost) always have at least one digit before the decimal,
    // so ensure that the radix is not-negative and the decimal covers the radix.
    while decimal.radix < 0 {
        decimal.push_front(0);
    }
    while decimal.len_i32() <= decimal.radix {
        decimal.push_back(0);
    }

    // Emit digits before the decimal.
    // We may need thousands grouping here (but for no other floating point types).
    let do_grouping = flags.grouped && locale.thousands_sep.is_some();
    for d in 0..=decimal.radix {
        let min_width = if d > 0 { usize::from(DIGIT_WIDTH) } else { 1 };
        if do_grouping {
            // Emit into our buffer so we can later apply thousands grouping.
            write!(buffer, "{:0width$}", decimal[d], width = min_width)?;
        } else {
            // Write digits directly.
            write!(f, "{:0width$}", decimal[d], width = min_width)?;
        }
    }
    if do_grouping {
        f.write_str(&locale.apply_grouping(buffer))?;
    }

    // Emit decimal point.
    if prec != 0 || flags.alt_form {
        f.write_char(locale.decimal_point)?;
    }
    // Emit prec digits after the decimal, stopping if we run out.
    let mut prec_left: usize = prec;
    for d in (decimal.radix + 1)..decimal.len_i32() {
        if prec_left == 0 {
            break;
        }
        let (digit, digit_width) = (decimal[d], usize::from(DIGIT_WIDTH));
        let max_digits = min(digit_width, prec_left);
        buffer.clear();
        write!(buffer, "{digit:0digit_width$}")?;
        f.write_str(&buffer[..max_digits])?;
        prec_left -= max_digits;
    }
    // Emit trailing zeros for excess precision.
    pad(f, '0', prec_left, 0)?;
    Ok(())
}

#[cfg(test)]
mod tests;

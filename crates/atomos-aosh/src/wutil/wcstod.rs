// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/wutil/wcstod.rs`; its crate paths renamed to
//! atomos's crates; the test's x87 exemption cut; its names, errors,
//! documentation and tests by atomos's rules, the tests' cases laid out as
//! tables by topic.

use atomos_aosh_widestring::IntoCharIter;

use super::Error;
use super::hex_float;

/// Parse a decimal float from a sequence of characters.
/// Return the parsed float, and (on success) the number of characters consumed.
fn parse_dec_float<I>(chars: I, decimal_separator: char, consumed: &mut usize) -> Option<f64>
where
    I: Iterator<Item = char>,
{
    // This uses Rust's native float parsing and a temporary string.
    // The EBNF grammar is at https://doc.rust-lang.org/std/primitive.f64.html#method.from_str
    // Note it is case-insensitive and we replace the decimal separator with a period.
    let mut s = String::new();
    let mut chars = chars.peekable();
    if let Some(sign) = chars.next_if(|c| ['-', '+'].contains(c)) {
        s.push(sign);
    }
    if chars.peek().is_some_and(char::is_ascii_alphabetic) {
        return parse_inf_nan(chars, s.as_bytes().first().copied(), consumed);
    }

    while let Some(c) = chars.next_if(char::is_ascii_digit) {
        s.push(c);
    }
    if chars.next_if(|c| *c == decimal_separator).is_some() {
        s.push('.'); // Replace decimal separator with a period.
        while let Some(c) = chars.next_if(char::is_ascii_digit) {
            s.push(c);
        }
    }

    // Note that for a string like "5e", we should just parse the "5" out
    // and leave the "e" as remaining in the string. So we require at least
    // one digit after the decimal separator. Keep track of how many we have,
    // and the length before.
    let len_before_exp = s.len();
    if let Some(exponent_mark) = chars.next_if(|c| ['E', 'e'].contains(c)) {
        s.push(exponent_mark);
        if let Some(sign) = chars.next_if(|c| matches!(c, '+' | '-')) {
            s.push(sign);
        }
        let mut saw_exp_digit = false;
        while let Some(c) = chars.next_if(char::is_ascii_digit) {
            saw_exp_digit = true;
            s.push(c);
        }
        if !saw_exp_digit {
            // We didn't see any digits after the exponent.
            // Roll back to the length before the exponent.
            s.truncate(len_before_exp);
        }
    }
    let value = s.parse::<f64>().ok()?;
    // Note: this is the number of chars because only ASCII is recognized.
    // XXX: This assumption only holds if decimal_separator is also ASCII!
    *consumed = s.len();
    Some(value)
}

/// Reads `nan`, `inf` or `infinity`, in any case, from `chars`, which
/// follow the sign `sign` (none, or the byte of `+` or `-`), and adds the
/// characters it took, the sign's among them, to `consumed`.
///
/// The value, or none where no such word stands.
#[cold]
#[inline(never)]
fn parse_inf_nan(
    chars: impl Iterator<Item = char>,
    sign: Option<u8>,
    consumed: &mut usize,
) -> Option<f64> {
    let mut chars = chars
        .take_while(char::is_ascii)
        .map(|c| c.to_ascii_lowercase() as u8);
    let (count, negative) = match sign {
        None => (3, false),
        Some(b'-') => (4, true),
        _ => (4, false),
    };
    let word = [chars.next()?, chars.next()?, chars.next()?];
    if word == *b"nan" {
        *consumed += count;
        if !negative {
            return Some(f64::NAN);
        }
        // LLVM understands this and returns f64::from_bits(0xFFF8000000000000) directly
        return Some(f64::NAN.copysign(-1.0));
    }
    if word == *b"inf" {
        *consumed += count;
        // "xyz".chars().all(..) inlines nicely while "xyz".chars().eq(chars.take(3)) doesn't.
        if b"inity".iter().all(|c| Some(*c) == chars.next()) {
            *consumed += 5;
        }
        if !negative {
            return Some(f64::INFINITY);
        }
        return Some(f64::NEG_INFINITY);
    }
    None
}

fn wcstod_inner<I>(
    mut chars: I,
    decimal_separator: char,
    consumed: &mut usize,
) -> Result<f64, Error>
where
    I: Iterator<Item = char> + Clone,
{
    let mut whitespace_skipped = 0;
    // Skip leading whitespace.
    loop {
        match chars.clone().next() {
            Some(c) if c.is_whitespace() => {
                whitespace_skipped += 1;
                chars.next();
            }
            None => {
                *consumed = 0;
                return Err(Error::Empty);
            }
            _ => break,
        }
    }

    // If it's a hex float, parse it.
    if is_hex_float(chars.clone()) {
        return if let Ok((f, length)) = hex_float::parse_hex_float(chars, decimal_separator) {
            *consumed = whitespace_skipped + length;
            Ok(f)
        } else {
            Err(Error::InvalidChar)
        };
    }

    let Some(val) = parse_dec_float(chars.clone(), decimal_separator, consumed) else {
        *consumed = 0;
        return Err(Error::InvalidChar);
    };

    // Rust's float parsing does not return overflow errors; instead it just returns +/- infinity.
    // Check to see if the first character is a digit or the decimal; if so that indicates overflow.
    // The leading white space is skipped above: the first character is the number's.
    if val.is_infinite()
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_digit() || c == decimal_separator)
    {
        return Err(Error::Overflow);
    }
    *consumed += whitespace_skipped;
    Ok(val)
}

/// Parses a 64-bit floating point number.
///
/// Leading whitespace and trailing characters are ignored. The parsed
/// floating point number is returned; an input that holds none is refused
/// (below).
///
/// The `decimal_separator` parameter is used to specify the decimal separator.
/// '.' is a normal default.
///
/// The `consumed` parameter is used to return the number of characters
/// consumed, similar to the "end" parameter to strtod.
/// This is only meaningful if parsing succeeds.
///
/// # Errors
///
/// [`Error::Empty`] for an input of white space alone, [`Error::InvalidChar`]
/// where no number begins after it, and [`Error::Overflow`] if the value is
/// too large in magnitude.
pub fn wcstod<Chars>(
    input: Chars,
    decimal_separator: char,
    consumed: &mut usize,
) -> Result<f64, Error>
where
    Chars: IntoCharIter,
{
    wcstod_inner(input.chars(), decimal_separator, consumed)
}

/// Check if a character iterator appears to be a hex float.
/// That is, an optional + or -, followed by 0x or 0X, and a hex digit.
pub fn is_hex_float<Chars: Iterator<Item = char>>(mut chars: Chars) -> bool {
    match chars.next() {
        Some('+' | '-') => {
            if chars.next() != Some('0') {
                return false;
            }
        }
        Some('0') => (),
        _ => return false,
    }
    match chars.next() {
        Some('x' | 'X') => (),
        _ => return false,
    }
    match chars.next() {
        Some(c) => c.is_ascii_hexdigit(),
        None => false,
    }
}

/// Like [`wcstod()`], but allows underscore separators. Leading, trailing, and multiple underscores
/// are allowed, as are underscores next to decimal (`.`), exponent (`E`/`e`/`P`/`p`), and
/// hexadecimal (`X`/`x`) delimiters. This consumes trailing underscores -- `consumed` will include
/// the last underscore which is legal to include in a parse (according to the above rules).
/// Free-floating leading underscores (`"_ 3"`) are not allowed and will result in a no-parse.
/// Underscores are not allowed before or inside of `"infinity"` or `"nan"` input. Trailing
/// underscores after `"infinity"` or `"nan"` are not consumed.
///
/// # Errors
///
/// As [`wcstod()`]'s, and [`Error::Empty`] where white space follows the
/// leading underscores.
pub fn wcstod_underscores<Chars>(s: Chars, consumed: &mut usize) -> Result<f64, Error>
where
    Chars: IntoCharIter,
{
    // TODO: integrate underscore skipping into parse_dec_float?
    let mut chars = s.chars().peekable();

    let mut leading_whitespace = 0;
    // Skip leading whitespace.
    while let Some(c) = chars.peek() {
        if c.is_ascii_whitespace() {
            leading_whitespace += 1;
            chars.next();
        } else {
            break;
        }
    }

    // Detect "infinity" and "nan" case-insensitively.
    {
        // Skip leading underscores.
        let mut inf_nan_chars = chars.clone();
        while inf_nan_chars.peek() == Some(&'_') {
            inf_nan_chars.next();
        }
        // Skip at most one leading sign.
        if matches!(inf_nan_chars.peek(), Some('+' | '-')) {
            inf_nan_chars.next();
        }

        // Look for characters leading "infinity" or "nan", case-insensitive.
        if matches!(inf_nan_chars.next(), Some('i' | 'I' | 'n' | 'N')) {
            // We think it's inf or nan, so use the parser without underscores.
            // Note that leading underscores will now trigger an error.
            let f = wcstod_inner(chars, '.', consumed)?;
            *consumed += leading_whitespace;
            return Ok(f);
        }
    }

    // Parse with an iterator which filters out underscores.
    let chars_without_underscores = chars.clone().filter(|&c| c != '_');

    // No spaces allowed after underscores.
    if chars_without_underscores
        .clone()
        .next()
        .is_some_and(char::is_whitespace)
    {
        return Err(Error::Empty);
    }

    let mut non_uscores_consumed = 0;
    let f = wcstod_inner(chars_without_underscores, '.', &mut non_uscores_consumed)?;

    // We consumed non_underscores_consumed characters, skipping underscores.
    // Count how many we skipped. Also skip trailing underscores.
    let mut remaining_chars = non_uscores_consumed;
    let consumed_chars_with_uscores = chars
        .take_while(|&c| {
            if c == '_' {
                true
            } else if remaining_chars > 0 {
                remaining_chars -= 1;
                true
            } else {
                false
            }
        })
        .count();
    *consumed = leading_whitespace + consumed_chars_with_uscores;
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::{Error, wcstod, wcstod_underscores};

    /// Inputs each read whole as the float nearest to it (fish's cases).
    const NEAREST: [(&str, Result<f64, Error>); 177] = [
        ("12.345e19", Ok(12.345e19)),
        ("-.1e+9", Ok(-0.1e+9)),
        (".125", Ok(0.125)),
        ("1e20", Ok(1e20)),
        ("5.9e-76", Ok(5.9e-76)),
        ("42.0000000000000000001", Ok(42.000_000_000_000_000_000_1)),
        ("42.00000000000000000001", Ok(42.000_000_000_000_000_000_01)),
        ("42.000000000000000000001", Ok(42.000_000_000_000_000_000_001)),
        ("179769313486231570814527423731704356798070567525844996598917476803157260780028538760589558632766878171540458953514382464234321326889464182768467546703537516986049910576551282076245490090389328944075868508455133942304583236903222948165808559332123348274797826204144723168738177180919299881250404026184124858368", Ok(179_769_313_486_231_570_814_527_423_731_704_356_798_070_567_525_844_996_598_917_476_803_157_260_780_028_538_760_589_558_632_766_878_171_540_458_953_514_382_464_234_321_326_889_464_182_768_467_546_703_537_516_986_049_910_576_551_282_076_245_490_090_389_328_944_075_868_508_455_133_942_304_583_236_903_222_948_165_808_559_332_123_348_274_797_826_204_144_723_168_738_177_180_919_299_881_250_404_026_184_124_858_368.000_000)),
        ("1", Ok(1_f64)),
        ("1.1", Ok(1.1)),
        ("1.1e1", Ok(1.1e1)),
        ("1234.1234", Ok(1234.1234)),
        ("1234.12345678", Ok(1_234.123_456_78)),
        ("1234.123456789012", Ok(1_234.123_456_789_012)),
        ("1e0", Ok(1.0)),
        ("17976931348623157e292", Ok(1.797_693_134_862_315_7E+308)),
        ("17976931348623158e292", Ok(1.797_693_134_862_315_8E+308)),
        ("1e1", Ok(10.0)),
        ("1e2", Ok(100.0)),
        ("10141204801825834086073718800384e0", Ok(10_141_204_801_825_834_086_073_718_800_384.0)),
        ("1014120480182583464902367222169599999e-5", Ok(10_141_204_801_825_834_086_073_718_800_384.0)),
        ("1014120480182583464902367222169600001e-5", Ok(10_141_204_801_825_835_211_973_625_643_008.0)),
        ("10141204801825834649023672221696e0", Ok(10_141_204_801_825_835_211_973_625_643_008.0)),
        ("10141204801825835211973625643008e0", Ok(10_141_204_801_825_835_211_973_625_643_008.0)),
        ("12345e0", Ok(12345.0)),
        ("12345e1", Ok(123_450.0)),
        ("12345e2", Ok(1_234_500.0)),
        ("12345678901234e0", Ok(12_345_678_901_234.0)),
        ("12345678901234e1", Ok(123_456_789_012_340.0)),
        ("12345678901234e2", Ok(1_234_567_890_123_400.0)),
        ("123456789012345e0", Ok(123_456_789_012_345.0)),
        ("123456789012345e1", Ok(1_234_567_890_123_450.0)),
        ("123456789012345e2", Ok(12_345_678_901_234_500.0)),
        ("123456789012345e-1", Ok(123_456_789_012_345e-1)),
        ("123456789012345e-2", Ok(123_456_789_012_345e-2)),
        ("123456789012345e20", Ok(123_456_789_012_345e20)),
        ("123456789012345e-20", Ok(123_456_789_012_345e-20)),
        ("123456789012345e22", Ok(123_456_789_012_345e22)),
        ("123456789012345e-22", Ok(123_456_789_012_345e-22)),
        ("123456789012345e23", Ok(123_456_789_012_345e23)),
        ("123456789012345e-23", Ok(123_456_789_012_345e-23)),
        ("123456789012345e-25", Ok(123_456_789_012_345e-25)),
        ("123456789012345e35", Ok(123_456_789_012_345e35)),
        ("123456789012345e36", Ok(123_456_789_012_345e36)),
        ("123456789012345e37", Ok(123_456_789_012_345e37)),
        ("123456789012345e39", Ok(123_456_789_012_345e39)),
        ("123456789012345e-39", Ok(123_456_789_012_345e-39)),
        ("123456789012345e-5", Ok(123_456_789_012_345e-5)),
        ("12345678901234e-1", Ok(12_345_678_901_234e-1)),
        ("12345678901234e-2", Ok(12_345_678_901_234e-2)),
        ("12345678901234e20", Ok(12_345_678_901_234e20)),
        ("12345678901234e-20", Ok(12_345_678_901_234e-20)),
        ("12345678901234e22", Ok(12_345_678_901_234e22)),
        ("12345678901234e-22", Ok(12_345_678_901_234e-22)),
        ("12345678901234e23", Ok(12_345_678_901_234e23)),
        ("12345678901234e-23", Ok(12_345_678_901_234e-23)),
        ("12345678901234e-25", Ok(12_345_678_901_234e-25)),
        ("12345678901234e30", Ok(12_345_678_901_234e30)),
        ("12345678901234e31", Ok(12_345_678_901_234e31)),
        ("12345678901234e32", Ok(12_345_678_901_234e32)),
        ("12345678901234e35", Ok(12_345_678_901_234e35)),
        ("12345678901234e36", Ok(12_345_678_901_234e36)),
        ("12345678901234e37", Ok(12_345_678_901_234e37)),
        ("12345678901234e-39", Ok(12_345_678_901_234e-39)),
        ("12345678901234e-5", Ok(12_345_678_901_234e-5)),
        ("123456789e108", Ok(123_456_789e108)),
        ("123456789e109", Ok(123_456_789e109)),
        ("123456789e110", Ok(123_456_789e110)),
        ("123456789e111", Ok(123_456_789e111)),
        ("123456789e112", Ok(123_456_789e112)),
        ("123456789e113", Ok(123_456_789e113)),
        ("123456789e114", Ok(123_456_789e114)),
        ("123456789e115", Ok(123_456_789e115)),
        ("12345e-1", Ok(12345e-1)),
        ("12345e-2", Ok(12345e-2)),
        ("12345e20", Ok(12345e20)),
        ("12345e-20", Ok(12345e-20)),
        ("12345e22", Ok(12345e22)),
        ("12345e-22", Ok(12345e-22)),
        ("12345e23", Ok(12345e23)),
        ("12345e-23", Ok(12345e-23)),
        ("12345e-25", Ok(12345e-25)),
        ("12345e30", Ok(12345e30)),
        ("12345e31", Ok(12345e31)),
        ("12345e32", Ok(12345e32)),
        ("12345e35", Ok(12345e35)),
        ("12345e36", Ok(12345e36)),
        ("12345e37", Ok(12345e37)),
        ("12345e-39", Ok(12345e-39)),
        ("12345e-5", Ok(12345e-5)),
        ("000000001234e304", Ok(1234e304)),
        ("0000000123400000e299", Ok(1234e304)),
        ("123400000e299", Ok(1234e304)),
        ("1234e304", Ok(1234e304)),
        ("00000000123400000e300", Ok(1234e305)),
        ("00000001234e305", Ok(1234e305)),
        ("123400000e300", Ok(1234e305)),
        ("1234e305", Ok(1234e305)),
        ("00000000170000000e300", Ok(17e307)),
        ("0000000017e307", Ok(17e307)),
        ("170000000e300", Ok(17e307)),
        ("17e307", Ok(17e307)),
        ("1e-1", Ok(1e-1)),
        ("1e-2", Ok(1e-2)),
        ("1e20", Ok(1e20)),
        ("1e-20", Ok(1e-20)),
        ("1e22", Ok(1e22)),
        ("1e-22", Ok(1e-22)),
        ("1e23", Ok(1e23)),
        ("1e-23", Ok(1e-23)),
        ("1e-25", Ok(1e-25)),
        ("000000000000100000e303", Ok(1e308)),
        ("00000001e308", Ok(1e308)),
        ("100000e303", Ok(1e308)),
        ("1e308", Ok(1e308)),
        ("1e35", Ok(1e35)),
        ("1e36", Ok(1e36)),
        ("1e37", Ok(1e37)),
        ("1e-39", Ok(1e-39)),
        ("1e-5", Ok(1e-5)),
        ("2e0", Ok(2.0)),
        ("22250738585072011e-324", Ok(2.225_073_858_507_201e-308)),
        ("2e1", Ok(20.0)),
        ("2e2", Ok(200.0)),
        ("2e-1", Ok(2e-1)),
        ("2e-2", Ok(2e-2)),
        ("2e20", Ok(2e20)),
        ("2e-20", Ok(2e-20)),
        ("2e22", Ok(2e22)),
        ("2e-22", Ok(2e-22)),
        ("2e23", Ok(2e23)),
        ("2e-23", Ok(2e-23)),
        ("2e-25", Ok(2e-25)),
        ("2e35", Ok(2e35)),
        ("2e36", Ok(2e36)),
        ("2e37", Ok(2e37)),
        ("2e-39", Ok(2e-39)),
        ("2e-5", Ok(2e-5)),
        ("358416272e-33", Ok(358_416_272e-33)),
        ("00000030000e-328", Ok(40000e-328)),
        ("30000e-328", Ok(40000e-328)),
        ("3e-324", Ok(4e-324)),
        ("5445618932859895362967233318697132813618813095743952975439298223406969961560047552942717636670910728746893019786283454139917900193169748259349067524939840552682198095012176093045431437495773903922425632551857520884625114624126588173520906670968542074438852601438992904761759703022688483745081090292688986958251711580854575674815074162979705098246243690189880319928315307816832576838178256307401454285988871020923752587330172447966674453785790265533466496640456213871241930958703059911787722565044368663670643970181259143319016472430928902201239474588139233890135329130660705762320235358869874608541509790266400643191187286648422874774910682648288516244021893172769161449825765517353755844373640588822904791244190695299838293263075467057383813882521706545084301049855505888186560731e-1035", Ok(5.445_618_932_859_895e-255)),
        ("5708990770823838890407843763683279797179383808e0", Ok(5_708_990_770_823_838_890_407_843_763_683_279_797_179_383_808.0)),
        ("5708990770823839207320493820740630171355185151999e-3", Ok(5_708_990_770_823_838_890_407_843_763_683_279_797_179_383_808.0)),
        ("5708990770823839207320493820740630171355185152001e-3", Ok(5_708_990_770_823_839_524_233_143_877_797_980_545_530_986_496.0)),
        ("5708990770823839207320493820740630171355185152e0", Ok(5_708_990_770_823_839_524_233_143_877_797_980_545_530_986_496.0)),
        ("5708990770823839524233143877797980545530986496e0", Ok(5_708_990_770_823_839_524_233_143_877_797_980_545_530_986_496.0)),
        ("72057594037927928e0", Ok(72_057_594_037_927_928.0)),
        ("7205759403792793199999e-5", Ok(72_057_594_037_927_928.0)),
        ("7205759403792793200001e-5", Ok(72_057_594_037_927_936.0)),
        ("72057594037927932e0", Ok(72_057_594_037_927_936.0)),
        ("72057594037927936e0", Ok(72_057_594_037_927_936.0)),
        ("89255e-22", Ok(89255e-22)),
        ("9e0", Ok(9.0)),
        ("9e1", Ok(90.0)),
        ("9e2", Ok(900.0)),
        ("9223372036854774784e0", Ok(9_223_372_036_854_774_784.0)),
        ("922337203685477529599999e-5", Ok(9_223_372_036_854_774_784.0)),
        ("922337203685477529600001e-5", Ok(9_223_372_036_854_775_808.0)),
        ("9223372036854775296e0", Ok(9_223_372_036_854_775_808.0)),
        ("9223372036854775808e0", Ok(9_223_372_036_854_775_808.0)),
        ("9e-1", Ok(9e-1)),
        ("9e-2", Ok(9e-2)),
        ("9e20", Ok(9e20)),
        ("9e-20", Ok(9e-20)),
        ("9e22", Ok(9e22)),
        ("9e-22", Ok(9e-22)),
        ("9e23", Ok(9e23)),
        ("9e-23", Ok(9e-23)),
        ("9e-25", Ok(9e-25)),
        ("9e35", Ok(9e35)),
        ("9e36", Ok(9e36)),
        ("9e37", Ok(9e37)),
        ("9e-39", Ok(9e-39)),
        ("9e-5", Ok(9e-5)),
    ];

    /// Inputs each read whole as the float nearest to it, the expected value written with
    /// the input's own digits, more than a float holds.
    #[expect(
        clippy::excessive_precision,
        reason = "each expected value is written with its input's own digits, more than a float holds, so that a reader sees the float nearest to them is the one read"
    )]
    const NEAREST_PAST_PRECISION: [(&str, Result<f64, Error>); 20] = [
        (
            "+1.000000000116415321826934814453125",
            Ok(1.000_000_000_116_415_321_826_934_814_453_125),
        ),
        (
            "1.797693134862315708145274237317e+10",
            Ok(1.797_693_134_862_315_708_145_274_237_317e+10),
        ),
        (
            "1.797693134862315708145274237317e+308",
            Ok(1.797_693_134_862_315_708_145_274_237_317e+308_f64),
        ),
        (
            "104110013277974872254e-225",
            Ok(104_110_013_277_974_872_254e-225),
        ),
        (
            "1234567890123456789012345e108",
            Ok(1_234_567_890_123_456_789_012_345e108),
        ),
        (
            "1234567890123456789012345e109",
            Ok(1_234_567_890_123_456_789_012_345e109),
        ),
        (
            "1234567890123456789012345e110",
            Ok(1_234_567_890_123_456_789_012_345e110),
        ),
        (
            "1234567890123456789012345e111",
            Ok(1_234_567_890_123_456_789_012_345e111),
        ),
        (
            "1234567890123456789012345e112",
            Ok(1_234_567_890_123_456_789_012_345e112),
        ),
        (
            "1234567890123456789012345e113",
            Ok(1_234_567_890_123_456_789_012_345e113),
        ),
        (
            "1234567890123456789012345e114",
            Ok(1_234_567_890_123_456_789_012_345e114),
        ),
        (
            "1234567890123456789012345e115",
            Ok(1_234_567_890_123_456_789_012_345e115),
        ),
        (
            "1234567890123456789052345e108",
            Ok(1_234_567_890_123_456_789_052_345e108),
        ),
        (
            "1234567890123456789052345e109",
            Ok(1_234_567_890_123_456_789_052_345e109),
        ),
        (
            "1234567890123456789052345e110",
            Ok(1_234_567_890_123_456_789_052_345e110),
        ),
        (
            "1234567890123456789052345e111",
            Ok(1_234_567_890_123_456_789_052_345e111),
        ),
        (
            "1234567890123456789052345e112",
            Ok(1_234_567_890_123_456_789_052_345e112),
        ),
        (
            "1234567890123456789052345e113",
            Ok(1_234_567_890_123_456_789_052_345e113),
        ),
        (
            "1234567890123456789052345e114",
            Ok(1_234_567_890_123_456_789_052_345e114),
        ),
        (
            "1234567890123456789052345e115",
            Ok(1_234_567_890_123_456_789_052_345e115),
        ),
    ];

    /// Zeros and numbers too small for a float, each read whole as a zero of its sign.
    const ZEROS: [(&str, Result<f64, Error>); 36] = [
        ("0e-19", Ok(0.0)),
        ("1e-324", Ok(0.0)),
        ("000e1", Ok(0.0)),
        ("0", Ok(0.0)),
        ("000", Ok(0.0)),
        ("-0", Ok(-0.0)),
        ("-000", Ok(-0.0)),
        ("0e-10", Ok(0.0)),
        ("-0e-10", Ok(-0.0)),
        ("0e-1000000", Ok(0.0)),
        ("-0e-1000000", Ok(-0.0)),
        ("0", Ok(0.0)),
        ("000", Ok(0.0)),
        ("-0", Ok(-0.0)),
        ("-000", Ok(-0.0)),
        ("0e-10", Ok(0.0)),
        ("-0e-10", Ok(-0.0)),
        ("0e-1000000", Ok(0.0)),
        ("-0e-1000000", Ok(-0.0)),
        ("000000000e123", Ok(0.0)),
        ("0000000010000e-329", Ok(0.0)),
        ("000000001e-325", Ok(0.0)),
        ("0000000020000e-328", Ok(0.0)),
        ("0000000090000e-329", Ok(0.0)),
        ("0e+999", Ok(0.0)),
        ("0e1", Ok(0.0)),
        ("0e12345", Ok(0.0)),
        ("0e2", Ok(0.0)),
        ("0e-2", Ok(0.0)),
        ("0e-999", Ok(0.0)),
        ("10000e-329", Ok(0.0)),
        ("1e-325", Ok(0.0)),
        ("20000e-328", Ok(0.0)),
        ("2e-324", Ok(0.0)),
        ("90000e-329", Ok(0.0)),
        ("1e-409", Ok(0.0)),
    ];

    /// Numbers beyond the largest float.
    const OVERFLOWS: [(&str, Result<f64, Error>); 9] = [
        ("00000000180000000e300", Err(Error::Overflow)),
        ("0000000018e307", Err(Error::Overflow)),
        ("00000001000000e303", Err(Error::Overflow)),
        ("0000001e309", Err(Error::Overflow)),
        ("1000000e303", Err(Error::Overflow)),
        ("17976931348623159e292", Err(Error::Overflow)),
        ("180000000e300", Err(Error::Overflow)),
        ("18e307", Err(Error::Overflow)),
        ("1e309", Err(Error::Overflow)),
    ];

    /// The empty input and the infinities, in any case.
    const SPECIAL: [(&str, Result<f64, Error>); 4] = [
        ("", Err(Error::Empty)),
        ("Inf", Ok(f64::INFINITY)),
        ("-Inf", Ok(f64::NEG_INFINITY)),
        ("+InFiNiTy", Ok(f64::INFINITY)),
    ];

    /// Inputs a float is read from the start of, with what it reads and how many characters it took.
    const PREFIXES: [(&str, Result<f64, Error>, usize); 27] = [
        ("12.345", Ok(12.345), 6),
        ("5e+", Ok(5.0), 1),
        ("0x", Ok(0.0), 1),
        ("  12.345", Ok(12.345), 8),
        ("  12.345  ", Ok(12.345), 8),
        ("12.345    ", Ok(12.345), 6),
        ("4\x000012", Ok(4.0), 1),
        ("1y", Ok(1.0), 1),
        ("0.y", Ok(0.0), 2),
        (".0y", Ok(0.0), 2),
        ("000,,,e1", Ok(0.0), 3),
        ("0x1", Ok(1.0), 3),
        ("0X1p2", Ok(4.0), 5),
        ("0X1P3", Ok(8.0), 5),
        ("000,1e1", Ok(0.0), 3),
        ("0,", Ok(0.0), 1),
        ("-0,", Ok(-0.0), 2),
        ("0,0", Ok(0.0), 1),
        ("-0,0", Ok(-0.0), 2),
        ("0,e-10", Ok(0.0), 1),
        ("-0,e-10", Ok(-0.0), 2),
        ("0,0e-10", Ok(0.0), 1),
        ("-0,0e-10", Ok(-0.0), 2),
        ("0,0e-1000000", Ok(0.0), 1),
        ("-0,0e-1000000", Ok(-0.0), 2),
        ("e1324", Err(Error::InvalidChar), 0),
        ("12345e37randomstuff", Ok(12345e37), 8),
    ];

    /// Read each of `cases` with `decimal_separator` as the separator, and assert what it reads;
    /// where it reads a number, assert that it took every character and kept the sign.
    fn assert_whole(cases: &[(&str, Result<f64, Error>)], decimal_separator: char) {
        for &(input, expected) in cases {
            let mut consumed = 0;
            let result = wcstod(input, decimal_separator, &mut consumed);
            assert_eq!(result, expected, "{input}");
            if let (Ok(value), Ok(wanted)) = (result, expected) {
                assert_eq!(consumed, input.chars().count(), "{input}");
                assert_eq!(
                    value.is_sign_positive(),
                    wanted.is_sign_positive(),
                    "{input}"
                );
            }
        }
    }

    /// Verifies: REQ-SHELL-496. Technique: partition (decimal numbers within and past the
    /// precision). Oracle: specification (C's `strtod`, `strtol` and `strtoul`, ISO C17 7.22.1).
    #[test]
    fn each_number_reads_as_the_nearest_float() {
        assert_whole(&NEAREST, '.');
        assert_whole(&NEAREST_PAST_PRECISION, '.');
    }

    /// Verifies: REQ-SHELL-496. Technique: boundary (zeros and numbers below the smallest float).
    /// Oracle: specification (C's `strtod`, `strtol` and `strtoul`, ISO C17 7.22.1).
    #[test]
    fn a_zero_or_a_number_too_small_reads_as_a_zero_of_its_sign() {
        assert_whole(&ZEROS, '.');
    }

    /// Verifies: REQ-SHELL-496. Technique: boundary (numbers past the largest float). Oracle:
    /// specification (C's `strtod`, `strtol` and `strtoul`, ISO C17 7.22.1).
    #[test]
    fn a_number_beyond_the_largest_float_overflows() {
        assert_whole(&OVERFLOWS, '.');
    }

    /// Verifies: REQ-SHELL-496. Technique: partition (empty input, `inf` and `nan` in each case and
    /// sign). Oracle: specification (C's `strtod`, `strtol` and `strtoul`, ISO C17 7.22.1).
    #[test]
    fn an_empty_input_is_refused_and_infinity_reads_in_any_case() {
        assert_whole(&SPECIAL, '.');
        for (input, negative) in [("nan", false), ("-NaN", true)] {
            let mut consumed = 0;
            let value = wcstod(input, '.', &mut consumed).expect("a NaN is read");
            assert!(value.is_nan(), "{input}");
            assert_eq!(
                (value.is_sign_negative(), consumed),
                (negative, input.len())
            );
        }
    }

    /// Verifies: REQ-SHELL-496. Technique: partition (a comma as the separator). Oracle:
    /// specification (C's `strtod`, `strtol` and `strtoul`, ISO C17 7.22.1).
    #[test]
    fn the_given_decimal_separator_stands_for_the_point() {
        assert_whole(&[("1,1e1", Ok(1.1e1))], ',');
    }

    /// Verifies: REQ-SHELL-496. Technique: partition (a number followed by other text, an exponent
    /// mark without digits, `0x` without digits). Oracle: specification (C's `strtod`, `strtol` and
    /// `strtoul`, ISO C17 7.22.1).
    #[test]
    fn a_number_ends_before_the_first_character_it_cannot_take() {
        for &(input, expected, expected_consumed) in &PREFIXES {
            let mut consumed = 0;
            let result = wcstod(input, '.', &mut consumed);
            assert_eq!(result, expected, "{input}");
            assert_eq!(consumed, expected_consumed, "{input}");
        }
    }

    /// Verifies: REQ-SHELL-496. Technique: partition (underscores between digits, around the point
    /// and the exponent). Oracle: specification (fish 4.10.0's `math`: underscores as separators).
    #[test]
    fn underscores_may_stand_between_digits_and_after_a_number() {
        let test = |s| {
            let mut consumed = 0;
            wcstod_underscores(s, &mut consumed).map(|f| (f, consumed))
        };

        assert_eq!(test("123"), Ok((123.0, 3)));

        assert_eq!(test("123"), Ok((123.0, 3)));
        assert_eq!(test("1_2.3_4.5_6"), Ok((12.34, 7)));
        assert_eq!(test("1_2"), Ok((12.0, 3)));
        assert_eq!(test("1_._2"), Ok((1.2, 5)));
        assert_eq!(test("1__2"), Ok((12.0, 4)));
        assert_eq!(test(" 1__2 3__4 "), Ok((12.0, 5)));
        assert_eq!(test("1_2 3_4"), Ok((12.0, 3)));
        assert_eq!(test(" 1"), Ok((1.0, 2)));
        assert_eq!(test(" 1_"), Ok((1.0, 3)));
        assert_eq!(test(" 1__"), Ok((1.0, 4)));
        assert_eq!(test(" 1___"), Ok((1.0, 5)));
        assert_eq!(test(" 1___ 2___"), Ok((1.0, 5)));
        assert_eq!(test(" _1"), Ok((1.0, 3)));
        assert_eq!(test("1 "), Ok((1.0, 1)));
        assert_eq!(test("infinity_"), Ok((f64::INFINITY, 8)));
        assert_eq!(test(" -INFINITY"), Ok((f64::NEG_INFINITY, 10)));
        assert_eq!(test("_infinity"), Err(Error::InvalidChar));
        {
            let (f, n) = test("nan(0)").unwrap();
            assert!(f.is_nan());
            assert_eq!(n, 3);
        }
        {
            let (f, n) = test("nan(0)_").unwrap();
            assert!(f.is_nan());
            assert_eq!(n, 3);
        }
        assert_eq!(test("_nan(0)"), Err(Error::InvalidChar));
        // We don't strip the underscores in this commented-out test case, and the behaviour is
        // implementation-defined, so we don't actually know how many characters will get consumed. On
        // macOS the strtod man page only says what happens with an alphanumeric string passed to nan(),
        // but the strtod consumes all of the characters even if there are underscores.
        // assert_eq!(test("nan(0_1_2)"), Ok((nan(0_1_2), 3)));
        assert_eq!(test(" _ 1"), Err(Error::Empty));
        assert_eq!(test("0x_dead_beef"), Ok((f64::from(0xdead_beef_u32), 12)));
        assert_eq!(test("None"), Err(Error::InvalidChar));
        assert_eq!(test(" None"), Err(Error::InvalidChar));
        assert_eq!(test("Also none"), Err(Error::InvalidChar));
        assert_eq!(test(" Also none"), Err(Error::InvalidChar));
    }

    /// Verifies: REQ-SHELL-496. Technique: boundary (a long run of underscores). Oracle:
    /// specification (reading time linear in the length).
    #[test]
    fn many_numbers_with_underscores_are_read_in_linear_time() {
        // A test inspired by fish-shell issue 9984.
        // Emulate builtin_math by parsing all the numbers out of a huge string with underscores.
        // This should complete quickly!
        let count: u32 = 25_000;
        let mut repeated_string = "12_34.56+".repeat(usize::try_from(count).unwrap());
        repeated_string.pop(); // trailing +
        let expected = 12_34.56 * f64::from(count);

        let mut sum = 0.0;
        let mut offset = 0;
        while offset < repeated_string.len() {
            let mut consumed = 0;
            sum += wcstod_underscores(repeated_string[offset..].chars(), &mut consumed).unwrap();
            offset += consumed;
        }
        assert!((sum - expected).abs() <= 1e-4);
    }
}

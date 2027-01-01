// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/number.vala`; ported to Rust, every number read exact, by
//! GMP at once.
//!
//! A number written out: lib/number.vala's `mp_set_from_string`,
//! `parse_literal_prefix`, `char_val` and `set_from_sexagesimal`.
//!
//! A literal is digits of its base -- any of Unicode's decimal digits, as
//! GLib's `g_unichar_isxdigit` takes them, and `a`-`f` -- with an optional
//! sign, a radix point (`.` only) and fraction digits, or a vulgar fraction
//! character as its last; or a fraction as Unicode writes one, digits,
//! U+2044 FRACTION SLASH and digits, with a whole part and U+2009 THIN
//! SPACE before it where it is a mixed number (`1\u{2009}3\u{2044}4`, the
//! forms [`crate::form`] writes, so that every result read back is its
//! value); or a recurring decimal as that module writes one, the fraction
//! digits of its period each followed by U+0305 COMBINING OVERLINE at the
//! end of its fraction (`0.16\u{305}` is 1/6); its base is a subscript suffix (`1010\u{2082}`), a
//! prefix (`0b`, `0o`, `0x`) or the default, and suffix and prefix must
//! agree. A literal with a degree sign is sexagesimal: degrees, minutes and
//! seconds (`1\u{b0}30\u{2032}`), its value in degrees. Every number read is
//! exact: digits make an exact rational, read by GMP at once rather than
//! digit by digit, so that a long literal costs no more than its length.

use atomos_multiprecision::{Integer, Rational};

use crate::form::{FRACTION_SLASH, OVERLINE, WHOLE_SEPARATOR};
use crate::number::Number;

/// The text is no number of the base.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the text is no number of its base")]
pub struct Malformed;

/// The first code point of each run of ten decimal digits Unicode 18.0
/// defines (General Category `Nd`), each run zero to nine: atomos's one
/// Unicode version, `atomos_matching::UNICODE_VERSION` (decision 0205),
/// which a test holds the runs to by the Unicode Character Database's own
/// file of that version.
const DIGIT_ZEROS: [u32; 77] = [
    0x30, 0x660, 0x6F0, 0x7C0, 0x966, 0x9E6, 0xA66, 0xAE6, 0xB66, 0xBE6, 0xC66, 0xCE6, 0xD66,
    0xDE6, 0xE50, 0xED0, 0xF20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90,
    0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0, 0xFF10,
    0x104A0, 0x10D30, 0x10D40, 0x11066, 0x110F0, 0x11136, 0x111D0, 0x112F0, 0x11450, 0x114D0,
    0x11650, 0x116C0, 0x116D0, 0x116DA, 0x11730, 0x118E0, 0x11950, 0x11BF0, 0x11C50, 0x11D50,
    0x11DA0, 0x11DE0, 0x11F50, 0x16130, 0x16A60, 0x16AC0, 0x16B50, 0x16D70, 0x1CCF0, 0x1D7CE,
    0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6, 0x1E140, 0x1E2F0, 0x1E4F0, 0x1E5F1, 0x1E950, 0x1FBF0,
];

// The runs of Unicode 18.0.0, atomos's one version: built only where
// atomos-matching's `UNICODE_VERSION` names it, so that the digits and the
// folding never stand on two versions.
const _: () = assert!(
    atomos_matching::UNICODE_VERSION.0 == 18
        && atomos_matching::UNICODE_VERSION.1 == 0
        && atomos_matching::UNICODE_VERSION.2 == 0,
    "the decimal digits are of another Unicode version than atomos-matching's"
);

/// The subscript digits, zero to nine.
const SUBSCRIPT_DIGITS: [char; 10] = [
    '\u{2080}', '\u{2081}', '\u{2082}', '\u{2083}', '\u{2084}', '\u{2085}', '\u{2086}', '\u{2087}',
    '\u{2088}', '\u{2089}',
];

/// The superscript digits, zero to nine.
const SUPERSCRIPT_DIGITS: [char; 10] = [
    '\u{2070}', '\u{b9}', '\u{b2}', '\u{b3}', '\u{2074}', '\u{2075}', '\u{2076}', '\u{2077}',
    '\u{2078}', '\u{2079}',
];

/// The vulgar fractions a literal may end with, and their values.
const FRACTIONS: [(char, i64, i64); 15] = [
    ('\u{bd}', 1, 2),
    ('\u{2153}', 1, 3),
    ('\u{2154}', 2, 3),
    ('\u{bc}', 1, 4),
    ('\u{be}', 3, 4),
    ('\u{2155}', 1, 5),
    ('\u{2156}', 2, 5),
    ('\u{2157}', 3, 5),
    ('\u{2158}', 4, 5),
    ('\u{2159}', 1, 6),
    ('\u{215a}', 5, 6),
    ('\u{215b}', 1, 8),
    ('\u{215c}', 3, 8),
    ('\u{215d}', 5, 8),
    ('\u{215e}', 7, 8),
];

/// Whether each run of ten begins after the one before it ends: the order
/// [`decimal_digit`]'s binary search reads the runs in.
const fn runs_ascend(zeros: &[u32]) -> bool {
    let mut index = 1;
    while index < zeros.len() {
        if zeros[index] < zeros[index - 1] + 10 {
            return false;
        }
        index += 1;
    }
    true
}

const _: () = assert!(
    runs_ascend(&DIGIT_ZEROS),
    "the runs of decimal digits are in ascending order"
);

/// The value of a decimal digit of any script (`g_unichar_digit_value`):
/// the run the character falls in, found by a binary search of the runs'
/// first code points -- the editor asks it of every character of a
/// display of tens of thousands at each keystroke.
#[must_use]
pub(crate) fn decimal_digit(character: char) -> Option<u32> {
    let code = u32::from(character);
    let run = DIGIT_ZEROS
        .partition_point(|zero| *zero <= code)
        .checked_sub(1)?;
    let value = code - DIGIT_ZEROS.get(run)?;
    (value < 10).then_some(value)
}

/// Whether it is a decimal digit of any script (`g_unichar_isdigit`).
#[must_use]
pub(crate) fn is_decimal_digit(character: char) -> bool {
    decimal_digit(character).is_some()
}

/// The value of a hexadecimal digit (`g_unichar_xdigit_value`): a decimal
/// digit of any script, `a`-`f` and their full-width forms.
#[must_use]
pub fn hexadecimal_digit(character: char) -> Option<u32> {
    match character {
        'a'..='f' => Some(u32::from(character) - u32::from('a') + 10),
        'A'..='F' => Some(u32::from(character) - u32::from('A') + 10),
        '\u{ff41}'..='\u{ff46}' => Some(u32::from(character) - 0xFF41 + 10),
        '\u{ff21}'..='\u{ff26}' => Some(u32::from(character) - 0xFF21 + 10),
        _ => decimal_digit(character),
    }
}

/// The value of a subscript digit.
#[must_use]
pub(crate) fn subscript_digit(character: char) -> Option<u32> {
    SUBSCRIPT_DIGITS
        .iter()
        .position(|digit| *digit == character)
        .and_then(|value| u32::try_from(value).ok())
}

/// The value of a superscript digit.
#[must_use]
pub(crate) fn superscript_digit(character: char) -> Option<u32> {
    SUPERSCRIPT_DIGITS
        .iter()
        .position(|digit| *digit == character)
        .and_then(|value| u32::try_from(value).ok())
}

/// Whether it is a vulgar fraction character.
#[must_use]
pub(crate) fn is_fraction(character: char) -> bool {
    FRACTIONS
        .iter()
        .any(|(fraction, _, _)| *fraction == character)
}

/// The most digits of a base up to 16 a `u64` holds whole: `16^15`.
const DIGITS_IN_A_WORD: usize = 15;

/// The integer of digit values, each below `base` (at most 16), the most
/// significant first; none is zero. The one way every literal's digits
/// become an integer: no text between the digits and the integer that
/// could fail to read, and divided and conquered -- the upper half times
/// `base` to the lower half's length, plus the lower half -- so that GMP's
/// subquadratic multiplication carries a long run of digits, as its own
/// reading does, where one digit after another would be quadratic.
fn integer_of_digits(digits: &[u32], base: u32) -> Integer {
    if digits.len() <= DIGITS_IN_A_WORD {
        let word = digits.iter().fold(0u64, |value, digit| {
            value * u64::from(base) + u64::from(*digit)
        });
        return Integer::from(word);
    }
    let (upper, lower) = digits.split_at(digits.len() / 2);
    integer_of_digits(upper, base) * power_of(base, lower.len()) + integer_of_digits(lower, base)
}

/// `base^exponent`, exact, by squaring.
fn power_of(base: u32, exponent: usize) -> Integer {
    let mut power = Integer::from(1u32);
    let mut square = Integer::from(base);
    let mut rest = exponent;
    while rest > 0 {
        if rest & 1 == 1 {
            power = power * square.clone();
        }
        rest >>= 1;
        if rest > 0 {
            square = square.clone() * square;
        }
    }
    power
}

/// The value of subscript digits (`sub_atoi`), exactly however many;
/// `None` if any character is no subscript digit. Empty text is zero.
#[must_use]
pub fn subscript_value(text: &str) -> Option<Integer> {
    let digits: Option<Vec<u32>> = text.chars().map(subscript_digit).collect();
    digits.map(|digits| integer_of_digits(&digits, 10))
}

/// The value of superscript digits after an optional superscript minus
/// (`super_atoi`), exactly however many; zero where any character is no
/// superscript digit, as upstream answers.
#[must_use]
pub fn superscript_value(text: &str) -> Integer {
    let (negative, digits) = match text.strip_prefix('\u{207b}') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let values: Option<Vec<u32>> = digits.chars().map(superscript_digit).collect();
    let value = values.map_or_else(Integer::new, |values| integer_of_digits(&values, 10));
    if negative { -value } else { value }
}

/// The value of a digit of the base (`char_val`).
fn digit_of_base(character: char, base: u32) -> Option<u32> {
    hexadecimal_digit(character).filter(|value| *value < base)
}

/// The base a literal prefix names (`parse_literal_prefix`): `0b`, `0o` or
/// `0x` of either case, before at least one more byte.
#[must_use]
pub(crate) fn prefix_base(text: &str) -> Option<u32> {
    let bytes = text.as_bytes();
    if bytes.len() < 3 || bytes[0] != b'0' {
        return None;
    }
    match bytes[1].to_ascii_lowercase() {
        b'b' => Some(2),
        b'o' => Some(8),
        b'x' => Some(16),
        _ => None,
    }
}

/// Reads a literal in the default base, a prefix allowed.
///
/// # Errors
///
/// The text is no number of its base.
pub fn read(text: &str, default_base: u32, precision: u32) -> Result<Number, Malformed> {
    if text.contains('\u{b0}') {
        return read_sexagesimal(text, precision);
    }
    let characters: Vec<char> = text.chars().collect();
    let mut end = characters.len();
    let mut suffix_base: u64 = 0;
    let mut multiplier: u64 = 1;
    while end > 0 {
        let Some(digit) = subscript_digit(characters[end - 1]) else {
            break;
        };
        end -= 1;
        suffix_base = suffix_base.saturating_add(u64::from(digit).saturating_mul(multiplier));
        multiplier = multiplier.saturating_mul(10);
    }
    if (suffix_base != 0 && !(2..=16).contains(&suffix_base))
        || (suffix_base == 0 && text.ends_with('\u{2080}'))
    {
        return Err(Malformed);
    }
    let prefix = prefix_base(text);
    let suffix = u32::try_from(suffix_base).ok().filter(|base| *base != 0);
    if let (Some(suffix), Some(prefix)) = (suffix, prefix)
        && suffix != prefix
    {
        return Err(Malformed);
    }
    let base = suffix.or(prefix).unwrap_or(default_base);
    let mut index = if prefix.is_some() { 2 } else { 0 };
    let mut negate = false;
    match characters.get(index) {
        Some('+') => index += 1,
        Some('-' | '\u{2212}') => {
            negate = true;
            index += 1;
        }
        _ => {}
    }
    let digits_start = index;
    let (whole, after_whole) = digits_of_base(&characters, index, base);
    index = after_whole;
    let mut value = Rational::from(whole);
    let mut has_fraction = false;
    if let Some(character) = characters.get(index) {
        let fraction = match *character {
            _ if index == digits_start => None,
            FRACTION_SLASH => Some(fraction_of(&characters[digits_start..end], base)),
            WHOLE_SEPARATOR => Some(
                fraction_of(&characters[index + 1..end], base).map(|fraction| &value + fraction),
            ),
            _ => None,
        };
        if let Some(fraction) = fraction {
            let fraction = fraction.ok_or(Malformed)?;
            return Ok(Number::of_rational(precision, signed(fraction, negate)));
        }
        if let Some((_, numerator, denominator)) = FRACTIONS
            .iter()
            .find(|(fraction, _, _)| fraction == character)
        {
            if index + 1 != characters.len() {
                return Err(Malformed);
            }
            value += Rational::fraction(*numerator, *denominator);
            return Ok(Number::of_rational(precision, signed(value, negate)));
        }
        if *character == '.' {
            has_fraction = true;
            index += 1;
        }
    }
    if has_fraction {
        let (fraction, after_fraction) = recurring_fraction(&characters, index, base)?;
        index = after_fraction;
        value += fraction;
    }
    if index != end {
        return Err(Malformed);
    }
    Ok(Number::of_rational(precision, signed(value, negate)).with_force_float(has_fraction))
}

/// The digits of the base from `start` on, as one integer, and where they
/// end; no digit at all is zero.
fn digits_of_base(characters: &[char], start: usize, base: u32) -> (Integer, usize) {
    let digits: Vec<u32> = characters[start.min(characters.len())..]
        .iter()
        .map_while(|character| digit_of_base(*character, base))
        .collect();
    let end = start + digits.len();
    (integer_of_digits(&digits, base), end)
}

/// The fraction's digits after a radix point, from `start` on, as a
/// rational, and where they end: digits of the base, the last of them each
/// followed by U+0305 where the digits recur -- the digits `d` before the
/// period, `m` of them, and the `k` digits `r` of the period making
/// `d/b^m + r/(b^m (b^k - 1))`.
///
/// # Errors
///
/// A power of the base is beyond what GMP is handed.
fn recurring_fraction(
    characters: &[char],
    start: usize,
    base: u32,
) -> Result<(Rational, usize), Malformed> {
    let (_, after_digits) = digits_of_base(characters, start, base);
    let recurs = after_digits > start && characters.get(after_digits) == Some(&OVERLINE);
    let period_start = if recurs {
        after_digits - 1
    } else {
        after_digits
    };
    let (digits, _) = digits_of_base(&characters[..period_start], start, base);
    let places = u32::try_from(period_start - start).map_err(|_| Malformed)?;
    let scale = Integer::natural_power(base, places).ok_or(Malformed)?;
    let mut value = Rational::fraction(digits, scale.clone());
    let mut end = period_start;
    let mut period = Vec::new();
    while let (Some(digit), Some(&OVERLINE)) = (
        characters
            .get(end)
            .and_then(|digit| digit_of_base(*digit, base)),
        characters.get(end + 1),
    ) {
        period.push(digit);
        end += 2;
    }
    if !period.is_empty() {
        let length = u32::try_from(period.len()).map_err(|_| Malformed)?;
        let repeat = Integer::natural_power(base, length).ok_or(Malformed)? - Integer::from(1);
        value += Rational::fraction(integer_of_digits(&period, base), scale * repeat);
    }
    Ok((value, end))
}

/// A fraction written as Unicode defines one, and nothing else: digits of
/// the base, U+2044 FRACTION SLASH, digits of the base, the denominator not
/// zero.
fn fraction_of(characters: &[char], base: u32) -> Option<Rational> {
    let (numerator, slash) = digits_of_base(characters, 0, base);
    if slash == 0 || characters.get(slash) != Some(&FRACTION_SLASH) {
        return None;
    }
    let (denominator, end) = digits_of_base(characters, slash + 1, base);
    (end > slash + 1 && end == characters.len() && !denominator.is_zero())
        .then(|| Rational::fraction(numerator, denominator))
}

/// The value, negated where a minus sign said so.
fn signed(value: Rational, negate: bool) -> Rational {
    if negate { -value } else { value }
}

/// Reads degrees, minutes and seconds (`set_from_sexagesimal`): the value in
/// degrees.
fn read_sexagesimal(text: &str, precision: u32) -> Result<Number, Malformed> {
    let normal = text
        .replace(['\u{2032}', '\u{2019}'], "'")
        .replace("''", "\"")
        .replace(['\u{2033}', '\u{201d}'], "\"");
    let (degrees_text, rest) = normal.split_once('\u{b0}').ok_or(Malformed)?;
    let mut degrees = read(degrees_text, 10, precision)?;
    if rest.is_empty() {
        return Ok(degrees);
    }
    let (minutes_text, rest) = rest.split_once('\'').unwrap_or((rest, ""));
    let minutes = read(minutes_text, 10, precision)?;
    degrees = degrees.add(&minutes.quotient_integer(60));
    if rest.is_empty() {
        return Ok(degrees);
    }
    let (seconds_text, rest) = rest.split_once('"').unwrap_or((rest, ""));
    let seconds = read(seconds_text, 10, precision)?;
    degrees = degrees.add(&seconds.quotient_integer(3600));
    if rest.is_empty() {
        Ok(degrees)
    } else {
        Err(Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::{DIGIT_ZEROS, decimal_digit, runs_ascend};

    /// The General Category of every code point, the Unicode Character
    /// Database's `extracted/DerivedGeneralCategory.txt` of atomos's one
    /// Unicode version, as `atomos-terminal-text` holds it byte for byte.
    const GENERAL_CATEGORY: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../atomos-terminal-text/data/character-database/DerivedGeneralCategory.txt"
    );

    #[test]
    fn the_runs_ascend_where_each_begins_after_the_one_before_ends() {
        // Requirement: the binary search reads the runs of ten in ascending
        // order, which the compiler checks of the table by `runs_ascend`.
        // Technique: boundary values -- no run, one, two adjacent, two
        // overlapping by one, two out of order -- and the table itself.
        // Oracle: runs of ten that touch ascend, runs that overlap do not.
        assert!(runs_ascend(&DIGIT_ZEROS));
        assert!(runs_ascend(&[]));
        assert!(runs_ascend(&[0x30]));
        assert!(runs_ascend(&[0x30, 0x3a]));
        assert!(!runs_ascend(&[0x30, 0x39]));
        assert!(!runs_ascend(&[0x660, 0x30]));
    }

    #[test]
    fn every_code_point_reads_as_the_run_of_ten_it_falls_in() {
        // Requirement: a decimal digit of any script is read by its value
        // (`g_unichar_digit_value`), every other character is none.
        // Technique: exhaustive, every Unicode scalar value. Oracle: the
        // runs' table read one run at a time, the definition the binary
        // search must answer as.
        for character in (0..=u32::from(char::MAX)).filter_map(char::from_u32) {
            let code = u32::from(character);
            let expected = DIGIT_ZEROS
                .iter()
                .find(|zero| (**zero..**zero + 10).contains(&code))
                .map(|zero| code - zero);
            assert_eq!(decimal_digit(character), expected, "{code:#x}");
        }
        assert_eq!(decimal_digit('7'), Some(7));
        assert_eq!(decimal_digit('\u{1fbf9}'), Some(9));
        assert_eq!(decimal_digit('\u{2f}'), None);
        assert_eq!(decimal_digit('\u{3a}'), None);
    }

    /// Verifies: REQ-NUM-14. Technique: exhaustive. Oracle: specification.
    ///
    /// The runs are the decimal digits of the Unicode Character Database
    /// of atomos's one version, read from its file as the test runs: the
    /// code points of the General Category `Nd`, in order, fall into runs
    /// of ten consecutive ones -- Unicode encodes every decimal digit in a
    /// contiguous ascending run zero to nine (UAX #44 section 5.3,
    /// `Numeric_Type`) -- and the first of each run is the table's, every
    /// one of the table's the first of such a run.
    #[test]
    fn the_runs_are_the_decimal_digits_of_the_unicode_character_database() {
        let text = std::fs::read_to_string(GENERAL_CATEGORY).expect("the database's file");
        let (major, minor, update) = atomos_matching::UNICODE_VERSION;
        let named = format!("# DerivedGeneralCategory-{major}.{minor}.{update}.txt");
        assert_eq!(text.lines().next(), Some(named.as_str()));
        let mut digits = Vec::new();
        for line in text.lines() {
            let data = line.split('#').next().unwrap_or_default();
            let Some((range, category)) = data.split_once(';') else {
                continue;
            };
            if category.trim() == "Nd" {
                let range = range.trim();
                let (first, last) = range.split_once("..").unwrap_or((range, range));
                let first = u32::from_str_radix(first, 16).expect("a code point");
                let last = u32::from_str_radix(last, 16).expect("a code point");
                digits.extend(first..=last);
            }
        }
        digits.sort_unstable();
        let starts: Vec<u32> = digits
            .chunks(10)
            .map(|run| {
                let zero = run.first().copied().expect("a run is never empty");
                assert_eq!(run, (zero..zero + 10).collect::<Vec<u32>>(), "{zero:#x}");
                zero
            })
            .collect();
        assert_eq!(starts, DIGIT_ZEROS);
        assert_eq!(decimal_digit('\u{11de0}'), Some(0));
        assert_eq!(decimal_digit('\u{11de9}'), Some(9));
    }
}

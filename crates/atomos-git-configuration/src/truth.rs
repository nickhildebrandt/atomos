// SPDX-License-Identifier: Apache-2.0

//! A value as Git takes it for a truth value: `git_parse_maybe_bool`.

/// The largest number Git reads where it reads a truth value: a C `int`'s,
/// `i32::MAX`.
const MOST: i64 = 0x7fff_ffff;

/// `value` as Git takes it for a truth value: the variable alone (none)
/// true and an empty value false; `true`, `yes` and `on` true and `false`,
/// `no` and `off` false, in any case; otherwise a number as Git reads one
/// -- decimal, `0x` hexadecimal or `0` octal after any white space and a
/// sign, then `k`, `m` or `g` for 1024, its square or its cube, within an
/// `int` -- true where it is not zero. None for anything else, which Git
/// refuses.
#[must_use]
pub fn truth(value: Option<&str>) -> Option<bool> {
    let Some(value) = value else {
        return Some(true);
    };
    if value.is_empty() {
        return Some(false);
    }
    let said = |words: [&str; 3]| words.iter().any(|word| value.eq_ignore_ascii_case(word));
    if said(["true", "yes", "on"]) {
        return Some(true);
    }
    if said(["false", "no", "off"]) {
        return Some(false);
    }
    number(value).map(|number| number != 0)
}

/// `text` as Git's `git_parse_int` reads it: `strtoimax` in base 0, then
/// a unit, the result within an `int`.
fn number(text: &str) -> Option<i64> {
    // strtoimax passes over the C locale's white space.
    let text = text.trim_start_matches([' ', '\t', '\n', '\u{b}', '\u{c}', '\r']);
    let (negative, text) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let (radix, digits) = match text.as_bytes() {
        [b'0', b'x' | b'X', next, ..] if next.is_ascii_hexdigit() => (16, &text[2..]),
        [b'0', ..] => (8, text),
        _ => (10, text),
    };
    let count = digits
        .chars()
        .take_while(|character| character.is_digit(radix))
        .count();
    if count == 0 {
        return None;
    }
    // Past an intmax_t, strtoimax says the number is out of range.
    let mut magnitude: i128 = 0;
    for character in digits[..count].chars() {
        magnitude = magnitude
            .checked_mul(i128::from(radix))?
            .checked_add(i128::from(character.to_digit(radix)?))?;
        if magnitude > i128::from(i64::MAX) + 1 {
            return None;
        }
    }
    let value = if negative { -magnitude } else { magnitude };
    let value = i64::try_from(value).ok()?;
    let factor = match digits[count..].to_ascii_lowercase().as_str() {
        "" => 1,
        "k" => 1 << 10,
        "m" => 1 << 20,
        "g" => 1 << 30,
        _ => return None,
    };
    if (value < 0 && -MOST / factor > value) || (value > 0 && MOST / factor < value) {
        return None;
    }
    Some(value * factor)
}

#[cfg(test)]
mod tests {
    use super::number;

    /// Requirement: a number reads as Git's `git_parse_int` reads it.
    /// Technique: partition of strtoimax's forms -- bases, signs, white
    /// space, units -- and boundary at `int`'s and `intmax_t`'s ends.
    /// Oracle: C's strtoimax(3) and Git's `get_unit_factor`, by hand.
    #[test]
    fn a_number_is_read_as_strtoimax_and_its_unit_read_it() {
        for (text, read) in [
            ("0", Some(0)),
            ("17", Some(17)),
            ("-17", Some(-17)),
            ("+17", Some(17)),
            (" \t\u{b}\u{c}\r\n5", Some(5)),
            ("0x1F", Some(31)),
            ("0X1f", Some(31)),
            ("-0x10", Some(-16)),
            ("017", Some(15)),
            ("08", None),
            ("0x", None),
            ("0xg", None),
            ("1k", Some(1024)),
            ("1K", Some(1024)),
            ("2m", Some(2 << 20)),
            ("1g", Some(1 << 30)),
            ("1t", None),
            ("1kb", None),
            ("2147483647", Some(2_147_483_647)),
            ("2147483648", None),
            ("-2147483647", Some(-2_147_483_647)),
            ("-2147483648", None),
            ("2g", None),
            ("-2g", None),
            ("1 ", None),
            ("", None),
            ("-", None),
            ("x", None),
            ("9223372036854775807", None),
            ("9223372036854775808", None),
            ("99999999999999999999999999999999999999999999", None),
        ] {
            assert_eq!(number(text), read, "{text:?}");
        }
    }
}

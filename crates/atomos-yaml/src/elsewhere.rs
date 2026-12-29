// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What other readers of YAML take a plain scalar for, where atomos's own
//! resolution ([`crate::resolution`]) reads text: the Norway problem, `NO`
//! read as false, named before it reaches a machine.
//!
//! Two readings are held against a word, each exactly as written down:
//!
//! - **YAML 1.2's core schema** (YAML 1.2.2, §10.3): `true`, `True`,
//!   `TRUE` and their false; `~`, `null`, `Null`, `NULL`; whole numbers
//!   `[-+]?[0-9]+`, `0o[0-7]+` and `0x[0-9a-fA-F]+`; numbers with a
//!   fraction `[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?`,
//!   `[-+]?\.(inf|Inf|INF)` and `\.(nan|NaN|NAN)`.
//! - **YAML 1.1's types** (yaml.org/type): its truth values as `bool`
//!   lists them, `y` and `n` among them; its null as `null` does; and its
//!   whole numbers, numbers with a fraction and dates as `PyYAML`, the
//!   reference reader of 1.1, resolves them -- `int` with bases, separators
//!   and base 60 (`1:30`), `float` with a digit before its point or after a
//!   point that begins it (the type's own pattern would take `.` and
//!   `192.168.1.1` for numbers, which no reader of 1.1 does), and
//!   `timestamp`.
//!
//! Where a value of any kind goes, a word either reads as another kind than
//! text is refused, to be written in quotes (Q-525); where a field says its
//! kind, it reads the word as that kind or refuses it in its own terms.

/// The kind of value another reader of YAML takes a plain word for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Other {
    /// A truth value: `yes`, `on`, `True`.
    Truth,
    /// No value: `Null`, `NULL`.
    Null,
    /// A number: `0644`, `0x1f`, `+5`, `1_000`, `1:30`, `.5`, `.inf`.
    Number,
    /// A date, or a date and a time: `2026-12-20`.
    Date,
}

/// Which versions of YAML read a word as another kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Versions {
    /// YAML 1.1 alone.
    Yaml11,
    /// YAML 1.2 alone.
    Yaml12,
    /// Both.
    Both,
}

/// What other readers of YAML take a plain word for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elsewhere {
    /// The kind they read it as.
    pub other: Other,
    /// Which of them do.
    pub versions: Versions,
}

/// What YAML 1.1 or 1.2 takes the plain scalar `text` for, where either
/// takes it for other than text; none where both read text.
#[must_use]
pub fn elsewhere(text: &str) -> Option<Elsewhere> {
    let (versions, other) = match (yaml_1_1(text), yaml_1_2(text)) {
        (Some(other), Some(_)) => (Versions::Both, other),
        (Some(other), None) => (Versions::Yaml11, other),
        (None, Some(other)) => (Versions::Yaml12, other),
        (None, None) => return None,
    };
    Some(Elsewhere { other, versions })
}

/// What YAML 1.2's core schema reads `text` as, where it is no text.
fn yaml_1_2(text: &str) -> Option<Other> {
    match text {
        "true" | "True" | "TRUE" | "false" | "False" | "FALSE" => Some(Other::Truth),
        "" | "~" | "null" | "Null" | "NULL" => Some(Other::Null),
        _ if core_integer(text) || core_float(text) => Some(Other::Number),
        _ => None,
    }
}

/// What YAML 1.1 reads `text` as, where it is no text.
fn yaml_1_1(text: &str) -> Option<Other> {
    match text {
        "y" | "Y" | "yes" | "Yes" | "YES" | "n" | "N" | "no" | "No" | "NO" | "true" | "True"
        | "TRUE" | "false" | "False" | "FALSE" | "on" | "On" | "ON" | "off" | "Off" | "OFF" => {
            Some(Other::Truth)
        }
        "" | "~" | "null" | "Null" | "NULL" => Some(Other::Null),
        _ if integer_1_1(text) || float_1_1(text) => Some(Other::Number),
        _ if date(text) || date_and_time(text) => Some(Other::Date),
        _ => None,
    }
}

/// A reading of a word from its start, a byte at a time.
struct Scan<'t> {
    bytes: &'t [u8],
    at: usize,
}

impl<'t> Scan<'t> {
    fn new(text: &'t str) -> Self {
        Self {
            bytes: text.as_bytes(),
            at: 0,
        }
    }

    /// Past one `byte` of `set`, if one is next.
    fn eat(&mut self, set: &[u8]) -> bool {
        let next = self
            .bytes
            .get(self.at)
            .is_some_and(|byte| set.contains(byte));
        self.at += usize::from(next);
        next
    }

    /// Past every byte next that `holds`; how many.
    fn run(&mut self, holds: fn(u8) -> bool) -> usize {
        let count = self.bytes[self.at..]
            .iter()
            .take_while(|&&byte| holds(byte))
            .count();
        self.at += count;
        count
    }

    /// Past at most `most` bytes next that `holds`; how many.
    fn run_up_to(&mut self, most: usize, holds: fn(u8) -> bool) -> usize {
        let count = self.bytes[self.at..]
            .iter()
            .take(most)
            .take_while(|&&byte| holds(byte))
            .count();
        self.at += count;
        count
    }

    /// Whether the word is read whole.
    const fn done(&self) -> bool {
        self.at == self.bytes.len()
    }

    /// Past `(:[0-5]?[0-9])+`, base 60's places; how many.
    fn sexagesimal(&mut self) -> usize {
        let mut places = 0;
        loop {
            let colon = self.at;
            if !self.eat(b":") {
                return places;
            }
            match self.run_up_to(2, digit) {
                0 => {
                    self.at = colon;
                    return places;
                }
                // Two digits, the first past 5: the place is the first
                // alone, and what follows it is no place's.
                2 if self.bytes[self.at - 2] > b'5' => self.at -= 1,
                _ => {}
            }
            places += 1;
        }
    }

    /// Past an exponent, where one is next: `[eE]`, a sign -- which YAML
    /// 1.1 requires and 1.2 allows -- and digits. Whether what is next is
    /// none, or a whole one.
    fn exponent(&mut self, required_sign: bool) -> bool {
        if !self.eat(b"eE") {
            return true;
        }
        let signed = self.eat(b"-+");
        (signed || !required_sign) && self.run(digit) > 0
    }
}

/// A decimal digit.
const fn digit(byte: u8) -> bool {
    byte.is_ascii_digit()
}

/// A decimal digit, or YAML 1.1's separator `_`.
const fn digit_or_separator(byte: u8) -> bool {
    byte.is_ascii_digit() || byte == b'_'
}

/// YAML 1.2's core whole numbers: `[-+]?[0-9]+`, `0o[0-7]+`,
/// `0x[0-9a-fA-F]+`.
fn core_integer(text: &str) -> bool {
    if let Some(octal) = text.strip_prefix("0o") {
        return !octal.is_empty() && octal.bytes().all(|byte| matches!(byte, b'0'..=b'7'));
    }
    if let Some(hexadecimal) = text.strip_prefix("0x") {
        return !hexadecimal.is_empty() && hexadecimal.bytes().all(|byte| byte.is_ascii_hexdigit());
    }
    let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
    !unsigned.is_empty() && unsigned.bytes().all(|byte| byte.is_ascii_digit())
}

/// YAML 1.2's core numbers with a fraction: `[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?`,
/// `[-+]?\.(inf|Inf|INF)`, `\.(nan|NaN|NAN)`.
fn core_float(text: &str) -> bool {
    if matches!(text, ".nan" | ".NaN" | ".NAN") {
        return true;
    }
    let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
    if matches!(unsigned, ".inf" | ".Inf" | ".INF") {
        return true;
    }
    let mut scan = Scan::new(unsigned);
    let mantissa = if scan.eat(b".") {
        scan.run(digit) > 0
    } else {
        scan.run(digit) > 0 && {
            if scan.eat(b".") {
                scan.run(digit);
            }
            true
        }
    };
    mantissa && scan.exponent(false) && scan.done()
}

/// YAML 1.1's whole numbers: `[-+]?0b[0-1_]+`, `[-+]?0[0-7_]+`,
/// `[-+]?(0|[1-9][0-9_]*)`, `[-+]?0x[0-9a-fA-F_]+`,
/// `[-+]?[1-9][0-9_]*(:[0-5]?[0-9])+`.
fn integer_1_1(text: &str) -> bool {
    let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
    let all = |body: &str, holds: fn(u8) -> bool| !body.is_empty() && body.bytes().all(holds);
    if let Some(binary) = unsigned.strip_prefix("0b") {
        return all(binary, |byte| matches!(byte, b'0' | b'1' | b'_'));
    }
    if let Some(hexadecimal) = unsigned.strip_prefix("0x") {
        return all(hexadecimal, |byte| byte.is_ascii_hexdigit() || byte == b'_');
    }
    if unsigned == "0" {
        return true;
    }
    if let Some(octal) = unsigned.strip_prefix('0') {
        return all(octal, |byte| matches!(byte, b'0'..=b'7' | b'_'));
    }
    let mut scan = Scan::new(unsigned);
    scan.eat(b"123456789") && {
        scan.run(digit_or_separator);
        scan.sexagesimal();
        scan.done()
    }
}

/// YAML 1.1's numbers with a fraction, as `PyYAML` resolves them:
/// `[-+]?[0-9][0-9_]*\.[0-9_]*([eE][-+][0-9]+)?`,
/// `\.[0-9][0-9_]*([eE][-+][0-9]+)?`,
/// `[-+]?[0-9][0-9_]*(:[0-5]?[0-9])+\.[0-9_]*`, `[-+]?\.(inf|Inf|INF)`,
/// `\.(nan|NaN|NAN)`.
fn float_1_1(text: &str) -> bool {
    if matches!(text, ".nan" | ".NaN" | ".NAN") {
        return true;
    }
    let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
    if matches!(unsigned, ".inf" | ".Inf" | ".INF") {
        return true;
    }
    // A point first: no sign before it.
    if let Some(fraction) = text.strip_prefix('.') {
        let mut scan = Scan::new(fraction);
        return scan.eat(b"0123456789")
            && {
                scan.run(digit_or_separator);
                scan.exponent(true)
            }
            && scan.done();
    }
    let mut scan = Scan::new(unsigned);
    if !scan.eat(b"0123456789") {
        return false;
    }
    scan.run(digit_or_separator);
    if scan.sexagesimal() > 0 {
        // Base 60's places, then a point and nothing but digits.
        return scan.eat(b".") && {
            scan.run(digit_or_separator);
            scan.done()
        };
    }
    scan.eat(b".")
        && {
            scan.run(digit_or_separator);
            scan.exponent(true)
        }
        && scan.done()
}

/// YAML 1.1's date alone: `[0-9]{4}-[0-9]{2}-[0-9]{2}`.
fn date(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 10
        && bytes.iter().enumerate().all(|(at, byte)| {
            if matches!(at, 4 | 7) {
                *byte == b'-'
            } else {
                byte.is_ascii_digit()
            }
        })
}

/// YAML 1.1's date and time:
/// `[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}([Tt]|[ \t]+)[0-9]{1,2}:[0-9]{2}:[0-9]{2}(\.[0-9]*)?([ \t]*(Z|[-+][0-9]{1,2}(:[0-9]{2})?))?`.
fn date_and_time(text: &str) -> bool {
    let mut scan = Scan::new(text);
    let digits = |scan: &mut Scan<'_>, least: usize, most: usize| {
        (least..=most).contains(&scan.run_up_to(most, digit))
    };
    let blank = |byte: u8| matches!(byte, b' ' | b'\t');
    let day = digits(&mut scan, 4, 4)
        && scan.eat(b"-")
        && digits(&mut scan, 1, 2)
        && scan.eat(b"-")
        && digits(&mut scan, 1, 2);
    let between = scan.eat(b"Tt") || scan.run(blank) > 0;
    let time = digits(&mut scan, 1, 2)
        && scan.eat(b":")
        && digits(&mut scan, 2, 2)
        && scan.eat(b":")
        && digits(&mut scan, 2, 2);
    if !(day && between && time) {
        return false;
    }
    if scan.eat(b".") {
        scan.run(digit);
    }
    let zone_from = scan.at;
    scan.run(blank);
    let zone = scan.eat(b"Z")
        || (scan.eat(b"-+")
            && digits(&mut scan, 1, 2)
            && (!scan.eat(b":") || digits(&mut scan, 2, 2)));
    if !zone {
        scan.at = zone_from;
    }
    scan.done()
}

#[cfg(test)]
mod tests {
    use super::{Elsewhere, Other, Versions, elsewhere};

    fn read(text: &str) -> Option<(Other, Versions)> {
        elsewhere(text).map(|Elsewhere { other, versions }| (other, versions))
    }

    #[test]
    fn truth_values_are_yaml_1_1_s_lists_and_1_2_s_three_spellings() {
        for word in ["y", "Y", "yes", "Yes", "YES", "n", "N", "no", "No", "NO"] {
            assert_eq!(read(word), Some((Other::Truth, Versions::Yaml11)), "{word}");
        }
        for word in ["on", "On", "ON", "off", "Off", "OFF"] {
            assert_eq!(read(word), Some((Other::Truth, Versions::Yaml11)), "{word}");
        }
        for word in ["true", "True", "TRUE", "false", "False", "FALSE"] {
            assert_eq!(read(word), Some((Other::Truth, Versions::Both)), "{word}");
        }
        for word in ["yEs", "oN", "tRUE", "nope", "yess"] {
            assert_eq!(read(word), None, "{word}");
        }
    }

    #[test]
    fn a_null_is_the_same_in_both() {
        for word in ["", "~", "null", "Null", "NULL"] {
            assert_eq!(read(word), Some((Other::Null, Versions::Both)), "{word}");
        }
        for word in ["nULL", "nil", "none"] {
            assert_eq!(read(word), None, "{word}");
        }
    }

    #[test]
    fn whole_numbers_are_read_by_each_version_s_own_patterns() {
        for word in ["0644", "007", "+5", "-0", "0", "12"] {
            assert_eq!(read(word), Some((Other::Number, Versions::Both)), "{word}");
        }
        // YAML 1.2 alone: an octal's prefix, and a sign before `0x`'s
        // number, which 1.1 takes and 1.2 does not.
        for word in ["0o17", "0o0", "08"] {
            assert_eq!(
                read(word),
                Some((Other::Number, Versions::Yaml12)),
                "{word}"
            );
        }
        assert_eq!(read("0x1F"), Some((Other::Number, Versions::Both)));
        // YAML 1.1 alone: binary, separators, a signed base 16, base 60.
        for word in [
            "0b101",
            "-0b1_0",
            "1_000",
            "0_7",
            "-0x1f",
            "0x_1",
            "1:30",
            "-1:30:00",
            "190:20:30",
            "1:5",
            "1:59",
        ] {
            assert_eq!(
                read(word),
                Some((Other::Number, Versions::Yaml11)),
                "{word}"
            );
        }
        for word in [
            "0b", "0b2", "0x", "0xg", "0o", "0o8", "1:", "1:60", "1:5a", ":30", "0:30", "1::30",
            "1a", "-", "+",
        ] {
            assert_eq!(read(word), None, "{word}");
        }
    }

    #[test]
    fn numbers_with_a_fraction_are_read_by_each_version_s_own_patterns() {
        for word in [
            ".5", "5.", "1.5", "-1.5", "+.5", ".inf", "-.Inf", "+.INF", ".nan", ".NaN",
        ] {
            let read = read(word).expect(word);
            assert_eq!(read.0, Other::Number, "{word}");
        }
        assert_eq!(read(".NAN"), Some((Other::Number, Versions::Both)));
        assert_eq!(read("1.5e+3"), Some((Other::Number, Versions::Both)));
        // YAML 1.2 alone: an exponent without its sign, a sign before a
        // point that begins the number.
        for word in ["1e3", "1.5E3", "+.5", "-.5e3"] {
            assert_eq!(
                read(word),
                Some((Other::Number, Versions::Yaml12)),
                "{word}"
            );
        }
        // YAML 1.1 alone: separators, base 60 with a fraction.
        for word in ["1_0.5", "1.5_0", "1:30.5", "1:30.", ".5_0", ".5e-3_"] {
            let expected = if word == ".5e-3_" {
                None
            } else {
                Some((Other::Number, Versions::Yaml11))
            };
            assert_eq!(read(word), expected, "{word}");
        }
        for word in [
            ".",
            "..",
            "1.2.3",
            "192.168.1.1",
            ".e3",
            "1e",
            "1e+",
            ".5e",
            "-.nan",
            ".infinity",
            "1:30.5.5",
            "1:30a",
            "e3",
        ] {
            assert_eq!(read(word), None, "{word}");
        }
    }

    #[test]
    fn dates_are_yaml_1_1_s_alone() {
        for word in [
            "2026-12-20",
            "2026-12-20T10:00:00",
            "2026-1-2t1:00:00",
            "2026-12-20 10:00:00.5",
            "2026-12-20\t10:00:00Z",
            "2026-12-20T10:00:00 Z",
            "2026-12-20T10:00:00+1",
            "2026-12-20T10:00:00-01:00",
            "2026-12-20T10:00:00.",
        ] {
            assert_eq!(read(word), Some((Other::Date, Versions::Yaml11)), "{word}");
        }
        for word in [
            "2026-12-2",
            "2026_12-20",
            "2026-12-20T",
            "2026-12-20x10:00:00",
            "2026-12-20T10:0:00",
            "2026-12-20T10-00:00",
            "2026-12-20T10:00-00",
            "2026-12-20T10:00:00X",
            "2026-12-20T10:00:00+",
            "2026-12-20T10:00:00+01:0",
            "2026-12-20T100:00:00",
            "202-12-20T10:00:00",
            "2026-123-20T10:00:00",
        ] {
            assert_eq!(read(word), None, "{word}");
        }
    }

    #[test]
    fn text_is_text_to_both() {
        for word in ["gateway", "a1", "v1.2", "1.2.3-rc1", "10s", "512MiB", "x:1"] {
            assert_eq!(read(word), None, "{word}");
        }
    }
}

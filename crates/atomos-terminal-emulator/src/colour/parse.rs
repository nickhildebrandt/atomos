// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/color-parser.cc), by Christian Persch, under the
// LGPL-3.0-or-later; parts of it VTE copied from GTK (gdkrgba.c, under the
// LGPL-2.1-or-later, which VTE took under the LGPL-3.0-or-later) and from
// Pango, which took them from Tk (pango-color.c, under Tk's licence); all
// conveyed under the GPL-3.0-or-later as section 2 of the LGPL lets; the
// notices are in this crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/color-parser.cc`; translated into Rust whole, the
//! parts VTE copied from GTK and from Pango among it.
//!
//! VTE's own reader of a colour's text, for the terminal's properties.

use std::cmp::Ordering;

use super::Rgba;
use super::names::NAMES;

/// The colour `spec` writes as CSS does, VTE's way (its `parse_csslike`):
/// - `#` and three, four, six or eight hexadecimal digits, the second and
///   the fourth with an opacity last;
/// - `rgb(r, g, b)` and `rgba(r, g, b, a)`, each of r, g and b a number of
///   0 to 255 or a percentage, each kept to its range, and a an opacity of
///   0 to 1; any number C's `strtod` reads, NaN, the infinities and what
///   lies outside its range not;
/// - `hsl(h, s, l)` and `hsla(h, s, l, a)`, read as `rgb` reads its
///   components, the hue then being the red one's times 255 -- so never
///   past 255 degrees, as in VTE -- and saturation and lightness the green
///   and blue ones;
/// - a colour name, in lower case and without spaces, exactly.
///
/// Spaces may stand around each component and after the name of the form.
#[must_use]
pub fn parse_css_like(spec: &str) -> Option<Rgba> {
    let bytes = spec.as_bytes();
    if let Some(digits) = spec.strip_prefix('#') {
        let (bits, alpha) = match bytes.len() {
            4 => (4, false),
            5 => (4, true),
            7 => (8, false),
            9 => (8, true),
            _ => return None,
        };
        return Some(Rgba::from_bits(hexadecimal(digits)?, bits, alpha));
    }
    let (rest, alpha, hsl) = if let Some(rest) = bytes.strip_prefix(b"rgba") {
        (rest, true, false)
    } else if let Some(rest) = bytes.strip_prefix(b"rgb") {
        (rest, false, false)
    } else if let Some(rest) = bytes.strip_prefix(b"hsla") {
        (rest, true, true)
    } else if let Some(rest) = bytes.strip_prefix(b"hsl") {
        (rest, false, true)
    } else {
        let [red, green, blue] = named(spec, true)?;
        return Some(Rgba::from_bits(
            u64::from(red) << 16 | u64::from(green) << 8 | u64::from(blue),
            8,
            false,
        ));
    };
    let rest = expect(spaces(rest), b'(')?;
    let (red, rest) = component(spaces(rest))?;
    let rest = expect(spaces(rest), b',')?;
    let (green, rest) = component(spaces(rest))?;
    let rest = expect(spaces(rest), b',')?;
    let (blue, rest) = component(spaces(rest))?;
    let mut rest = spaces(rest);
    let mut opacity = 1.0;
    if alpha {
        rest = spaces(expect(rest, b',')?);
        let (value, after) = strtod(rest)?;
        opacity = narrowed(value)?;
        rest = spaces(rest.get(after..)?);
    }
    if !spaces(expect(rest, b')')?).is_empty() {
        return None;
    }
    let clamped = |value: f32| value.clamp(0.0, 1.0);
    Some(if hsl {
        from_hsla(red * 255.0, clamped(green), clamped(blue), clamped(opacity))
    } else {
        Rgba {
            red: clamped(red),
            green: clamped(green),
            blue: clamped(blue),
            alpha: clamped(opacity),
        }
    })
}

/// The colour `spec` writes as X11 does, VTE's way (its `parse_x11like`):
/// - `#` and three, six, nine or twelve hexadecimal digits, a third for
///   each component;
/// - `rgb:r/g/b`, the three together 3, 6, 9 or 12 hexadecimal digits,
///   each read as that width -- VTE does not check each component's, and
///   a wider one runs into the next as VTE lets it;
/// - a colour name, in any case and with any spaces but trailing ones.
///
/// X11's `rgbi:` and its CIE and `TekHVC` spaces are not read, as VTE reads
/// them not.
#[must_use]
pub fn parse_x11_like(spec: &str) -> Option<Rgba> {
    if let Some(digits) = spec.strip_prefix('#') {
        let bits = match spec.len() {
            4 => 4,
            7 => 8,
            10 => 12,
            13 => 16,
            _ => return None,
        };
        return Some(Rgba::from_bits(hexadecimal(digits)?, bits, false));
    }
    if let Some(components) = spec.strip_prefix("rgb:") {
        let bits = match spec.len() {
            9 => 4,
            12 => 8,
            15 => 12,
            18 => 16,
            _ => return None,
        };
        let mut parts = components.splitn(3, '/');
        let red = hexadecimal(parts.next()?)?;
        let green = hexadecimal(parts.next()?)?;
        let blue = hexadecimal(parts.next()?)?;
        return Some(Rgba::from_bits(
            red << (2 * bits) | green << bits | blue,
            bits,
            false,
        ));
    }
    let [red, green, blue] = named(spec, false)?;
    Some(Rgba::from_bits(
        u64::from(red) << 16 | u64::from(green) << 8 | u64::from(blue),
        8,
        false,
    ))
}

/// The colour `spec` writes as CSS does, or else as X11 does (VTE's
/// `parse_any`).
#[must_use]
pub fn parse_any(spec: &str) -> Option<Rgba> {
    parse_css_like(spec).or_else(|| parse_x11_like(spec))
}

/// The red, green and blue of the colour named `name`: `exact`, the name
/// as the table writes it, in lower case without spaces; otherwise in any
/// case, with spaces anywhere but after its last letter, as VTE's and
/// Pango's comparisons skip them.
pub(super) fn named(name: &str, exact: bool) -> Option<[u8; 3]> {
    let found = if exact {
        NAMES.binary_search_by(|(entry, _)| entry.as_bytes().cmp(name.as_bytes()))
    } else {
        NAMES.binary_search_by(|(entry, _)| inexact(name.as_bytes(), entry.as_bytes()).reverse())
    };
    NAMES.get(found.ok()?).map(|&(_, rgb)| rgb)
}

/// VTE's `color_name_index_compare_inexact`: `text` against a name of the
/// table, letters in any case, spaces in `text` skipped while both last.
fn inexact(text: &[u8], entry: &[u8]) -> Ordering {
    let (mut at, mut on) = (0, 0);
    while let (Some(&byte), Some(&letter)) = (text.get(at), entry.get(on)) {
        if byte == b' ' {
            at += 1;
            continue;
        }
        let byte = byte.to_ascii_lowercase();
        if byte != letter {
            return byte.cmp(&letter);
        }
        at += 1;
        on += 1;
    }
    let byte = text.get(at).map_or(0, u8::to_ascii_lowercase);
    byte.cmp(&entry.get(on).copied().unwrap_or(0))
}

/// The number `digits` writes in hexadecimal, every one of them a digit.
fn hexadecimal(digits: &str) -> Option<u64> {
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

/// `text` from its first byte that is no space.
fn spaces(text: &[u8]) -> &[u8] {
    let skipped = text.iter().take_while(|&&byte| byte == b' ').count();
    text.get(skipped..).unwrap_or_default()
}

/// `text` after its first byte, if that is `byte`.
fn expect(text: &[u8], byte: u8) -> Option<&[u8]> {
    text.strip_prefix(&[byte])
}

/// A component of `rgb()` at the start of `text`, scaled to 0 to 1 and
/// kept there: a percentage of 100, or a number of 255 (VTE's
/// `parse_rgb_value`); and the text after it.
fn component(text: &[u8]) -> Option<(f32, &[u8])> {
    let (value, after) = strtod(text)?;
    let number = narrowed(value)?;
    let rest = text.get(after..)?;
    match spaces(rest).strip_prefix(b"%") {
        Some(rest) => Some(((number / 100.0).clamp(0.0, 1.0), rest)),
        None => Some(((number / 255.0).clamp(0.0, 1.0), rest)),
    }
}

/// `value` as the float VTE keeps it in, `None` where that is infinite or
/// not a number.
#[expect(
    clippy::cast_possible_truncation,
    reason = "VTE assigns g_ascii_strtod's double to a float and then refuses an infinite one"
)]
fn narrowed(value: f64) -> Option<f32> {
    let narrowed = value as f32;
    narrowed.is_finite().then_some(narrowed)
}

/// What C's `strtod` reads at the start of `text` in the C locale, as
/// GLib's `g_ascii_strtod` calls it: leading white space, a sign, then the
/// infinities and NaN, a hexadecimal number with its binary exponent, or a
/// decimal one with its exponent. The value and how many bytes were read;
/// `None` where nothing is read, and where `strtod` says `ERANGE`: a
/// finite number too large, or one of nonzero digits too small for a
/// normal double.
fn strtod(text: &[u8]) -> Option<(f64, usize)> {
    let mut at = text
        .iter()
        .take_while(|&&byte| matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r'))
        .count();
    let negative = match text.get(at) {
        Some(b'-') => {
            at += 1;
            true
        }
        Some(b'+') => {
            at += 1;
            false
        }
        _ => false,
    };
    let signed = |value: f64| if negative { -value } else { value };
    let rest = text.get(at..)?;
    let starts = |word: &[u8]| {
        rest.get(..word.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(word))
    };
    if starts(b"infinity") {
        return Some((signed(f64::INFINITY), at + 8));
    }
    if starts(b"inf") {
        return Some((signed(f64::INFINITY), at + 3));
    }
    if starts(b"nan") {
        let mut end = at + 3;
        if text.get(end) == Some(&b'(') {
            let inside = text
                .get(end + 1..)?
                .iter()
                .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'_')
                .count();
            if text.get(end + 1 + inside) == Some(&b')') {
                end += inside + 2;
            }
        }
        return Some((f64::NAN, end));
    }
    let hexadecimal = starts(b"0x")
        && match rest.get(2..) {
            Some([b'.', digit, ..] | [digit, ..]) => digit.is_ascii_hexdigit(),
            _ => false,
        };
    let (magnitude, length) = if hexadecimal {
        let (value, length) = hexadecimal_float(rest.get(2..)?)?;
        (value, length + 2)
    } else {
        decimal_float(rest)?
    };
    Some((signed(magnitude), at + length))
}

/// A hexadecimal float's digits after `0x`, of which there is one, with
/// its point and binary exponent: its magnitude and length; `None` out of
/// range. Past 13 digits a digit may round otherwise than `strtod` rounds
/// it; VTE's colours never come near.
fn hexadecimal_float(text: &[u8]) -> Option<(f64, usize)> {
    let mut mantissa = 0.0_f64;
    let mut scale = 0_i64;
    let mut at = 0;
    let mut point = false;
    while let Some(&byte) = text.get(at) {
        if let Some(digit) = char::from(byte).to_digit(16) {
            mantissa = mantissa * 16.0 + f64::from(digit);
            if point {
                scale -= 4;
            }
        } else if byte == b'.' && !point {
            point = true;
        } else {
            break;
        }
        at += 1;
    }
    if let Some((exponent, length)) = exponent(text.get(at..)?, b'p') {
        scale = scale.saturating_add(exponent);
        at += length;
    }
    if mantissa == 0.0 {
        return Some((0.0, at));
    }
    let power = i32::try_from(scale.clamp(-4000, 4000)).ok()?;
    let value = mantissa * 2.0_f64.powi(power / 2) * 2.0_f64.powi(power - power / 2);
    ranged(value, true).map(|value| (value, at))
}

/// A decimal float: its magnitude and length; `None` without a digit, or
/// out of range.
fn decimal_float(text: &[u8]) -> Option<(f64, usize)> {
    let integral = text.iter().take_while(|byte| byte.is_ascii_digit()).count();
    let mut at = integral;
    let mut fraction = 0;
    if text.get(at) == Some(&b'.') {
        fraction = text
            .get(at + 1..)?
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        at += 1 + fraction;
    }
    if integral + fraction == 0 {
        return None;
    }
    let nonzero = text
        .get(..at)?
        .iter()
        .any(|&byte| matches!(byte, b'1'..=b'9'));
    if let Some((_, length)) = exponent(text.get(at..)?, b'e') {
        at += length;
    }
    let value: f64 = std::str::from_utf8(text.get(..at)?).ok()?.parse().ok()?;
    ranged(value, nonzero).map(|value| (value, at))
}

/// An exponent introduced by `letter` in either case, with its sign: its
/// value, saturated, and length; `None` where no digit follows, which
/// leaves the letter unread.
fn exponent(text: &[u8], letter: u8) -> Option<(i64, usize)> {
    if !text.first()?.eq_ignore_ascii_case(&letter) {
        return None;
    }
    let (negative, sign) = match text.get(1) {
        Some(b'-') => (true, 1),
        Some(b'+') => (false, 1),
        _ => (false, 0),
    };
    let digits = text.get(1 + sign..)?;
    let count = digits
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if count == 0 {
        return None;
    }
    let value = digits.get(..count)?.iter().fold(0_i64, |value, &digit| {
        value
            .saturating_mul(10)
            .saturating_add(i64::from(digit.saturating_sub(b'0')))
    });
    Some((if negative { -value } else { value }, 1 + sign + count))
}

/// `value` unless `strtod` says `ERANGE` of it: infinite though written
/// finite, or of `nonzero` digits but below the smallest normal double.
fn ranged(value: f64, nonzero: bool) -> Option<f64> {
    if value.is_infinite() || (nonzero && value.abs() < f64::MIN_POSITIVE) {
        None
    } else {
        Some(value)
    }
}

/// The colour of hue `hue` in degrees, `saturation`, `lightness` and
/// `alpha`, as GTK computes it (VTE's `rgba_from_hsla`). The hue lies in 0
/// to 255 here, so VTE's reduction of one below -240 or past 360 is never
/// needed.
fn from_hsla(hue: f32, saturation: f32, lightness: f32, alpha: f32) -> Rgba {
    if saturation == 0.0 {
        return Rgba {
            red: lightness,
            green: lightness,
            blue: lightness,
            alpha,
        };
    }
    let m2 = if lightness <= 0.5 {
        lightness * (1.0 + saturation)
    } else {
        lightness + saturation - lightness * saturation
    };
    let m1 = 2.0 * lightness - m2;
    let translate = |hue: f32| {
        let mut hue = hue;
        while hue > 360.0 {
            hue -= 360.0;
        }
        while hue < 0.0 {
            hue += 360.0;
        }
        if hue < 60.0 {
            m1 + (m2 - m1) * hue / 60.0
        } else if hue < 180.0 {
            m2
        } else if hue < 240.0 {
            m1 + (m2 - m1) * (240.0 - hue) / 60.0
        } else {
            m1
        }
    };
    Rgba {
        red: translate(hue + 120.0),
        green: translate(hue),
        blue: translate(hue - 120.0),
        alpha,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    use super::super::{Rgb, Rgba};
    use super::{named, parse_any, parse_css_like, parse_x11_like, strtod};

    /// The components of `colour` as bits, so that floats are compared
    /// exactly, as VTE's tests compare them.
    fn bits(colour: Rgba) -> [u32; 4] {
        [
            colour.red.to_bits(),
            colour.green.to_bits(),
            colour.blue.to_bits(),
            colour.alpha.to_bits(),
        ]
    }

    /// A colour of the components given, each narrowed from a double as
    /// VTE's test writes them.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "VTE's test builds rgba_base<float> from doubles"
    )]
    fn rgba(red: f64, green: f64, blue: f64, alpha: f64) -> [u32; 4] {
        bits(Rgba {
            red: red as f32,
            green: green as f32,
            blue: blue as f32,
            alpha: alpha as f32,
        })
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
    /// color-test.cc (`test_color_parse_css`).
    #[test]
    fn colours_written_as_css_writes_them_read_as_vte_reads_them() {
        let read = |text: &str| bits(parse_css_like(text).expect("the colour reads"));
        assert_eq!(
            read("rgba(100,90,80,0.1)"),
            rgba(100.0 / 255.0, 90.0 / 255.0, 80.0 / 255.0, 0.1)
        );
        assert_eq!(read("rgba(40%,30%,20%,0.1)"), rgba(0.4, 0.3, 0.2, 0.1));
        assert_eq!(
            read("rgba(  40 % ,  30 %  ,   20 % ,  0.1    )"),
            rgba(0.4, 0.3, 0.2, 0.1)
        );
        assert_eq!(read("red"), rgba(1.0, 0.0, 0.0, 1.0));
        assert_eq!(
            read("#0080ff"),
            rgba(0.0, f64::from(0x8080) / 65535.0, 1.0, 1.0)
        );
        assert_eq!(
            read("#0080ff80"),
            rgba(
                0.0,
                f64::from(0x8080) / 65535.0,
                1.0,
                f64::from(0x8080) / 65535.0
            )
        );
        assert_eq!(read("rgb(0,0,0)"), rgba(0.0, 0.0, 0.0, 1.0));
        assert_eq!(read("hsl (0, 100%, 50%)"), rgba(1.0, 0.0, 0.0, 1.0));
        assert_eq!(read("hsla (120, 255, 50%, 0.1)"), rgba(0.0, 1.0, 0.0, 0.1));
        assert_eq!(read("hsl(180, 100%, 25%)"), rgba(0.0, 0.5, 0.5, 1.0));
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition, boundary. Oracle: GTK's
    /// gdkrgba.c and Pango's hue conversion, as VTE 0.80.1's color-parser.cc
    /// copies them.
    #[test]
    fn each_sixth_of_the_hue_circle_and_each_lightness_is_converted() {
        let read = |text: &str| bits(parse_css_like(text).expect("the colour reads"));
        assert_eq!(read("hsl(0, 0%, 30%)"), rgba(0.3, 0.3, 0.3, 1.0));
        let orange = parse_css_like("hsl(30, 100%, 50%)").expect("the colour reads");
        assert_eq!(
            [orange.red, orange.blue].map(f32::to_bits),
            [1.0_f32.to_bits(), 0]
        );
        assert!((orange.green - 0.5).abs() < 1e-6, "{orange:?}");
        let violet = parse_css_like("hsl(250, 100%, 50%)").expect("the colour reads");
        assert_eq!(
            [violet.green, violet.blue].map(f32::to_bits),
            [0, 1.0_f32.to_bits()]
        );
        assert!((violet.red - 1.0 / 6.0).abs() < 1e-5, "{violet:?}");
        assert_eq!(read("hsl(255, 100%, 75%)")[3], 1.0_f32.to_bits());
        assert_eq!(read("hsl(200, 100%, 50%)")[0], 0.0_f32.to_bits());
        assert_eq!(
            read("hsl(100%, 50%, 50%)")[1],
            read("hsl(255, 50%, 50%)")[1]
        );
        assert_eq!(read("rgb(300, -5, 50%)"), rgba(1.0, 0.0, 0.5, 1.0));
        assert_eq!(read("rgba(0, 0, 0, 7)")[3], 1.0_f32.to_bits());
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
    /// color-test.cc (`test_color_parse_x11`).
    #[test]
    fn colours_written_as_x11_writes_them_read_as_vte_reads_them() {
        let read = |text: &str| bits(parse_x11_like(text).expect("the colour reads"));
        let packed = |value, width| bits(Rgba::from_bits(value, width, false));
        assert_eq!(read("#789"), packed(0x789, 4));
        assert_eq!(read("#78899a"), packed(0x78_899a, 8));
        assert_eq!(read("#7899abbcd"), packed(0x7_899a_bbcd, 12));
        assert_eq!(read("#789a9abcbcde"), packed(0x789a_9abc_bcde, 16));
        assert_eq!(read("rgb:7/8/9"), packed(0x789, 4));
        assert_eq!(read("rgb:78/89/9a"), packed(0x78_899a, 8));
        assert_eq!(read("rgb:789/9ab/bcd"), packed(0x7_899a_bbcd, 12));
        assert_eq!(read("rgb:789a/9abc/bcde"), packed(0x789a_9abc_bcde, 16));
        // A component wider than its third runs into the next, as in VTE.
        assert_eq!(read("rgb:12/3/456"), packed(0x12_0756, 8));
    }

    /// Verifies: REQ-TERMINAL-4. Technique: exhaustive. Oracle: VTE 0.80.1's
    /// color-names-tests.hh, made from rgb.txt as this crate holds it: every
    /// name, of one word or several, reads as its colour.
    #[test]
    fn every_name_of_rgb_txt_reads_as_its_colour() {
        let table = include_str!("../../data/x11/rgb.txt");
        let mut names = 0;
        for line in table.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [red, green, blue] = [0, 1, 2].map(|at| {
                fields
                    .get(at)
                    .and_then(|field| field.parse::<u64>().ok())
                    .expect("a component")
            });
            let name = fields.get(3..).expect("a name").join(" ");
            let value = red << 16 | green << 8 | blue;
            assert_eq!(
                parse_x11_like(&name).map(bits),
                Some(bits(Rgba::from_bits(value, 8, false))),
                "{name}"
            );
            assert_eq!(
                name.parse::<Rgb>().ok().map(|rgb| rgb.red >> 8),
                u16::try_from(red).ok(),
                "{name}"
            );
            names += 1;
        }
        assert_eq!(names, 782);
        assert_eq!(named("aliceblue", true), Some([240, 248, 255]));
        assert_eq!(named("AliceBlue", true), None);
        assert_eq!(named("ALICE blue", false), Some([240, 248, 255]));
        assert_eq!(named("aliceblue ", false), None);
        assert_eq!(named("", false), None);
        assert_eq!(named("\u{e9}", false), None);
    }

    /// Verifies: REQ-TERMINAL-2. Technique: partition. Oracle: VTE 0.80.1's
    /// color-test.cc (`test_color_parse_nothing`).
    #[test]
    fn what_is_no_colour_of_its_form_reads_as_none() {
        for nothing in [
            "",
            "foo",
            "rgb:00/00/00",
            "rgb(,,)",
            "rgb(%,%,%)",
            "rgb(nan,nan,nan)",
            "rgb(inf,inf,inf)",
            "rgb(1p12,0,0)",
            "rgb(5d1%,1,1)",
            "rgb(0,0,0)foo",
            "rgb(0,0,0)  foo",
            "#XGB",
            "#XGBQ",
            "#AAAAXGBQ",
            "#12",
            "rgb 0,0,0)",
            "rgb(0;0,0)",
            "rgb(0,0;0)",
            "rgb(0,0,0",
            "rgba(0,0,0)",
            "rgba(0,0,0,)",
            "rgba(0,0,0,1e999)",
            "rgb(1e999,0,0)",
            "rgb(1e-400,0,0)",
        ] {
            assert_eq!(parse_css_like(nothing), None, "{nothing:?}");
        }
        for nothing in [
            "rgba(100,90,80,0.1)",
            "rgb:00000/000000/000000",
            "rgbi:0.0/0.0/0.0",
            "rgb:0/0",
            "rgb:00/00/0g",
            "rgb:g0/00/00",
            "rgb:0000/0000/0000/",
            "#12345",
            "#1234567890123",
            "",
        ] {
            assert_eq!(parse_x11_like(nothing), None, "{nothing:?}");
        }
        assert_eq!(
            parse_any("rgb:00/00/00").map(bits),
            parse_x11_like("rgb:00/00/00").map(bits)
        );
        assert_eq!(
            parse_any("rgba(0,0,0,0)").map(|colour| colour.alpha.to_bits()),
            Some(0)
        );
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition, boundary. Oracle:
    /// glibc's strtod(3) in the C locale, as GLib's `g_ascii_strtod` calls it.
    #[test]
    fn numbers_are_read_as_c_s_strtod_reads_them() {
        let read = |text: &str| strtod(text.as_bytes());
        assert_eq!(read(" \t12.5x"), Some((12.5, 6)));
        assert_eq!(read("-3"), Some((-3.0, 2)));
        assert_eq!(read("+.5"), Some((0.5, 3)));
        assert_eq!(read("5."), Some((5.0, 2)));
        assert_eq!(read("1e3"), Some((1000.0, 3)));
        assert_eq!(read("1E-2,"), Some((0.01, 4)));
        assert_eq!(read("1e"), Some((1.0, 1)));
        assert_eq!(read("1e+"), Some((1.0, 1)));
        assert_eq!(read("0x10"), Some((16.0, 4)));
        assert_eq!(read("0X1.8p1"), Some((3.0, 7)));
        assert_eq!(read("0x.8P-1z"), Some((0.25, 7)));
        assert_eq!(read("0x1p"), Some((1.0, 3)));
        assert_eq!(read("0xg"), Some((0.0, 1)));
        assert_eq!(read("0x"), Some((0.0, 1)));
        assert_eq!(read("0x1p99999"), None);
        assert_eq!(read("0x1p-99999"), None);
        assert_eq!(read("0x0p-99999"), Some((0.0, 10)));
        assert_eq!(read("0x0p99999"), Some((0.0, 9)));
        assert_eq!(read("0x.g"), Some((0.0, 1)));
        assert_eq!(read("0x1p-1074"), None);
        assert_eq!(read("0x1p-1022"), Some((f64::MIN_POSITIVE, 9)));
        assert_eq!(read("0e-99999"), Some((0.0, 8)));
        assert_eq!(read("INF"), Some((f64::INFINITY, 3)));
        assert_eq!(read("-Infinity"), Some((f64::NEG_INFINITY, 9)));
        assert_eq!(
            read("nan(abc_1)x").map(|(value, length)| (value.is_nan(), length)),
            Some((true, 10))
        );
        assert_eq!(read("nan(ab").map(|(_, length)| length), Some(3));
        assert_eq!(read("nan(").map(|(_, length)| length), Some(3));
        assert_eq!(read(""), None);
        assert_eq!(read("-"), None);
        assert_eq!(read("."), None);
        assert_eq!(read("e5"), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TERMINAL-2. Technique: property. Oracle: invariant
        /// (no text panics a colour's reader; what reads lies in 0 to 1).
        #[test]
        fn any_text_reads_as_a_colour_in_range_or_none(text in any::<String>()) {
            for colour in [parse_css_like(&text), parse_x11_like(&text), parse_any(&text)]
                .into_iter()
                .flatten()
            {
                for component in [colour.red, colour.green, colour.blue, colour.alpha] {
                    prop_assert!((0.0..=1.0).contains(&component));
                }
            }
            let _ = text.parse::<Rgb>();
        }

        /// Verifies: REQ-TERMINAL-3. Technique: property. Oracle: relation (a
        /// colour written as a query's answer reads back as itself).
        #[test]
        fn a_reported_colour_reads_back_as_itself(red in any::<u16>(), green in any::<u16>(), blue in any::<u16>()) {
            let colour = Rgb { red, green, blue };
            prop_assert_eq!(colour.report().parse::<Rgb>(), Ok(colour));
        }

        /// Verifies: REQ-TERMINAL-4. Technique: property. Oracle: relation (a
        /// colour of eight bits written as hexadecimal reads back as itself).
        #[test]
        fn a_colour_written_as_hexadecimal_reads_back_as_itself(value in any::<u32>()) {
            let colour = Rgba::from_bits(u64::from(value), 8, true);
            let written = colour.hex(true);
            prop_assert_eq!(parse_css_like(&written).map(bits), Some(bits(colour)));
        }
    }
}

// SPDX-License-Identifier: MIT OR Apache-2.0

//! A message's placeholders filled, the way `printf(3)` fills the ones a
//! GNOME program's messages carry -- so that a message taken over keeps its
//! text and with it every translation upstream's catalogues hold.
//!
//! Only what a message is handed is supported: every value arrives as text,
//! already written in the reader's numbers, so `%s`, `%d`, `%i` and `%u`
//! all take one. `%N$s` (and `d`, `i`, `u`) takes the `N`th, counted from
//! one, which a translation uses to put the values in its language's order.
//! The flag `I` before `d`, `i` or `u` -- glibc's request for the locale's
//! own digits, which a Persian translation writes (`%Id`) -- is read and
//! the value taken as it is: it is written in the reader's numbers already.
//! printf's `0` flag with a width before `d`, `i` or `u` (`%02u`, `%1$02u`:
//! GNOME System Monitor's durations, `%u:%02u.%02u`) pads the written value
//! with zeros to the width, counted in characters and after a minus sign,
//! as `printf` pads a number; a width above `WIDEST` is not read, so that
//! a catalogue cannot ask for a string of any length.
//! `%%` is a percent sign. `%.Nf` and `%.f` (with or without `N$`) take one
//! too: a number a message writes to a precision -- libgweather's "%.1f
//! km/h", GNOME Weather's "Feels like %.0f°" -- which the caller hands in
//! already written to it, as every value is. The precision is therefore
//! the caller's, taken from the English message, and the one a translation
//! writes is read past and never applied: a catalogue that writes "%.2f"
//! where the English has "%.1f" shows the number to one decimal, as the
//! caller wrote it -- the precision is a fact of the measurement, not of
//! the language. A placeholder with no value, or one this does not read (a
//! width without the `0` flag, a flag before `s` or `f`, `%f` without a
//! precision), is left as written, so that a test sees it rather than a
//! message that silently lost a word.

use std::borrow::Cow;

/// The widest a `0`-flagged placeholder pads its value: wider than any
/// number a message writes.
pub(crate) const WIDEST: usize = 32;

/// The first strong isolate of Unicode's bidirectional algorithm (UAX 9,
/// FIRST STRONG ISOLATE): what follows it, up to [`POP`], takes its
/// direction from its own first strong character and leaves the text
/// around it as it was.
pub(crate) const ISOLATE: char = '\u{2068}';

/// The end of an isolate (POP DIRECTIONAL ISOLATE).
pub(crate) const POP: char = '\u{2069}';

/// `template` with each placeholder replaced by its value, in one pass: a
/// value is never read for placeholders itself, so text a person typed
/// cannot become one.
#[must_use]
pub fn filled<S: AsRef<str>>(template: &str, values: &[S]) -> String {
    fill(template, values, false)
}

/// [`filled`], each value set between [`ISOLATE`] and [`POP`] where
/// `isolated` -- after its padding, which counts the value's characters
/// alone -- so that a value of one direction keeps its order inside text of
/// the other: a Latin file name inside Arabic, or a Hebrew one inside
/// English, which plain gettext output gets wrong (UAX 9, section 2.7).
pub(crate) fn fill<S: AsRef<str>>(template: &str, values: &[S], isolated: bool) -> String {
    let mut written = String::with_capacity(template.len());
    let mut next = values.iter();
    let mut rest = template;
    while let Some(start) = rest.find('%') {
        written.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let (value, length) = placeholder(after, values, &mut next);
        match value {
            Some(Filled::Value(value)) if isolated => {
                written.push(ISOLATE);
                written.push_str(&value);
                written.push(POP);
            }
            Some(Filled::Value(value)) => written.push_str(&value),
            Some(Filled::Percent) => written.push('%'),
            None => written.push_str(&rest[start..=start + length]),
        }
        rest = &after[length..];
    }
    written.push_str(rest);
    written
}

/// What a placeholder is replaced by: a value, or a percent sign.
enum Filled<'a> {
    /// A value, padded where the placeholder asks.
    Value(Cow<'a, str>),
    /// `%%`'s percent sign, no value and never isolated.
    Percent,
}

/// What the placeholder `%` + `after` stands for, and how many bytes of
/// `after` it takes; no value where it has none, and then one byte at most
/// is taken, so that the text after a lone `%` is read on.
fn placeholder<'a, S: AsRef<str>>(
    after: &str,
    values: &'a [S],
    next: &mut std::slice::Iter<'a, S>,
) -> (Option<Filled<'a>>, usize) {
    if after.starts_with('%') {
        return (Some(Filled::Percent), 1);
    }
    let bytes = after.as_bytes();
    let digits = bytes
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let position = (digits > 0 && after[digits..].starts_with('$'))
        .then(|| after[..digits].parse::<usize>().ok())
        .flatten();
    let mut at = position.map_or(0, |_| digits + 1);
    // printf's `'` flag groups a number's thousands (GNOME Files's `%'d`),
    // and glibc's `I` writes it in the locale's digits (a Persian
    // catalogue's `%Id`); the value arrives written already, so either flag
    // only needs reading, and only before an integer's conversion. The `0`
    // flag pads the value to the width after it. A precision is read before
    // `f` alone, with neither flag nor width.
    let mut flagged = false;
    let mut zeros = false;
    while let Some(flag @ (b'\'' | b'I' | b'0')) = bytes.get(at) {
        flagged = true;
        zeros |= *flag == b'0';
        at += 1;
    }
    let width_digits = bytes[at..]
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let width = match width_digits {
        0 => Some(0),
        _ => after[at..at + width_digits]
            .parse::<usize>()
            .ok()
            .filter(|width| zeros && *width <= WIDEST),
    };
    let precision = precision(&after[at + width_digits..]);
    let conversion = at + width_digits + precision;
    let integer = match (bytes.get(conversion), precision) {
        (Some(b'd' | b'i' | b'u'), 0) => true,
        (Some(b's'), 0) if !flagged => false,
        (Some(b'f'), 1..) if !flagged && width_digits == 0 => false,
        _ => return (None, 0),
    };
    let Some(width) = width else {
        return (None, 0);
    };
    let value = match position {
        Some(position) => position.checked_sub(1).and_then(|index| values.get(index)),
        None => next.next(),
    };
    match value {
        Some(value) if integer => (
            Some(Filled::Value(padded(value.as_ref(), width))),
            conversion + 1,
        ),
        Some(value) => (
            Some(Filled::Value(Cow::Borrowed(value.as_ref()))),
            conversion + 1,
        ),
        None => (None, 0),
    }
}

/// How many bytes of `after` a precision takes: a `.` and its digits, which
/// may be none (`%.f`); none where `after` starts with no `.`.
fn precision(after: &str) -> usize {
    after.strip_prefix('.').map_or(0, |digits| {
        1 + digits.bytes().take_while(u8::is_ascii_digit).count()
    })
}

/// `value` padded with zeros to `width` characters, after its minus sign
/// where it has one, as `printf`'s `0` flag pads a number.
fn padded(value: &str, width: usize) -> Cow<'_, str> {
    let length = value.chars().count();
    if length >= width {
        return Cow::Borrowed(value);
    }
    let (sign, digits) = value
        .strip_prefix('-')
        .map_or(("", value), |digits| ("-", digits));
    Cow::Owned(format!("{sign}{}{digits}", "0".repeat(width - length)))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::filled;

    #[test]
    fn each_placeholder_takes_its_value() {
        let rows: [(&str, &[&str], &str); 39] = [
            (
                "Function \u{201c}%s\u{201d} takes %d arguments",
                &["f", "3"],
                "Function \u{201c}f\u{201d} takes 3 arguments",
            ),
            ("%i and %u", &["1", "2"], "1 and 2"),
            ("%2$s before %1$s", &["a", "b"], "b before a"),
            ("%1$s, again %1$s", &["a"], "a, again a"),
            ("100%%", &[], "100%"),
            ("%%s", &["x"], "%s"),
            ("no placeholder", &["x"], "no placeholder"),
            ("%s and %s", &["only"], "only and %s"),
            ("%3$s", &["a", "b"], "%3$s"),
            ("%0$s", &["a"], "%0$s"),
            ("%5.2f and %s", &["x"], "%5.2f and x"),
            // A precision: the value comes written to it.
            ("Feels like %.0f\u{b0}", &["12"], "Feels like 12\u{b0}"),
            ("%.1f km/h", &["3,4"], "3,4 km/h"),
            ("%.f%%", &["40"], "40%"),
            ("%2$.2f, %1$s", &["a", "1.25"], "1.25, a"),
            // A translation's own precision is read past: the caller wrote
            // the number to the English one.
            ("%.3f km/h", &["3,4"], "3,4 km/h"),
            // A precision belongs to `f` alone, and `%f` takes no value.
            ("%.2s and %f", &["x"], "%.2s and %f"),
            ("%.", &["x"], "%."),
            ("a lone %", &["x"], "a lone %"),
            ("%99999999999999999999$s", &["x"], "%99999999999999999999$s"),
            ("\u{e9}%s\u{e9}", &["\u{fc}"], "\u{e9}\u{fc}\u{e9}"),
            ("Copying %'d files", &["1,024"], "Copying 1,024 files"),
            ("%2$'d of %1$s", &["a", "3"], "3 of a"),
            ("%'s", &["x"], "%'s"),
            // glibc's flag of the locale's digits, as a Persian catalogue
            // writes it; the value is written in the reader's numbers.
            ("code %Ii", &["3"], "code 3"),
            ("%Id of %Iu", &["1", "2"], "1 of 2"),
            ("%2$Id, %1$s", &["a", "7"], "7, a"),
            // The flag is glibc's for integers only.
            ("%Is", &["x"], "%Is"),
            ("%I", &["x"], "%I"),
            // printf's `0` flag and a width pad an integer with zeros, as
            // upstream's durations write minutes and seconds.
            ("%u:%02u.%02u", &["1", "5", "42"], "1:05.42"),
            ("%1$02u", &["7"], "07"),
            ("%03d", &["-5"], "-05"),
            ("%02u", &["123"], "123"),
            ("%002u", &["3"], "03"),
            ("%0'3d", &["7"], "007"),
            // A width without the flag, a flagged string and a width beyond
            // the bound are not read.
            ("%2u", &["3"], "%2u"),
            ("%02s", &["x"], "%02s"),
            ("%033u", &["3"], "%033u"),
            ("%099999999999999999999u", &["3"], "%099999999999999999999u"),
        ];
        for (template, values, expected) in rows {
            assert_eq!(filled(template, values), expected, "{template}");
        }
    }

    /// Verifies: R9.2. Technique: equivalence partitioning -- a value of
    /// each direction in text of the other, a padded number, a percent
    /// sign and a placeholder without a value. Oracle: UAX 9's isolates,
    /// FSI and PDI around each value and nothing else.
    #[test]
    fn each_value_is_isolated_where_it_is_laid_out_and_nothing_else_is() {
        let rows: [(&str, &[&str], &str); 5] = [
            // A Latin file name inside Arabic, a Hebrew one inside English.
            (
                "\u{62a}\u{645} \u{62d}\u{630}\u{641} %s.",
                &["notes.txt"],
                "\u{62a}\u{645} \u{62d}\u{630}\u{641} \u{2068}notes.txt\u{2069}.",
            ),
            (
                "Deleted \u{201c}%s\u{201d}",
                &["\u{5e7}\u{5d5}\u{5d1}\u{5e5}"],
                "Deleted \u{201c}\u{2068}\u{5e7}\u{5d5}\u{5d1}\u{5e5}\u{2069}\u{201d}",
            ),
            // The padding counts the value's characters, not the isolates.
            (
                "%u:%02u",
                &["1", "5"],
                "\u{2068}1\u{2069}:\u{2068}05\u{2069}",
            ),
            ("100%%", &[], "100%"),
            ("%s and %s", &["a"], "\u{2068}a\u{2069} and %s"),
        ];
        for (template, values, expected) in rows {
            assert_eq!(super::fill(template, values, true), expected, "{template}");
        }
    }

    #[test]
    fn a_value_is_never_read_for_placeholders() {
        assert_eq!(filled("%s then %s", &["%s", "x"]), "%s then x");
        assert_eq!(filled("%1$s", &["%2$s", "x"]), "%2$s");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn text_without_a_percent_sign_is_kept(template in "[^%]{0,40}", value in ".{0,10}") {
            prop_assert_eq!(filled(&template, &[value]), template);
        }

        #[test]
        fn any_template_is_filled_without_a_fault(template in ".{0,60}", values in proptest::collection::vec(".{0,8}", 0..4)) {
            let written = filled(&template, &values);
            let percent = template.matches('%').count();
            prop_assert!(percent > 0 || written == template);
        }
    }
}

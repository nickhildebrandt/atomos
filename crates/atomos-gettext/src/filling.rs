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

/// The characters that begin an isolate (UAX 9, BD8): LEFT-TO-RIGHT
/// ISOLATE, RIGHT-TO-LEFT ISOLATE and [`ISOLATE`].
const INITIATORS: [char; 3] = ['\u{2066}', '\u{2067}', ISOLATE];

/// The characters that end a paragraph (UAX 9, `Bidi_Class` B), and with
/// it every isolate, embedding and override open in it (X8).
const SEPARATORS: [char; 7] = [
    '\n', '\r', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}', '\u{2029}',
];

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
/// A value's own isolates are balanced inside its isolate ([`balanced`]),
/// so that no value ends it early or leaves it open.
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
                balanced(&value, &mut written);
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

/// `value` appended to `written` with its own isolates balanced, so that
/// it neither ends nor outlasts the isolate [`fill`] sets it in: a
/// [`POP`] that closes none of the value's own isolates is left out, as it
/// would close the value's (UAX 9, BD9), and each isolate the value leaves
/// open is closed at its end, as the value's [`POP`] would close that one
/// instead and leave the value's open over the rest of the template. An
/// embedding or override the value leaves open needs nothing: the value's
/// [`POP`] ends it (X6a). A paragraph's end in the value ends the value's
/// isolate with everything else open (X8), so what follows it, and the
/// template after the value, would stand in no isolate: the value's own
/// isolates and its isolate are closed before each of [`SEPARATORS`] (a
/// carriage return and the line feed after it one), and its isolate opened
/// again after it. A window title is text a person or a program chose,
/// and the template's words keep their order around it.
fn balanced(value: &str, written: &mut String) {
    let mut open = 0_usize;
    let mut characters = value.chars().peekable();
    while let Some(character) = characters.next() {
        if SEPARATORS.contains(&character) {
            written.extend(std::iter::repeat_n(POP, open + 1));
            written.push(character);
            if character == '\r' {
                written.extend(characters.next_if_eq(&'\n'));
            }
            written.push(ISOLATE);
            open = 0;
            continue;
        }
        if INITIATORS.contains(&character) {
            open += 1;
        } else if character == POP {
            let Some(fewer) = open.checked_sub(1) else {
                continue;
            };
            open = fewer;
        }
        written.push(character);
    }
    written.extend(std::iter::repeat_n(POP, open));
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

    /// Verifies: R9.2. Technique: boundary -- a value holding a stray PDI
    /// before an override it leaves open (a window title in the close
    /// dialog's "“%s” is not responding"), an isolate it leaves open, two
    /// nested, one closed with a PDI to spare, and values of two lines.
    /// Oracle: UAX 9 (BD9, X6a, X8): each of the value's own isolates is
    /// closed inside the value's, a PDI that closes none of them is left
    /// out, an override needs nothing, and the value's isolate is closed
    /// before a paragraph's end and opened again after it.
    #[test]
    fn a_value_s_own_isolates_neither_end_nor_outlast_its_isolate() {
        let rows: [(&str, &str); 7] = [
            ("abc\u{2069}\u{202e}xyz", "\u{2068}abc\u{202e}xyz\u{2069}"),
            ("a\u{2066}b", "\u{2068}a\u{2066}b\u{2069}\u{2069}"),
            (
                "\u{2067}\u{2068}x\u{2069}",
                "\u{2068}\u{2067}\u{2068}x\u{2069}\u{2069}\u{2069}",
            ),
            (
                "\u{2066}a\u{2069}\u{2069}b",
                "\u{2068}\u{2066}a\u{2069}b\u{2069}",
            ),
            ("\u{202e}x", "\u{2068}\u{202e}x\u{2069}"),
            ("a\nb", "\u{2068}a\u{2069}\n\u{2068}b\u{2069}"),
            (
                "\u{2066}a\r\n\u{202e}b\u{2029}",
                "\u{2068}\u{2066}a\u{2069}\u{2069}\r\n\u{2068}\u{202e}b\u{2069}\u{2029}\u{2068}\u{2069}",
            ),
        ];
        for (value, expected) in rows {
            assert_eq!(super::fill("%s", &[value], true), expected, "{value:?}");
        }
        // Not laid out, a value is written as it is.
        assert_eq!(filled("%s", &["a\u{2069}b"]), "a\u{2069}b");
    }

    /// The levels the user interface's one bidirectional algorithm gives
    /// the bytes `range` of `text`, set left to right: `range` laid out as
    /// a line of the paragraph it begins in.
    fn levels(text: &str, range: std::ops::Range<usize>) -> Vec<u8> {
        use atomos_text::bidirectional::{Direction, Paragraphs};
        Paragraphs::new(text, Some(Direction::LeftToRight))
            .line(range)
            .into_iter()
            .map(|run| run.level)
            .collect()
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

        /// Whatever isolates, embeddings, overrides and paragraphs' ends a
        /// value holds, opened or closed, the template's words around it
        /// keep their paragraph's level, and so their order.
        ///
        /// Verifies: R9.2. Technique: property. Oracle: UAX 9, run on the
        /// tree's one table of bidirectional classes (atomos-text).
        #[test]
        fn the_template_s_words_keep_their_order_around_any_value(
            value in "[a\u{5d0} \u{2066}-\u{2069}\u{202a}-\u{202e}\n\r\u{85}\u{2029}]{0,12}",
        ) {
            let template = "\u{201c}%s\u{201d} is not responding";
            let text = super::fill(template, &[value.as_str()], true);
            let after = text.rfind('\u{201d}').unwrap_or_default();
            let before = levels(&text, 0..'\u{201c}'.len_utf8());
            let words = levels(&text, after..text.len());
            prop_assert!(before.iter().chain(&words).all(|level| *level == 0), "{text:?}");
        }
    }
}

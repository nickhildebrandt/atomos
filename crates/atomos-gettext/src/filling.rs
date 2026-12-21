// SPDX-License-Identifier: Apache-2.0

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
//! `%%` is a percent sign. `%.Nf` and `%.f` (with or without `N$`) take one
//! too: a number a message writes to a precision -- libgweather's "%.1f
//! km/h", GNOME Weather's "Feels like %.0f°" -- which the caller hands in
//! already written to it, as every value is. The precision is therefore
//! the caller's, taken from the English message, and the one a translation
//! writes is read past and never applied: a catalogue that writes "%.2f"
//! where the English has "%.1f" shows the number to one decimal, as the
//! caller wrote it -- the precision is a fact of the measurement, not of
//! the language. A placeholder with no value, or one this does not read (a
//! width, `%f` without a precision), is left as written, so that a test
//! sees it rather than a message that silently lost a word.

/// `template` with each placeholder replaced by its value, in one pass: a
/// value is never read for placeholders itself, so text a person typed
/// cannot become one.
#[must_use]
pub fn filled<S: AsRef<str>>(template: &str, values: &[S]) -> String {
    let mut written = String::with_capacity(template.len());
    let mut next = values.iter();
    let mut rest = template;
    while let Some(start) = rest.find('%') {
        written.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let (value, length) = placeholder(after, values, &mut next);
        match value {
            Some(value) => written.push_str(value),
            None => written.push_str(&rest[start..=start + length]),
        }
        rest = &after[length..];
    }
    written.push_str(rest);
    written
}

/// What the placeholder `%` + `after` stands for, and how many bytes of
/// `after` it takes; no value where it has none, and then one byte at most
/// is taken, so that the text after a lone `%` is read on.
fn placeholder<'a, S: AsRef<str>>(
    after: &str,
    values: &'a [S],
    next: &mut std::slice::Iter<'a, S>,
) -> (Option<&'a str>, usize) {
    if after.starts_with('%') {
        return (Some("%"), 1);
    }
    let digits = after.bytes().take_while(u8::is_ascii_digit).count();
    let position = (digits > 0 && after[digits..].starts_with('$'))
        .then(|| after[..digits].parse::<usize>().ok())
        .flatten();
    let flagged = position.map_or(0, |_| digits + 1);
    // printf's `'` flag groups a number's thousands (GNOME Files's `%'d`),
    // and glibc's `I` writes it in the locale's digits (a Persian
    // catalogue's `%Id`); the value arrives written already, so either flag
    // only needs reading, and only before an integer's conversion.
    let flagged = match &after.as_bytes()[flagged..] {
        [b'\'' | b'I', b'd' | b'i' | b'u', ..] => flagged + 1,
        _ => flagged,
    };
    let precision = precision(&after[flagged..]);
    let conversion = flagged + precision;
    let readable: &[u8] = if precision > 0 { b"f" } else { b"sdiu" };
    if !after[conversion..]
        .bytes()
        .next()
        .is_some_and(|byte| readable.contains(&byte))
    {
        return (None, 0);
    }
    let value = match position {
        Some(position) => position.checked_sub(1).and_then(|index| values.get(index)),
        None => next.next(),
    };
    match value {
        Some(value) => (Some(value.as_ref()), conversion + 1),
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

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::filled;

    #[test]
    fn each_placeholder_takes_its_value() {
        let rows: [(&str, &[&str], &str); 29] = [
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
        ];
        for (template, values, expected) in rows {
            assert_eq!(filled(template, values), expected, "{template}");
        }
    }

    #[test]
    fn a_value_is_never_read_for_placeholders() {
        assert_eq!(filled("%s then %s", &["%s", "x"]), "%s then x");
        assert_eq!(filled("%1$s", &["%2$s", "x"]), "%2$s");
    }

    proptest! {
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

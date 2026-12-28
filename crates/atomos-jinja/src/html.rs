// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! HTML's character references read as Python's `html.unescape` reads them,
//! which markupsafe's `striptags` -- and so Jinja2's -- ends with.

use crate::entities::{NAMED, NOTHING, RENUMBERED};

/// The most characters a name is read to: the longest HTML gives, and what
/// Python's pattern for one allows.
const LONGEST_NAME: usize = 32;

/// `text` with every character reference in it read: `&lt;` as `<`,
/// `&#60;` and `&#x3c;` as `<` too, a name without its `;` where the
/// standard allows that, and the longest name that starts a longer run,
/// `&notit;` as the sign for not and `it;` -- what Python's `html.unescape`
/// does.
pub(crate) fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let read = match after.strip_prefix('#') {
            Some(number) => numbered(number, &mut out).map(|length| length + 1),
            None => named(after, &mut out),
        };
        if let Some(length) = read {
            rest = &after[length..];
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// A numbered reference, after its `#`: decimal digits, or `x` and
/// hexadecimal ones, and a `;` if there is one -- written to `out` as what it
/// reads as, and how long it was; nothing, where no digit follows.
fn numbered(reference: &str, out: &mut String) -> Option<usize> {
    let (radix, digits_from) = match reference.as_bytes().first() {
        Some(b'x' | b'X') => (16, 1),
        _ => (10, 0),
    };
    let digits = reference[digits_from..]
        .bytes()
        .take_while(|byte| char::from(*byte).is_digit(radix))
        .count();
    if digits == 0 {
        return None;
    }
    // Past the last character there is, every number reads alike.
    let number =
        reference[digits_from..digits_from + digits]
            .bytes()
            .fold(0_u32, |number, digit| {
                let digit = char::from(digit).to_digit(radix).unwrap_or(0);
                number
                    .saturating_mul(radix)
                    .saturating_add(digit)
                    .min(0x11_0000)
            });
    if let Ok(at) = RENUMBERED.binary_search_by_key(&number, |(number, _)| *number) {
        out.push_str(RENUMBERED[at].1);
    } else if NOTHING.binary_search(&number).is_err() {
        // A surrogate or past the last character reads as the replacement
        // character.
        out.push(char::from_u32(number).unwrap_or('\u{fffd}'));
    }
    let end = digits_from + digits;
    Some(end + usize::from(reference[end..].starts_with(';')))
}

/// A named reference: up to [`LONGEST_NAME`] characters that are not space,
/// `<`, `&`, `#` or `;`, and a `;` if one follows -- written to `out` as what
/// the name reads as, or the longest name of two characters or more it
/// starts with, and how much of it was read; nothing, where no name is.
fn named(reference: &str, out: &mut String) -> Option<usize> {
    let run = reference
        .char_indices()
        .take(LONGEST_NAME)
        .take_while(|(_, c)| !matches!(c, '\t' | '\n' | '\u{c}' | ' ' | '<' | '&' | '#' | ';'))
        .last()
        .map(|(at, c)| at + c.len_utf8())?;
    let whole = run + usize::from(reference[run..].starts_with(';'));
    // Where each beginning of the run ends: its first character, its first
    // two, and so on to all of it.
    let ends: Vec<usize> = reference[..run]
        .char_indices()
        .skip(1)
        .map(|(at, _)| at)
        .chain(std::iter::once(run))
        .collect();
    // The whole, and then every beginning one character shorter down to two
    // characters, as Python looks.
    let characters = ends.len() + usize::from(whole > run);
    let lengths = std::iter::once(whole).chain((2..characters).rev().map(|count| ends[count - 1]));
    for length in lengths {
        let name = &reference[..length];
        if let Ok(at) = NAMED.binary_search_by(|(named, _)| named.as_bytes().cmp(name.as_bytes())) {
            out.push_str(NAMED[at].1);
            return Some(length);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::unescape;

    #[test]
    fn references_read_as_python_reads_them() {
        for (text, read) in [
            ("a &amp; b", "a & b"),
            ("&lt;&gt;&quot;&#39;", "<>\"'"),
            ("&#60;&#x3c;&#X3C;&#060", "<<<<"),
            ("&amp", "&"),
            ("&ampx", "&x"),
            ("&notit;", "\u{ac}it;"),
            ("&notin;", "\u{2209}"),
            ("&nope;", "&nope;"),
            ("&#;", "&#;"),
            ("&#x;", "&#x;"),
            ("&#0;", "\u{fffd}"),
            ("&#13;", "\r"),
            ("&#128;", "\u{20ac}"),
            ("&#1;", ""),
            ("&#xD800;", "\u{fffd}"),
            ("&#99999999999999999999;", "\u{fffd}"),
            ("&#x10FFFF;", ""),
            ("&#x10FFFD;", "\u{10fffd}"),
            ("& amp;", "& amp;"),
            ("&&lt;", "&<"),
            ("no reference", "no reference"),
        ] {
            assert_eq!(unescape(text), read, "{text:?}");
        }
    }

    #[test]
    fn a_long_run_reads_as_the_longest_name_it_starts_with() {
        let long = format!("&{};", "a".repeat(40));
        assert_eq!(unescape(&long), long);
        let x = "x".repeat(40);
        assert_eq!(unescape(&format!("&lt{x};")), format!("<{x};"));
        assert_eq!(unescape("&acE;"), "\u{223e}\u{333}");
    }
}

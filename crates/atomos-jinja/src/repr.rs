// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Text as Python's `repr()` writes it: how Jinja2 prints text inside a list
//! or a table, and what `%r` writes -- and `%a`, Python's `ascii()`.

use std::fmt;

/// `text` as Python's `repr()` writes it: in single quotes, or double ones
/// where it holds a single quote and no double one; a backslash, the quote,
/// and a tab or a line break escaped; and every character Python does not
/// call printable as its code. Text a template marked safe is markupsafe's
/// `Markup`, which writes its name around that.
pub(crate) fn text(text: &str, safe: bool, out: &mut impl fmt::Write) -> Result<(), fmt::Error> {
    // Each character looked at, and the most of them looked up in
    // Python's table of what is printable: paid for as such a walk.
    crate::vm::fuel::walked(crate::vm::fuel::Walk::Read, text.len());
    if safe {
        out.write_str("Markup(")?;
    }
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    out.write_char(quote)?;
    // What needs no escape is written a stretch at a time.
    let mut plain = 0;
    for (at, c) in text.char_indices() {
        let escaped = match c {
            '\\' => "\\\\",
            '\n' => "\\n",
            '\r' => "\\r",
            '\t' => "\\t",
            '\'' if quote == '\'' => "\\'",
            ' '..='~' => continue,
            c if crate::unicode::is_printable(c) => continue,
            _ => "",
        };
        out.write_str(&text[plain..at])?;
        if escaped.is_empty() {
            code(c, out)?;
        } else {
            out.write_str(escaped)?;
        }
        plain = at + c.len_utf8();
    }
    out.write_str(&text[plain..])?;
    out.write_char(quote)?;
    if safe {
        out.write_char(')')?;
    }
    Ok(())
}

/// `repr` as Python's `ascii()` makes it of it: every character past ASCII
/// written as its code.
pub(crate) fn ascii(repr: &str) -> String {
    let mut out = String::with_capacity(repr.len());
    for c in repr.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            // Writing to a `String` does not fail.
            let _ = code(c, &mut out);
        }
    }
    out
}

/// A character as Python writes its code: `\x` and two hexadecimal digits
/// for one up to `ff`, `\u` and four up to `ffff`, `\U` and eight past.
fn code(c: char, out: &mut impl fmt::Write) -> Result<(), fmt::Error> {
    let n = u32::from(c);
    if n < 0x100 {
        write!(out, "\\x{n:02x}")
    } else if n < 0x1_0000 {
        write!(out, "\\u{n:04x}")
    } else {
        write!(out, "\\U{n:08x}")
    }
}

#[cfg(test)]
mod tests {
    use super::{ascii, text};

    fn repr(said: &str, safe: bool) -> String {
        let mut out = String::new();
        text(said, safe, &mut out).expect("a String takes it");
        out
    }

    #[test]
    fn text_is_written_as_python_writes_it() {
        assert_eq!(repr("a", false), "'a'");
        assert_eq!(repr("it's", false), "\"it's\"");
        assert_eq!(repr("say \"x\"", false), "'say \"x\"'");
        assert_eq!(repr("both ' \"", false), "'both \\' \"'");
        assert_eq!(repr("\\ \n \r \t", false), "'\\\\ \\n \\r \\t'");
        assert_eq!(
            repr(
                "\0 \u{7f} \u{a0} \u{e9} \u{2028} \u{1f600} \u{e0001}",
                false
            ),
            "'\\x00 \\x7f \\xa0 \u{e9} \\u2028 \u{1f600} \\U000e0001'"
        );
        assert_eq!(repr("<a>", true), "Markup('<a>')");
        assert_eq!(repr("", false), "''");
    }

    #[test]
    fn ascii_writes_every_character_past_ascii_as_its_code() {
        assert_eq!(
            ascii("['\u{e9}', '\u{3b1}\u{1f600}']"),
            "['\\xe9', '\\u03b1\\U0001f600']"
        );
    }
}

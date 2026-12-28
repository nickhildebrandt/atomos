// SPDX-License-Identifier: Apache-2.0

//! How a unit file says a word so that systemd reads back exactly that
//! word: a command line's words, an assignment's, a list of paths and a
//! value said as it is -- each escaped for what systemd does to the
//! directive it is in, and nothing else changed. The one escaping of every
//! writer of units: the unit module's builder and [`crate::unit_text`].
//!
//! And the other way, a word of a unit as systemd reads it ([`next_word`]:
//! quotes taken away, C escapes resolved), the one reader of such words for
//! every reader of units: the engine's audit of an image's units, and the
//! drop-in's realiser judging what a drop-in sets.

use std::fmt::Write as _;

/// A command as systemd reads it back: the same words, in the same order.
#[must_use]
pub fn command_line(argv: &[String]) -> String {
    argv.iter()
        .map(|part| word(part))
        .collect::<Vec<_>>()
        .join(" ")
}

/// One word of a command line, escaped so that systemd hands the program
/// exactly this word.
///
/// systemd does five things to a command line that a list of words does not
/// want: it splits it on whitespace, takes quotes away, resolves C escapes,
/// replaces `%` specifiers when it loads the unit and `$` variables when it
/// starts it, and reads a `;` on its own as the end of one command and the
/// start of the next. Each of them is undone here, and nothing else is
/// changed, so a word nobody would have to escape is written as it is.
fn word(text: &str) -> String {
    if text == ";" {
        return "\\;".to_owned();
    }
    quoted(text, true)
}

/// A word as systemd reads one that it unquotes and resolves C escapes in: a
/// command's, and an `Environment=` assignment.
///
/// Quoted when it holds a space or is empty, with every quote, backslash and
/// control character escaped and `%` doubled. `$` is doubled only where
/// systemd expands variables, which is a command line and not an assignment.
#[must_use]
pub fn quoted(text: &str, expanded: bool) -> String {
    let quoted = text.is_empty() || text.contains(' ');
    let mut out = String::with_capacity(text.len() + 2);
    if quoted {
        out.push('"');
    }
    for c in text.chars() {
        match c {
            '\\' | '"' | '\'' => {
                out.push('\\');
                out.push(c);
            }
            '%' => out.push_str("%%"),
            '$' if expanded => out.push_str("$$"),
            // A line break would end the directive; any control character is
            // written as the escape systemd resolves back into it. `\x` names
            // a byte, so the ones beyond ASCII are named as characters.
            c if c.is_ascii_control() => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    if quoted {
        out.push('"');
    }
    out
}

/// Paths, or the names of directories, as `ReadWritePaths=` and
/// `StateDirectory=` and its siblings read them.
///
/// Each is unquoted, and a backslash takes the meaning away from the
/// character after it, so a quote, a backslash or a colon -- which separates a
/// directory from its link -- is escaped. Quoted whenever it holds a space or
/// anything escaped: a directory's name is read a second time, and there an
/// escaped single quote is refused unless it was inside double ones. Neither
/// resolves C escapes the way a command does, so a control character cannot be
/// written at all, and the unit module's check of what a unit can say
/// refuses it.
#[must_use]
pub fn listed(paths: &[String]) -> String {
    let mut out = String::new();
    for (n, path) in paths.iter().enumerate() {
        if n > 0 {
            out.push(' ');
        }
        let quoted = path.contains([' ', '\\', '"', '\'', ':']);
        if quoted {
            out.push('"');
        }
        for c in path.chars() {
            match c {
                '\\' | '"' | '\'' | ':' => {
                    out.push('\\');
                    out.push(c);
                }
                '%' => out.push_str("%%"),
                c => out.push(c),
            }
        }
        if quoted {
            out.push('"');
        }
    }
    out
}

/// A value as it is, said so that systemd reads back exactly it: every `%`
/// doubled, which systemd would otherwise read as a specifier when it loads
/// the unit (`%n` the unit's name, `%h` a home; systemd.unit(5),
/// "Specifiers"), and, where `expanded` -- a command line, which systemd
/// expands variables in when it starts it (systemd.service(5), "Command
/// lines") -- every `$` doubled as well. Nothing else is changed: the
/// value's words, quotes and prefixes are its own.
#[must_use]
pub fn literal(text: &str, expanded: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '%' => out.push_str("%%"),
            '$' if expanded => out.push_str("$$"),
            c => out.push(c),
        }
    }
    out
}

/// The blanks systemd parts a unit's words at (`WHITESPACE`).
pub const BLANKS: [char; 4] = [' ', '\t', '\n', '\r'];

/// Why systemd does not read a word of a unit as written: it warns, and
/// reads the line otherwise or not at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// A quote never closed.
    #[error("{what} is never closed")]
    Unclosed {
        /// What is open.
        what: String,
    },
    /// An escape systemd does not decode.
    #[error("{escape} is no escape systemd decodes")]
    Escape {
        /// The escape.
        escape: String,
    },
}

/// The next word of `rest`, a unit's command line or assignment list, as
/// systemd's `extract_first_word(EXTRACT_UNQUOTE | EXTRACT_CUNESCAPE)` takes
/// it, `rest` left after it: past the blanks before it, up to the next
/// blank outside quotes, a quote -- single or double -- anywhere in it
/// opening a part that runs to the same quote, and every backslash, inside
/// quotes too, an escape (systemd.syntax(7)). None where only blanks are
/// left. `Environment=` reads its assignments so (systemd.exec(5)), and a
/// command line its words (systemd.service(5)).
///
/// # Errors
///
/// [`Unreadable`]: what systemd warns of and reads otherwise than written,
/// an escape it does not decode or a quote not closed.
pub fn next_word(rest: &mut &str) -> Result<Option<String>, Unreadable> {
    let text = rest.trim_start_matches(BLANKS);
    if text.is_empty() {
        *rest = text;
        return Ok(None);
    }
    let mut word = Vec::new();
    let mut quote: Option<char> = None;
    let mut characters = text.chars();
    *rest = "";
    while let Some(character) = characters.next() {
        match (quote, character) {
            (_, '\\') => word.extend(unescaped(&mut characters)?),
            (Some(open), _) if character == open => quote = None,
            (None, '\'' | '"') => quote = Some(character),
            (None, _) if BLANKS.contains(&character) => {
                *rest = characters.as_str();
                break;
            }
            _ => word.extend(character.encode_utf8(&mut [0; 4]).bytes()),
        }
    }
    if let Some(open) = quote {
        return Err(Unreadable::Unclosed {
            what: format!("a {open} it opens"),
        });
    }
    Ok(Some(text_of(&word)))
}

/// The bytes the escape after a backslash stands for, the backslash taken,
/// as systemd's `cunescape_one` decodes it (systemd.syntax(7)) -- in a
/// unit's word, and in a udev rule's value, which udev decodes by the same
/// function: `\a`, `\b`, `\f`, `\n`, `\r`, `\t`, `\v`, `\\`, `\"`, `\'`,
/// `\s` (a blank), `\xHH`, `\nnn` in octal, `\uHHHH` -- any code but 0, as
/// UTF-8 encodes it, a surrogate too -- and `\UHHHHHHHH`, a character's
/// code alone.
///
/// # Errors
///
/// An escape that is none of these, or that decodes to a NUL byte, a byte
/// past 255, or for `\U` no character.
pub fn unescaped(characters: &mut std::str::Chars<'_>) -> Result<Vec<u8>, Unreadable> {
    let digits = |characters: &mut std::str::Chars<'_>, count: usize, radix: u32| {
        (0..count).try_fold(0_u32, |value, _| {
            characters
                .next()
                .and_then(|digit| digit.to_digit(radix))
                .map(|digit| value * radix + digit)
        })
    };
    let Some(escape) = characters.next() else {
        return Err(undecoded("a backslash at the end"));
    };
    let byte = |value: u8| Ok(vec![value]);
    match escape {
        'a' => byte(0x07),
        'b' => byte(0x08),
        'f' => byte(0x0c),
        'n' => byte(b'\n'),
        'r' => byte(b'\r'),
        't' => byte(b'\t'),
        'v' => byte(0x0b),
        's' => byte(b' '),
        '\\' | '"' | '\'' => byte(escape as u8),
        'x' => match digits(characters, 2, 16).and_then(|value| u8::try_from(value).ok()) {
            Some(value) if value != 0 => byte(value),
            _ => Err(undecoded("\\x of other than two hexadecimal digits, or 00")),
        },
        '0'..='7' => {
            let first = escape.to_digit(8).unwrap_or(0);
            match digits(characters, 2, 8).map(|rest| first * 64 + rest) {
                Some(value @ 1..=255) => byte(u8::try_from(value).unwrap_or(0)),
                _ => Err(undecoded(
                    "an octal escape of other than three digits, 001 to 377",
                )),
            }
        }
        'u' => match digits(characters, 4, 16) {
            Some(code @ 1..) => Ok(encoded(code)),
            _ => Err(undecoded(
                "\\u of other than four hexadecimal digits, or 0000",
            )),
        },
        'U' => match digits(characters, 8, 16).filter(|code| *code != 0 && a_character(*code)) {
            Some(code) => Ok(encoded(code)),
            None => Err(undecoded(
                "\\U of other than eight hexadecimal digits of a character",
            )),
        },
        other => Err(undecoded(&format!("\\{other}"))),
    }
}

/// The error of the escape `what`.
fn undecoded(what: &str) -> Unreadable {
    Unreadable::Escape {
        escape: what.to_owned(),
    }
}

/// The UTF-8 bytes of `code`, below U+110000, as systemd's
/// `utf8_encode_unichar` writes them: a surrogate's three bytes too.
fn encoded(code: u32) -> Vec<u8> {
    let byte = |value: u32| u8::try_from(value & 0xFF).unwrap_or(0);
    match code {
        0..=0x7F => vec![byte(code)],
        0x80..=0x7FF => vec![byte(0xC0 | (code >> 6)), byte(0x80 | (code & 0x3F))],
        0x800..=0xFFFF => vec![
            byte(0xE0 | (code >> 12)),
            byte(0x80 | ((code >> 6) & 0x3F)),
            byte(0x80 | (code & 0x3F)),
        ],
        _ => vec![
            byte(0xF0 | (code >> 18)),
            byte(0x80 | ((code >> 12) & 0x3F)),
            byte(0x80 | ((code >> 6) & 0x3F)),
            byte(0x80 | (code & 0x3F)),
        ],
    }
}

/// The text of a decoded word's `bytes`: where they are no UTF-8, each
/// sequence that is none the replacement character. Such a word names no
/// file of the tree, whose paths are text, as the bytes name no file of
/// the image: a program that is not there, which runs nothing.
fn text_of(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Whether `code` is a character systemd's `unichar_is_valid` takes: no
/// surrogate, no noncharacter, below U+110000.
const fn a_character(code: u32) -> bool {
    code < 0x11_0000
        && (code & 0xFFFF_F800) != 0xD800
        && (code < 0xFDD0 || code > 0xFDEF)
        && (code & 0xFFFE) != 0xFFFE
}

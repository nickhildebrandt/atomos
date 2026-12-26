// SPDX-License-Identifier: Apache-2.0

//! A command line of a unit, the value of `ExecStart=` and its family
//! (systemd.service(5), "Command lines"), as systemd reads it: its words,
//! unquoted and their escapes decoded as `extract_first_word(EXTRACT_UNQUOTE
//! | EXTRACT_CUNESCAPE)` takes them (systemd.syntax(7), "Quoting"), and the
//! prefixes of a command's first word. What a word's specifiers and
//! variables stand for is the unit's and the machine's, its caller's to
//! say.

use crate::read::BLANKS;

/// Why a word of a command line is not read as written: what systemd
/// warns of and reads otherwise.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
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

/// The prefixes of a command's first word, as systemd takes them: `-`,
/// `@`, `:` and `|` once each, `+` where no `+` or `!` came before it, `!`
/// twice at most and never after `+`. What follows is the program.
///
/// ```
/// assert_eq!(atomos_unit_file::command::prefixes("-+/bin/a"), "-+");
/// assert_eq!(atomos_unit_file::command::prefixes("!!!/bin/a"), "!!");
/// ```
#[must_use]
pub fn prefixes(first: &str) -> &str {
    let mut taken = 0;
    for character in first.chars() {
        let before = &first[..taken];
        let free = match character {
            '-' | '@' | ':' | '|' => !before.contains(character),
            '+' => !before.contains(['+', '!']),
            '!' => !before.contains('+') && before.matches('!').count() < 2,
            _ => false,
        };
        if !free {
            break;
        }
        taken += character.len_utf8();
    }
    &first[..taken]
}

/// The next word of a unit's command line, as systemd's
/// `extract_first_word(EXTRACT_UNQUOTE | EXTRACT_CUNESCAPE)` takes it: past
/// the blanks before it, up to the next blank outside quotes, a quote
/// anywhere in it opening a part that runs to the same quote, and every
/// backslash, inside quotes too, an escape (`unescaped`). None where only
/// blanks are left. `rest` is left past the word and the blank after it.
///
/// # Errors
///
/// What systemd warns of and reads otherwise than written: an escape it
/// does not decode, a quote not closed.
pub fn word(rest: &mut &str) -> Result<Option<String>, Unread> {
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
        return Err(Unread::Unclosed {
            what: format!("a {open} it opens"),
        });
    }
    Ok(Some(text_of(&word)))
}

/// The bytes the escape after a backslash stands for, the backslash taken,
/// as systemd's `cunescape_one` decodes it (systemd.syntax(7)) -- in a
/// command line's word, and in udev's `e"..."` values, which udev decodes
/// the same way: `\a`, `\b`,
/// `\f`, `\n`, `\r`, `\t`, `\v`, `\\`, `\"`, `\'`, `\s` (a blank), `\xHH`,
/// `\nnn` in octal, `\uHHHH` -- any code but 0, as UTF-8 encodes it,
/// a surrogate too -- and `\UHHHHHHHH`, a character's code alone.
///
/// # Errors
///
/// An escape that is none of these, or that decodes to a NUL byte, a byte
/// past 255, or for `\U` no character.
pub fn unescaped(characters: &mut std::str::Chars<'_>) -> Result<Vec<u8>, Unread> {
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

/// The refusal of the escape `what`.
fn undecoded(what: &str) -> Unread {
    Unread::Escape {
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
/// file, whose paths are text: a program that is not there, which runs
/// nothing.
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

#[cfg(test)]
mod tests {
    //! The words and prefixes of a command line, each escape class of
    //! systemd.syntax(7) and each prefix rule of systemd.service(5).

    use super::{Unread, prefixes, word};

    /// The words of a unit's command line `line`, or why systemd does not
    /// read it as written.
    fn words(line: &str) -> Result<Vec<String>, Unread> {
        let mut rest = line;
        let mut out = Vec::new();
        while let Some(read) = word(&mut rest)? {
            out.push(read);
        }
        Ok(out)
    }

    #[test]
    fn a_unit_s_word_is_decoded_as_systemd_decodes_it() {
        // Technique: equivalence partitioning over systemd.syntax(7)'s
        // escapes, each class and its boundaries; oracle: the manual's
        // table, and `cunescape_one`'s limits (no NUL, no byte past 255, a
        // character's code only).
        for (line, decoded) in [
            ("a 'b c' \"d \\\" e\"", &["a", "b c", "d \" e"][..]),
            ("x\"y z\"w", &["xy zw"]),
            ("'a\\tb'", &["a\tb"]),
            ("\\a\\b\\f\\n\\r\\t\\v", &["\x07\x08\x0c\n\r\t\x0b"]),
            ("\\\\ \\\" \\' \\s", &["\\", "\"", "'", " "]),
            ("\\x41\\x7e\\x01", &["A~\x01"]),
            ("\\101\\001\\177", &["A\x01\x7f"]),
            ("\\u00e9\\u07ff\\U0001F600", &["\u{e9}\u{7ff}\u{1F600}"]),
            ("/bin/\\u0073h", &["/bin/sh"]),
            ("''", &[""]),
            ("  a\t\tb  ", &["a", "b"]),
        ] {
            assert_eq!(
                words(line),
                Ok(decoded.iter().map(|word| (*word).to_owned()).collect()),
                "{line}"
            );
        }
        for line in [
            "\\q",
            "a\\ b",
            "\\x0",
            "\\x00",
            "\\xg1",
            "\\000",
            "\\400",
            "\\18",
            "\\u0000",
            "\\U00110000",
            "\\U0000D800",
            "\\U0000FFFE",
            "\\U0000FDD0",
            "\\u12",
            "\\",
            "'a",
            "\"a",
        ] {
            assert!(words(line).is_err(), "{line}");
        }
        assert_eq!(
            words("'a").map_err(|unread| unread.to_string()),
            Err("a ' it opens is never closed".to_owned())
        );
        assert_eq!(
            words("\\q").map_err(|unread| unread.to_string()),
            Err("\\q is no escape systemd decodes".to_owned())
        );
        // `\u` takes any code but 0, as systemd does; bytes that are no
        // text are a word no path is.
        assert_eq!(
            words("\\uFFFE\\uFDD0"),
            Ok(vec!["\u{FFFE}\u{FDD0}".to_owned()])
        );
        assert_eq!(words("\\uD800"), Ok(vec!["\u{FFFD}".repeat(3)]));
        assert_eq!(words("a\\xffb"), Ok(vec!["a\u{FFFD}b".to_owned()]));
        // What is left after a word: past it and the one blank after it.
        let mut rest = "a  b";
        assert_eq!(word(&mut rest), Ok(Some("a".to_owned())));
        assert_eq!(rest, " b");
    }

    #[test]
    fn a_command_s_prefixes_are_taken_as_systemd_takes_them() {
        // Technique: one case per rule of systemd.service(5)'s table of
        // prefixes, and its boundary; oracle: the manual.
        for (first, taken) in [
            ("/x", ""),
            ("-+/x", "-+"),
            ("--/x", "-"),
            ("!+/x", "!"),
            ("!!!/x", "!!"),
            ("+!/x", "+"),
            ("++/x", "+"),
            ("@-:|/x", "@-:|"),
            ("@@/x", "@"),
            ("-", "-"),
            ("", ""),
        ] {
            assert_eq!(prefixes(first), taken, "{first}");
        }
    }
}

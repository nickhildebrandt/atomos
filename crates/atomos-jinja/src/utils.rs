// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0 by Armin Ronacher, under the Apache License 2.0, and
// changed for atomos as docs/decisions/0030-the-template-engine-is-ours.md
// records.

//! What many modules of the engine share: the bounds on what it makes, text
//! and lists, and their errors; Python's reading of lines and whitespace;
//! escaping, of a template's string literals and of HTML in an `autoescape`
//! block; and the checks of a value every instruction makes, that it is
//! defined and what its truth is.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::str::Chars;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::Output;
use crate::error::{Error, ErrorKind};
use crate::value::{StringType, UndefinedType, Value, ValueIter, ValueRepr};

/// A mutex's guard, poisoned or not. What the engine keeps behind one is
/// whole between any two statements, so a panic elsewhere while it was held
/// leaves nothing half done to refuse.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// internal marker to seal up some trait methods
pub(crate) struct SealedMarker;

/// Where `needle` first is in `haystack`: the lexer's search for the next
/// delimiter.
pub(crate) fn memchr(haystack: &[u8], needle: u8) -> Option<usize> {
    haystack.iter().position(|&x| x == needle)
}

/// Where `needle` first starts in `haystack`: the lexer's search for the end
/// of a comment, and for the next tag inside a raw block.
pub(crate) fn memstr(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Helper for dealing with untrusted size hints.
#[inline]
pub(crate) fn untrusted_size_hint(value: usize) -> usize {
    value.min(1024)
}

/// The longest text the engine makes: as long as the longest template it
/// compiles and the longest file atomos writes, and far past what either
/// comes near. A value's text, a string an operator or a filter makes, and
/// what a render or a `{% set %}` block writes stop here with an error, where
/// they would otherwise run on until memory does.
pub(crate) const MAX_TEXT: usize = 16 << 20;

/// The most items a list the engine makes holds: Jinja2's own bound on
/// `range` in its sandbox, and far past any list a configuration holds. A
/// list doubled in a loop stops here rather than at the end of memory.
pub(crate) const MAX_ITEMS: usize = 100_000;

/// The error for text past [`MAX_TEXT`].
pub(crate) fn too_long() -> Error {
    Error::new(
        ErrorKind::InvalidOperation,
        format!(
            "the text is longer than {} MiB, which no template comes near",
            MAX_TEXT >> 20
        ),
    )
}

/// The error for a list past [`MAX_ITEMS`].
pub(crate) fn too_many() -> Error {
    Error::new(
        ErrorKind::InvalidOperation,
        format!("a list of more than {MAX_ITEMS} items, which no template comes near"),
    )
}

/// Adds `piece` to text the engine is making, refused past [`MAX_TEXT`].
pub(crate) fn push_bounded(text: &mut String, piece: &str) -> Result<(), Error> {
    if text.len() + piece.len() > MAX_TEXT {
        return Err(too_long());
    }
    text.push_str(piece);
    Ok(())
}

/// Text written up to [`MAX_TEXT`], and refused past it.
#[derive(Default)]
struct Bounded {
    text: String,
    too_long: bool,
}

impl fmt::Write for Bounded {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.text.len() + s.len() > MAX_TEXT {
            self.too_long = true;
            return Err(fmt::Error);
        }
        self.text.push_str(s);
        Ok(())
    }
}

/// A value's text, as `{{ }}` prints it unescaped: text as it is, anything
/// else written out -- and refused past [`MAX_TEXT`], which a list that holds
/// one list many times over passes long before memory runs out.
pub(crate) fn text_of(value: &Value) -> Result<Cow<'_, str>, Error> {
    match value.0 {
        ValueRepr::String(ref text, _) => return Ok(Cow::Borrowed(text)),
        ValueRepr::SmallStr(ref text) => return Ok(Cow::Borrowed(text.as_str())),
        // An integer is short, and written fastest by its own conversion.
        ValueRepr::I64(number) => return Ok(Cow::Owned(number.to_string())),
        ValueRepr::U64(number) => return Ok(Cow::Owned(number.to_string())),
        _ => {}
    }
    let mut out = Bounded::default();
    match fmt::write(&mut out, format_args!("{value}")) {
        Ok(()) => Ok(Cow::Owned(out.text)),
        Err(_) if out.too_long => Err(too_long()),
        Err(error) => Err(Error::from(error)),
    }
}

/// Whether `c` ends a line, as Python's `str.splitlines()` reads lines.
pub(crate) fn is_line_break(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r'
            | '\u{b}'
            | '\u{c}'
            | '\u{1c}'
            | '\u{1d}'
            | '\u{1e}'
            | '\u{85}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

/// The lines of `text` as Python's `str.splitlines()` has them: apart at
/// every line break it knows -- `\r\n` one of them -- and none after a
/// break at the end.
pub(crate) fn split_lines(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let found = rest.char_indices().find(|&(_, c)| is_line_break(c));
        let Some((at, c)) = found else {
            return Some(std::mem::take(&mut rest));
        };
        let line = &rest[..at];
        let mut after = at + c.len_utf8();
        if c == '\r' && rest[after..].starts_with('\n') {
            after += 1;
        }
        rest = &rest[after..];
        Some(line)
    })
}

/// The items of an iteration, collected into a list of at most
/// [`MAX_ITEMS`].
pub(crate) fn collect_bounded(iter: impl Iterator<Item = Value>) -> Result<Vec<Value>, Error> {
    let mut items = Vec::with_capacity(iter.size_hint().0.min(MAX_ITEMS));
    for item in iter {
        if items.len() == MAX_ITEMS {
            return Err(too_many());
        }
        items.push(item);
    }
    Ok(items)
}

/// Writes through to `out`, HTML-escaped as it passes: a value's text is
/// escaped as it is written rather than written whole first.
struct HtmlEscaping<'w, 'o>(&'w mut Output<'o>);

impl fmt::Write for HtmlEscaping<'_, '_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write!(self.0, "{}", HtmlEscape(s))
    }
}

/// Writes `value` as `{{ }}` prints it, escaped as `auto_escape` says: text
/// marked safe as it is, anything else for HTML where an `autoescape` block
/// asks for it.
#[inline]
pub(crate) fn write_escaped(
    out: &mut Output,
    auto_escape: AutoEscape,
    value: &Value,
) -> Result<(), Error> {
    // string strings bypass all of this
    if let ValueRepr::String(ref s, StringType::Safe) = value.0 {
        return out.write_str(s).map_err(|_| out.failure());
    }

    let written = match auto_escape {
        // Text is written as it is, without formatting it.
        AutoEscape::None => match value.as_str() {
            Some(text) => out.write_str(text),
            None => write!(out, "{value}"),
        },
        // Nothing but text can hold a character to escape, and text is
        // written as one piece; anything else is escaped as it is written.
        AutoEscape::Html => match value.as_str() {
            Some(text) => write!(out, "{}", HtmlEscape(text)),
            None => fmt::write(&mut HtmlEscaping(out), format_args!("{value}")),
        },
    };
    written.map_err(|_| out.failure())
}

/// How a value printed with `{{ }}` is escaped: not at all, but in an
/// `autoescape` block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AutoEscape {
    /// Not at all.
    None,
    /// For HTML and XML: `<`, `>`, `&`, `"` and `'` as entities, as Jinja2's
    /// escaping library writes them.
    Html,
}

/// Refuses an undefined value -- a name nobody set, an attribute or item
/// nothing has -- where it is used: printed, iterated, tested for truth,
/// given to a filter as text. Jinja2's `StrictUndefined`, the only way the
/// engine has. `is defined` and `|default` see it without this; so does
/// everything for the silent undefined, the missing `else` of an if
/// expression, which Jinja2 makes its lenient `Undefined` whatever else
/// undefined is. A value that holds an error -- an iteration that failed
/// half way -- gives that error here too.
#[inline]
pub(crate) fn assert_defined(value: &Value) -> Result<(), Error> {
    match value.0 {
        ValueRepr::Undefined(UndefinedType::Default) => Err(Error::from(ErrorKind::UndefinedError)),
        ValueRepr::Invalid(_) => value.clone().validate().map(drop),
        _ => Ok(()),
    }
}

/// Whether a value is true, [refused](assert_defined) where undefined.
#[inline]
pub(crate) fn is_true(value: &Value) -> Result<bool, Error> {
    assert_defined(value).map(|()| value.is_true())
}

/// The items of a value, [refused](assert_defined) where undefined.
#[inline]
pub(crate) fn try_iter(value: &Value) -> Result<ValueIter, Error> {
    assert_defined(value).and_then(|()| value.try_iter())
}

/// What a lookup that found nothing gives: undefined -- and, where what it
/// looked into was undefined itself, an error: an attribute of nothing is
/// refused even in Jinja2's lenient `Undefined`.
pub(crate) fn undefined_lookup(parent_was_undefined: bool) -> Result<Value, Error> {
    if parent_was_undefined {
        Err(Error::from(ErrorKind::UndefinedError))
    } else {
        Ok(Value::UNDEFINED)
    }
}

/// Helper to HTML escape a string.
pub(crate) struct HtmlEscape<'a>(pub &'a str);

impl fmt::Display for HtmlEscape<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Each character escaped is ASCII, so the text between two of them
        // starts and ends on a character's boundary and slices as a `str`.
        let text = self.0;
        let mut start = 0;
        for (i, byte) in text.bytes().enumerate() {
            // MarkupSafe's five, as Jinja2 escapes them.
            let escaped = match byte {
                b'<' => "&lt;",
                b'>' => "&gt;",
                b'&' => "&amp;",
                b'"' => "&#34;",
                b'\'' => "&#39;",
                _ => continue,
            };
            f.write_str(&text[start..i])?;
            f.write_str(escaped)?;
            start = i + 1;
        }
        f.write_str(&text[start..])
    }
}

/// A string literal's text with its escapes read as Python's `unicode-escape`
/// reads them, which is how Jinja2 reads a literal: `\n`, `\t` and their
/// like; octal `\101`; `\x41`, `\u0041` and `\U00000041`; a backslash before
/// a line break as nothing; and any other escape as the two characters it is.
/// A surrogate, which Python keeps and Rust's text cannot hold, is refused,
/// and so is `\N{...}`: the engine has no table of Unicode's names.
pub(crate) fn unescape(s: &str) -> Result<String, Error> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some(escaped) = chars.next() else {
            return Err(bad_escape("a backslash with nothing after it"));
        };
        let code = match escaped {
            '\n' => continue,
            '\\' | '\'' | '"' => u32::from(escaped),
            'a' => 0x07,
            'b' => 0x08,
            'f' => 0x0c,
            'n' => 0x0a,
            'r' => 0x0d,
            't' => 0x09,
            'v' => 0x0b,
            '0'..='7' => {
                let mut code = escaped.to_digit(8).unwrap_or(0);
                for _ in 0..2 {
                    match chars.peek().and_then(|c| c.to_digit(8)) {
                        Some(digit) => {
                            code = code * 8 + digit;
                            chars.next();
                        }
                        None => break,
                    }
                }
                code
            }
            'x' => ok!(hex_digits(&mut chars, 2, "\\x")),
            'u' => ok!(hex_digits(&mut chars, 4, "\\u")),
            'U' => ok!(hex_digits(&mut chars, 8, "\\U")),
            'N' => {
                return Err(bad_escape(
                    "\\N{...} names a character by Unicode's name, which this engine has no \
                     table of: write the character itself, or \\u with its number",
                ));
            }
            other => {
                out.push('\\');
                out.push(other);
                continue;
            }
        };
        match char::from_u32(code) {
            Some(c) => out.push(c),
            None => {
                return Err(bad_escape(&format!(
                    "U+{code:04X} is not a character text can hold"
                )));
            }
        }
    }
    Ok(out)
}

/// The `count` hex digits after `escape`, as a number.
fn hex_digits(
    chars: &mut std::iter::Peekable<Chars<'_>>,
    count: usize,
    escape: &str,
) -> Result<u32, Error> {
    let mut code = 0;
    for _ in 0..count {
        match chars.peek().and_then(|c| c.to_digit(16)) {
            Some(digit) => {
                code = code * 16 + digit;
                chars.next();
            }
            None => {
                return Err(bad_escape(&format!("{escape} takes {count} hex digits")));
            }
        }
    }
    Ok(code)
}

fn bad_escape(detail: &str) -> Error {
    Error::new(ErrorKind::BadEscape, detail.to_owned())
}

/// A table's keys alone, in its debug form: what an environment's filters
/// and tests are called says enough, and their values are functions.
pub(crate) struct BTreeMapKeysDebug<'a, K: fmt::Debug, V>(pub &'a BTreeMap<K, V>);

impl<K: fmt::Debug, V> fmt::Debug for BTreeMapKeysDebug<'_, K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.0.iter().map(|x| x.0)).finish()
    }
}

/// `s` split at runs of whitespace into at most `maxsplits` pieces, the last
/// the rest as it stands: Python's `str.split(None, maxsplit)`, by Python's
/// reading of what whitespace is.
pub(crate) fn splitn_whitespace(s: &str, maxsplits: usize) -> impl Iterator<Item = &str> + '_ {
    let mut splits = 1;
    let mut skip_ws = true;
    let mut split_start = None;
    let mut last_split_end = 0;
    let mut chars = s.char_indices();

    std::iter::from_fn(move || {
        for (idx, c) in chars.by_ref() {
            if splits >= maxsplits && !skip_ws {
                continue;
            }
            if crate::unicode::is_space(c) {
                if let Some(old) = split_start {
                    let rv = &s[old..idx];
                    split_start = None;
                    last_split_end = idx;
                    splits += 1;
                    skip_ws = true;
                    return Some(rv);
                }
            } else {
                skip_ws = false;
                if split_start.is_none() {
                    split_start = Some(idx);
                    last_split_end = idx;
                }
            }
        }

        let rest = &s[last_split_end..];
        if rest.is_empty() {
            None
        } else {
            last_split_end = s.len();
            Some(rest)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{HtmlEscape, splitn_whitespace, unescape};
    use crate::error::ErrorKind;

    #[test]
    fn html_escaping_writes_markupsafes_entities_and_keeps_a_slash() {
        let input = "<>&\"'/";
        let output = HtmlEscape(input).to_string();
        // MarkupSafe's entities, and a slash left as it is.
        assert_eq!(output, "&lt;&gt;&amp;&#34;&#39;/");
    }

    #[test]
    fn unescaping_reads_pythons_escapes_keeps_unknown_ones_and_refuses_broken_ones() {
        // Python's escapes, and what Python makes of them.
        assert_eq!(unescape(r"foo\u2603bar").unwrap(), "foo\u{2603}bar");
        assert_eq!(
            unescape(r"\t\b\f\r\n\\\a\v").unwrap(),
            "\t\x08\x0c\r\n\\\x07\x0b"
        );
        assert_eq!(unescape("foobarbaz").unwrap(), "foobarbaz");
        assert_eq!(unescape(r"\U0001F600").unwrap(), "\u{1f600}");
        assert_eq!(unescape("a\\\nb").unwrap(), "ab");
        assert_eq!(unescape(r#"\'\""#).unwrap(), "'\"");
        assert_eq!(unescape(r"\x00\x42\xab").unwrap(), "\0B\u{ab}");
        assert_eq!(
            unescape(r"\0\1\12\123\101\102\103").unwrap(),
            "\0\x01\nSABC"
        );
        assert_eq!(unescape(r"\777\400").unwrap(), "\u{1ff}\u{100}");
        assert_eq!(unescape(r"\1234").unwrap(), "S4");
        // Any other escape is the two characters, a slash among them.
        for kept in [r"\s", r"\q", r"\8", r"\9", r"\/"] {
            assert_eq!(unescape(kept).unwrap(), kept);
        }
        // Refused: too few digits, a surrogate, past Unicode, a name.
        for refused in [
            r"\x",
            r"\x1",
            r"\x1g",
            r"\u12",
            r"\U1234567",
            r"\ud83d",
            r"\udca9",
            r"\U00110000",
            r"\N{DASH}",
            "\\",
        ] {
            let error = unescape(refused).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::BadEscape, "{refused}");
        }
    }

    #[test]
    fn splitting_on_whitespace_gives_at_most_n_parts_and_keeps_the_last_whole() {
        fn s(s: &str, n: usize) -> Vec<&str> {
            splitn_whitespace(s, n).collect::<Vec<_>>()
        }

        assert_eq!(s("a b c", 1), vec!["a b c"]);
        assert_eq!(s("a b c", 2), vec!["a", "b c"]);
        assert_eq!(s("a    b c", 2), vec!["a", "b c"]);
        assert_eq!(s("a    b c   ", 2), vec!["a", "b c   "]);
        assert_eq!(s("a   b   c", 3), vec!["a", "b", "c"]);
        assert_eq!(s("a   b   c", 4), vec!["a", "b", "c"]);
        assert_eq!(s("   a   b   c", 3), vec!["a", "b", "c"]);
        assert_eq!(s("   a   b   c", 4), vec!["a", "b", "c"]);
    }
}

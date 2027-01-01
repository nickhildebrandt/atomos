// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Scalars as they are written: plain, in single or double quotes, and as a
//! literal block. Each reads from where its first character is and says
//! what it holds and where it ends.

use std::borrow::Cow;

use atomos_text_location::Span;

use super::Style;
use super::parser::{Context, refused};
use crate::error::{Construct, Error, Kind};

/// A scalar as read: what it holds, how it is written, and the bytes it
/// covers.
#[derive(Debug)]
pub(super) struct Token<'a> {
    pub(super) text: Cow<'a, str>,
    pub(super) style: Style,
    pub(super) span: Span,
}

/// The flow indicators, which end a plain scalar inside brackets.
pub(super) const FLOW_INDICATORS: &[u8] = b",[]{}";

/// A plain scalar from `at`, whose first character the caller has found to
/// begin one: up to the end of its line, a `: ` or a ` #` -- inside
/// brackets, a flow indicator too -- its white space at the end left out.
pub(super) fn plain(text: &str, at: usize, context: Context) -> Token<'_> {
    let bytes = text.as_bytes();
    let (mut position, mut end) = (at, at);
    while let Some(&byte) = bytes.get(position) {
        match byte {
            b'\n' => break,
            b' ' | b'\t' => {
                position += 1;
                continue;
            }
            b':' if ends_at_colon(bytes.get(position + 1).copied(), context) => break,
            b'#' if position > at && matches!(bytes[position - 1], b' ' | b'\t') => break,
            byte if context == Context::Flow && FLOW_INDICATORS.contains(&byte) => break,
            _ => {}
        }
        position += utf8_length(byte);
        end = position;
    }
    Token {
        text: Cow::Borrowed(&text[at..end]),
        style: Style::Plain,
        span: Span::new(at, end),
    }
}

/// Whether a `:` before `next` ends a plain scalar: before white space or
/// the end of the text, and inside brackets before a flow indicator too.
pub(super) fn ends_at_colon(next: Option<u8>, context: Context) -> bool {
    match next {
        None | Some(b' ' | b'\t' | b'\n') => true,
        Some(byte) => context == Context::Flow && FLOW_INDICATORS.contains(&byte),
    }
}

/// How many bytes the character that `first` begins takes in UTF-8.
const fn utf8_length(first: u8) -> usize {
    match first {
        0xF0..=0xFF => 4,
        0xE0..=0xEF => 3,
        0xC0..=0xDF => 2,
        _ => 1,
    }
}

/// A scalar in single quotes from the quote at `at`: a quote inside it is
/// written twice, and nothing else is an escape.
pub(super) fn single_quoted(text: &str, at: usize) -> Result<Token<'_>, Error> {
    let bytes = text.as_bytes();
    let (mut position, mut from) = (at + 1, at + 1);
    let mut owned: Option<String> = None;
    loop {
        match bytes.get(position) {
            None => return Err(refused(text, at, Kind::Unclosed('\''))),
            Some(b'\n') => {
                return Err(refused(
                    text,
                    at,
                    Kind::Unsupported(Construct::QuotedOverLines),
                ));
            }
            Some(b'\'') if bytes.get(position + 1) == Some(&b'\'') => {
                let buffer = owned.get_or_insert_with(String::new);
                buffer.push_str(&text[from..=position]);
                position += 2;
                from = position;
            }
            Some(b'\'') => {
                return Ok(Token {
                    text: finished(text, owned, from, position),
                    style: Style::SingleQuoted,
                    span: Span::new(at, position + 1),
                });
            }
            Some(_) => position += 1,
        }
    }
}

/// A scalar in double quotes from the quote at `at`, its escapes resolved.
pub(super) fn double_quoted(text: &str, at: usize) -> Result<Token<'_>, Error> {
    let bytes = text.as_bytes();
    let (mut position, mut from) = (at + 1, at + 1);
    let mut owned: Option<String> = None;
    loop {
        match bytes.get(position) {
            None => return Err(refused(text, at, Kind::Unclosed('"'))),
            Some(b'\n') => {
                return Err(refused(
                    text,
                    at,
                    Kind::Unsupported(Construct::QuotedOverLines),
                ));
            }
            Some(b'"') => {
                return Ok(Token {
                    text: finished(text, owned, from, position),
                    style: Style::DoubleQuoted,
                    span: Span::new(at, position + 1),
                });
            }
            Some(b'\\') => {
                let buffer = owned.get_or_insert_with(String::new);
                buffer.push_str(&text[from..position]);
                let (character, length) = escape(text, at, position)?;
                buffer.push(character);
                position += length;
                from = position;
            }
            Some(_) => position += 1,
        }
    }
}

/// The text of a quoted scalar: what was copied out around its escapes and
/// the rest up to `end`, or the text itself where nothing was.
fn finished(text: &str, owned: Option<String>, from: usize, end: usize) -> Cow<'_, str> {
    match owned {
        Some(mut buffer) => {
            buffer.push_str(&text[from..end]);
            Cow::Owned(buffer)
        }
        None => Cow::Borrowed(&text[from..end]),
    }
}

/// The escape at `backslash` inside the double quotes opened at `open`:
/// the character it stands for and how many bytes it takes.
fn escape(text: &str, open: usize, backslash: usize) -> Result<(char, usize), Error> {
    let bytes = text.as_bytes();
    let simple = match bytes.get(backslash + 1) {
        None => return Err(refused(text, open, Kind::Unclosed('"'))),
        Some(b'\n') => {
            return Err(refused(
                text,
                open,
                Kind::Unsupported(Construct::QuotedOverLines),
            ));
        }
        Some(b'0') => '\0',
        Some(b'a') => '\u{7}',
        Some(b'b') => '\u{8}',
        Some(b't' | b'\t') => '\t',
        Some(b'n') => '\n',
        Some(b'v') => '\u{b}',
        Some(b'f') => '\u{c}',
        Some(b'r') => '\r',
        Some(b'e') => '\u{1b}',
        Some(b' ') => ' ',
        Some(b'"') => '"',
        Some(b'/') => '/',
        Some(b'\\') => '\\',
        Some(b'N') => '\u{85}',
        Some(b'_') => '\u{a0}',
        Some(b'L') => '\u{2028}',
        Some(b'P') => '\u{2029}',
        Some(b'x') => return code_point(text, backslash, 2),
        Some(b'u') => return code_point(text, backslash, 4),
        Some(b'U') => return code_point(text, backslash, 8),
        Some(_) => return Err(refused(text, backslash, Kind::Escape)),
    };
    Ok((simple, 2))
}

/// The character an escape of `digits` hexadecimal digits at `backslash`
/// names, and how many bytes the escape takes. A `\u` escape of the first
/// half of a UTF-16 surrogate pair takes the second half after it, as JSON
/// writes a character beyond the Basic Multilingual Plane.
fn code_point(text: &str, backslash: usize, digits: usize) -> Result<(char, usize), Error> {
    let refuse = || refused(text, backslash, Kind::Escape);
    let value = hexadecimal(text, backslash + 2, digits).ok_or_else(refuse)?;
    let length = 2 + digits;
    if digits == 4 && (0xD800..0xDC00).contains(&value) {
        let low = text
            .get(backslash + length..backslash + length + 2)
            .filter(|next| *next == "\\u")
            .and_then(|_| hexadecimal(text, backslash + length + 2, 4))
            .filter(|low| (0xDC00..0xE000).contains(low))
            .ok_or_else(refuse)?;
        let combined = 0x10000 + ((value - 0xD800) << 10) + (low - 0xDC00);
        let character = char::from_u32(combined).ok_or_else(refuse)?;
        return Ok((character, 2 * length));
    }
    char::from_u32(value)
        .map(|character| (character, length))
        .ok_or_else(refuse)
}

/// The number written in `digits` hexadecimal digits at `at`, if they are.
fn hexadecimal(text: &str, at: usize, digits: usize) -> Option<u32> {
    let written = text.get(at..at + digits)?;
    if !written.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(written, 16).ok()
}

/// How a block scalar's last line breaks are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chomping {
    /// One, where there is text: `|`.
    Clip,
    /// None: `|-`.
    Strip,
    /// All: `|+`.
    Keep,
}

/// A literal block scalar, read.
#[derive(Debug)]
pub(super) struct Literal<'a> {
    /// The scalar.
    pub(super) token: Token<'a>,
    /// The comment on its header's line, where its `#` is and where its line
    /// ends.
    pub(super) comment: Option<Span>,
    /// Where the first line after it begins, or the end of the text.
    pub(super) next: usize,
}

/// A literal block scalar from its `|` at `at`, the block that holds it
/// indented `parent` deep (`-1` for none).
pub(super) fn literal(text: &str, at: usize, parent: isize) -> Result<Literal<'_>, Error> {
    let bytes = text.as_bytes();
    let (chomping, explicit, header_end) = header(bytes, at);
    let after = skip_blank(bytes, header_end);
    let comment = match bytes.get(after) {
        None | Some(b'\n') => None,
        Some(b'#') if after > header_end => Some(Span::new(after, line_end(bytes, after))),
        Some(b'#') => return Err(refused(text, after, Kind::CommentAgainstValue)),
        Some(_) => return Err(refused(text, after, Kind::BlockHeader)),
    };
    let first = (line_end(bytes, after) + 1).min(bytes.len());
    let indentation = match explicit {
        Some(digit) => usize::try_from(parent.max(0)).unwrap_or(0) + digit,
        None => detected(text, first, parent)?,
    };

    let mut content = String::new();
    // A block of no line of its own ends with its header's line: its
    // comment's end, or its indicators'.
    let header_line_end = comment.map_or(header_end, |comment| comment.end);
    let (mut position, mut text_end, mut kept_end) = (first, header_line_end, header_line_end);
    let mut held_text = false;
    while position < bytes.len() {
        let end = line_end(bytes, position);
        let spaces = bytes[position..end]
            .iter()
            .take_while(|&&byte| byte == b' ')
            .count();
        if indentation == 0 && is_marker(bytes, position) {
            return Err(refused(
                text,
                position,
                Kind::Unsupported(Construct::DocumentMarker),
            ));
        }
        if spaces >= indentation && end - position > indentation {
            content.push_str(&text[position + indentation..end]);
            held_text = true;
            text_end = end;
        } else if spaces != end - position {
            break;
        }
        if end < bytes.len() {
            content.push('\n');
        }
        kept_end = end;
        position = (end + 1).min(bytes.len());
    }

    let body_length = content.trim_end_matches('\n').len();
    let ended_by_a_break = content.len() > body_length;
    match chomping {
        Chomping::Strip => content.truncate(body_length),
        Chomping::Clip => {
            content.truncate(body_length + usize::from(held_text && ended_by_a_break));
        }
        Chomping::Keep => {}
    }
    let end = if chomping == Chomping::Keep {
        kept_end
    } else {
        text_end
    };
    Ok(Literal {
        token: Token {
            text: Cow::Owned(content),
            style: Style::Literal,
            span: Span::new(at, end),
        },
        comment,
        next: position,
    })
}

/// A block scalar's header after its `|`: how it keeps its last breaks, its
/// explicit indentation if it has one, and where the indicators end.
fn header(bytes: &[u8], at: usize) -> (Chomping, Option<usize>, usize) {
    let (mut chomping, mut explicit, mut position) = (None, None, at + 1);
    loop {
        match bytes.get(position) {
            Some(b'+') if chomping.is_none() => chomping = Some(Chomping::Keep),
            Some(b'-') if chomping.is_none() => chomping = Some(Chomping::Strip),
            Some(&digit @ b'1'..=b'9') if explicit.is_none() => {
                explicit = Some(usize::from(digit - b'0'));
            }
            _ => break,
        }
        position += 1;
    }
    (chomping.unwrap_or(Chomping::Clip), explicit, position)
}

/// The indentation a block scalar's text has, from its first line with
/// anything on it, deeper than `parent`. Where none is, the block holds no
/// text, and its indentation is that of its widest line of spaces, as YAML
/// has it, so that each of its lines is an empty one: at least one deeper
/// than `parent`.
fn detected(text: &str, first: usize, parent: isize) -> Result<usize, Error> {
    let bytes = text.as_bytes();
    let (mut position, mut widest_blank) = (first, None::<(usize, usize)>);
    while position < bytes.len() {
        let end = line_end(bytes, position);
        let spaces = bytes[position..end]
            .iter()
            .take_while(|&&byte| byte == b' ')
            .count();
        if spaces < end - position {
            let deeper = isize::try_from(spaces).is_ok_and(|spaces| spaces > parent);
            if let Some((blank, at)) = widest_blank.filter(|_| deeper)
                && blank > spaces
            {
                return Err(refused(text, at, Kind::BlockIndentation));
            }
            if deeper {
                return Ok(spaces);
            }
            break;
        }
        if widest_blank.is_none_or(|(blank, _)| spaces > blank) {
            widest_blank = Some((spaces, position));
        }
        position = end + 1;
    }
    let least = usize::try_from(parent + 1).unwrap_or(0);
    Ok(widest_blank.map_or(least, |(blank, _)| blank.max(least)))
}

/// Whether a document marker, `---` or `...`, begins the line at `at`.
pub(super) fn is_marker(bytes: &[u8], at: usize) -> bool {
    let marker = bytes.get(at..at + 3);
    (marker == Some(b"---") || marker == Some(b"..."))
        && matches!(bytes.get(at + 3), None | Some(b' ' | b'\t' | b'\n'))
}

/// Past the spaces and tabs from `at`.
pub(super) fn skip_blank(bytes: &[u8], at: usize) -> usize {
    at + bytes[at.min(bytes.len())..]
        .iter()
        .take_while(|&&byte| byte == b' ' || byte == b'\t')
        .count()
}

/// Where the line holding `at` ends: its line feed, or the end of the text.
pub(super) fn line_end(bytes: &[u8], at: usize) -> usize {
    bytes[at.min(bytes.len())..]
        .iter()
        .position(|&byte| byte == b'\n')
        .map_or(bytes.len(), |offset| at + offset)
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::{double_quoted, is_marker, line_end, literal, plain, single_quoted, skip_blank};
    use crate::error::{Construct, Kind};
    use crate::events::Style;
    use crate::events::parser::Context;

    #[test]
    fn a_plain_scalar_ends_at_a_colon_before_a_space() {
        let read = |text, context| plain(text, 0, context).text.into_owned();
        assert_eq!(read("a: b", Context::Block), "a");
        assert_eq!(read("a:b", Context::Block), "a:b");
        assert_eq!(read("a:", Context::Block), "a");
        assert_eq!(read("http://x # y", Context::Block), "http://x");
        assert_eq!(read("a#b", Context::Block), "a#b");
        assert_eq!(read("a, b]", Context::Block), "a, b]");
        assert_eq!(read("a, b]", Context::Flow), "a");
        assert_eq!(read("a:,", Context::Flow), "a");
        assert_eq!(read("a:,", Context::Block), "a:,");
        assert_eq!(read("t\u{e9}xt  \n", Context::Block), "t\u{e9}xt");
        assert_eq!(read("a\tb\t", Context::Block), "a\tb");
    }

    #[test]
    fn a_quoted_scalar_borrows_its_text_where_nothing_is_escaped() {
        let token = double_quoted("\"abc\" ", 0).expect("reads");
        assert!(matches!(token.text, Cow::Borrowed("abc")));
        assert_eq!(token.style, Style::DoubleQuoted);
        assert_eq!(token.span.range(), 0..5);
        let token = single_quoted("'it''s'", 0).expect("reads");
        assert_eq!(token.text, "it's");
        assert_eq!(token.style, Style::SingleQuoted);
        assert_eq!(token.span.range(), 0..7);
        assert!(matches!(
            single_quoted("'a'", 0).expect("reads").text,
            Cow::Borrowed("a")
        ));
    }

    #[test]
    fn every_escape_of_yaml_reads_as_its_character() {
        let read = |escape: &str| {
            double_quoted(&format!("\"{escape}\""), 0)
                .expect("reads")
                .text
                .into_owned()
        };
        for (escape, character) in [
            ("\\0", "\0"),
            ("\\a", "\u{7}"),
            ("\\b", "\u{8}"),
            ("\\t", "\t"),
            ("\\\t", "\t"),
            ("\\n", "\n"),
            ("\\v", "\u{b}"),
            ("\\f", "\u{c}"),
            ("\\r", "\r"),
            ("\\e", "\u{1b}"),
            ("\\ ", " "),
            ("\\\"", "\""),
            ("\\/", "/"),
            ("\\\\", "\\"),
            ("\\N", "\u{85}"),
            ("\\_", "\u{a0}"),
            ("\\L", "\u{2028}"),
            ("\\P", "\u{2029}"),
            ("\\x41", "A"),
            ("\\u00e9", "\u{e9}"),
            ("\\U0001F600", "\u{1f600}"),
            ("\\ud83d\\ude00", "\u{1f600}"),
            ("a\\nb", "a\nb"),
        ] {
            assert_eq!(read(escape), character, "{escape}");
        }
    }

    #[test]
    fn an_escape_yaml_does_not_have_is_refused_at_its_backslash() {
        for (text, at) in [
            ("\"\\q\"", 1),
            ("\"\\x4\"", 1),
            ("\"\\xZZ\"", 1),
            ("\"a\\ud83d\"", 2),
            ("\"\\ud83d\\u0041\"", 1),
            ("\"\\udc00\"", 1),
            ("\"\\U00110000\"", 1),
        ] {
            let error = double_quoted(text, 0).expect_err(text);
            assert_eq!(error.kind(), &Kind::Escape, "{text}");
            assert_eq!(error.location().offset(), at, "{text}");
        }
    }

    #[test]
    fn a_quote_must_close_on_its_line() {
        for text in ["\"abc", "\"abc\\"] {
            let error = double_quoted(text, 0).expect_err(text);
            assert_eq!(error.kind(), &Kind::Unclosed('"'));
        }
        assert_eq!(
            single_quoted("'abc", 0).expect_err("open").kind(),
            &Kind::Unclosed('\'')
        );
        for text in ["\"a\nb\"", "\"a\\\nb\""] {
            assert_eq!(
                double_quoted(text, 0).expect_err(text).kind(),
                &Kind::Unsupported(Construct::QuotedOverLines)
            );
        }
        assert_eq!(
            single_quoted("'a\nb'", 0).expect_err("over lines").kind(),
            &Kind::Unsupported(Construct::QuotedOverLines)
        );
    }

    /// A literal block's text, read as the value of a key at the column
    /// `parent`.
    fn block(text: &str, parent: isize) -> String {
        literal(text, 0, parent)
            .expect("reads")
            .token
            .text
            .into_owned()
    }

    #[test]
    fn a_literal_block_keeps_its_lines_and_one_last_break() {
        assert_eq!(block("|\n  a\n   b\n\n  c\n", 0), "a\n b\n\nc\n");
        assert_eq!(block("|\n  a\n\n\n", 0), "a\n");
        assert_eq!(block("|\n  a", 0), "a");
        assert_eq!(block("|-\n  a\n\n", 0), "a");
        assert_eq!(block("|+\n  a\n\n", 0), "a\n\n");
        assert_eq!(block("|+\n  a", 0), "a");
        assert_eq!(block("|\n\n  a\n", 0), "\na\n");
        assert_eq!(block("|\n  a\n    \n  b\n", 0), "a\n  \nb\n");
        assert_eq!(block("|\nb: 1\n", 0), "");
        assert_eq!(block("|+\n\n\n", 0), "\n\n");
        assert_eq!(block("|\n", 0), "");
        assert_eq!(block("|", -1), "");
    }

    #[test]
    fn a_plain_scalar_is_read_a_whole_character_at_a_time() {
        // Characters of two, three and four bytes: the scalar ends after
        // the last, at the colon, on a character's boundary.
        let text = "\u{e9}\u{20ac}\u{1f600}: v";
        let token = plain(text, 0, Context::Block);
        assert_eq!(token.text, "\u{e9}\u{20ac}\u{1f600}");
        assert_eq!(token.span.range(), 0..9);
    }

    #[test]
    fn a_literal_block_of_nothing_but_spaces_is_as_deep_as_its_widest_line() {
        // Each line is an empty one: a kept block holds its breaks alone.
        assert_eq!(block("|+\n     \nb: 1\n", 0), "\n");
        assert_eq!(block("|+\n  \n     \n \nb: 1\n", 0), "\n\n\n");
        assert_eq!(block("|\n     \nb: 1\n", 0), "");
        // A line of fewer spaces than the block is deep is an empty one too.
        assert_eq!(block("|+\n \n", 1), "\n");
    }

    #[test]
    fn a_literal_block_s_indentation_may_be_given() {
        assert_eq!(block("|2\n    a\n  b\n", 0), "  a\nb\n");
        assert_eq!(block("|1-\n  a\n", -1), " a");
        assert_eq!(block("|-1\n  a\n", -1), " a");
        assert_eq!(block("|2\n     a\n", 2), " a\n");
    }

    #[test]
    fn a_literal_block_ends_at_a_line_less_indented() {
        let read = literal("|\n  a\n # c\nb: 1\n", 0, 0).expect("reads");
        assert_eq!(read.token.text, "a\n");
        assert_eq!(read.token.span.range(), 0..5);
        assert_eq!(read.next, 6);
        let kept = literal("|+\n  a\n\nb", 0, 0).expect("reads");
        assert_eq!(kept.token.span.range(), 0..7);
    }

    #[test]
    fn a_literal_block_s_header_has_its_indicators_and_a_comment() {
        let read = literal("|-2 # why\n    a\n", 0, 0).expect("reads");
        assert_eq!(
            read.comment.map(atomos_text_location::Span::range),
            Some(4..9)
        );
        for (text, kind) in [
            ("|x\n", Kind::BlockHeader),
            ("|0\n", Kind::BlockHeader),
            ("|++\n", Kind::BlockHeader),
            ("|# c\n", Kind::CommentAgainstValue),
            ("|\n    \n  a\n", Kind::BlockIndentation),
        ] {
            assert_eq!(literal(text, 0, 0).expect_err(text).kind(), &kind, "{text}");
        }
    }

    #[test]
    fn a_literal_block_at_the_top_holds_no_document_marker() {
        let error = literal("|\na\n---\n", 0, -1).expect_err("a marker");
        assert_eq!(error.kind(), &Kind::Unsupported(Construct::DocumentMarker));
        assert_eq!(block("|\na\n--- \n", 0), "");
        assert_eq!(block("|\n  ---\n", 0), "---\n");
    }

    #[test]
    fn markers_lines_and_blanks_are_found_where_they_are() {
        assert!(is_marker(b"---", 0));
        assert!(is_marker(b"... x", 0));
        assert!(!is_marker(b"---x", 0));
        assert!(!is_marker(b"--", 0));
        assert_eq!(line_end(b"ab\ncd", 0), 2);
        assert_eq!(line_end(b"ab\ncd", 3), 5);
        assert_eq!(line_end(b"ab", 9), 2);
        assert_eq!(skip_blank(b"a \t b", 1), 4);
        assert_eq!(skip_blank(b"a", 5), 5);
    }
}

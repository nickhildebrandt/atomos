// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `compiler::lexer` by Armin Ronacher, under the Apache
// License 2.0 (ATTRIBUTION.md); changed for atomos: Jinja2's delimiters alone,
// a string literal's escapes read as Python reads them, and no macros.

//! The lexer: a template's source to tokens, the text between tags as it is
//! and the inside of `{{ }}` and `{% %}` as names, literals and operators.
//!
//! Only Jinja2's delimiters are read, and `-` beside one takes the whitespace
//! on that side, as written; nothing else is trimmed. A string literal's
//! escapes and a number's forms -- `0x1f`, `1_000`, `1e3` -- are read as
//! Python reads them.

use std::borrow::Cow;
use std::ops::ControlFlow;
use std::str::Chars;

use crate::compiler::tokens::{Span, Token};
use crate::error::{Error, ErrorKind};

// Jinja2's delimiters, the only ones this engine reads.
const VARIABLE_END: &str = "}}";
const BLOCK_START: &str = "{%";
const BLOCK_END: &str = "%}";
const COMMENT_END: &str = "#}";

/// Tokenizes jinja templates.
pub(crate) struct Lexer<'s> {
    /// The tag the lexer is inside, or none in the template's text: a tag
    /// holds no other.
    inside: Option<BlockSentinel>,
    source: &'s str,
    filename: &'s str,
    current_line: u32,
    current_col: u32,
    current_offset: usize,
    trim_leading_whitespace: bool,
    pending_start_marker: Option<(StartMarker, usize)>,
    paren_balance: isize,
}

/// Utility enum that defines a marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartMarker {
    Variable,
    Block,
    Comment,
}

/// What ends this block tokenization?
#[derive(Debug, Clone, Copy)]
enum BlockSentinel {
    Variable,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Whitespace {
    Default,
    Preserve,
    Remove,
}

impl Whitespace {
    fn from_byte(b: Option<u8>) -> Whitespace {
        match b {
            Some(b'-') => Whitespace::Remove,
            Some(b'+') => Whitespace::Preserve,
            _ => Whitespace::Default,
        }
    }

    fn len(self) -> usize {
        match self {
            Whitespace::Default => 0,
            Whitespace::Preserve | Whitespace::Remove => 1,
        }
    }
}

fn find_start_marker_memchr(a: &str) -> Option<(usize, StartMarker, usize, Whitespace)> {
    let bytes = a.as_bytes();
    let mut offset = 0;
    loop {
        let index = memchr(&bytes[offset..], b'{')?;
        let marker = match bytes.get(offset + index + 1).copied() {
            Some(b'{') => StartMarker::Variable,
            Some(b'%') => StartMarker::Block,
            Some(b'#') => StartMarker::Comment,
            _ => {
                offset += index + 1;
                continue;
            }
        };
        let ws = Whitespace::from_byte(bytes.get(offset + index + 2).copied());
        return Some((offset + index, marker, 2 + ws.len(), ws));
    }
}

fn find_start_marker(a: &str, offset: usize) -> Option<(usize, StartMarker, usize, Whitespace)> {
    a.get(offset..).and_then(find_start_marker_memchr)
}

fn lex_identifier(s: &str) -> usize {
    s.as_bytes()
        .iter()
        .enumerate()
        .take_while(|&(index, &c)| {
            if c == b'_' {
                true
            } else if index == 0 {
                c.is_ascii_alphabetic()
            } else {
                c.is_ascii_alphanumeric()
            }
        })
        .count()
}

fn skip_basic_tag(
    block_str: &str,
    name: &str,
    block_end: &str,
    skip_ws_control: bool,
) -> Option<(usize, Whitespace)> {
    let mut ptr = block_str;

    if skip_ws_control && let Some(rest) = ptr.strip_prefix(['-', '+']) {
        ptr = rest;
    }
    while let Some(rest) = ptr.strip_prefix(crate::unicode::is_space) {
        ptr = rest;
    }

    ptr = ptr.strip_prefix(name)?;

    while let Some(rest) = ptr.strip_prefix(crate::unicode::is_space) {
        ptr = rest;
    }

    let ws = if let Some(rest) = ptr.strip_prefix('-') {
        ptr = rest;
        Whitespace::Remove
    } else if let Some(rest) = ptr.strip_prefix('+') {
        ptr = rest;
        Whitespace::Preserve
    } else {
        Whitespace::Default
    };

    ptr.strip_prefix(block_end)
        .map(|ptr| (block_str.len() - ptr.len(), ws))
}

impl<'s> Lexer<'s> {
    /// A lexer at the start of `input`, which keeps its final line
    /// break, as `keep_trailing_newline` has it in Jinja2.
    pub(crate) fn new(input: &'s str, filename: &'s str) -> Lexer<'s> {
        Lexer {
            inside: None,
            source: input,
            filename,
            current_line: 1,
            current_col: 0,
            current_offset: 0,
            paren_balance: 0,
            trim_leading_whitespace: false,
            pending_start_marker: None,
        }
    }

    /// Returns the current filename.
    pub(crate) fn filename(&self) -> &str {
        self.filename
    }

    /// Returns the source.
    pub(crate) fn source(&self) -> &'s str {
        self.source
    }

    /// Produces the next token from the lexer.
    pub(crate) fn next_token(&mut self) -> Result<Option<(Token<'s>, Span)>, Error> {
        loop {
            if self.rest_bytes().is_empty() {
                // line statements normally close with newlines.  At the end of the file
                // however we need to use the stack to close out the block instead.
                return Ok(None);
            }
            let outcome = match self.inside {
                None => self.lex_root(),
                Some(sentinel) => self.lex_block_or_variable(sentinel),
            };
            // The outcome matched whole -- a token, none yet, or the error --
            // in one match: `?` before it, carrying the token through `Try`,
            // made the engine execute 1.6 %, 2.4 % and 0.6 % more
            // instructions over the firewall's ruleset, NetworkManager's
            // settings and the site's start page (measurement 0517).
            match outcome {
                Ok(ControlFlow::Break(rv)) => return Ok(Some(rv)),
                Ok(ControlFlow::Continue(())) => {}
                Err(error) => return Err(error),
            }
        }
    }

    #[expect(
        clippy::inline_always,
        reason = "as calls, compiling takes 5 % longer (measurement 0031)"
    )]
    #[inline(always)]
    fn rest(&self) -> &'s str {
        &self.source[self.current_offset..]
    }

    #[expect(
        clippy::inline_always,
        reason = "as calls, compiling takes 5 % longer (measurement 0031)"
    )]
    #[inline(always)]
    fn rest_bytes(&self) -> &'s [u8] {
        &self.source.as_bytes()[self.current_offset..]
    }

    #[expect(
        clippy::inline_always,
        reason = "as calls, compiling takes 5 % longer (measurement 0031)"
    )]
    #[inline(always)]
    fn advance(&mut self, bytes: usize) -> &'s str {
        let skipped = &self.rest()[..bytes];
        for c in skipped.chars() {
            match c {
                '\n' => {
                    self.current_line = self.current_line.saturating_add(1);
                    self.current_col = 0;
                }
                _ => self.current_col = self.current_col.saturating_add(1),
            }
        }
        self.current_offset += bytes;
        skipped
    }

    /// The offset into the source, which a template held to
    /// [`MAX_SOURCE_LEN`](crate::template::MAX_SOURCE_LEN) keeps in a u32.
    #[inline]
    fn offset(&self) -> u32 {
        u32::try_from(self.current_offset).unwrap_or(u32::MAX)
    }

    #[inline]
    fn loc(&self) -> (u32, u32, u32) {
        (self.current_line, self.current_col, self.offset())
    }

    #[inline]
    fn span(&self, (start_line, start_col, start_offset): (u32, u32, u32)) -> Span {
        Span {
            start_line,
            start_col,
            start_offset,
            end_line: self.current_line,
            end_col: self.current_col,
            end_offset: self.offset(),
        }
    }

    /// The float `digits` writes, its underscores taken out; text that is no
    /// float -- which [`float_len`] lets none through as -- refused where the
    /// lexer is.
    fn float_token(&mut self, digits: &str) -> Result<Token<'s>, Error> {
        digits
            .parse()
            .map(Token::Float)
            .map_err(|_| self.syntax_error("invalid float"))
    }

    #[inline]
    fn syntax_error(&mut self, message: &'static str) -> Error {
        let mut span = self.span(self.loc());
        // The character the error is at, where there is one, as wide as it
        // is: a mark inside a character marks nothing. Saturating, as the
        // column is held at its largest past it.
        if let Some(c) = self.rest().chars().next() {
            span.end_col = span.end_col.saturating_add(1);
            span.end_offset = span
                .end_offset
                .saturating_add(u32::try_from(c.len_utf8()).unwrap_or(1));
        }
        let mut error = Error::new(ErrorKind::SyntaxError, message);
        error.set_filename_and_span(self.filename, span);
        error
    }

    /// A number, read as Jinja2's lexer reads one: a float first --
    /// `1.5`, `1e3`, `1_000.5`, digits on both sides of the point -- then an
    /// integer: `0x1f`, `0o17`, `0b101`, `1_000`, or nought, but no other
    /// number with a leading nought. An underscore stands between two digits.
    fn eat_number(&mut self) -> Result<(Token<'s>, Span), Error> {
        let old_loc = self.loc();
        let bytes = self.rest_bytes();
        // After a dot, as in `items.0.1`, a number is an index: never a float.
        let after_dot = self
            .source
            .as_bytes()
            .get(..self.current_offset)
            .and_then(<[u8]>::last)
            == Some(&b'.');
        let float = if after_dot { 0 } else { float_len(bytes) };
        let (len, radix) = if float > 0 {
            (float, None)
        } else {
            let (len, radix) = integer_len(bytes);
            (len, Some(radix))
        };
        let text = self.advance(len);
        let digits = if text.contains('_') {
            Cow::Owned(text.replace('_', ""))
        } else {
            Cow::Borrowed(text)
        };
        let token = match radix {
            None => self.float_token(&digits),
            Some(radix) => {
                let digits = if radix == 10 {
                    &digits[..]
                } else {
                    &digits[2..]
                };
                if let Ok(int) = u64::from_str_radix(digits, radix) {
                    Ok(Token::Int(int))
                } else {
                    u128::from_str_radix(digits, radix)
                        .map(|x| Token::Int128(Box::new(x)))
                        .map_err(|_| self.syntax_error("invalid integer (too large)"))
                }
            }
        };
        let span = self.span(old_loc);
        token.map(|token| (token, span))
    }

    fn eat_identifier(&mut self) -> Result<(Token<'s>, Span), Error> {
        let ident_len = lex_identifier(self.rest());
        if ident_len > 0 {
            let old_loc = self.loc();
            let ident = self.advance(ident_len);
            Ok((Token::Ident(ident), self.span(old_loc)))
        } else {
            Err(self.syntax_error("unexpected character"))
        }
    }

    fn eat_string(&mut self, delim: u8) -> Result<(Token<'s>, Span), Error> {
        let old_loc = self.loc();
        let mut escaped = false;
        let mut has_escapes = false;
        let str_len = self
            .rest_bytes()
            .iter()
            .skip(1)
            .take_while(|&&c| match (escaped, c) {
                (true, _) => {
                    escaped = false;
                    true
                }
                (_, b'\\') => {
                    escaped = true;
                    has_escapes = true;
                    true
                }
                (_, c) if c == delim => false,
                _ => true,
            })
            .count();
        if escaped || self.rest_bytes().get(str_len + 1) != Some(&delim) {
            self.advance(str_len + 1);
            return Err(self.syntax_error("unexpected end of string"));
        }
        let s = self.advance(str_len + 2);
        let inner = &s[1..s.len() - 1];
        // A line break written into the string is `\n` whatever the file's
        // line ends are, as Jinja2 reads it; `\r` written as an escape stays.
        let token = if inner.contains('\r') {
            Token::String(unescape(&normalise_newlines(inner))?.into_boxed_str())
        } else if has_escapes {
            Token::String(unescape(inner)?.into_boxed_str())
        } else {
            Token::Str(inner)
        };
        Ok((token, self.span(old_loc)))
    }

    fn skip_whitespace(&mut self) {
        let skipped = self
            .rest()
            .chars()
            .map_while(|c| crate::unicode::is_space(c).then(|| c.len_utf8()))
            .sum();
        if skipped > 0 {
            self.advance(skipped);
        }
    }

    /// A `-` at a tag's end takes the whitespace after it. A `+` is Jinja2's
    /// way to keep what `trim_blocks` would take, which this engine never
    /// takes: it keeps it anyway.
    fn handle_tail_ws(&mut self, ws: Whitespace) {
        if ws == Whitespace::Remove {
            self.trim_leading_whitespace = true;
        }
    }

    fn lex_root(&mut self) -> Result<ControlFlow<(Token<'s>, Span)>, Error> {
        if let Some((marker, len)) = self.pending_start_marker.take() {
            return self.handle_start_marker(marker, len);
        }
        if self.trim_leading_whitespace {
            self.trim_leading_whitespace = false;
            self.skip_whitespace();
        }
        let old_loc = self.loc();
        let (lead, span) = match find_start_marker(self.source, self.current_offset) {
            Some((start, marker, len, whitespace)) => {
                self.pending_start_marker = Some((marker, len));
                match whitespace {
                    // `+` keeps what `lstrip_blocks` would take, which this
                    // engine never takes.
                    Whitespace::Default | Whitespace::Preserve => {
                        (self.advance(start), self.span(old_loc))
                    }
                    Whitespace::Remove => {
                        let peeked = &self.rest()[..start];
                        let trimmed = peeked.trim_end_matches(crate::unicode::is_space);
                        let lead = self.advance(trimmed.len());
                        let span = self.span(old_loc);
                        self.advance(peeked.len() - trimmed.len());
                        (lead, span)
                    }
                }
            }
            None => (self.advance(self.rest().len()), self.span(old_loc)),
        };

        if lead.is_empty() {
            Ok(ControlFlow::Continue(()))
        } else {
            Ok(ControlFlow::Break((Token::TemplateData(lead), span)))
        }
    }

    fn handle_start_marker(
        &mut self,
        marker: StartMarker,
        skip: usize,
    ) -> Result<ControlFlow<(Token<'s>, Span)>, Error> {
        match marker {
            StartMarker::Comment => {
                if let Some(end) = memstr(&self.rest_bytes()[skip..], COMMENT_END.as_bytes()) {
                    let ws = Whitespace::from_byte(
                        self.rest_bytes().get(end.saturating_sub(1) + skip).copied(),
                    );
                    self.advance(end + skip + COMMENT_END.len());
                    self.handle_tail_ws(ws);
                    Ok(ControlFlow::Continue(()))
                } else {
                    self.advance(self.rest_bytes().len());
                    Err(self.syntax_error("unexpected end of comment"))
                }
            }
            StartMarker::Variable => {
                let old_loc = self.loc();
                self.advance(skip);
                self.inside = Some(BlockSentinel::Variable);
                Ok(ControlFlow::Break((
                    Token::VariableStart,
                    self.span(old_loc),
                )))
            }
            StartMarker::Block => {
                // raw blocks require some special handling.  If we are at the beginning of a raw
                // block we want to skip everything until {% endraw %} completely ignoring interior
                // syntax and emit the entire raw block as TemplateData.
                if let Some((raw, ws_start)) =
                    skip_basic_tag(&self.rest()[skip..], "raw", BLOCK_END, false)
                {
                    self.advance(raw + skip);
                    self.handle_raw_tag(ws_start)
                } else {
                    let old_loc = self.loc();
                    self.advance(skip);
                    self.inside = Some(BlockSentinel::Block);
                    Ok(ControlFlow::Break((Token::BlockStart, self.span(old_loc))))
                }
            }
        }
    }

    fn handle_raw_tag(
        &mut self,
        ws_start: Whitespace,
    ) -> Result<ControlFlow<(Token<'s>, Span)>, Error> {
        let old_loc = self.loc();
        let mut ptr = 0;
        while let Some(block) = memstr(&self.rest_bytes()[ptr..], BLOCK_START.as_bytes()) {
            ptr += block + BLOCK_START.len();
            if let Some((endraw, ws_next)) =
                skip_basic_tag(&self.rest()[ptr..], "endraw", BLOCK_END, true)
            {
                let ws = Whitespace::from_byte(self.rest_bytes().get(ptr).copied());
                let end = ptr - BLOCK_START.len();
                let mut result = &self.rest()[..end];
                self.advance(end);
                let span = self.span(old_loc);
                self.advance(BLOCK_START.len() + endraw);
                if ws_start == Whitespace::Remove {
                    result = result.trim_start_matches(crate::unicode::is_space);
                }
                if ws == Whitespace::Remove {
                    result = result.trim_end_matches(crate::unicode::is_space);
                }
                self.handle_tail_ws(ws_next);
                return Ok(ControlFlow::Break((Token::TemplateData(result), span)));
            }
        }
        self.advance(self.rest_bytes().len());
        Err(self.syntax_error("unexpected end of raw block"))
    }

    /// The end of the tag, where `rest` starts with it outside any
    /// parentheses: `%}` or `}}`, or either after a `-`, which takes the
    /// whitespace that follows it, or a `+`, which keeps it.
    fn tag_end(
        &mut self,
        sentinel: BlockSentinel,
        old_loc: (u32, u32, u32),
    ) -> Option<(Token<'s>, Span)> {
        if self.paren_balance != 0 {
            return None;
        }
        let rest = self.rest();
        let (end, token) = match sentinel {
            BlockSentinel::Block => (BLOCK_END, Token::BlockEnd),
            BlockSentinel::Variable => (VARIABLE_END, Token::VariableEnd),
        };
        if let Some(marker) = rest.bytes().next().filter(|b| matches!(b, b'-' | b'+'))
            && rest[1..].starts_with(end)
        {
            self.inside = None;
            self.advance(end.len() + 1);
            let span = self.span(old_loc);
            if marker == b'-' {
                self.trim_leading_whitespace = true;
            }
            return Some((token, span));
        }
        if rest.starts_with(end) {
            self.inside = None;
            self.advance(end.len());
            let span = self.span(old_loc);
            return Some((token, span));
        }
        None
    }

    fn lex_block_or_variable(
        &mut self,
        sentinel: BlockSentinel,
    ) -> Result<ControlFlow<(Token<'s>, Span)>, Error> {
        let old_loc = self.loc();
        let rest = self.rest();

        // In a tag, whitespace -- Python's `\s` -- separates tokens and is
        // nothing itself.
        match rest
            .char_indices()
            .find(|&(_, c)| !crate::unicode::is_space(c))
            .map(|(at, _)| at)
        {
            Some(0) => {}
            None => {
                self.advance(rest.len());
                return Ok(ControlFlow::Continue(()));
            }
            Some(offset) => {
                self.advance(offset);
                return Ok(ControlFlow::Continue(()));
            }
        }

        if let Some(end) = self.tag_end(sentinel, old_loc) {
            return Ok(ControlFlow::Break(end));
        }

        if let Some(op) = two_character_operator(rest.as_bytes()) {
            self.advance(2);
            return Ok(ControlFlow::Break((op, self.span(old_loc))));
        }

        // A single character's operator, and how it moves the balance of
        // brackets; or a string or a number, read whole.
        let op = match rest.as_bytes().first() {
            Some(b'+') => Some((Token::Plus, 0)),
            Some(b'-') => Some((Token::Minus, 0)),
            Some(b'*') => Some((Token::Mul, 0)),
            Some(b'/') => Some((Token::Div, 0)),
            Some(b'%') => Some((Token::Mod, 0)),
            Some(b'.') => Some((Token::Dot, 0)),
            Some(b',') => Some((Token::Comma, 0)),
            Some(b':') => Some((Token::Colon, 0)),
            Some(b'~') => Some((Token::Tilde, 0)),
            Some(b'|') => Some((Token::Pipe, 0)),
            Some(b'=') => Some((Token::Assign, 0)),
            Some(b'>') => Some((Token::Gt, 0)),
            Some(b'<') => Some((Token::Lt, 0)),
            Some(b'(') => Some((Token::ParenOpen, 1)),
            Some(b')') => Some((Token::ParenClose, -1)),
            Some(b'[') => Some((Token::BracketOpen, 1)),
            Some(b']') => Some((Token::BracketClose, -1)),
            Some(b'{') => Some((Token::BraceOpen, 1)),
            Some(b'}') => Some((Token::BraceClose, -1)),
            Some(b'\'') => {
                return self.eat_string(b'\'').map(ControlFlow::Break);
            }
            Some(b'"') => {
                return self.eat_string(b'"').map(ControlFlow::Break);
            }
            Some(c) if c.is_ascii_digit() => return self.eat_number().map(ControlFlow::Break),
            _ => None,
        };
        if let Some((op, nesting)) = op {
            self.paren_balance += nesting;
            self.advance(1);
            Ok(ControlFlow::Break((op, self.span(old_loc))))
        } else {
            self.eat_identifier().map(ControlFlow::Break)
        }
    }
}

/// How long the digits `bytes` starts with are, single underscores between
/// them allowed: Jinja2's `(\d+_)*\d+`, for a digit as `is_digit` says.
fn digits_len(bytes: &[u8], is_digit: impl Fn(u8) -> bool) -> usize {
    let mut len = 0;
    while len < bytes.len() {
        match bytes[len] {
            b if is_digit(b) => len += 1,
            b'_' if len > 0 && bytes.get(len + 1).is_some_and(|&b| is_digit(b)) => len += 1,
            _ => break,
        }
    }
    len
}

/// How long the float `bytes` starts with is, or nought: digits, then a
/// point and digits, an exponent, or both -- Jinja2's `float_re`.
fn float_len(bytes: &[u8]) -> usize {
    let whole = digits_len(bytes, |b| b.is_ascii_digit());
    if whole == 0 {
        return 0;
    }
    let mut len = whole;
    if bytes.get(len) == Some(&b'.') {
        let fraction = digits_len(&bytes[len + 1..], |b| b.is_ascii_digit());
        if fraction > 0 {
            len += 1 + fraction;
        }
    }
    if matches!(bytes.get(len), Some(b'e' | b'E')) {
        let sign = usize::from(matches!(bytes.get(len + 1), Some(b'+' | b'-')));
        let exponent = digits_len(&bytes[len + 1 + sign..], |b| b.is_ascii_digit());
        if exponent > 0 {
            return len + 1 + sign + exponent;
        }
    }
    if len > whole { len } else { 0 }
}

/// How long the integer `bytes` starts with is, and its radix: a prefixed
/// one where digits follow the prefix, and otherwise a decimal one with no
/// leading nought but nought itself -- Jinja2's `integer_re`.
fn integer_len(bytes: &[u8]) -> (usize, u32) {
    let prefixed = match bytes.get(..2) {
        Some(b"0b" | b"0B") => Some(2),
        Some(b"0o" | b"0O") => Some(8),
        Some(b"0x" | b"0X") => Some(16),
        _ => None,
    };
    if let Some(radix) = prefixed {
        // `0x_ff`: one underscore may stand between the prefix and the digits.
        let rest = &bytes[2..];
        let skip = usize::from(rest.first() == Some(&b'_'));
        let digits = digits_len(&rest[skip..], |b| char::from(b).is_digit(radix));
        if digits > 0 {
            return (2 + skip + digits, radix);
        }
    }
    if bytes.first() == Some(&b'0') {
        (digits_len(bytes, |b| b == b'0'), 10)
    } else {
        (digits_len(bytes, |b| b.is_ascii_digit()), 10)
    }
}

/// `text` with each `\r\n` and each lone `\r` as `\n`: Jinja2's newline
/// sequence, which it writes for every line break a template holds.
pub(crate) fn normalise_newlines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// The operator of two characters `bytes` starts with, if it starts with one.
fn two_character_operator(bytes: &[u8]) -> Option<Token<'static>> {
    match bytes.get(..2)? {
        b"//" => Some(Token::FloorDiv),
        b"**" => Some(Token::Pow),
        b"==" => Some(Token::Eq),
        b"!=" => Some(Token::Ne),
        b">=" => Some(Token::Gte),
        b"<=" => Some(Token::Lte),
        _ => None,
    }
}

/// Where `needle` first is in `haystack`: the lexer's search for the next
/// delimiter.
fn memchr(haystack: &[u8], needle: u8) -> Option<usize> {
    haystack.iter().position(|&x| x == needle)
}

/// Where `needle` first starts in `haystack`: the lexer's search for the end
/// of a comment, and for the next tag inside a raw block.
fn memstr(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// A string literal's text with its escapes read as Python's `unicode-escape`
/// reads them, which is how Jinja2 reads a literal: `\n`, `\t` and their
/// like; octal `\101`; `\x41`, `\u0041` and `\U00000041`; a backslash before
/// a line break as nothing; and any other escape as the two characters it is.
/// A surrogate, which Python keeps and Rust's text cannot hold, is refused,
/// and so is `\N{...}`: the engine has no table of Unicode's names.
fn unescape(s: &str) -> Result<String, Error> {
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
            'x' => hex_digits(&mut chars, 2, "\\x")?,
            'u' => hex_digits(&mut chars, 4, "\\u")?,
            'U' => hex_digits(&mut chars, 8, "\\U")?,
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

/// Utility function to quickly lex into an iterator.
#[cfg(test)]
pub(crate) fn lex(input: &str) -> impl Iterator<Item = Result<(Token<'_>, Span), Error>> {
    let mut lexer = Lexer::new(input, "<string>");
    std::iter::from_fn(move || lexer.next_token().transpose())
}

#[cfg(test)]
mod tests {
    use super::{Lexer, Token, Whitespace, float_len, lex, skip_basic_tag, unescape};
    use crate::error::ErrorKind;

    #[test]
    fn a_basic_tag_is_skipped_only_by_its_own_name_with_its_whitespace_marker() {
        assert_eq!(
            skip_basic_tag(" raw %}", "raw", "%}", false),
            Some((7, Whitespace::Default))
        );
        assert_eq!(skip_basic_tag(" raw %}", "endraw", "%}", false), None);
        assert_eq!(
            skip_basic_tag("  raw  %}", "raw", "%}", false),
            Some((9, Whitespace::Default))
        );
        assert_eq!(
            skip_basic_tag("  raw  -%}", "raw", "%}", false),
            Some((10, Whitespace::Remove))
        );
        assert_eq!(
            skip_basic_tag("  raw  +%}", "raw", "%}", false),
            Some((10, Whitespace::Preserve))
        );
    }

    #[test]
    fn an_identifier_may_begin_with_an_underscore_but_not_with_a_digit() {
        fn assert_ident(s: &str) {
            let source = format!("{{{{ {s} }}}}");
            match lex(&source).nth(1) {
                Some(Ok((Token::Ident(ident), _))) if ident == s => {}
                _ => panic!("did not get a matching token result: {s:?}"),
            }
        }

        fn assert_not_ident(s: &str) {
            let source = format!("{{{{ {s} }}}}");
            let res = lex(&source).collect::<Result<Vec<_>, _>>();
            if let Ok(tokens) = res
                && let [_, (Token::Ident(_), _), _] = &tokens[..]
            {
                panic!("got a single ident for {s:?}")
            }
        }

        assert_ident("foo_bar_baz");
        assert_ident("_foo_bar_baz");
        assert_ident("_42world");
        assert_ident("_world42");
        assert_ident("world42");
        assert_not_ident("42world");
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

    /// A float is digits, then a point and digits, an exponent, or both:
    /// Jinja2's `float_re`. Text that does not start with digits is none,
    /// whatever follows -- the lexer asks only where a digit is.
    ///
    /// Verifies: REQ-TEMPLATE-8. Technique: partition. Oracle: specification.
    #[test]
    fn a_float_starts_with_digits() {
        assert_eq!(float_len(b"1.5"), 3);
        assert_eq!(float_len(b"1e5"), 3);
        assert_eq!(float_len(b"1_0.2_5e-3x"), 10);
        assert_eq!(float_len(b"1."), 0);
        assert_eq!(float_len(b".5"), 0);
        assert_eq!(float_len(b"e5"), 0);
        assert_eq!(float_len(b""), 0);
    }

    /// What `float_len` measures is read as the float it is, and text that
    /// is none is refused as a syntax error where the lexer stands.
    ///
    /// Verifies: REQ-TEMPLATE-8. Technique: partition. Oracle: specification.
    #[test]
    fn digits_read_as_a_float_or_are_refused() {
        let mut lexer = Lexer::new("{{ x }}", "floats");
        assert!(
            matches!(lexer.float_token("2.5e1"), Ok(Token::Float(read)) if read.to_bits() == 25.0_f64.to_bits())
        );
        let error = lexer.float_token("2.5.1").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::SyntaxError);
        assert_eq!(error.detail(), Some("invalid float"));
        assert_eq!(error.line(), Some(1));
    }
}

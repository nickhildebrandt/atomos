// SPDX-License-Identifier: Apache-2.0

//! SQL cut into tokens as PostgreSQL's own lexer cuts it (`scan.l` of
//! PostgreSQL 18): names, quoted names, strings of every kind, numbers,
//! parameters, operators and punctuation, with whitespace and comments
//! between them dropped.
//!
//! What matters for the pooler is where a token ends: a statement ends at a
//! semicolon only outside a string, a quoted name, a dollar quote and a
//! comment, so those are cut exactly as the server cuts them -- nested block
//! comments, `''` and `""` doubled, `E''` strings and their backslashes,
//! dollar quotes with their tags, strings continued across a line break,
//! and plain strings with backslash escapes where the session has
//! `standard_conforming_strings` off. What the server refuses -- a string
//! or comment never closed, a number with trailing letters -- the lexer
//! refuses too, and a caller treats SQL it cannot lex as SQL whose effects
//! it does not know.
//!
//! The lexer works on bytes, and reads SQL as UTF-8 alone (decision 0158):
//! the pooler lets a session's SQL be in no other encoding -- a client
//! encoding of `UTF8`, or `SQL_ASCII`, whose bytes the server checks as
//! the database's UTF-8, every other refused. A byte of 0x80 or above is a
//! letter of a name, as it is to the server. SQL that is not UTF-8 is cut
//! all the same where its tokens are whole: the server refuses it
//! (`22021`) before anything of it runs.
//!
//! A refusal names its place as every reader of a text names one
//! (CONTRIBUTING §6, C-REFUSALS-1): the line and the column, in UTF-8's
//! characters, of the byte the server's lexer would refuse at, counted by
//! atomos-text-location's `Location::in_text` when the refusal is made --
//! never for a token, so that SQL that lexes costs what it did, and in one
//! pass that holds nothing, so that a refusal costs no memory however many
//! lines the statement has. A refused statement that is not UTF-8 is
//! refused for that, at its first byte that does not read, as the server
//! refuses it before it lexes it.

use std::fmt;

use atomos_text_location::Location;

/// What a token is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A name or a key word, unquoted: `SELECT`, `pg_advisory_lock`.
    Name,
    /// A quoted name: `"Name"`, `U&"d\0061ta"`.
    QuotedName,
    /// A string: `'text'`, `E'\n'`, `N'text'`, `U&'text'`, `$tag$text$tag$`.
    String,
    /// A bit or hexadecimal string: `B'101'`, `X'1F'`.
    BitString,
    /// A number: `42`, `0x2A`, `1_000`, `.5e3`.
    Number,
    /// A positional parameter: `$1`.
    Parameter,
    /// An operator, or one of the punctuation marks: `(`, `;`, `::`, `<=`.
    Operator,
}

/// One token: what it is, and where it stands in the SQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Token {
    /// What it is.
    pub kind: Kind,
    /// Its first byte.
    pub start: usize,
    /// The byte after its last.
    pub end: usize,
}

impl Token {
    /// The token's bytes in `sql`.
    #[must_use]
    pub fn text<'a>(&self, sql: &'a [u8]) -> &'a [u8] {
        &sql[self.start..self.end]
    }

    /// Whether the token is the unquoted key word or name `word`, compared
    /// as the server compares one: ASCII letters without their case.
    #[must_use]
    pub fn is(&self, sql: &[u8], word: &str) -> bool {
        self.kind == Kind::Name && self.text(sql).eq_ignore_ascii_case(word.as_bytes())
    }

    /// Whether the token is the punctuation mark or operator `operator`.
    #[must_use]
    pub fn is_operator(&self, sql: &[u8], operator: &str) -> bool {
        self.kind == Kind::Operator && self.text(sql) == operator.as_bytes()
    }
}

atomos_error::error! {
    /// SQL refused, and where: the place in the statement the server's lexer
    /// refuses it at.
    #[error("{location}: {fault}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Error {
        location: Location,
        fault: Fault,
    }
}

impl Error {
    /// The refusal of `sql` for `fault` at its byte `at`, placed by the
    /// lines of the statement; where the statement is not UTF-8, the
    /// refusal of that, at its first byte that does not read.
    fn new(sql: &[u8], fault: Fault, at: usize) -> Self {
        // The first chunk is the statement up to its first byte that does
        // not read, and the whole statement where its every byte reads.
        let (text, undecodable) = sql.utf8_chunks().next().map_or(("", false), |chunk| {
            (chunk.valid(), !chunk.invalid().is_empty())
        });
        if undecodable {
            Self {
                location: Location::in_text(text, text.len()),
                fault: Fault::Undecodable,
            }
        } else {
            Self {
                location: Location::in_text(text, at),
                fault,
            }
        }
    }

    /// Where the statement was refused: the line, the column in
    /// characters and the byte.
    #[must_use]
    pub const fn location(&self) -> Location {
        self.location
    }

    /// Why, without the place: what a caller says after its own name of
    /// the statement and the place.
    #[must_use]
    pub const fn fault(&self) -> Fault {
        self.fault
    }
}

/// Why SQL could not be lexed; the refusal's place is the byte each names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fault {
    /// A construct was never closed; its place is where it begins.
    Unterminated(Construct),
    /// A quoted name was empty: `""`; its place is its first quote.
    EmptyName,
    /// A number or parameter was followed by letters: `123abc`, `$1x`; its
    /// place is the number's first byte.
    Junk,
    /// An exponent had no digits: `1e+`; its place is the number's first
    /// byte.
    Exponent,
    /// A `U&` string's or name's escape was not what `UESCAPE` allows; its
    /// place is the `U` of the string or name.
    Escape,
    /// A byte that is no part of a UTF-8 character, in a statement the lexer
    /// refuses: the server, reading SQL as UTF-8 (decision 0158), refuses
    /// such a statement whole (`22021`) before it lexes it, so the refusal is
    /// of its encoding whatever fault the lexer met, and its place the first
    /// such byte. SQL that lexes is not refused for its encoding: the server
    /// refuses it.
    Undecodable,
}

impl fmt::Display for Fault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::Unterminated(construct) => {
                write!(formatter, "{construct} begins there and is never closed")
            }
            Fault::EmptyName => formatter.write_str("the quoted name there is empty"),
            Fault::Junk => {
                formatter.write_str("the number or parameter there is followed by letters")
            }
            Fault::Exponent => {
                formatter.write_str("the exponent of the number there has no digits")
            }
            Fault::Escape => formatter.write_str("the Unicode escape there does not read"),
            Fault::Undecodable => formatter.write_str("the byte there does not read as UTF-8"),
        }
    }
}

/// A construct that is opened and closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Construct {
    /// `/* … */`.
    Comment,
    /// `'…'`, in any of its forms.
    String,
    /// `"…"`.
    QuotedName,
    /// `$tag$…$tag$`.
    DollarQuote,
}

impl fmt::Display for Construct {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Construct::Comment => "a block comment",
            Construct::String => "a quoted string",
            Construct::QuotedName => "a quoted name",
            Construct::DollarQuote => "a dollar-quoted string",
        })
    }
}

/// Whether `byte` may begin a name.
fn starts_name(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_' || byte >= 0x80
}

/// Whether `byte` may continue a name.
fn continues_name(byte: u8) -> bool {
    starts_name(byte) || byte.is_ascii_digit() || byte == b'$'
}

/// Whether `byte` may continue a dollar quote's tag.
fn continues_tag(byte: u8) -> bool {
    starts_name(byte) || byte.is_ascii_digit()
}

/// Whether `byte` is whitespace to the server: `[ \t\n\r\f\v]`.
fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)
}

/// Whether `byte` may be part of an operator.
fn is_operator_byte(byte: u8) -> bool {
    b"~!@#^&|`?+-*/%<>=".contains(&byte)
}

/// The bytes that are tokens of their own (`self` in `scan.l`).
fn is_mark(byte: u8) -> bool {
    b",()[].;:+-*/%^<>=".contains(&byte)
}

/// `sql` cut into tokens, whitespace and comments dropped. Plain strings
/// take backslash escapes where `standard_conforming_strings` is off.
///
/// # Errors
///
/// [`Error`] where the server would refuse the SQL's tokens, at the place
/// of the first it refuses; where the SQL refused is not UTF-8, at its
/// first byte that does not read ([`Fault::Undecodable`]).
pub fn lex(sql: &[u8], standard_conforming_strings: bool) -> Result<Vec<Token>, Error> {
    let mut lexer = Lexer {
        sql,
        at: 0,
        standard_conforming_strings,
    };
    let mut tokens = Vec::new();
    while let Some(token) = lexer.next()? {
        tokens.push(token);
    }
    Ok(tokens)
}

/// The lexer's place in the SQL.
struct Lexer<'a> {
    sql: &'a [u8],
    at: usize,
    standard_conforming_strings: bool,
}

impl Lexer<'_> {
    /// The refusal for `fault` at the byte `at`.
    fn refused(&self, fault: Fault, at: usize) -> Error {
        Error::new(self.sql, fault, at)
    }

    /// The byte `ahead` places after the current one.
    fn peek(&self, ahead: usize) -> Option<u8> {
        self.sql.get(self.at + ahead).copied()
    }

    /// Whitespace and comments skipped; whether a line break was among
    /// them, which lets a string continue (`whitespace_with_newline`).
    fn skip(&mut self) -> Result<bool, Error> {
        let mut newline = false;
        loop {
            match (self.peek(0), self.peek(1)) {
                (Some(byte), _) if is_space(byte) => {
                    newline |= byte == b'\n' || byte == b'\r';
                    self.at += 1;
                }
                (Some(b'-'), Some(b'-')) => {
                    while let Some(byte) = self.peek(0) {
                        if byte == b'\n' || byte == b'\r' {
                            break;
                        }
                        self.at += 1;
                    }
                }
                (Some(b'/'), Some(b'*')) => self.comment()?,
                _ => return Ok(newline),
            }
        }
    }

    /// A block comment, nested ones within it.
    fn comment(&mut self) -> Result<(), Error> {
        let start = self.at;
        let mut depth = 0_usize;
        loop {
            match (self.peek(0), self.peek(1)) {
                (Some(b'/'), Some(b'*')) => {
                    depth += 1;
                    self.at += 2;
                }
                (Some(b'*'), Some(b'/')) => {
                    depth -= 1;
                    self.at += 2;
                    if depth == 0 {
                        return Ok(());
                    }
                }
                (Some(_), _) => self.at += 1,
                (None, _) => {
                    return Err(self.refused(Fault::Unterminated(Construct::Comment), start));
                }
            }
        }
    }

    /// The next token, or `None` at the end.
    fn next(&mut self) -> Result<Option<Token>, Error> {
        self.skip()?;
        let start = self.at;
        let Some(byte) = self.peek(0) else {
            return Ok(None);
        };
        let kind = match (byte.to_ascii_uppercase(), self.peek(1), self.peek(2)) {
            (b'\'', _, _) => {
                self.string(!self.standard_conforming_strings)?;
                Kind::String
            }
            (b'E' | b'N', Some(b'\''), _) => {
                self.at += 1;
                self.string(byte.eq_ignore_ascii_case(&b'E') || !self.standard_conforming_strings)?;
                Kind::String
            }
            (b'B' | b'X', Some(b'\''), _) => {
                self.at += 1;
                self.string(false)?;
                Kind::BitString
            }
            (b'U', Some(b'&'), Some(b'\'')) => {
                self.at += 2;
                self.string(false)?;
                self.escape_clause(start)?;
                Kind::String
            }
            (b'U', Some(b'&'), Some(b'"')) => {
                self.at += 2;
                self.quoted_name()?;
                self.escape_clause(start)?;
                Kind::QuotedName
            }
            (b'"', _, _) => {
                self.quoted_name()?;
                Kind::QuotedName
            }
            (b'$', Some(digit), _) if digit.is_ascii_digit() => {
                self.at += 1;
                while self.peek(0).is_some_and(|byte| byte.is_ascii_digit()) {
                    self.at += 1;
                }
                if self.peek(0).is_some_and(continues_name) {
                    return Err(self.refused(Fault::Junk, start));
                }
                Kind::Parameter
            }
            (b'$', _, _) => self.dollar()?,
            (_, _, _) if starts_name(byte) => {
                while self.peek(0).is_some_and(continues_name) {
                    self.at += 1;
                }
                Kind::Name
            }
            (b'0'..=b'9', _, _) => self.number(start)?,
            (b'.', Some(digit), _) if digit.is_ascii_digit() => self.number(start)?,
            _ => {
                self.operator();
                Kind::Operator
            }
        };
        Ok(Some(Token {
            kind,
            start,
            end: self.at,
        }))
    }

    /// A quoted string from its opening quote, continued across line
    /// breaks; `escapes` where a backslash escapes the byte after it.
    fn string(&mut self, escapes: bool) -> Result<(), Error> {
        loop {
            let start = self.at;
            self.at += 1;
            loop {
                match (self.peek(0), self.peek(1)) {
                    (Some(b'\''), Some(b'\'')) => self.at += 2,
                    (Some(b'\''), _) => {
                        self.at += 1;
                        break;
                    }
                    (Some(b'\\'), Some(_)) if escapes => self.at += 2,
                    (Some(_), _) => self.at += 1,
                    (None, _) => {
                        return Err(self.refused(Fault::Unterminated(Construct::String), start));
                    }
                }
            }
            let end = self.at;
            if self.continues() {
                continue;
            }
            self.at = end;
            return Ok(());
        }
    }

    /// Whether a string goes on after whitespace with a line break -- line
    /// comments among it, no block comment -- before another quote
    /// (`quotecontinue`).
    fn continues(&mut self) -> bool {
        let mut newline = false;
        loop {
            match (self.peek(0), self.peek(1)) {
                (Some(byte), _) if is_space(byte) => {
                    newline |= byte == b'\n' || byte == b'\r';
                    self.at += 1;
                }
                (Some(b'-'), Some(b'-')) => {
                    while self
                        .peek(0)
                        .is_some_and(|byte| byte != b'\n' && byte != b'\r')
                    {
                        self.at += 1;
                    }
                }
                (Some(b'\''), _) => return newline,
                _ => return false,
            }
        }
    }

    /// A quoted name from its opening quote.
    fn quoted_name(&mut self) -> Result<(), Error> {
        let start = self.at;
        self.at += 1;
        loop {
            match (self.peek(0), self.peek(1)) {
                (Some(b'"'), Some(b'"')) => self.at += 2,
                (Some(b'"'), _) => {
                    self.at += 1;
                    if self.at - start == 2 {
                        return Err(self.refused(Fault::EmptyName, start));
                    }
                    return Ok(());
                }
                (Some(_), _) => self.at += 1,
                (None, _) => {
                    return Err(self.refused(Fault::Unterminated(Construct::QuotedName), start));
                }
            }
        }
    }

    /// The `UESCAPE '<c>'` a `U&` string or name may be followed by, taken
    /// into its token, as the server's grammar looks ahead for it.
    fn escape_clause(&mut self, token: usize) -> Result<(), Error> {
        let end = self.at;
        self.skip()?;
        let word = self.at;
        while self.peek(0).is_some_and(continues_name) {
            self.at += 1;
        }
        if !self.sql[word..self.at].eq_ignore_ascii_case(b"uescape") {
            self.at = end;
            return Ok(());
        }
        self.skip()?;
        match (self.peek(0), self.peek(1), self.peek(2)) {
            (Some(b'\''), Some(escape), Some(b'\''))
                if escape != b'\''
                    && escape != b'"'
                    && escape != b'+'
                    && !is_space(escape)
                    && !escape.is_ascii_hexdigit() =>
            {
                self.at += 3;
                Ok(())
            }
            _ => Err(self.refused(Fault::Escape, token)),
        }
    }

    /// A dollar quote, or a lone `$` that is a token of its own.
    fn dollar(&mut self) -> Result<Kind, Error> {
        let start = self.at;
        let mut tag_end = start + 1;
        if self.sql.get(tag_end).copied().is_some_and(starts_name) {
            while self.sql.get(tag_end).copied().is_some_and(continues_tag) {
                tag_end += 1;
            }
        }
        if self.sql.get(tag_end) != Some(&b'$') {
            self.at += 1;
            return Ok(Kind::Operator);
        }
        let tag = &self.sql[start..=tag_end];
        let body = tag_end + 1;
        let Some(close) = self.sql[body..]
            .windows(tag.len())
            .position(|window| window == tag)
        else {
            return Err(self.refused(Fault::Unterminated(Construct::DollarQuote), start));
        };
        self.at = body + close + tag.len();
        Ok(Kind::String)
    }

    /// A number, from its first digit or its leading dot.
    fn number(&mut self, start: usize) -> Result<Kind, Error> {
        let radix = match (
            self.peek(0),
            self.peek(1).map(|byte| byte.to_ascii_lowercase()),
        ) {
            (Some(b'0'), Some(b'x')) => 16,
            (Some(b'0'), Some(b'o')) => 8,
            (Some(b'0'), Some(b'b')) => 2,
            _ => 10,
        };
        if radix != 10
            && self
                .peek(2)
                .is_some_and(|byte| byte == b'_' || byte.is_ascii_hexdigit())
        {
            self.at += 2;
            self.digits(radix);
        } else {
            self.digits(10);
            if self.peek(0) == Some(b'.') && self.peek(1) != Some(b'.') {
                self.at += 1;
                self.digits(10);
            }
            if matches!(self.peek(0), Some(b'e' | b'E')) {
                let sign = usize::from(matches!(self.peek(1), Some(b'+' | b'-')));
                if self
                    .peek(1 + sign)
                    .is_some_and(|byte| byte.is_ascii_digit())
                {
                    self.at += 1 + sign;
                    self.digits(10);
                } else if sign == 1 {
                    return Err(self.refused(Fault::Exponent, start));
                }
            }
        }
        if self.peek(0).is_some_and(starts_name) {
            return Err(self.refused(Fault::Junk, start));
        }
        Ok(Kind::Number)
    }

    /// Digits of `radix`, single underscores between them.
    fn digits(&mut self, radix: u32) {
        while let Some(byte) = self.peek(0) {
            let digit = char::from(byte).is_digit(radix);
            let separator = byte == b'_'
                && self
                    .peek(1)
                    .is_some_and(|next| char::from(next).is_digit(radix));
            if !digit && !separator {
                return;
            }
            self.at += 1;
        }
    }

    /// An operator or punctuation mark: the longest run of operator bytes
    /// that holds no comment's start, a trailing `+` or `-` given back where
    /// the run has none of the bytes that make it a user's operator; `::`,
    /// `:=`, `..` and `=>` as one token; anything else, one byte.
    fn operator(&mut self) {
        let start = self.at;
        let pair = (self.peek(0), self.peek(1));
        if matches!(
            pair,
            (Some(b':'), Some(b':' | b'=')) | (Some(b'.'), Some(b'.'))
        ) {
            self.at += 2;
            return;
        }
        let mut end = start;
        while let Some(&byte) = self.sql.get(end) {
            let comment = matches!(
                (byte, self.sql.get(end + 1)),
                (b'-', Some(b'-')) | (b'/', Some(b'*'))
            );
            if !is_operator_byte(byte) || (comment && end > start) {
                break;
            }
            end += 1;
        }
        if end == start {
            self.at += 1;
            return;
        }
        let run = &self.sql[start..end];
        if !run.iter().any(|byte| b"~!@#^&|`?%".contains(byte)) {
            while end - start > 1 && matches!(self.sql[end - 1], b'+' | b'-') {
                end -= 1;
            }
        }
        debug_assert!(
            end - start > 1 || is_mark(self.sql[start]) || is_operator_byte(self.sql[start])
        );
        self.at = end;
    }
}

/// A name's text as the server reads it: an unquoted name with its ASCII
/// letters lowered, a quoted one with its quotes taken off and `""`
/// halved, a `U&` one with its escapes decoded. `None` for a token that is
/// no name, and for a `U&` name whose escapes do not decode.
#[must_use]
pub fn name(sql: &[u8], token: &Token) -> Option<Vec<u8>> {
    let text = token.text(sql);
    match token.kind {
        Kind::Name => Some(text.to_ascii_lowercase()),
        Kind::QuotedName if text[0] == b'"' => Some(unquoted(&text[1..])),
        Kind::QuotedName => unicode(&text[2..]),
        _ => None,
    }
}

/// A string's value as the server reads it, its continuations joined:
/// `''` halved, a dollar quote's body, an `E''` string's escapes and a
/// `U&` string's decoded. `None` for a token that is no string, for a bit
/// string, and for escapes that do not decode.
#[must_use]
pub fn string(sql: &[u8], token: &Token, standard_conforming_strings: bool) -> Option<Vec<u8>> {
    if token.kind != Kind::String {
        return None;
    }
    let text = token.text(sql);
    match text[0].to_ascii_uppercase() {
        b'$' => {
            let tag = text[1..].iter().position(|&byte| byte == b'$')? + 2;
            Some(text[tag..text.len() - tag].to_vec())
        }
        b'U' => unicode(&text[2..]),
        first => {
            let body = if first == b'\'' { text } else { &text[1..] };
            if first == b'E' || !standard_conforming_strings {
                escaped(segments(body, true).0)
            } else {
                Some(segments(body, false).0.concat())
            }
        }
    }
}

/// A quoted string's segments -- one per pair of quotes, its
/// continuations apart -- each with its doubled quotes halved and, where
/// `escapes`, a backslash kept with the byte it escapes; and where the last
/// segment ends.
fn segments(text: &[u8], escapes: bool) -> (Vec<Vec<u8>>, usize) {
    let mut segments = Vec::new();
    let mut at = 0;
    let mut end = 0;
    while at < text.len() {
        match (text[at], text.get(at + 1)) {
            (b'-', Some(b'-')) => {
                while at < text.len() && text[at] != b'\n' && text[at] != b'\r' {
                    at += 1;
                }
            }
            (b'\'', _) => {
                let mut segment = Vec::new();
                at += 1;
                loop {
                    match (text[at], text.get(at + 1)) {
                        (b'\'', Some(b'\'')) => {
                            segment.push(b'\'');
                            at += 2;
                        }
                        (b'\'', _) => break,
                        (b'\\', Some(&next)) if escapes => {
                            segment.extend_from_slice(&[b'\\', next]);
                            at += 2;
                        }
                        (byte, _) => {
                            segment.push(byte);
                            at += 1;
                        }
                    }
                }
                at += 1;
                end = at;
                segments.push(segment);
            }
            (byte, _) if is_space(byte) => at += 1,
            _ => break,
        }
    }
    (segments, end)
}

/// A quoted name's text after its opening quote, with its closing quote
/// taken off and the doubled quote halved.
fn unquoted(text: &[u8]) -> Vec<u8> {
    let body = &text[..text.len() - 1];
    let mut out = Vec::with_capacity(body.len());
    let mut at = 0;
    while at < body.len() {
        out.push(body[at]);
        at += if body[at] == b'"' { 2 } else { 1 };
    }
    out
}

/// An `E''` string's segments with their backslash escapes decoded.
fn escaped(segments: Vec<Vec<u8>>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for segment in segments {
        let mut at = 0;
        while at < segment.len() {
            if segment[at] != b'\\' {
                out.push(segment[at]);
                at += 1;
                continue;
            }
            let next = segment[at + 1];
            at += 2;
            match next {
                b'b' => out.push(0x08),
                b'f' => out.push(0x0C),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'0'..=b'7' => {
                    let digits = segment[at - 1..]
                        .iter()
                        .take(3)
                        .take_while(|byte| (b'0'..=b'7').contains(*byte))
                        .count();
                    let value = number(&segment[at - 1..at - 1 + digits], 8)?;
                    out.push(value.to_le_bytes()[0]);
                    at += digits - 1;
                }
                b'x' if segment.get(at).is_some_and(u8::is_ascii_hexdigit) => {
                    let digits = segment[at..]
                        .iter()
                        .take(2)
                        .take_while(|byte| byte.is_ascii_hexdigit())
                        .count();
                    out.push(number(&segment[at..at + digits], 16)?.to_le_bytes()[0]);
                    at += digits;
                }
                b'u' | b'U' => {
                    let digits = if next == b'u' { 4 } else { 8 };
                    let code = number(segment.get(at..at + digits)?, 16)?;
                    push_char(&mut out, code)?;
                    at += digits;
                }
                other => out.push(other),
            }
        }
    }
    Some(out)
}

/// The text of a `U&` string or name after its `U&` -- the `UESCAPE`
/// clause after it included -- with its escapes decoded.
fn unicode(text: &[u8]) -> Option<Vec<u8>> {
    let (body, clause) = if text[0] == b'\'' {
        let (segments, end) = segments(text, false);
        (segments.concat(), &text[end..])
    } else {
        let mut close = 1;
        while text[close] != b'"' || text.get(close + 1) == Some(&b'"') {
            close += if text[close] == b'"' { 2 } else { 1 };
        }
        (unquoted(&text[1..=close]), &text[close + 1..])
    };
    let escape = match clause.iter().position(|&byte| byte == b'\'') {
        None => b'\\',
        Some(at) => clause[at + 1],
    };
    let mut out = Vec::with_capacity(body.len());
    let mut at = 0;
    while at < body.len() {
        if body[at] != escape {
            out.push(body[at]);
            at += 1;
            continue;
        }
        if body.get(at + 1) == Some(&escape) {
            out.push(escape);
            at += 2;
            continue;
        }
        let (digits, skip) = if body.get(at + 1) == Some(&b'+') {
            (6, 2)
        } else {
            (4, 1)
        };
        let code = number(body.get(at + skip..at + skip + digits)?, 16)?;
        push_char(&mut out, code)?;
        at += skip + digits;
    }
    Some(out)
}

/// Digits of `radix` read as one number.
fn number(digits: &[u8], radix: u32) -> Option<u32> {
    u32::from_str_radix(std::str::from_utf8(digits).ok()?, radix).ok()
}

/// A Unicode code point written as UTF-8.
fn push_char(out: &mut Vec<u8>, code: u32) -> Option<()> {
    let character = char::from_u32(code)?;
    let mut encoded = [0; 4];
    out.extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
    Some(())
}

#[cfg(test)]
mod tests {
    use atomos_testkit::run::test_output;
    use atomos_testkit::timeout::Timeout;
    use atomos_text_location::Location;
    use proptest::prelude::{Strategy, any, prop_oneof, proptest};

    use super::{Construct, Error, Fault, Kind, Token, lex, name, string};

    /// The tokens of `sql`, each as its kind and its text.
    fn tokens(sql: &str) -> Vec<(Kind, String)> {
        lex(sql.as_bytes(), true)
            .unwrap()
            .iter()
            .map(|token| {
                (
                    token.kind,
                    String::from_utf8_lossy(token.text(sql.as_bytes())).into_owned(),
                )
            })
            .collect()
    }

    /// The texts of `sql`'s tokens.
    fn texts(sql: &str) -> Vec<String> {
        tokens(sql).into_iter().map(|(_, text)| text).collect()
    }

    #[test]
    fn whitespace_and_comments_separate_tokens() {
        assert_eq!(
            texts("SELECT/* a /* nested */ comment */1 -- to the end\n;\x0b"),
            ["SELECT", "1", ";"]
        );
        assert_eq!(texts("a--b\rc"), ["a", "c"]);
    }

    #[test]
    fn strings_are_cut_where_the_server_cuts_them() {
        assert_eq!(
            tokens("'it''s; not' E'\\'; still' $$;$$ $q$ $x$ ; $q$"),
            [
                (Kind::String, "'it''s; not'".to_owned()),
                (Kind::String, "E'\\'; still'".to_owned()),
                (Kind::String, "$$;$$".to_owned()),
                (Kind::String, "$q$ $x$ ; $q$".to_owned()),
            ]
        );
        assert_eq!(
            tokens("B'101' x'1F' n'\u{e9}'"),
            [
                (Kind::BitString, "B'101'".to_owned()),
                (Kind::BitString, "x'1F'".to_owned()),
                (Kind::String, "n'\u{e9}'".to_owned()),
            ]
        );
    }

    #[test]
    fn a_backslash_escapes_a_quote_only_where_strings_are_not_standard() {
        let sql = b"SELECT 'a\\' -- ';\n;";
        let standard = lex(sql, true).unwrap();
        assert_eq!(standard.len(), 3);
        assert_eq!(standard[1].text(sql), b"'a\\'");
        let legacy = lex(sql, false).unwrap();
        assert_eq!(legacy.len(), 4);
        assert_eq!(string(sql, &legacy[1], false), Some(b"a' -- ".to_vec()));
        let national = b"N'\\''";
        let legacy = lex(national, false).unwrap();
        assert_eq!(string(national, &legacy[0], false), Some(b"'".to_vec()));
        let plain = b"N'a'";
        assert_eq!(
            string(plain, &lex(plain, true).unwrap()[0], true),
            Some(b"a".to_vec())
        );
    }

    #[test]
    fn a_string_continues_across_a_line_break_only() {
        let sql = b"'a'\n  -- note\n 'b' 'c'";
        let continued = lex(sql, true).unwrap();
        assert_eq!(continued.len(), 2);
        assert_eq!(string(sql, &continued[0], true), Some(b"ab".to_vec()));
        assert_eq!(string(sql, &continued[1], true), Some(b"c".to_vec()));
        let commented = b"'a' /* x */\n'b'";
        assert_eq!(lex(commented, true).unwrap().len(), 2);
        let escaped = b"E'\\n'  -- it's a comment\n'\\t'";
        let token = lex(escaped, true).unwrap()[0];
        assert_eq!(token.end, escaped.len());
        assert_eq!(string(escaped, &token, true), Some(b"\n\t".to_vec()));
    }

    #[test]
    fn names_are_read_as_the_server_reads_them() {
        let sql = "Pg_Advisory_Lock \"Mixed\"\"Case\" U&\"d\\0061t\\+000061\" U&\"d!0061ta\" UESCAPE '!' caf\u{e9}";
        let tokens = lex(sql.as_bytes(), true).unwrap();
        let names: Vec<_> = tokens
            .iter()
            .map(|token| String::from_utf8(name(sql.as_bytes(), token).unwrap()).unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "pg_advisory_lock",
                "Mixed\"Case",
                "data",
                "data",
                "caf\u{e9}"
            ]
        );
        assert!(tokens[0].is(sql.as_bytes(), "PG_ADVISORY_LOCK"));
        assert!(!tokens[1].is(sql.as_bytes(), "mixed\"case"));
        assert_eq!(name(b"1", &lex(b"1", true).unwrap()[0]), None);
        assert_eq!(
            name(b"U&\"\\zzzz\"", &lex(b"U&\"\\zzzz\"", true).unwrap()[0]),
            None
        );
    }

    #[test]
    fn string_values_decode_every_escape() {
        let value = |sql: &str| {
            let token = lex(sql.as_bytes(), true).unwrap()[0];
            string(sql.as_bytes(), &token, true)
                .map(|value| String::from_utf8_lossy(&value).into_owned())
        };
        assert_eq!(value("'it''s'").as_deref(), Some("it's"));
        assert_eq!(value("$tag$body$tag$").as_deref(), Some("body"));
        assert_eq!(
            value("E'\\b\\f\\n\\r\\t\\\\\\q\\101\\x41\\u0041\\U00000041\\7'").as_deref(),
            Some("\u{8}\u{c}\n\r\t\\qAAAA\u{7}")
        );
        assert_eq!(value("U&'\\0041\\\\!'").as_deref(), Some("A\\!"));
        assert_eq!(value("U&'!0041' UESCAPE '!'").as_deref(), Some("A"));
        assert_eq!(value("U&'a'\n'\\0042'").as_deref(), Some("aB"));
        assert_eq!(value("E'\\u12'"), None);
        assert_eq!(value("E'\\uD800'"), None);
        assert_eq!(value("U&'\\00'"), None);
        assert_eq!(value("E'\\x'").as_deref(), Some("x"));
        assert_eq!(value("1"), None);
        assert_eq!(string(b"B'1'", &lex(b"B'1'", true).unwrap()[0], true), None);
    }

    #[test]
    fn numbers_parameters_and_operators_are_cut() {
        assert_eq!(
            tokens(
                "1_000 0x1F 0o17 0b101 1.5e-3 .5 1..2 $1 a::int <= >= <> != => := ||/ -1 +- @- *-"
            ),
            [
                (Kind::Number, "1_000".to_owned()),
                (Kind::Number, "0x1F".to_owned()),
                (Kind::Number, "0o17".to_owned()),
                (Kind::Number, "0b101".to_owned()),
                (Kind::Number, "1.5e-3".to_owned()),
                (Kind::Number, ".5".to_owned()),
                (Kind::Number, "1".to_owned()),
                (Kind::Operator, "..".to_owned()),
                (Kind::Number, "2".to_owned()),
                (Kind::Parameter, "$1".to_owned()),
                (Kind::Name, "a".to_owned()),
                (Kind::Operator, "::".to_owned()),
                (Kind::Name, "int".to_owned()),
                (Kind::Operator, "<=".to_owned()),
                (Kind::Operator, ">=".to_owned()),
                (Kind::Operator, "<>".to_owned()),
                (Kind::Operator, "!=".to_owned()),
                (Kind::Operator, "=>".to_owned()),
                (Kind::Operator, ":=".to_owned()),
                (Kind::Operator, "||/".to_owned()),
                (Kind::Operator, "-".to_owned()),
                (Kind::Number, "1".to_owned()),
                (Kind::Operator, "+".to_owned()),
                (Kind::Operator, "-".to_owned()),
                (Kind::Operator, "@-".to_owned()),
                (Kind::Operator, "*".to_owned()),
                (Kind::Operator, "-".to_owned()),
            ]
        );
        assert_eq!(
            texts("a*/*c*/b $ $1 $a"),
            ["a", "*", "b", "$", "$1", "$", "a"]
        );
        assert_eq!(texts("1e5 2E+1 0x_1F 1."), ["1e5", "2E+1", "0x_1F", "1."]);
        assert!(
            Token {
                kind: Kind::Operator,
                start: 0,
                end: 1
            }
            .is_operator(b"(", "(")
        );
    }

    /// The refusal of `sql`, with strings standard.
    fn refusal(sql: &[u8]) -> Error {
        lex(sql, true).unwrap_err()
    }

    /// Technique: partition, one statement for each fault and each
    /// construct left open, refused where it begins. Oracle: `scan.l` of
    /// PostgreSQL 18, and the places counted by hand.
    #[test]
    fn what_the_server_refuses_is_refused_at_its_line_and_column() {
        let refused: &[(&str, Fault, &str)] = &[
            (
                "/* open",
                Fault::Unterminated(Construct::Comment),
                "line 1, column 1: a block comment begins there and is never closed",
            ),
            (
                "x 'open",
                Fault::Unterminated(Construct::String),
                "line 1, column 3: a quoted string begins there and is never closed",
            ),
            (
                "\"open",
                Fault::Unterminated(Construct::QuotedName),
                "line 1, column 1: a quoted name begins there and is never closed",
            ),
            (
                "$q$ open $Q$",
                Fault::Unterminated(Construct::DollarQuote),
                "line 1, column 1: a dollar-quoted string begins there and is never closed",
            ),
            (
                "\"\"",
                Fault::EmptyName,
                "line 1, column 1: the quoted name there is empty",
            ),
            (
                "SELECT 123abc",
                Fault::Junk,
                "line 1, column 8: the number or parameter there is followed by letters",
            ),
            (
                "$1x",
                Fault::Junk,
                "line 1, column 1: the number or parameter there is followed by letters",
            ),
            (
                "1e+",
                Fault::Exponent,
                "line 1, column 1: the exponent of the number there has no digits",
            ),
            (
                "1e 2",
                Fault::Junk,
                "line 1, column 1: the number or parameter there is followed by letters",
            ),
            (
                "0x",
                Fault::Junk,
                "line 1, column 1: the number or parameter there is followed by letters",
            ),
            (
                "0b",
                Fault::Junk,
                "line 1, column 1: the number or parameter there is followed by letters",
            ),
            (
                "U&'a' UESCAPE 'ab'",
                Fault::Escape,
                "line 1, column 1: the Unicode escape there does not read",
            ),
            (
                "U&'a' UESCAPE /* open",
                Fault::Unterminated(Construct::Comment),
                "line 1, column 15: a block comment begins there and is never closed",
            ),
        ];
        for (sql, fault, said) in refused {
            let refused = refusal(sql.as_bytes());
            assert_eq!(refused.fault(), *fault, "{sql}");
            assert_eq!(refused.to_string(), *said, "{sql}");
        }
    }

    /// Technique: partition, a statement of several lines -- each of the
    /// three line ends -- with characters of two, three and four bytes
    /// before its fault. Oracle: the lines, the characters and the bytes
    /// counted by hand.
    #[test]
    fn a_refusal_counts_lines_and_characters_not_bytes() {
        let refused = refusal("SELECT 'caf\u{e9}';\nSELECT \"na\u{ef}ve\", 'open".as_bytes());
        assert_eq!(refused.location(), Location::new(2, 17, 33));
        assert_eq!(
            refused.to_string(),
            "line 2, column 17: a quoted string begins there and is never closed"
        );
        let refused = refusal("-- Gr\u{f6}\u{df}e\r\nSELECT 1e+".as_bytes());
        assert_eq!(refused.location(), Location::new(2, 8, 19));
        assert_eq!(
            refused.to_string(),
            "line 2, column 8: the exponent of the number there has no digits"
        );
        let refused = refusal("'\u{20ac}'\r/* \u{1f600} */ \u{1f600} 7x".as_bytes());
        assert_eq!(refused.location(), Location::new(2, 11, 22));
        assert_eq!(
            refused.to_string(),
            "line 2, column 11: the number or parameter there is followed by letters"
        );
    }

    /// Technique: partition, a byte that does not read before the fault,
    /// after it and in SQL that lexes. Oracle: decision 0158, SQL read as
    /// UTF-8 alone, and the server, which refuses a statement that is not
    /// UTF-8 (`22021`) before it lexes it; the places counted by hand.
    #[test]
    fn a_refused_statement_that_is_not_utf8_is_refused_at_its_first_byte_that_does_not_read() {
        let refused = refusal(b"SELECT '\xc3\xa9t\xc3\xa9';\nSELECT '\xff");
        assert_eq!(refused.fault(), Fault::Undecodable);
        assert_eq!(refused.location(), Location::new(2, 9, 24));
        assert_eq!(
            refused.to_string(),
            "line 2, column 9: the byte there does not read as UTF-8"
        );
        let after = refusal(b"SELECT 'open \xe9");
        assert_eq!(after.location(), Location::new(1, 14, 13));
        assert_eq!(
            after.to_string(),
            "line 1, column 14: the byte there does not read as UTF-8"
        );
        // Bytes of another encoding are letters of a name where nothing is
        // refused: the server judges them, and the lexer cuts them as it does.
        assert_eq!(lex(b"SELECT caf\xe9", true).unwrap().len(), 2);
    }

    /// The variable that makes the memory's test, started anew, measure in
    /// its own process.
    const MEASURING: &str = "ATOMOS_PGWIRE_REFUSAL_MEASURED";

    /// The memory's test, by its full name.
    const MEASURED: &str =
        "lexer::tests::a_refusal_of_a_statement_of_line_feeds_holds_no_memory_in_proportion_to_it";

    /// The line feeds of the statement the memory's test refuses: 8 MiB,
    /// whose index of lines -- a start of eight bytes for each -- would be
    /// 64 MiB.
    const LINE_FEEDS: usize = 8 << 20;

    /// The most this process has held resident, in KiB: the kernel's
    /// high-water mark (`VmHWM`, proc(5)).
    fn peak_kibibytes() -> u64 {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .and_then(|kib| kib.trim().trim_end_matches("kB").trim().parse().ok())
            .unwrap()
    }

    /// Technique: a measurement in a process of the test's own, the
    /// statement laid before it, so that nothing beside it moves the
    /// figure. Oracle: the kernel's high-water mark of the process's
    /// resident memory, which an index of the statement's lines would raise
    /// by eight times the statement; the place, counted by hand.
    #[test]
    fn a_refusal_of_a_statement_of_line_feeds_holds_no_memory_in_proportion_to_it() {
        if std::env::var_os(MEASURING).is_some() {
            let mut sql = Vec::with_capacity(LINE_FEEDS + 1);
            sql.resize(LINE_FEEDS, b'\n');
            sql.push(b'\'');
            let before = peak_kibibytes();
            let refused = refusal(&sql);
            let grown = peak_kibibytes() - before;
            let line = u64::try_from(LINE_FEEDS).unwrap() + 1;
            assert_eq!(refused.location(), Location::new(line, 1, LINE_FEEDS));
            assert!(
                grown < 1024,
                "the refusal of {LINE_FEEDS} line feeds raised the peak by {grown} KiB"
            );
            return;
        }
        let said = test_output(MEASURED, MEASURING, "1", Timeout::Start).unwrap();
        assert!(
            said.status.success(),
            "{}{}",
            String::from_utf8_lossy(&said.stdout),
            String::from_utf8_lossy(&said.stderr)
        );
    }

    #[test]
    fn a_construct_says_what_it_is() {
        assert_eq!(Construct::QuotedName.to_string(), "a quoted name");
        assert_eq!(Construct::Comment.to_string(), "a block comment");
        assert_eq!(Construct::String.to_string(), "a quoted string");
        assert_eq!(Construct::DollarQuote.to_string(), "a dollar-quoted string");
    }

    /// A word of SQL that lexes and the whitespace after it: a name, a
    /// string or a block comment of characters of one to four bytes and
    /// line feeds, a line comment, or a comma; and a space, a tab or any of
    /// the three line ends -- a line end after a line comment, which would
    /// run on otherwise, and nothing after a comma, a mark of its own.
    fn word() -> impl Strategy<Value = (String, &'static str)> {
        (
            prop_oneof![
                "[a-z\u{e9}\u{20ac}\u{1f600}][a-z0-9_\u{e9}]{0,4}",
                "'[a-z \n;\u{e9}\u{20ac}\u{1f600}]{0,4}'",
                "/\\*[a-z \n\u{e9}\u{1f600}]{0,4}\\*/",
                "--[a-z '\u{e9}\u{1f600}]{0,4}",
                ",",
            ],
            proptest::sample::select(vec![" ", "\t", "\n", "\r\n", "\r"]),
        )
            .prop_map(|(word, after)| {
                let after = match (word.as_str(), after) {
                    (",", _) => "",
                    (comment, " " | "\t") if comment.starts_with("--") => "\n",
                    _ => after,
                };
                (word, after)
            })
    }

    /// What ends a statement refused at its first byte, and why.
    fn fault() -> impl Strategy<Value = (&'static str, Fault)> {
        proptest::sample::select(vec![
            ("'open", Fault::Unterminated(Construct::String)),
            ("\"open", Fault::Unterminated(Construct::QuotedName)),
            ("/* open", Fault::Unterminated(Construct::Comment)),
            ("$q$ open", Fault::Unterminated(Construct::DollarQuote)),
            ("\"\"", Fault::EmptyName),
            ("123abc", Fault::Junk),
            ("$1x", Fault::Junk),
            ("1e+", Fault::Exponent),
            ("U&'a' UESCAPE 'ab'", Fault::Escape),
        ])
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn tokens_are_ordered_and_never_overlap(sql in proptest::collection::vec(any::<u8>(), 0..96), standard in any::<bool>()) {
            if let Ok(tokens) = lex(&sql, standard) {
                let mut last = 0;
                for token in tokens {
                    proptest::prop_assert!(token.start >= last && token.end > token.start && token.end <= sql.len());
                    last = token.end;
                    let _ = name(&sql, &token);
                    let _ = string(&sql, &token, standard);
                }
            }
        }

        /// Technique: random statements of words that lex, a fault at
        /// their end. Oracle: the words as generated -- the fault's byte is
        /// where the words end, its line one more than the line ends among
        /// them, its column one more than the characters since the last.
        #[test]
        fn a_refusal_is_placed_at_the_byte_of_its_fault_by_lines_and_characters(
            words in proptest::collection::vec(word(), 0..8),
            (ending, fault) in fault(),
        ) {
            let mut sql = String::new();
            let (mut line, mut column) = (1, 1);
            for (word, after) in &words {
                sql.push_str(word);
                sql.push_str(after);
                let mut characters = word.chars().chain(after.chars()).peekable();
                while let Some(character) = characters.next() {
                    match character {
                        '\r' if characters.peek() == Some(&'\n') => {}
                        '\n' | '\r' => {
                            line += 1;
                            column = 1;
                        }
                        _ => column += 1,
                    }
                }
            }
            let at = sql.len();
            sql.push_str(ending);
            let refused = refusal(sql.as_bytes());
            proptest::prop_assert_eq!(refused.fault(), fault, "{:?}", sql);
            proptest::prop_assert_eq!(refused.location(), Location::new(line, column, at), "{:?}", sql);
        }

        /// Technique: random bytes under both string settings. Oracle:
        /// `std::str::from_utf8`'s first byte that does not read.
        #[test]
        fn a_refusal_lies_at_a_character_of_the_text_or_its_first_byte_that_does_not_read(
            sql in proptest::collection::vec(any::<u8>(), 0..96),
            standard in any::<bool>(),
        ) {
            if let Err(refused) = lex(&sql, standard) {
                let at = refused.location().offset();
                proptest::prop_assert!(refused.location().line() >= 1 && refused.location().column() >= 1);
                match std::str::from_utf8(&sql) {
                    Ok(text) => {
                        proptest::prop_assert!(text.is_char_boundary(at) && at < text.len());
                        proptest::prop_assert_ne!(refused.fault(), Fault::Undecodable);
                    }
                    Err(undecodable) => {
                        proptest::prop_assert_eq!(at, undecodable.valid_up_to());
                        proptest::prop_assert_eq!(refused.fault(), Fault::Undecodable);
                    }
                }
            }
        }

        #[test]
        fn a_semicolon_inside_a_quoted_string_is_never_a_token(text in "[a-z;' ]{0,20}") {
            let quoted = format!("'{}'", text.replace('\'', "''"));
            let tokens = lex(quoted.as_bytes(), true).unwrap();
            proptest::prop_assert_eq!(tokens.len(), 1);
            proptest::prop_assert_eq!(string(quoted.as_bytes(), &tokens[0], true), Some(text.into_bytes()));
        }
    }
}

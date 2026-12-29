// SPDX-License-Identifier: Apache-2.0
//
// From jaq-core 3.1.2's `src/load/lex.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-core`: `src/load/lex.rs`; a block names its closing character,
//! so no case panics.
//!
//! Lexing.

use super::MOST_DEPTH;

/// Component of a string potentially containing escape sequences.
///
/// `S` is a type of strings (without escape sequences), and
/// `F` is a type of interpolated filters.
#[derive(Debug, Clone)]
pub(crate) enum StrPart<S, T> {
    /// string without escape sequences
    Str(S),
    /// interpolated term (`\(...)`)
    ///
    /// Here, the contained term `T` must be of the shape
    /// `Token(s, Tok::Block(...))` such that the first character of `s` is '('.
    Term(T),
    /// escaped character (e.g. `\n`, `t`, `\u0041`)
    Char(char),
}

/// Token (tree) generic over string type `S`.
///
/// If the contained `Tok` is of the shape:
/// * `Tok::Block(...)`, then `S` must start with `'('`, `'['`, or `'{'`.
/// * `Tok::Var`, then `S` must start with `'$'`.
#[derive(Debug)]
pub(crate) struct Token<S>(
    /// the text of the token, including that of the tokens it contains
    pub(crate) S,
    /// the type of the token
    pub(crate) Tok<S>,
);

/// Type of token, generic over string type `S`.
///
/// This data structure should normally not be constructed manually.
#[derive(Debug)]
pub(crate) enum Tok<S> {
    /// keywords such as `def`, but also identifiers such as `map`, `f::g`
    Word,
    /// variables such as `$x`
    Var,
    /// formatters such as `@csv`
    Fmt,
    /// number
    Num,
    /// (interpolated) string, surrounded by opening and closing '"'
    Str(Vec<StrPart<S, Token<S>>>),
    /// symbol such as `.`, `;`, `-`, `|`, or `+=`
    Sym,
    /// delimited tokens, e.g. `(...)` or `[...]`
    Block(Vec<Token<S>>),
}

/// Type of character that we expected.
///
/// Each variant is annotated with jq programs that trigger it.
#[derive(Debug, Clone)]
pub(crate) enum Expect<S> {
    /// `0e`, `0.`
    Digit,
    /// `$`, `@`
    Ident,
    /// `(`, `[`, `{`
    Delim(S),
    /// `"\a"`
    Escape,
    /// `"\ux"`, `"\uD800"`
    Unicode,
    /// `&`, `\u{a7}`, `\u{1f4a3}`
    Token,
    /// `(((...)))` nested deeper than [`MOST_DEPTH`]
    Shallower,
}

impl Expect<&str> {
    /// Return human-readable description of what we expected.
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::Digit => "digit",
            Self::Ident => "identifier",
            Self::Delim("(") => "closing parenthesis",
            Self::Delim("[") => "closing bracket",
            Self::Delim("{") => "closing brace",
            Self::Delim("\"") => "closing quote",
            // the lexer opens a delimiter only with one of the four above
            Self::Delim(_) => "closing delimiter",
            Self::Escape => "string escape sequence",
            Self::Unicode => "4-digit hexadecimal UTF-8 code point",
            Self::Token => "token",
            Self::Shallower => "shallower nesting",
        }
    }
}

/// Lexer error, storing what we expected and what we got instead.
pub(crate) type Error<S> = (Expect<S>, S);

/// Lexer for jq files.
pub(crate) struct Lexer<S> {
    /// remaining lexer input
    ///
    /// When replacing `i` by a value `i'`, `i'` must be a suffix of `i`.
    /// That is, there is some `n` such that `std::ptr::eq(&i[n..], i')`.
    i: S,
    /// errors accumulated during lexing
    errors: Vec<Error<S>>,
    /// how many blocks the input is inside
    depth: usize,
}

impl<'a> Lexer<&'a str> {
    /// Initialise a new lexer for the given input.
    #[must_use]
    pub(crate) fn new(i: &'a str) -> Self {
        let errors = Vec::new();
        Self {
            i,
            errors,
            depth: 0,
        }
    }

    /// Lex, returning the resulting tokens and errors.
    pub(crate) fn lex(mut self) -> Result<Vec<Token<&'a str>>, Vec<Error<&'a str>>> {
        let tokens = self.tokens();
        self.space();
        if !self.i.is_empty() {
            self.errors.push((Expect::Token, self.i));
        }

        if self.errors.is_empty() {
            Ok(tokens)
        } else if let Some(deep) = self
            .errors
            .iter()
            .find(|(expected, _)| matches!(expected, Expect::Shallower))
        {
            // The blocks a nesting too deep leaves unclosed are no errors of
            // their own.
            Err(Vec::from([deep.clone()]))
        } else {
            Err(self.errors)
        }
    }

    fn next(&mut self) -> Option<char> {
        let mut chars = self.i.chars();
        let c = chars.next()?;
        self.i = chars.as_str();
        Some(c)
    }

    fn take(&mut self, len: usize) -> &'a str {
        let (head, tail) = self.i.split_at(len);
        self.i = tail;
        head
    }

    fn trim(&mut self, f: impl FnMut(char) -> bool) {
        self.i = self.i.trim_start_matches(f);
    }

    fn consumed(&mut self, skip: usize, f: impl FnOnce(&mut Self)) -> &'a str {
        self.with_consumed(|l| {
            l.i = &l.i[skip..];
            f(l);
        })
        .0
    }

    fn with_consumed<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> (&'a str, T) {
        let start = self.i;
        let y = f(self);
        (&start[..start.len() - self.i.len()], y)
    }

    /// Whitespace and comments.
    fn space(&mut self) {
        loop {
            self.i = self.i.trim_start();
            match self.i.strip_prefix('#') {
                Some(comment) => self.i = comment,
                None => break,
            }
            // ignore all lines that end with an odd number of backslashes
            loop {
                let no_newline = || (self.i, &self.i[self.i.len()..]);
                let (before, after) = self.i.split_once('\n').unwrap_or_else(no_newline);
                let before = before.strip_suffix('\r').unwrap_or(before);
                self.i = after;
                // does the line end with an even number of backslashes?
                if before.chars().rev().take_while(|c| *c == '\\').count() % 2 == 0 {
                    break;
                }
            }
        }
    }

    fn mod_then_ident(&mut self) {
        self.ident0();
        if let Some(rest) = self.i.strip_prefix("::") {
            self.i = rest.strip_prefix(['@', '$']).unwrap_or(rest);
            self.ident1();
        }
    }

    /// Lex a sequence matching `[a-zA-Z0-9_]*`.
    fn ident0(&mut self) {
        self.trim(|c: char| c.is_ascii_alphanumeric() || c == '_');
    }

    /// Lex a sequence matching `[a-zA-Z_][a-zA-Z0-9_]*`.
    fn ident1(&mut self) {
        let first = |c: char| c.is_ascii_alphabetic() || c == '_';
        if let Some(rest) = self.i.strip_prefix(first) {
            self.i = rest;
            self.ident0();
        } else {
            self.errors.push((Expect::Ident, self.i));
        }
    }

    /// Lex a non-empty digit sequence.
    fn digits1(&mut self) {
        if let Some(rest) = self.i.strip_prefix(|c: char| c.is_ascii_digit()) {
            self.i = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        } else {
            self.errors.push((Expect::Digit, self.i));
        }
    }

    /// Decimal with optional exponent.
    fn num(&mut self) {
        self.trim(|c| c.is_ascii_digit());
        if let Some(i) = self.i.strip_prefix('.') {
            self.i = i;
            self.digits1();
        }
        if let Some(i) = self.i.strip_prefix(['e', 'E']) {
            self.i = i.strip_prefix(['+', '-']).unwrap_or(i);
            self.digits1();
        }
    }

    fn escape(&mut self) -> Option<StrPart<&'a str, Token<&'a str>>> {
        let mut chars = self.i.chars();
        let part = match chars.next() {
            Some(c @ ('\\' | '/' | '"')) => StrPart::Char(c),
            Some('b') => StrPart::Char('\x08'),
            Some('f') => StrPart::Char('\x0C'),
            Some('n') => StrPart::Char('\n'),
            Some('r') => StrPart::Char('\r'),
            Some('t') => StrPart::Char('\t'),
            Some('u') => {
                let invalid_at = |lex: &mut Self, pos| {
                    lex.i = pos;
                    lex.errors.push((Expect::Unicode, lex.i));
                    None
                };
                let mut hex = 0;
                let start_i = chars.as_str();
                for _ in 0..4 {
                    let cur_i = chars.as_str();
                    if let Some(digit) = chars.next().and_then(|c| c.to_digit(16)) {
                        hex = (hex << 4) + digit;
                    } else {
                        return invalid_at(self, cur_i);
                    }
                }
                match char::from_u32(hex) {
                    None => return invalid_at(self, start_i),
                    Some(c) => StrPart::Char(c),
                }
            }
            Some('(') => {
                let (full, block) = self.with_consumed(|lex| lex.block(')'));
                return Some(StrPart::Term(Token(full, block)));
            }
            Some(_) | None => {
                self.errors.push((Expect::Escape, self.i));
                return None;
            }
        };

        self.i = chars.as_str();
        Some(part)
    }

    /// Lex a (possibly interpolated) string.
    ///
    /// The input string has to start with '"'.
    fn str(&mut self) -> Tok<&'a str> {
        let start = self.take(1);
        let mut parts = Vec::new();

        loop {
            let s = self.consumed(0, |lex| lex.trim(|c| c != '\\' && c != '"'));
            if !s.is_empty() {
                parts.push(StrPart::Str(s));
            }
            match self.next() {
                Some('\\') => {
                    if let Some(part) = self.escape() {
                        parts.push(part);
                    }
                }
                // the trim above stops only before a backslash or a closing quote
                Some(_) => break,
                None => {
                    self.errors.push((Expect::Delim(start), self.i));
                    break;
                }
            }
        }
        Tok::Str(parts)
    }

    fn token(&mut self) -> Option<Token<&'a str>> {
        self.space();

        let hd_op = |c| "|=!<>+-*/%".contains(c);
        let tl_op = |c| hd_op(c) && c != '-';

        let mut chars = self.i.chars();
        let (s, tok) = match chars.next()? {
            'a'..='z' | 'A'..='Z' | '_' => (self.consumed(1, Self::mod_then_ident), Tok::Word),
            '$' => (self.consumed(1, Self::ident1), Tok::Var),
            '@' => (self.consumed(1, Self::ident1), Tok::Fmt),
            '0'..='9' => (self.consumed(1, Self::num), Tok::Num),
            c if hd_op(c) => (self.consumed(1, |lex| lex.trim(tl_op)), Tok::Sym),
            '.' => match chars.next() {
                Some('.') => (self.take(2), Tok::Sym),
                Some('a'..='z' | 'A'..='Z' | '_') => (self.consumed(2, Self::ident0), Tok::Sym),
                _ => (self.take(1), Tok::Sym),
            },
            ':' | ';' | ',' | '?' => (self.take(1), Tok::Sym),
            '"' => self.with_consumed(Self::str),
            '(' => self.with_consumed(|lex| lex.block(')')),
            '[' => self.with_consumed(|lex| lex.block(']')),
            '{' => self.with_consumed(|lex| lex.block('}')),
            _ => return None,
        };
        Some(Token(s, tok))
    }

    fn tokens(&mut self) -> Vec<Token<&'a str>> {
        std::iter::from_fn(|| self.token()).collect()
    }

    /// Lex a sequence of tokens that is surrounded by parentheses, curly braces, or brackets,
    /// which `close` closes.
    ///
    /// The input string has to start with the opening delimiter, either '(', '[', or '{'.
    ///
    /// A block nested deeper than [`MOST_DEPTH`] is an error, and ends the
    /// lexing: the parser, the compiler and the interpreter each recurse
    /// once a nesting, and the thread's stack is no deeper.
    fn block(&mut self, close: char) -> Tok<&'a str> {
        let open = self.take(1);
        if self.depth == MOST_DEPTH {
            self.errors.push((Expect::Shallower, open));
            self.i = &self.i[self.i.len()..];
            return Tok::Block(Vec::new());
        }
        self.depth += 1;
        let mut tokens = self.tokens();
        self.depth -= 1;

        self.space();
        if let Some(rest) = self.i.strip_prefix(close) {
            tokens.push(Token(&self.i[..1], Tok::Sym));
            self.i = rest;
        } else {
            self.errors.push((Expect::Delim(open), self.i));
        }
        Tok::Block(tokens)
    }
}

impl<'a> Token<&'a str> {
    /// Return the string slice corresponding to an optional token.
    ///
    /// If the token is not present, return an empty string slice starting at the end of `code`.
    pub(crate) fn opt_as_str(found: Option<&Self>, code: &'a str) -> &'a str {
        found.map_or(&code[code.len()..], Self::as_str)
    }

    /// Return the string slice corresponding to the token.
    pub(crate) fn as_str(&self) -> &'a str {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::Expect;

    /// Verifies: REQ-JQ-6. Technique: partition. Oracle: specification (a
    /// delimiter the lexer never opens is said to want its closing
    /// delimiter, and a filter nested past the depth the lexer reads to
    /// want shallower nesting).
    #[test]
    fn what_the_lexer_expects_is_said() {
        assert_eq!(Expect::Delim("<").as_str(), "closing delimiter");
        assert_eq!(Expect::Delim("\"").as_str(), "closing quote");
        assert_eq!(Expect::<&str>::Shallower.as_str(), "shallower nesting");
    }
}

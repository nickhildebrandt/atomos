// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/tokenizer.rs`; the message catalogue's look-up
//! cut, English only; its reader split by token kind and its tests split by
//! concern.
//!
//! The tokenizer of the Shell's language: it splits a script into its tokens -- words,
//! operators, redirections, separators, braces and comments -- each with its range in the
//! source and, where the text is malformed, the error and where it stands. A module of its own
//! because the parser, the highlighter, completion, `commandline`, `read` and `fish_indent` all
//! read a script through it, each with the options it needs.

use std::fmt;
use std::ops::Range;
use std::os::fd::RawFd;

use atomos_aosh_feature_flags::{FeatureFlag, feature_test};
use atomos_syscall::fs::OFlags;
use libc::{STDIN_FILENO, STDOUT_FILENO};

use crate::ast::unescape_keyword;
use crate::common::valid_var_name_char;
use crate::parse_constants::SOURCE_OFFSET_INVALID;
use crate::parser_keywords::parser_keywords_is_subcommand;
use crate::prelude::*;
use crate::redirection::RedirectionMode;

/// The kind of a token. The parser reads it into its own `ParseTokenType`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TokenType {
    /// Error reading token
    Error,
    /// String token
    String,
    /// Pipe token
    Pipe,
    /// && token
    AndAnd,
    /// || token
    OrOr,
    /// End token (semicolon or newline, not literal end)
    End,
    /// opening brace of a compound statement
    LeftBrace,
    /// closing brace of a compound statement
    RightBrace,
    /// redirection token
    Redirect,
    /// send job to bg token
    Background,
    /// comment token
    Comment,
}

/// What is wrong with the text of an error token (`TokenType::Error`), `None` for every other
/// token. The parser reports it with the message its conversion into a `WString` gives.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Error {
    /// No error: the token is well formed.
    None,
    /// A quote is opened and never closed.
    UnterminatedQuote,
    /// A command substitution's `(` is never closed.
    UnterminatedSubshell,
    /// A slice's `[` is never closed.
    UnterminatedSlice,
    /// A backslash ends the source, escaping nothing.
    UnterminatedEscape,
    /// A pipe from descriptor 0, standard input, which no command writes to.
    InvalidPipe,
    /// A `)` closes no open parenthesis.
    ClosingUnopenedSubshell,
    /// A `[` stands where no slice may.
    IllegalSlice,
    /// A `}` closes no open brace.
    ClosingUnopenedBrace,
    /// A brace expansion's `{` is never closed.
    UnterminatedBrace,

    // No errors for "unexpected slice closing" because ']' can be a command argument
    /// A `)` stands where a `}` is expected.
    UnexpectedPcloseWantedBclose,
    /// A `)` stands where a `]` is expected.
    UnexpectedPcloseWantedSclose,
    /// A `}` stands where a `)` is expected.
    UnexpectedBcloseWantedPclose,
    /// A `}` stands where a `]` is expected.
    UnexpectedBcloseWantedSclose,
}

/// A token: its kind, its range in the source and, for an error token, the error and where it
/// stands. Positions and lengths count characters and are kept in 32 bits, as fish keeps them.
#[derive(Debug)]
pub struct Tok {
    /// Where the token starts in the source.
    pub offset: u32,
    /// The token's length.
    pub length: u32,

    /// For an error token, where within the token the error stands; 0 is the token's start.
    pub error_offset_within_token: u32,
    /// For an error token, the length of the text the error covers.
    pub error_length: u32,

    /// For an error token, what is wrong; `Error::None` for every other token.
    pub error: Error,

    /// Whether a string token ends inside a brace expansion left open, which only a tokenizer
    /// that accepts unfinished tokens returns.
    pub is_unterminated_brace: bool,

    /// The token's kind.
    pub type_: TokenType,
}
// TODO static_assert(sizeof(Tok) <= 32, "Tok expected to be 32 bytes or less");

/// A pipe or a redirection, as read from the start of a token.
#[derive(Debug)]
pub struct PipeOrRedir {
    /// The redirected descriptor, or -1 on overflow. For the common pipe it is 1
    /// (`STDOUT_FILENO`); for `3>&1` it is 3.
    pub fd: i32,

    /// Whether this is a pipe (true) or a redirection (false).
    pub is_pipe: bool,

    /// The redirection's mode; ignored for a pipe.
    pub mode: RedirectionMode,

    /// Whether standard error is also duplicated onto standard output, as `&|`, `|&` and `&>`
    /// ask.
    pub stderr_merge: bool,

    /// The number of characters the pipe or redirection takes.
    pub consumed: usize,
}

/// The tokenizer's options, each set by name by the caller that needs it.
#[derive(Debug, Clone, Copy, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the five are independent options a caller sets by name, as fish's tokenizer flags are; no state or enum combines them"
)]
pub struct TokFlags {
    /// Accept incomplete parameters, i.e. parameters with mismatching parenthesis, etc. This is
    /// useful for tab-completion.
    pub accept_unfinished: bool,
    /// Do not remove comments. Useful for syntax highlighting.
    pub show_comments: bool,
    /// Return each newline following a newline or semicolon as a separate END.
    pub show_blank_lines: bool,
    /// Make an effort to continue after an error.
    pub continue_after_error: bool,
    /// Treat all tokens as arguments, disabling special handling at command-position.
    pub argument_list: bool,
}

const UNEXPECTED_CLOSING_CHAR: &wstr = L!("Unexpected '%c' found, expecting '%c'");

impl From<Error> for WString {
    fn from(error: Error) -> Self {
        match error {
            Error::None => L!("").into(),
            Error::UnterminatedQuote => {
                L!("Unexpected end of string, quotes are not balanced").into()
            }
            Error::UnterminatedSubshell => L!("Unexpected end of string, expecting ')'").into(),
            Error::UnterminatedSlice => {
                L!("Unexpected end of string, square brackets do not match").into()
            }
            Error::UnterminatedEscape => {
                L!("Unexpected end of string, incomplete escape sequence").into()
            }
            Error::InvalidPipe => L!("Cannot use stdin (fd 0) as pipe output").into(),
            Error::ClosingUnopenedSubshell => L!("Unexpected ')' for unopened parenthesis").into(),
            Error::IllegalSlice => L!("Unexpected '[' at this location").into(),
            Error::ClosingUnopenedBrace => L!("Unexpected '}' for unopened brace").into(),
            Error::UnterminatedBrace => {
                L!("Unexpected end of string, incomplete parameter expansion").into()
            }
            Error::UnexpectedPcloseWantedBclose => sprintf!(UNEXPECTED_CLOSING_CHAR, ')', '}'),
            Error::UnexpectedPcloseWantedSclose => sprintf!(UNEXPECTED_CLOSING_CHAR, ')', ']'),
            Error::UnexpectedBcloseWantedPclose => sprintf!(UNEXPECTED_CLOSING_CHAR, '}', ')'),
            Error::UnexpectedBcloseWantedSclose => sprintf!(UNEXPECTED_CLOSING_CHAR, '}', ']'),
        }
    }
}

impl atomos_aosh_printf::ToArg<'static> for Error {
    fn to_arg(self) -> atomos_aosh_printf::Arg<'static> {
        atomos_aosh_printf::Arg::WString(self.into())
    }
}

/// `value`, a position or a length in the source, in the 32 bits a token keeps it in
/// (`SourceOffset`, as fish keeps them).
///
/// # Panics
///
/// If `value` does not fit 32 bits: a token holds no position in a source of 2^32 characters or
/// more, and fish's own setters refuse it the same way.
fn narrowed(value: usize) -> u32 {
    u32::try_from(value).unwrap_or_else(|_| {
        panic!("a source position or length of {value} does not fit the 32 bits a token keeps")
    })
}

impl Tok {
    fn new(r#type: TokenType) -> Tok {
        Tok {
            offset: 0,
            length: 0,
            error_offset_within_token: narrowed(SOURCE_OFFSET_INVALID),
            error_length: 0,
            error: Error::None,
            is_unterminated_brace: false,
            type_: r#type,
        }
    }

    /// A token of `r#type` over `length` characters from `offset`.
    fn spanning(r#type: TokenType, offset: usize, length: usize) -> Tok {
        let mut result = Tok::new(r#type);
        result.set_offset(offset);
        result.set_length(length);
        result
    }

    /// Whether `location` lies within the token or right at its end, as completion and the line
    /// editor ask of the cursor.
    #[must_use]
    pub fn location_in_or_at_end_of_source_range(&self, location: usize) -> bool {
        self.offset() <= location && location - self.offset() <= self.length()
    }

    /// The token's text within `source`, the text it was read from.
    ///
    /// # Panics
    ///
    /// If the token's range lies beyond `source`.
    #[must_use]
    pub fn get_source<'source>(&self, source: &'source wstr) -> &'source wstr {
        &source[self.range()]
    }

    /// Sets where the token starts.
    ///
    /// # Panics
    ///
    /// If `value` does not fit the 32 bits a token keeps a position in.
    pub fn set_offset(&mut self, value: usize) {
        self.offset = narrowed(value);
    }

    /// Where the token starts, as an index into the source.
    #[must_use]
    pub fn offset(&self) -> usize {
        self.offset as usize
    }

    /// The token's length in characters.
    #[must_use]
    pub fn length(&self) -> usize {
        self.length as usize
    }

    /// Sets the token's length.
    ///
    /// # Panics
    ///
    /// If `value` does not fit the 32 bits a token keeps a length in.
    pub fn set_length(&mut self, value: usize) {
        self.length = narrowed(value);
    }

    /// Where the token ends: the index of the first character after it.
    #[must_use]
    pub fn end(&self) -> usize {
        self.offset() + self.length()
    }

    /// The token's range of indexes into the source.
    #[must_use]
    pub fn range(&self) -> Range<usize> {
        self.offset()..self.end()
    }

    /// Sets where within an error token its error stands.
    ///
    /// # Panics
    ///
    /// If `value` does not fit the 32 bits a token keeps a position in.
    pub fn set_error_offset_within_token(&mut self, value: usize) {
        self.error_offset_within_token = narrowed(value);
    }

    /// Where within an error token its error stands; 0 is the token's start.
    #[must_use]
    pub fn error_offset_within_token(&self) -> usize {
        self.error_offset_within_token as usize
    }

    /// The length of the text an error token's error covers.
    #[must_use]
    pub fn error_length(&self) -> usize {
        self.error_length as usize
    }

    /// Sets the length of the text an error token's error covers.
    ///
    /// # Panics
    ///
    /// If `value` does not fit the 32 bits a token keeps a length in.
    pub fn set_error_length(&mut self, value: usize) {
        self.error_length = narrowed(value);
    }
}

#[derive(Debug)]
struct BraceStatementParser {
    at_command_position: bool,
    // A double dash after `time` still leaves us at a command position.
    after_time: bool,
    unclosed_brace_statements: usize,
}

/// The tokenizer: an iterator over the tokens of one source.
pub struct Tokenizer<'c> {
    /// A pointer into the original string, showing where the next token begins.
    token_cursor: usize,
    /// The original string.
    text: &'c wstr,
    /// Whether we have additional tokens.
    has_next: bool,
    /// Parser state regarding brace statements. None if reading an argument list.
    brace_statement_parser: Option<BraceStatementParser>,
    /// The options the caller gave: whether incomplete tokens are accepted, comments and blank
    /// lines returned, and errors continued after.
    flags: TokFlags,
    /// Whether to continue the previous line after the comment.
    continue_line_after_comment: bool,
    /// Called on every quote change.
    on_quote_toggle: Option<&'c mut dyn FnMut(usize)>,
}

impl fmt::Debug for Tokenizer<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Tokenizer")
            .field("token_cursor", &self.token_cursor)
            .field("text", &self.text)
            .field("has_next", &self.has_next)
            .field("brace_statement_parser", &self.brace_statement_parser)
            .field("flags", &self.flags)
            .field(
                "continue_line_after_comment",
                &self.continue_line_after_comment,
            )
            .field("on_quote_toggle", &self.on_quote_toggle.is_some())
            .finish()
    }
}

impl<'c> Tokenizer<'c> {
    /// A tokenizer of `text`, which it borrows, with `flags`. `TokFlags::accept_unfinished`
    /// makes it accept incomplete tokens, such as a command substitution without its closing
    /// parenthesis, as valid tokens; `TokFlags::show_comments` makes it return comments as
    /// tokens.
    #[must_use]
    pub fn new(text: &'c wstr, flags: TokFlags) -> Self {
        Self::new_impl(text, flags, None)
    }

    /// A tokenizer as `new` makes it that also calls `on_quote_toggle` with the position of
    /// every quote that opens and one past every quote that closes, so that `fish_indent` leaves
    /// quoted text as it stands.
    pub fn with_quote_events(
        text: &'c wstr,
        flags: TokFlags,
        on_quote_toggle: &'c mut dyn FnMut(usize),
    ) -> Self {
        Self::new_impl(text, flags, Some(on_quote_toggle))
    }

    fn new_impl(
        text: &'c wstr,
        flags: TokFlags,
        on_quote_toggle: Option<&'c mut dyn FnMut(usize)>,
    ) -> Self {
        Tokenizer {
            token_cursor: 0,
            text,
            has_next: true,
            brace_statement_parser: (!flags.argument_list).then_some(BraceStatementParser {
                at_command_position: true,
                after_time: false,
                unclosed_brace_statements: 0,
            }),
            flags,
            continue_line_after_comment: false,
            on_quote_toggle,
        }
    }
}

impl Iterator for Tokenizer<'_> {
    type Item = Tok;

    fn next(&mut self) -> Option<Self::Item> {
        if !self.has_next {
            return None;
        }

        self.skip_blanks();
        if let Some(comment) = self.read_comments() {
            return Some(comment);
        }

        // We made it past the comments and ate any trailing newlines we wanted to ignore.
        self.continue_line_after_comment = false;
        let start_pos = self.token_cursor;

        let this_char = self.text.char_at(self.token_cursor);
        let next_char = self
            .text
            .as_char_slice()
            .get(self.token_cursor + 1)
            .copied();
        let mut at_command_position = false;
        let mut after_time = false;
        let token = match this_char {
            '\0' => {
                self.has_next = false;
                None
            }
            '\r' | '\n' | ';' => {
                at_command_position = true;
                Some(self.read_end(start_pos))
            }
            '{' if self
                .brace_statement_parser
                .as_ref()
                .is_some_and(|parser| parser.at_command_position) =>
            {
                if let Some(parser) = self.brace_statement_parser.as_mut() {
                    parser.unclosed_brace_statements += 1;
                }
                self.token_cursor += 1;
                at_command_position = true;
                Some(Tok::spanning(TokenType::LeftBrace, start_pos, 1))
            }
            '}' => match self.read_right_brace(start_pos) {
                Ok(token) => Some(token),
                Err(error) => return Some(error),
            },
            '&' => {
                let (token, command_follows) = self.read_ampersand(start_pos, next_char);
                at_command_position = command_follows;
                Some(token)
            }
            '|' => {
                at_command_position = true;
                Some(self.read_bar(start_pos, next_char))
            }
            // There's some duplication with the code in the default case below. The key
            // difference here is that these are never read as a string: a `>` or `<` always
            // begins a redirection.
            '>' | '<' => Some(self.read_redirection(start_pos)),
            _ => {
                // Maybe a redirection like '2>&1', maybe a pipe like 2>|, maybe just a string.
                let redir_or_pipe = if this_char.is_ascii_digit() {
                    PipeOrRedir::try_from(&self.text[self.token_cursor..]).ok()
                } else {
                    None
                };

                if let Some(redir_or_pipe) = redir_or_pipe {
                    let (token, command_follows) =
                        self.read_numbered_redirection(start_pos, &redir_or_pipe);
                    at_command_position = command_follows;
                    Some(token)
                } else {
                    // Not a redirection or pipe, so just a string.
                    let s = self.read_string();
                    at_command_position =
                        self.brace_statement_parser.as_ref().is_some_and(|parser| {
                            if !parser.at_command_position {
                                return false;
                            }
                            let text = self.text_of(&s);
                            let keyword = unescape_keyword(TokenType::String, text);
                            after_time = keyword.as_ref() == "time";
                            parser_keywords_is_subcommand(&keyword)
                                || variable_assignment_equals_pos(text).is_some()
                                || (parser.after_time && text == "--")
                        });
                    Some(s)
                }
            }
        };
        if let Some(parser) = self.brace_statement_parser.as_mut() {
            parser.after_time = after_time;
            parser.at_command_position = at_command_position;
        }
        token
    }
}

/// Test if a character is whitespace. Differs from iswspace in that it does not consider a
/// newline to be whitespace.
fn iswspace_not_nl(c: char) -> bool {
    match c {
        ' ' | '\t' | '\r' => true,
        '\n' => false,
        _ => c.is_whitespace(),
    }
}

impl Tokenizer<'_> {
    /// Returns the text of a token, as a string.
    #[must_use]
    pub fn text_of(&self, tok: &Tok) -> &wstr {
        tok.get_source(self.text)
    }

    /// Consumes non-newline whitespace before a token. An escaped newline is marked and
    /// continued past.
    fn skip_blanks(&mut self) {
        loop {
            let i = self.token_cursor;
            if self.text.get(i..i + 2) == Some(L!("\\\n")) {
                self.token_cursor += 2;
                self.continue_line_after_comment = true;
            } else if i < self.text.len() && iswspace_not_nl(self.text.char_at(i)) {
                self.token_cursor += 1;
            } else {
                break;
            }
        }
    }

    /// Walks over the comments at the cursor and the blanks after each; returns the first as a
    /// token if comments are shown.
    fn read_comments(&mut self) -> Option<Tok> {
        while self.text.char_at(self.token_cursor) == '#' {
            // We have a comment, walk over the comment.
            let comment_start = self.token_cursor;
            self.token_cursor = comment_end(self.text, self.token_cursor);
            let comment_len = self.token_cursor - comment_start;

            // If we are going to continue after the comment, skip any trailing newline.
            if self.text.as_char_slice().get(self.token_cursor) == Some(&'\n')
                && self.continue_line_after_comment
            {
                self.token_cursor += 1;
            }

            // Maybe return the comment.
            if self.flags.show_comments {
                return Some(Tok::spanning(
                    TokenType::Comment,
                    comment_start,
                    comment_len,
                ));
            }

            while self.token_cursor < self.text.len()
                && iswspace_not_nl(self.text.char_at(self.token_cursor))
            {
                self.token_cursor += 1;
            }
        }
        None
    }

    /// Reads an end token -- a newline, a carriage return or a semicolon at `start` -- and,
    /// unless blank lines are shown, the newlines and blanks after it.
    fn read_end(&mut self, start: usize) -> Tok {
        let result = Tok::spanning(TokenType::End, start, 1);
        self.token_cursor += 1;
        // Hack: when we get a newline, swallow as many as we can. This compresses multiple
        // subsequent newlines into a single one.
        if !self.flags.show_blank_lines {
            while self.token_cursor < self.text.len() {
                let c = self.text.char_at(self.token_cursor);
                if c != '\n' && c != '\r' && c != ' ' && c != '\t' {
                    break;
                }
                self.token_cursor += 1;
            }
        }
        result
    }

    /// Reads the `}` at `start` that closes a brace statement; `Err` holds the error token of
    /// one that closes none.
    fn read_right_brace(&mut self, start: usize) -> Result<Tok, Tok> {
        match self.brace_statement_parser.as_mut() {
            Some(parser) if parser.unclosed_brace_statements != 0 => {
                parser.unclosed_brace_statements -= 1;
            }
            _ => {
                return Err(self.call_error(
                    Error::ClosingUnopenedBrace,
                    self.token_cursor,
                    self.token_cursor,
                    Some(1),
                    1,
                ));
            }
        }
        self.token_cursor += 1;
        Ok(Tok::spanning(TokenType::RightBrace, start, 1))
    }

    /// Reads the token an `&` at `start` begins -- `&&`, `&>`, `&|` or `&` alone -- and whether
    /// a command follows it.
    fn read_ampersand(&mut self, start: usize, next_char: Option<char>) -> (Tok, bool) {
        if next_char == Some('&') {
            // && is and.
            self.token_cursor += 2;
            (Tok::spanning(TokenType::AndAnd, start, 2), true)
        } else if next_char == Some('>') || next_char == Some('|') {
            // &> and &| redirect both stdout and stderr.
            let Ok(redir) = PipeOrRedir::try_from(&self.text[self.token_cursor..]) else {
                unreachable!("an `&>` or `&|` is always read as a redirection or a pipe");
            };
            self.token_cursor += redir.consumed;
            (
                Tok::spanning(redir.token_type(), start, redir.consumed),
                next_char == Some('|'),
            )
        } else {
            self.token_cursor += 1;
            (Tok::spanning(TokenType::Background, start, 1), true)
        }
    }

    /// Reads the token a `|` at `start` begins: `||` or a pipe.
    fn read_bar(&mut self, start: usize, next_char: Option<char>) -> Tok {
        if next_char == Some('|') {
            // || is or.
            self.token_cursor += 2;
            Tok::spanning(TokenType::OrOr, start, 2)
        } else {
            let Ok(pipe) = PipeOrRedir::try_from(&self.text[self.token_cursor..]) else {
                unreachable!("a `|` not followed by another is always read as a pipe");
            };
            self.token_cursor += pipe.consumed;
            Tok::spanning(pipe.token_type(), start, pipe.consumed)
        }
    }

    /// Reads the redirection a `>` or `<` at `start` begins. With no digits before it, it
    /// redirects standard output or input, whose descriptor cannot overflow: fish's error
    /// arms here, for a negative descriptor and for no redirection at all, never ran and are
    /// gone (a descriptor that overflows is read by `read_numbered_redirection`).
    fn read_redirection(&mut self, start: usize) -> Tok {
        let Ok(redirection) = PipeOrRedir::try_from(&self.text[self.token_cursor..]) else {
            unreachable!("a `>` or `<` always begins a redirection");
        };
        self.token_cursor += redirection.consumed;
        Tok::spanning(redirection.token_type(), start, redirection.consumed)
    }

    /// Reads `redir_or_pipe`, a redirection or pipe that starts with its descriptor at `start`,
    /// and whether a command follows it.
    fn read_numbered_redirection(
        &mut self,
        start: usize,
        redir_or_pipe: &PipeOrRedir,
    ) -> (Tok, bool) {
        // It looks like a redirection or a pipe. But we don't support piping fd 0. Note that fd
        // 0 may be -1, indicating overflow; but we don't treat that as a tokenizer error.
        if redir_or_pipe.is_pipe && redir_or_pipe.fd == 0 {
            let error = self.call_error(
                Error::InvalidPipe,
                start,
                start,
                Some(redir_or_pipe.consumed),
                redir_or_pipe.consumed,
            );
            (error, false)
        } else {
            self.token_cursor += redir_or_pipe.consumed;
            (
                Tok::spanning(redir_or_pipe.token_type(), start, redir_or_pipe.consumed),
                redir_or_pipe.is_pipe,
            )
        }
    }

    /// Return an error token and mark that we no longer have a next token.
    fn call_error(
        &mut self,
        error_type: Error,
        token_start: usize,
        error_loc: usize,
        token_length: Option<usize>,
        error_len: usize,
    ) -> Tok {
        assert_ne!(error_type, Error::None, "Error::None passed to call_error");
        assert!(error_loc >= token_start, "Invalid error location");
        assert!(self.token_cursor >= token_start, "Invalid buff location");

        // If continue_after_error is set and we have a real token length, then skip past it.
        // Otherwise give up.
        match token_length {
            Some(token_length) if self.flags.continue_after_error => {
                assert!(
                    self.token_cursor < error_loc + token_length,
                    "Unable to continue past error"
                );
                self.token_cursor = error_loc + token_length;
            }
            _ => self.has_next = false,
        }

        Tok {
            offset: narrowed(token_start),
            length: narrowed(token_length.unwrap_or(self.token_cursor - token_start)),
            error_offset_within_token: narrowed(error_loc - token_start),
            error_length: narrowed(error_len),
            error: error_type,
            is_unterminated_brace: false,
            type_: TokenType::Error,
        }
    }
}

/// What a string token expects closed, innermost last.
#[derive(Debug, PartialEq)]
enum Expecting {
    Paren,
    Brace,
    Slice,
}

/// A command substitution opened inside double quotes, whose `)` reopens the quotes.
struct QuotedSubstitution {
    /// Where the double quote the substitution interrupts stands.
    quote_location: usize,
    /// How many parentheses were open when it began: its index among them.
    subst_depth: usize,
}

/// What a string token holds open while it is read, with where each opener stands.
#[derive(Default)]
struct Nesting {
    paren_offsets: Vec<usize>,
    brace_offsets: Vec<usize>,
    slice_offsets: Vec<usize>,
    expecting: Vec<Expecting>,
    quoted_substitutions: Vec<QuotedSubstitution>,
}

impl Nesting {
    /// Where the innermost opener left unclosed stands, and its error, if one is.
    fn unterminated(&self) -> Option<(usize, Error)> {
        let (offsets, error) = match self.expecting.last()? {
            Expecting::Paren => (&self.paren_offsets, Error::UnterminatedSubshell),
            Expecting::Brace => (&self.brace_offsets, Error::UnterminatedBrace),
            Expecting::Slice => (&self.slice_offsets, Error::UnterminatedSlice),
        };
        let Some(&offset) = offsets.last() else {
            unreachable!("every opener expected is pushed and popped with its offset");
        };
        Some((offset, error))
    }

    /// Where the double quote stands of the quoted command substitution the `)` just read
    /// closes, which is taken off the list; `None` if it closes none.
    fn closed_quoted_substitution(&mut self) -> Option<usize> {
        if self
            .quoted_substitutions
            .last()
            .is_some_and(|substitution| substitution.subst_depth == self.paren_offsets.len())
        {
            self.quoted_substitutions
                .pop()
                .map(|substitution| substitution.quote_location)
        } else {
            None
        }
    }
}

/// What one character of a string token leaves `read_string` to do.
enum Step {
    /// Go on to the next character.
    Continue,
    /// End the token at the cursor.
    Stop,
    /// Return this error token.
    Fail(Tok),
}

impl Tokenizer<'_> {
    /// Read the next token as a string.
    fn read_string(&mut self) -> Tok {
        let mut nesting = Nesting::default();
        let buff_start = self.token_cursor;
        let mut is_token_begin = true;

        while self.token_cursor != self.text.len() {
            let c = self.text.char_at(self.token_cursor);
            match self.read_string_character(c, buff_start, is_token_begin, &mut nesting) {
                Step::Continue => {}
                Step::Stop => break,
                Step::Fail(error) => return error,
            }

            let next = self
                .text
                .as_char_slice()
                .get(self.token_cursor + 1)
                .copied();
            is_token_begin = is_token_delimiter(c, next);
            self.token_cursor += 1;
        }

        // These are all "unterminated", so the only char we can mark as an error
        // is the opener (the closing char could be anywhere!)
        if !self.flags.accept_unfinished
            && let Some((offset, error)) = nesting.unterminated()
        {
            return self.call_error(error, buff_start, offset, None, 1);
        }

        let mut result = Tok::new(TokenType::String);
        result.set_offset(buff_start);
        result.set_length(self.token_cursor - buff_start);
        result.is_unterminated_brace = nesting.expecting.contains(&Expecting::Brace);
        result
    }

    /// Reads `c`, the character of a string token at the cursor, moving the cursor to the last
    /// character it takes (`read_string` moves past it).
    fn read_string_character(
        &mut self,
        c: char,
        buff_start: usize,
        is_token_begin: bool,
        nesting: &mut Nesting,
    ) -> Step {
        match c {
            // Early exit optimization in case the character is just a letter,
            // which has no special meaning to the tokenizer, i.e. the same mode continues.
            _ if myal(c) => Step::Continue,
            // Now proceed with the evaluation of the token, first checking to see if the token
            // has been explicitly ignored (escaped).
            '\\' => self.read_string_escape(),
            '#' if is_token_begin => {
                self.token_cursor = comment_end(self.text, self.token_cursor) - 1;
                Step::Continue
            }
            '(' => {
                nesting.paren_offsets.push(self.token_cursor);
                nesting.expecting.push(Expecting::Paren);
                Step::Continue
            }
            '{' => {
                nesting.brace_offsets.push(self.token_cursor);
                nesting.expecting.push(Expecting::Brace);
                Step::Continue
            }
            ')' => self.close_parenthesis(buff_start, nesting),
            '}' => self.close_brace(nesting),
            '[' => {
                // A `[` at the token's start is allowed, so that the test operator `[` can be
                // used as the head of a command.
                if self.token_cursor != buff_start {
                    nesting.slice_offsets.push(self.token_cursor);
                    nesting.expecting.push(Expecting::Slice);
                }
                Step::Continue
            }
            // Only process a closing bracket if we are expecting one, i.e. we don't have
            // any unclosed paren or brace since the opening of the slice. If we do, consider
            // the bracket to be a parameter, e.g. last parameter to `[` test alias,
            // e.g. `echo $argv[([ $x -eq $y ])]`
            ']' if nesting.expecting.last() == Some(&Expecting::Slice) => {
                nesting.slice_offsets.pop();
                nesting.expecting.pop();
                Step::Continue
            }
            '\'' | '"' => self.open_string_quote(c, buff_start, nesting),
            _ if nesting.expecting.is_empty()
                && !tok_is_string_character(
                    c,
                    self.text
                        .as_char_slice()
                        .get(self.token_cursor + 1)
                        .copied(),
                ) =>
            {
                Step::Stop
            }
            _ => Step::Continue,
        }
    }

    /// Reads a backslash, which escapes the character after it; one that ends the source is an
    /// unterminated escape unless unfinished tokens are accepted.
    fn read_string_escape(&mut self) -> Step {
        if self.token_cursor + 1 < self.text.len() {
            self.token_cursor += 1;
        } else if !self.flags.accept_unfinished {
            return Step::Fail(self.call_error(
                Error::UnterminatedEscape,
                self.token_cursor,
                self.token_cursor,
                None,
                1,
            ));
        }
        Step::Continue
    }

    /// Reads a `)`, which closes a command substitution and, if the substitution stood inside
    /// double quotes, reopens them.
    fn close_parenthesis(&mut self, buff_start: usize, nesting: &mut Nesting) -> Step {
        let error = match nesting.expecting.pop() {
            Some(Expecting::Paren) => {
                nesting.paren_offsets.pop();
                None
            }
            Some(Expecting::Brace) => Some(Error::UnexpectedPcloseWantedBclose),
            Some(Expecting::Slice) => Some(Error::UnexpectedPcloseWantedSclose),
            None => Some(Error::ClosingUnopenedSubshell),
        };
        if let Some(error) = error {
            return Step::Fail(self.call_error(
                error,
                self.token_cursor,
                self.token_cursor,
                Some(1),
                1,
            ));
        }
        // Check if the ) completed a quoted command substitution.
        if let Some(quote_location) = nesting.closed_quoted_substitution() {
            // The "$(" part of a quoted command substitution closes double quotes. To keep
            // quotes balanced, act as if there was an invisible double quote after the ")".
            if self.open_quote(nesting, '"', quote_location).is_err() {
                if !self.flags.accept_unfinished {
                    return Step::Fail(self.call_error(
                        Error::UnterminatedQuote,
                        buff_start,
                        quote_location,
                        None,
                        0,
                    ));
                }
                return Step::Stop;
            }
        }
        Step::Continue
    }

    /// Reads a `}`, which closes a brace expansion, or ends the token where none is open.
    fn close_brace(&mut self, nesting: &mut Nesting) -> Step {
        let error = match nesting.expecting.pop() {
            Some(Expecting::Brace) => {
                nesting.brace_offsets.pop();
                return Step::Continue;
            }
            Some(Expecting::Paren) => Error::UnexpectedBcloseWantedPclose,
            Some(Expecting::Slice) => Error::UnexpectedBcloseWantedSclose,
            // Let the caller throw an error.
            None => return Step::Stop,
        };
        Step::Fail(self.call_error(error, self.token_cursor, self.token_cursor, Some(1), 1))
    }

    /// Reads the quote `quote` at the cursor through to its closing quote.
    fn open_string_quote(&mut self, quote: char, buff_start: usize, nesting: &mut Nesting) -> Step {
        if let Err(error_loc) = self.open_quote(nesting, quote, self.token_cursor) {
            if !self.flags.accept_unfinished {
                return Step::Fail(self.call_error(
                    Error::UnterminatedQuote,
                    buff_start,
                    error_loc,
                    None,
                    1,
                ));
            }
            return Step::Stop;
        }
        Step::Continue
    }

    /// Moves the cursor from the quote at it to the quote that closes it, or to the `$(` that
    /// interrupts a double quote (noting the substitution, opened inside the quote at
    /// `quote_location`), calling the quote callback at both ends. `Err` holds where the quote
    /// opens when nothing closes it; the cursor is then at the source's end.
    fn open_quote(
        &mut self,
        nesting: &mut Nesting,
        quote: char,
        quote_location: usize,
    ) -> Result<(), usize> {
        if let Some(callback) = self.on_quote_toggle.as_mut() {
            callback(self.token_cursor);
        }
        if let Some(end) = quote_end(self.text, self.token_cursor, quote) {
            let mut one_past_end = end + 1;
            if self.text.char_at(end) == '$' {
                one_past_end = end;
                nesting.quoted_substitutions.push(QuotedSubstitution {
                    quote_location,
                    subst_depth: nesting.paren_offsets.len(),
                });
            }
            self.token_cursor = end;
            if let Some(callback) = self.on_quote_toggle.as_mut() {
                callback(one_past_end);
            }
            Ok(())
        } else {
            let error_loc = self.token_cursor;
            self.token_cursor = self.text.len();
            Err(error_loc)
        }
    }
}

/// Where the quote `quote` opened at `pos` in `s` is closed, or, for a double quote, where a
/// `$(` interrupts it; `None` if nothing closes it. A backslash escapes the character after it.
#[must_use]
pub fn quote_end(s: &wstr, mut pos: usize, quote: char) -> Option<usize> {
    loop {
        pos += 1;

        let c = s.try_char_at(pos)?;
        if c == '\\' {
            pos += 1;
        } else if c == quote ||
                // Command substitutions also end a double quoted string.  This is how we
                // support command substitutions inside double quotes.
                (quote == '"' && c == '$' && s.as_char_slice().get(pos+1) == Some(&'('))
        {
            return Some(pos);
        }
    }
}

/// Where the comment that starts at `pos` in `s` ends: at the newline after it, or at the end
/// of `s`.
#[must_use]
pub fn comment_end(s: &wstr, mut pos: usize) -> usize {
    loop {
        pos += 1;
        if pos == s.len() || s.char_at(pos) == '\n' {
            return pos;
        }
    }
}

/// Tests if this character can be a part of a string. Hash (#) starts a comment if it's the first
/// character in a token; otherwise it is considered a string character. See
/// fish-shell issue 953.
#[must_use]
pub fn tok_is_string_character(c: char, next: Option<char>) -> bool {
    match c {
        // Unconditional separators.
        '\0' | ' ' | '\n' | '|' | '\t' | ';' | '\r' | '<' | '>' => false,
        '&' => {
            if feature_test(FeatureFlag::AmpersandNoBgInToken) {
                // Unlike in other shells, '&' is not special if followed by a string character.
                next.is_some_and(|nc| tok_is_string_character(nc, None))
            } else {
                false
            }
        }
        _ => true,
    }
}

/// Quick test to catch the most common 'non-magical' characters, makes `read_string` slightly
/// faster by adding a fast path for the most common characters. This is obviously not a suitable
/// replacement for iswalpha.
fn myal(c: char) -> bool {
    c.is_ascii_alphabetic()
}

/// Tests if this character can delimit tokens.
#[must_use]
pub fn is_token_delimiter(c: char, next: Option<char>) -> bool {
    c == '(' || !tok_is_string_character(c, next)
}

/// Return the first token from the string, skipping variable assignments like A=B.
#[must_use]
pub fn tok_command(source: &wstr) -> WString {
    let mut t = Tokenizer::new(source, TokFlags::default());
    while let Some(token) = t.next() {
        if token.type_ != TokenType::String {
            return WString::new();
        }
        let text = t.text_of(&token);
        if variable_assignment_equals_pos(text).is_some() {
            continue;
        }
        return text.to_owned();
    }
    WString::new()
}

/// Takes `c` at `*cursor` in `buff` if it stands there, and says whether it did.
fn try_consume(buff: &wstr, cursor: &mut usize, c: char) -> bool {
    if buff.char_at(*cursor) == c {
        *cursor += 1;
        true
    } else {
        false
    }
}

/// Takes `c` at `*cursor` in `buff`, where the caller has seen it stand.
fn consume(buff: &wstr, cursor: &mut usize, c: char) {
    assert_eq!(buff.char_at(*cursor), c, "Failed to consume char");
    *cursor += 1;
}

/// The descriptor `fd_buff` names, or `default` where it names none.
fn explicit_fd(fd_buff: &wstr, default: RawFd) -> RawFd {
    if fd_buff.is_empty() {
        default
    } else {
        parse_fd(fd_buff)
    }
}

/// Reads the rest of a redirection or pipe whose `>` stands at `*cursor` in `buff`, after the
/// descriptor `fd_buff` names, if any.
fn read_output(buff: &wstr, cursor: &mut usize, fd_buff: &wstr, result: &mut PipeOrRedir) {
    consume(buff, cursor, '>');
    if try_consume(buff, cursor, '>') {
        result.mode = RedirectionMode::Append;
    }
    if try_consume(buff, cursor, '|') {
        // Note we differ from bash here.
        // Consider `echo foo 2>| bar`
        // In fish, this is a *pipe*. Run bar as a command and attach foo's stderr to bar's
        // stdin, while leaving stdout as tty.
        // In bash, this is a *redirection* to bar as a file. It is like > but ignores
        // noclobber.
        result.is_pipe = true;
        result.fd = explicit_fd(fd_buff, STDOUT_FILENO); // like 2>| or >|
    } else if try_consume(buff, cursor, '&') {
        // This is a redirection to an fd.
        // Note that we allow ">>&", but it's still just writing to the fd - "appending" to
        // it doesn't make sense.
        result.mode = RedirectionMode::Fd;
        result.fd = explicit_fd(fd_buff, STDOUT_FILENO); // like 1>&2 or >&2
    } else {
        // This is a redirection to a file.
        result.fd = explicit_fd(fd_buff, STDOUT_FILENO); // like 1> file.txt or > file.txt
        if result.mode != RedirectionMode::Append {
            result.mode = RedirectionMode::Overwrite;
        }
        // Note 'echo abc >>? file' is valid: it means append and noclobber.
        // But here "noclobber" means the file must not exist, so appending
        // can be ignored.
        if try_consume(buff, cursor, '?') {
            result.mode = RedirectionMode::NoClob;
        }
    }
}

/// Reads the rest of a redirection whose `<` stands at `*cursor` in `buff`, after the
/// descriptor `fd_buff` names, if any.
fn read_input(buff: &wstr, cursor: &mut usize, fd_buff: &wstr, result: &mut PipeOrRedir) {
    consume(buff, cursor, '<');
    if try_consume(buff, cursor, '&') {
        result.mode = RedirectionMode::Fd;
    } else if try_consume(buff, cursor, '?') {
        // <? foo try-input redirection (uses /dev/null if file can't be used).
        result.mode = RedirectionMode::TryInput;
    } else {
        result.mode = RedirectionMode::Input;
    }
    // like 1<&3, <&3, 1< /tmp/file.txt or < /tmp/file.txt
    result.fd = explicit_fd(fd_buff, STDIN_FILENO);
}

/// Reads the rest of a pipe or redirection whose `&` stands at `*cursor` in `buff`: `&|`,
/// `&>`, `&>>`, `&>?` or `&>>?`. `Err` if none follows the `&`.
fn read_merged(buff: &wstr, cursor: &mut usize, result: &mut PipeOrRedir) -> Result<(), ()> {
    consume(buff, cursor, '&');
    if try_consume(buff, cursor, '|') {
        // &| is pipe with stderr merge.
        result.fd = STDOUT_FILENO;
        result.is_pipe = true;
        result.stderr_merge = true;
    } else if try_consume(buff, cursor, '>') {
        result.fd = STDOUT_FILENO;
        result.stderr_merge = true;
        result.mode = RedirectionMode::Overwrite;
        if try_consume(buff, cursor, '>') {
            result.mode = RedirectionMode::Append; // like &>>
        }
        if try_consume(buff, cursor, '?') {
            result.mode = RedirectionMode::NoClob; // like &>? or &>>?
        }
    } else {
        return Err(());
    }
    Ok(())
}

impl TryFrom<&wstr> for PipeOrRedir {
    type Error = ();

    /// Examples of supported syntaxes.
    ///    Note we are only responsible for parsing the redirection part, not 'cmd' or 'file'.
    ///
    /// ```text
    ///     cmd | cmd        normal pipe
    ///     cmd &| cmd       normal pipe plus stderr-merge
    ///     cmd >| cmd       pipe with explicit fd
    ///     cmd 2>| cmd      pipe with explicit fd
    ///     cmd < file       stdin redirection
    ///     cmd > file       redirection
    ///     cmd >> file      appending redirection
    ///     cmd >? file      noclobber redirection
    ///     cmd >>? file     appending noclobber redirection
    ///     cmd 2> file      file redirection with explicit fd
    ///     cmd >&2          fd redirection with no explicit src fd (stdout is used)
    ///     cmd 1>&2         fd redirection with an explicit src fd
    ///     cmd <&2          fd redirection with no explicit src fd (stdin is used)
    ///     cmd 3<&0         fd redirection with an explicit src fd
    ///     cmd &> file      redirection with stderr merge
    ///     cmd ^ file       caret (stderr) redirection, perhaps disabled via feature flags
    ///     cmd ^^ file      caret (stderr) redirection, perhaps disabled via feature flags
    /// ```
    fn try_from(buff: &wstr) -> Result<PipeOrRedir, ()> {
        // Extract a range of leading fd.
        let mut cursor = buff.chars().take_while(char::is_ascii_digit).count();
        let fd_buff = &buff[..cursor];

        let mut result = PipeOrRedir {
            fd: -1,
            is_pipe: false,
            mode: RedirectionMode::Overwrite,
            stderr_merge: false,
            consumed: 0,
        };
        match buff.char_at(cursor) {
            '|' => {
                if !fd_buff.is_empty() {
                    // Like 123|
                    return Err(());
                }
                consume(buff, &mut cursor, '|');
                assert_ne!(
                    buff.char_at(cursor),
                    '|',
                    "|| passed as redirection, this should have been handled as 'or' by the caller"
                );
                result.fd = STDOUT_FILENO;
                result.is_pipe = true;
                result.stderr_merge = try_consume(buff, &mut cursor, '&');
            }
            '>' => read_output(buff, &mut cursor, fd_buff, &mut result),
            '<' => read_input(buff, &mut cursor, fd_buff, &mut result),
            '&' => read_merged(buff, &mut cursor, &mut result)?,
            _ => {
                // Not a redirection.
                return Err(());
            }
        }

        result.consumed = cursor;
        assert!(
            result.consumed > 0,
            "Should have consumed at least one character on success"
        );
        Ok(result)
    }
}

impl PipeOrRedir {
    /// Return the oflags (as in open(2)) for this redirection.
    #[must_use]
    pub fn oflags(&self) -> Option<OFlags> {
        self.mode.oflags()
    }

    /// Whether the redirection is "valid", which means only that its source descriptor did not
    /// overflow: `99999999999>` is invalid.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.fd >= 0
    }

    /// The token type for this pipe or redirection.
    #[must_use]
    pub fn token_type(&self) -> TokenType {
        if self.is_pipe {
            TokenType::Pipe
        } else {
            TokenType::Redirect
        }
    }
}

// Parse an fd from the non-empty string [start, end), all of which are digits.
// Return the fd, or -1 on overflow.
fn parse_fd(s: &wstr) -> RawFd {
    assert!(
        !s.is_empty(),
        "a descriptor is read from at least one digit"
    );
    let digits: String = s
        .chars()
        .inspect(|c| assert!(c.is_ascii_digit(), "a descriptor is read from digits alone"))
        .collect();
    digits.parse().unwrap_or(-1)
}

/// The position of the equal sign in a variable assignment like foo=bar.
///
/// Return the location of the equals sign, or none if the string does
/// not look like a variable assignment like FOO=bar.  The detection
/// works similar as in some POSIX shells: only letters and numbers are
/// allowed on the left hand side, no quotes or escaping.
#[must_use]
pub fn variable_assignment_equals_pos(txt: &wstr) -> Option<usize> {
    let mut found_potential_variable = false;

    // TODO bracket indexing
    for (i, c) in txt.chars().enumerate() {
        if found_potential_variable {
            if c == '=' {
                return Some(i);
            }
            if !valid_var_name_char(c) {
                return None;
            }
        } else {
            if !valid_var_name_char(c) {
                return None;
            }
            found_potential_variable = true;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    mod tokens {
        use crate::prelude::*;
        use crate::tokenizer::{TokFlags, TokenType, Tokenizer};

        /// The type and the text of each token of `source`, read with `flags`.
        fn read(source: &wstr, flags: TokFlags) -> Vec<(TokenType, String)> {
            let mut tokenizer = Tokenizer::new(source, flags);
            let mut tokens = Vec::new();
            while let Some(token) = tokenizer.next() {
                tokens.push((token.type_, tokenizer.text_of(&token).to_string()));
            }
            tokens
        }

        /// Verifies: REQ-SHELL-4. Technique: partition. Oracle: specification.
        ///
        /// A quoted word and an escaped space stay one word with their quotes and escapes; a
        /// comment runs to the end of its line, a token where comments are asked for and
        /// skipped otherwise; a newline and a `;` each end a job (`doc_src/language.rst`,
        /// "Quotes", "Escaping characters", "Comments" and "Separating commands").
        #[test]
        fn words_comments_and_separators_read_as_the_language_says() {
            let source = L!("echo 'a b' c\\ d # a note\nx;y");
            let word = |text: &str| (TokenType::String, text.to_owned());
            let end = |text: &str| (TokenType::End, text.to_owned());
            let comment = (TokenType::Comment, "# a note".to_owned());
            let shown = TokFlags {
                show_comments: true,
                ..TokFlags::default()
            };
            assert_eq!(
                read(source, shown),
                [
                    word("echo"),
                    word("'a b'"),
                    word("c\\ d"),
                    comment,
                    end("\n"),
                    word("x"),
                    end(";"),
                    word("y"),
                ]
            );
            assert_eq!(
                read(source, TokFlags::default()),
                [
                    word("echo"),
                    word("'a b'"),
                    word("c\\ d"),
                    end("\n"),
                    word("x"),
                    end(";"),
                    word("y"),
                ]
            );
        }

        /// Verifies: REQ-SHELL-4. Technique: partition. Oracle: reference.
        ///
        /// Words apart by a space are two string tokens, each with its offset and length (fish
        /// 4.10.0's own test's expectations).
        #[test]
        fn words_apart_by_a_space_are_two_string_tokens() {
            let s = L!("alpha beta");
            let mut t = Tokenizer::new(s, TokFlags::default());

            let token = t.next(); // alpha
            assert!(token.is_some());
            let token = token.unwrap();
            assert_eq!(token.type_, TokenType::String);
            assert_eq!(token.length, 5);
            assert_eq!(t.text_of(&token), "alpha");

            let token = t.next(); // beta
            assert!(token.is_some());
            let token = token.unwrap();
            assert_eq!(token.type_, TokenType::String);
            assert_eq!(token.offset, 6);
            assert_eq!(token.length, 4);
            assert_eq!(t.text_of(&token), "beta");

            assert!(t.next().is_none());
        }

        /// Verifies: REQ-SHELL-4. Technique: partition. Oracle: reference.
        ///
        /// A `{` at a command's position is a token of its own, whatever follows it (fish
        /// 4.10.0's own test's expectations).
        #[test]
        fn a_brace_at_command_position_is_a_token_of_its_own() {
            {
                let s = L!("{ echo");
                let mut t = Tokenizer::new(s, TokFlags::default());

                let token = t.next(); // {
                assert!(token.is_some());
                let token = token.unwrap();
                assert_eq!(token.type_, TokenType::LeftBrace);
                assert_eq!(token.length, 1);
                assert_eq!(t.text_of(&token), "{");

                let token = t.next(); // echo
                assert!(token.is_some());
                let token = token.unwrap();
                assert_eq!(token.type_, TokenType::String);
                assert_eq!(token.offset, 2);
                assert_eq!(token.length, 4);
                assert_eq!(t.text_of(&token), "echo");

                assert!(t.next().is_none());
            }

            {
                let s = L!("{echo, foo}");
                let mut t = Tokenizer::new(s, TokFlags::default());
                let token = t.next().unwrap();
                assert_eq!(token.type_, TokenType::LeftBrace);
                assert_eq!(token.length, 1);
            }
            {
                let s = L!("{ echo; foo}");
                let mut t = Tokenizer::new(s, TokFlags::default());
                let token = t.next().unwrap();
                assert_eq!(token.type_, TokenType::LeftBrace);
            }
        }

        /// Verifies: REQ-SHELL-4, REQ-SHELL-5. Technique: scenario. Oracle: reference.
        ///
        /// Braces and a pipe are tokens of their own, and a quote nothing closes is an error
        /// that ends the tokens (fish 4.10.0's own test's expectations).
        #[test]
        fn braces_and_pipes_are_tokens_and_an_unclosed_quote_ends_them() {
            let s = L!("{ | { name } '");
            let mut t = Tokenizer::new(s, TokFlags::default());
            let mut next_type = || t.next().unwrap().type_;
            assert_eq!(next_type(), TokenType::LeftBrace);
            assert_eq!(next_type(), TokenType::Pipe);
            assert_eq!(next_type(), TokenType::LeftBrace);
            assert_eq!(next_type(), TokenType::String);
            assert_eq!(next_type(), TokenType::RightBrace);
            assert_eq!(next_type(), TokenType::Error);
            assert!(t.next().is_none());
        }

        /// Verifies: REQ-SHELL-4. Technique: partition. Oracle: reference.
        ///
        /// Strings, redirections, pipes, `&&`, `||`, `&` and a run of newlines each read as
        /// their kind of token (fish 4.10.0's own test's expectations).
        #[test]
        fn operators_and_separators_read_as_their_kinds_of_token() {
            let s = L!(concat!(
                "string <redirection  2>&1 ",
                "'nested \"quoted\" '(string containing subshells ){and,brackets}$as[$well (as variable arrays)] ",
                "not_a_redirect^ ^ ^^is_a_redirect ",
                "&| &> ",
                "&&& ||| ",
                "&& || & |",
                "Compress_Newlines\n  \n\t\n   \nInto_Just_One",
                "| $brackets[ $with[nested] $brackets]",
            ));
            let types = [
                TokenType::String,
                TokenType::Redirect,
                TokenType::String,
                TokenType::Redirect,
                TokenType::String,
                TokenType::String,
                TokenType::String,
                TokenType::String,
                TokenType::String,
                TokenType::Pipe,
                TokenType::Redirect,
                TokenType::AndAnd,
                TokenType::Background,
                TokenType::OrOr,
                TokenType::Pipe,
                TokenType::AndAnd,
                TokenType::OrOr,
                TokenType::Background,
                TokenType::Pipe,
                TokenType::String,
                TokenType::End,
                TokenType::String,
                TokenType::Pipe,
                TokenType::String,
            ];

            let t = Tokenizer::new(s, TokFlags::default());
            let mut actual_types = vec![];
            for token in t {
                // Print for `cargo test -- --no-capture` and make it easier to debug when the test fails
                println!(
                    "tok: {}, {}: '{}'",
                    token.offset,
                    token.length,
                    &s[token.offset()..(token.offset() + token.length())]
                );
                actual_types.push(token.type_);
            }
            assert_eq!(&actual_types[..], types);
        }
    }

    mod errors {
        use crate::prelude::*;
        use crate::tokenizer::{Error, TokFlags, TokenType, Tokenizer};

        /// Verifies: REQ-SHELL-5. Technique: partition. Oracle: specification.
        ///
        /// A quote nothing closes is an unterminated quote at the quote itself, at the start of
        /// its word or within it (`doc_src/language.rst`, "Quotes").
        #[test]
        fn an_unclosed_quote_is_an_error_at_the_quote() {
            for (source, within) in [(L!("echo 'abc"), 0), (L!("echo a\"bc"), 1)] {
                let mut tokenizer = Tokenizer::new(source, TokFlags::default());
                let echo = tokenizer.next().expect("the command's word");
                assert_eq!(echo.type_, TokenType::String);
                let token = tokenizer.next().expect("the error");
                assert_eq!(token.type_, TokenType::Error, "{source}");
                assert_eq!(token.error, Error::UnterminatedQuote, "{source}");
                assert_eq!(token.offset, 5, "{source}");
                assert_eq!(token.error_offset_within_token, within, "{source}");
                assert!(tokenizer.next().is_none());
            }
        }

        /// Verifies: REQ-SHELL-5. Technique: boundary. Oracle: reference.
        ///
        /// A backslash that ends the source is an unterminated escape where it stands (fish
        /// 4.10.0's own test's expectations).
        #[test]
        fn a_backslash_at_the_end_is_an_unterminated_escape() {
            let mut t = Tokenizer::new(L!("abc\\"), TokFlags::default());
            let token = t.next().unwrap();
            assert_eq!(token.type_, TokenType::Error);
            assert_eq!(token.error, Error::UnterminatedEscape);
            assert_eq!(token.offset, 3);
            assert_eq!(token.error_offset_within_token, 0);
        }

        /// Verifies: REQ-SHELL-5. Technique: partition. Oracle: reference.
        ///
        /// A `)` that closes no parenthesis is an error where it stands (fish 4.10.0's own
        /// test's expectations).
        #[test]
        fn a_closing_parenthesis_without_its_opener_is_an_error() {
            let mut t = Tokenizer::new(L!("abc )defg(hij"), TokFlags::default());
            let _token = t.next().unwrap();
            let token = t.next().unwrap();
            assert_eq!(token.type_, TokenType::Error);
            assert_eq!(token.error, Error::ClosingUnopenedSubshell);
            assert_eq!(token.offset, 4);
            assert_eq!(token.error_offset_within_token, 0);
        }

        /// Verifies: REQ-SHELL-5. Technique: partition. Oracle: reference.
        ///
        /// A command substitution nothing closes is an error at its `(` (fish 4.10.0's own
        /// test's expectations).
        #[test]
        fn an_unclosed_command_substitution_is_an_error_at_its_opener() {
            let mut t = Tokenizer::new(L!("abc defg(hij (klm)"), TokFlags::default());
            let _token = t.next().unwrap();
            let token = t.next().unwrap();
            assert_eq!(token.type_, TokenType::Error);
            assert_eq!(token.error, Error::UnterminatedSubshell);
            assert_eq!(token.error_offset_within_token, 4);
        }

        /// Verifies: REQ-SHELL-5. Technique: partition. Oracle: reference.
        ///
        /// A slice nothing closes is an error at its `[` (fish 4.10.0's own test's
        /// expectations).
        #[test]
        fn an_unclosed_slice_is_an_error_at_its_opener() {
            let mut t = Tokenizer::new(L!("abc defg[hij (klm)"), TokFlags::default());
            let _token = t.next().unwrap();
            let token = t.next().unwrap();
            assert_eq!(token.type_, TokenType::Error);
            assert_eq!(token.error, Error::UnterminatedSlice);
            assert_eq!(token.error_offset_within_token, 4);
        }

        /// Verifies: REQ-SHELL-5. Technique: decision-table. Oracle: reference.
        ///
        /// A `)` or `}` where the other or a `]` is expected is an error of its pair, where it
        /// stands (fish 4.10.0's own test's expectations).
        #[test]
        fn a_closing_character_of_the_wrong_kind_is_an_error_of_its_pair() {
            let input = [
                L!("abc {a)"),
                L!("abc def[a)"),
                L!("abc (a}"),
                L!("abc def[a}"),
            ];
            let expected = [
                Error::UnexpectedPcloseWantedBclose,
                Error::UnexpectedPcloseWantedSclose,
                Error::UnexpectedBcloseWantedPclose,
                Error::UnexpectedBcloseWantedSclose,
            ];

            for (i, error) in input.into_iter().zip(expected) {
                let mut t = Tokenizer::new(i, TokFlags::default());
                let _token = t.next().unwrap();
                let token = t.next().unwrap();
                assert_eq!(token.type_, TokenType::Error);
                assert_eq!(token.error, error);
                assert_eq!(token.error_offset_within_token, 0);
            }
        }
    }

    mod redirections {
        use libc::{STDERR_FILENO, STDOUT_FILENO};

        use crate::prelude::*;
        use crate::redirection::RedirectionMode;
        use crate::tokenizer::PipeOrRedir;

        /// The pipe or redirection `text` reads as.
        fn pipe_or_redir(text: &wstr) -> PipeOrRedir {
            PipeOrRedir::try_from(text).unwrap()
        }

        /// The mode of the redirection `text` reads as.
        fn redir_mode(text: &wstr) -> RedirectionMode {
            pipe_or_redir(text).mode
        }

        /// Verifies: REQ-SHELL-4. Technique: partition. Oracle: reference.
        ///
        /// Pipes and redirections read with their descriptor, an overflowing one as -1, and
        /// whether standard error is merged (fish 4.10.0's own test's expectations).
        #[test]
        fn pipes_and_redirections_read_with_their_descriptor() {
            assert!(pipe_or_redir(L!("|")).is_pipe);
            assert!(pipe_or_redir(L!("0>|")).is_pipe);
            assert_eq!(pipe_or_redir(L!("0>|")).fd, 0);
            assert!(pipe_or_redir(L!("2>|")).is_pipe);
            assert_eq!(pipe_or_redir(L!("2>|")).fd, 2);
            assert!(pipe_or_redir(L!(">|")).is_pipe);
            assert_eq!(pipe_or_redir(L!(">|")).fd, STDOUT_FILENO);
            assert!(!pipe_or_redir(L!(">")).is_pipe);
            assert_eq!(pipe_or_redir(L!(">")).fd, STDOUT_FILENO);
            assert_eq!(pipe_or_redir(L!("2>")).fd, STDERR_FILENO);
            assert_eq!(pipe_or_redir(L!("9999999999999>")).fd, -1);
            assert_eq!(pipe_or_redir(L!("9999999999999>&2")).fd, -1);
            assert!(!pipe_or_redir(L!("9999999999999>&2")).is_valid());
            assert!(!pipe_or_redir(L!("9999999999999>&2")).is_valid());

            assert!(pipe_or_redir(L!("&|")).is_pipe);
            assert!(pipe_or_redir(L!("&|")).stderr_merge);
            assert!(pipe_or_redir(L!("|&")).is_pipe);
            assert!(pipe_or_redir(L!("|&")).stderr_merge);
            assert_eq!(pipe_or_redir(L!("|&")).fd, STDOUT_FILENO);
            assert!(!pipe_or_redir(L!("&>")).is_pipe);
            assert!(pipe_or_redir(L!("&>")).stderr_merge);
            assert!(pipe_or_redir(L!("&>>")).stderr_merge);
            assert!(pipe_or_redir(L!("&>?")).stderr_merge);
        }

        /// Verifies: REQ-SHELL-4. Technique: partition. Oracle: reference.
        ///
        /// A redirection's mode follows its operator: input, overwrite, append, no clobber and
        /// descriptor (fish 4.10.0's own test's expectations).
        #[test]
        fn a_redirection_mode_follows_its_operator() {
            assert_eq!(redir_mode(L!("<")), RedirectionMode::Input);
            assert_eq!(redir_mode(L!(">")), RedirectionMode::Overwrite);
            assert_eq!(redir_mode(L!("2>")), RedirectionMode::Overwrite);
            assert_eq!(redir_mode(L!(">>")), RedirectionMode::Append);
            assert_eq!(redir_mode(L!("2>>")), RedirectionMode::Append);
            assert_eq!(redir_mode(L!("2>?")), RedirectionMode::NoClob);
            assert_eq!(
                redir_mode(L!("9999999999999999>?")),
                RedirectionMode::NoClob
            );
            assert_eq!(redir_mode(L!("2>&3")), RedirectionMode::Fd);
            assert_eq!(redir_mode(L!("3<&0")), RedirectionMode::Fd);
            assert_eq!(redir_mode(L!("3</tmp/filetxt")), RedirectionMode::Input);
        }
    }

    mod properties {
        use rand::RngExt as _;
        use rand::rngs::SmallRng;
        use rand::seq::IndexedRandom as _;

        use crate::prelude::*;
        use crate::tests::prelude::property;
        use crate::tokenizer::{Error, Tok, TokFlags, TokenType, Tokenizer};

        /// The longest script generated, in characters, so that every case ends quickly.
        const LONGEST: usize = 64;

        /// The characters a generated script is made of: the language's special characters
        /// several times each, so that they meet often, then blanks, letters, digits and a few
        /// characters beyond ASCII -- a no-break space and an ideographic space among them,
        /// which are whitespace too.
        const ALPHABET: &str = concat!(
            "'''\"\"\"\\\\\\$$$((()))",
            "{{{}}}[[]]|||&&&;;<<>>>###",
            "\n\n\n    \t\r",
            "aendx0129=-?^*",
            "\u{e9}\u{a0}\u{3000}\u{65e5}\u{1f600}",
        );

        /// A script of up to `LONGEST` characters of `ALPHABET`.
        fn generated(rng: &mut SmallRng) -> WString {
            let length = rng.random_range(0..=LONGEST);
            let alphabet: Vec<char> = ALPHABET.chars().collect();
            (0..length)
                .map(|_| *alphabet.choose(rng).expect("the alphabet is not empty"))
                .collect()
        }

        /// The options the parser tokenizes with: its own when it runs a script, with comments
        /// shown so that none is skipped unseen; with every option it passes on (unfinished
        /// tokens accepted and errors continued after, as the highlighter and `fish_indent`
        /// parse); and those of an argument list.
        fn flag_sets() -> [TokFlags; 3] {
            [
                TokFlags {
                    show_comments: true,
                    ..TokFlags::default()
                },
                TokFlags {
                    show_comments: true,
                    accept_unfinished: true,
                    continue_after_error: true,
                    ..TokFlags::default()
                },
                TokFlags {
                    show_comments: true,
                    argument_list: true,
                    ..TokFlags::default()
                },
            ]
        }

        /// Whether an error of this kind stands at the character that ends a string token (or
        /// at a backslash that ends the source), so that the string's characters before it are
        /// in no token.
        fn abandons_its_string(error: Error) -> bool {
            matches!(
                error,
                Error::UnterminatedEscape
                    | Error::ClosingUnopenedSubshell
                    | Error::UnexpectedPcloseWantedBclose
                    | Error::UnexpectedPcloseWantedSclose
                    | Error::UnexpectedBcloseWantedPclose
                    | Error::UnexpectedBcloseWantedSclose
            )
        }

        /// Whether the tokenizer may skip `gap` between tokens: it is whitespace -- newlines
        /// among it -- and backslashes that escape a newline.
        fn skippable(gap: &[char]) -> bool {
            let mut characters = gap.iter().peekable();
            while let Some(&c) = characters.next() {
                let escaped_newline = c == '\\' && characters.peek() == Some(&&'\n');
                if !escaped_newline && !c.is_whitespace() {
                    return false;
                }
            }
            true
        }

        /// Why the tokens of `source`, read with `flags`, break REQ-SHELL-4's invariant, if
        /// they do.
        fn check(source: &wstr, flags: TokFlags) -> Result<(), String> {
            let characters = source.as_char_slice();
            let mut tokenizer = Tokenizer::new(source, flags);
            let tokens: Vec<Tok> = tokenizer.by_ref().take(bound(characters)).collect();
            let overflowed = tokenizer.next().is_some();
            judged(characters, &tokens, overflowed)
        }

        /// The most tokens a source of `characters` is read into: no token but an error is
        /// empty and none overlaps, so a source of n characters has at most n + 1 tokens; the
        /// bound ends a case even where that breaks.
        fn bound(characters: &[char]) -> usize {
            characters.len() + 2
        }

        /// Why `tokens`, read from `characters` -- with more after them where `overflowed` --
        /// break REQ-SHELL-4's invariant, if they do.
        fn judged(characters: &[char], tokens: &[Tok], overflowed: bool) -> Result<(), String> {
            if overflowed {
                return Err(format!("more than {} tokens", bound(characters)));
            }

            let mut previous_end = 0;
            for token in tokens {
                let range = token.range();
                if range.end > characters.len() {
                    return Err(format!(
                        "{:?} token {range:?} ends beyond the source's {} characters",
                        token.type_,
                        characters.len()
                    ));
                }
                if range.start < previous_end {
                    return Err(format!(
                        "{:?} token {range:?} starts before the previous token's end {previous_end}",
                        token.type_
                    ));
                }
                if range.is_empty() && token.type_ != TokenType::Error {
                    return Err(format!(
                        "{:?} token at {} is empty",
                        token.type_, range.start
                    ));
                }
                let gap = &characters[previous_end..range.start];
                let abandoned = token.type_ == TokenType::Error && abandons_its_string(token.error);
                if !abandoned && !skippable(gap) {
                    return Err(format!(
                        "{:?} at {previous_end}..{} lies between tokens but is no whitespace",
                        gap.iter().collect::<String>(),
                        range.start
                    ));
                }
                previous_end = range.end;
            }

            // An error that ends the tokens leaves the rest of the source unread.
            let ended_by_error = tokens
                .last()
                .is_some_and(|token| token.type_ == TokenType::Error);
            let tail = &characters[previous_end..];
            if !ended_by_error && !skippable(tail) {
                return Err(format!(
                    "{:?} after the last token is no whitespace",
                    tail.iter().collect::<String>()
                ));
            }
            Ok(())
        }

        /// Verifies: REQ-SHELL-4. Technique: property. Oracle: invariant.
        ///
        /// For generated scripts weighted towards the language's special characters, read with
        /// each set of options the parser uses, the tokens lie inside the script, in increasing
        /// order and without overlap, no token but an error is empty, and every character
        /// outside them is whitespace or a backslash escaping a newline -- but the start of a
        /// string an error abandons, and the rest after an error that ends the tokens.
        #[test]
        fn generated_scripts_read_as_ordered_tokens_with_only_whitespace_between() {
            property(
                "generated_scripts_read_as_ordered_tokens_with_only_whitespace_between",
                generated,
                |source| {
                    flag_sets().into_iter().try_for_each(|flags| {
                        check(source, flags).map_err(|why| format!("flags {flags:?}: {why}"))
                    })
                },
            );
        }

        /// A token of `type_` from `start` to `end`.
        fn token(type_: TokenType, start: usize, end: usize) -> Tok {
            Tok::spanning(type_, start, end - start)
        }

        /// An error token of `error` from `start` to `end`.
        fn error_token(error: Error, start: usize, end: usize) -> Tok {
            let mut result = token(TokenType::Error, start, end);
            result.error = error;
            result
        }

        /// The characters of `text`.
        fn chars(text: &str) -> Vec<char> {
            text.chars().collect()
        }

        /// Verifies: REQ-SHELL-4. Technique: decision-table. Oracle: specification.
        ///
        /// The property's judge refuses each way tokens can break the requirement -- too many,
        /// beyond the source, overlapping, empty, with text between them or after the last --
        /// and says which, so that a break the property finds is named.
        #[test]
        fn the_judge_refuses_each_way_tokens_break_the_invariant() {
            let string = TokenType::String;
            let refusals = [
                (chars("abc"), vec![], true, "more than 5 tokens"),
                (
                    chars("ab"),
                    vec![token(string, 0, 3)],
                    false,
                    "String token 0..3 ends beyond the source's 2 characters",
                ),
                (
                    chars("abc"),
                    vec![token(string, 0, 2), token(string, 1, 3)],
                    false,
                    "String token 1..3 starts before the previous token's end 2",
                ),
                (
                    chars("ab"),
                    vec![token(string, 1, 1)],
                    false,
                    "String token at 1 is empty",
                ),
                (
                    chars("a b"),
                    vec![token(string, 2, 3)],
                    false,
                    "\"a \" at 0..2 lies between tokens but is no whitespace",
                ),
                (
                    chars("a b"),
                    vec![token(string, 0, 1)],
                    false,
                    "\" b\" after the last token is no whitespace",
                ),
            ];
            for (characters, tokens, overflowed, why) in refusals {
                assert_eq!(
                    judged(&characters, &tokens, overflowed),
                    Err(why.to_owned())
                );
            }
        }

        /// Verifies: REQ-SHELL-4. Technique: decision-table. Oracle: specification.
        ///
        /// The judge accepts what the requirement allows: whitespace and escaped newlines
        /// between tokens, an empty error token, the start of a string an error abandons, and
        /// the rest of the source after an error that ends the tokens.
        #[test]
        fn the_judge_accepts_what_the_invariant_allows() {
            let string = TokenType::String;
            let acceptances = [
                (
                    chars(" a\\\n\tb "),
                    vec![token(string, 1, 2), token(string, 5, 6)],
                ),
                (
                    chars("ab)"),
                    vec![error_token(Error::ClosingUnopenedSubshell, 2, 3)],
                ),
                (
                    chars("a 'b"),
                    vec![
                        token(string, 0, 1),
                        error_token(Error::UnterminatedQuote, 2, 2),
                    ],
                ),
            ];
            for (characters, tokens) in acceptances {
                assert_eq!(judged(&characters, &tokens, false), Ok(()));
            }
        }
    }

    mod messages {
        use crate::prelude::*;
        use crate::tokenizer::Error;

        /// Verifies: REQ-SHELL-5. Technique: exhaustive. Oracle: reference.
        ///
        /// Each error fish 4.10.0's checks report reads as their expected message
        /// (`tests/checks/syntax-error-location.fish`, `basic.fish`, `braces.fish`,
        /// `expansion.fish`).
        #[test]
        fn each_checked_error_reads_as_fish_s_message() {
            let messages = [
                (
                    Error::UnterminatedQuote,
                    "Unexpected end of string, quotes are not balanced",
                ),
                (
                    Error::UnterminatedSubshell,
                    "Unexpected end of string, expecting ')'",
                ),
                (
                    Error::UnterminatedSlice,
                    "Unexpected end of string, square brackets do not match",
                ),
                (
                    Error::ClosingUnopenedSubshell,
                    "Unexpected ')' for unopened parenthesis",
                ),
                (
                    Error::ClosingUnopenedBrace,
                    "Unexpected '}' for unopened brace",
                ),
                (
                    Error::UnterminatedBrace,
                    "Unexpected end of string, incomplete parameter expansion",
                ),
                (
                    Error::UnexpectedPcloseWantedBclose,
                    "Unexpected ')' found, expecting '}'",
                ),
                (
                    Error::UnexpectedPcloseWantedSclose,
                    "Unexpected ')' found, expecting ']'",
                ),
                (
                    Error::UnexpectedBcloseWantedPclose,
                    "Unexpected '}' found, expecting ')'",
                ),
                (
                    Error::UnexpectedBcloseWantedSclose,
                    "Unexpected '}' found, expecting ']'",
                ),
            ];
            for (kind, message) in messages {
                assert_eq!(WString::from(kind), message, "{kind:?}");
            }
        }

        /// Verifies: REQ-SHELL-5. Technique: exhaustive. Oracle: observation.
        ///
        /// The errors no check of fish's reports read as the messages of fish 4.10.0's
        /// message catalogue (`localization/po`, their `msgid`s), and no error reads as
        /// nothing.
        #[test]
        fn each_unchecked_error_reads_as_fish_s_catalogued_message() {
            let messages = [
                (Error::None, ""),
                (
                    Error::UnterminatedEscape,
                    "Unexpected end of string, incomplete escape sequence",
                ),
                (Error::InvalidPipe, "Cannot use stdin (fd 0) as pipe output"),
                (Error::IllegalSlice, "Unexpected '[' at this location"),
            ];
            for (kind, message) in messages {
                assert_eq!(WString::from(kind), message, "{kind:?}");
            }
        }
    }

    mod ranges {
        use crate::tokenizer::{Tok, TokenType};

        /// The largest position a token keeps: the largest of 32 bits.
        fn largest() -> usize {
            usize::try_from(u32::MAX).expect("a 32-bit number fits a position on Linux")
        }

        /// Verifies: REQ-SHELL-4. Technique: boundary. Oracle: specification.
        ///
        /// A token keeps an error's position and length up to the largest 32-bit number, as
        /// fish keeps source offsets in 32 bits.
        #[test]
        fn an_error_range_up_to_32_bits_is_kept() {
            let mut token = Tok::new(TokenType::Error);
            token.set_error_offset_within_token(largest());
            token.set_error_length(7);
            assert_eq!(token.error_offset_within_token(), largest());
            assert_eq!(token.error_length(), 7);
            token.set_error_offset_within_token(0);
            assert_eq!(token.error_offset_within_token(), 0);
        }

        /// Verifies: REQ-SHELL-4. Technique: boundary. Oracle: specification.
        ///
        /// A length one past the largest 32-bit number is refused, rather than kept cut short.
        #[test]
        #[should_panic(expected = "does not fit the 32 bits a token keeps")]
        fn an_error_length_beyond_32_bits_is_refused() {
            let mut token = Tok::new(TokenType::Error);
            token.set_error_length(largest() + 1);
        }
    }

    mod continuations {
        use crate::prelude::*;
        use crate::tokenizer::{TokFlags, TokenType, Tokenizer, tok_command};

        /// The text of each token of `source`, read with the default options, all strings.
        fn words(source: &wstr) -> Vec<String> {
            let mut tokenizer = Tokenizer::new(source, TokFlags::default());
            let mut texts = Vec::new();
            while let Some(token) = tokenizer.next() {
                assert_eq!(token.type_, TokenType::String, "{source}");
                texts.push(tokenizer.text_of(&token).to_string());
            }
            texts
        }

        /// Verifies: REQ-SHELL-4. Technique: scenario. Oracle: reference.
        ///
        /// A comment line inside a continued line is skipped with its indentation, and the
        /// line goes on after it (`tests/checks/basic.fish`, "Comments allowed in between
        /// lines": `before comment after comment`).
        #[test]
        fn a_comment_inside_a_continued_line_is_skipped() {
            let source = L!("echo before comment \\\n    # comment\n    after comment");
            assert_eq!(
                words(source),
                ["echo", "before", "comment", "after", "comment"]
            );
        }

        /// Verifies: REQ-SHELL-4. Technique: partition. Oracle: specification.
        ///
        /// A command's name is the first word after the `var=val` words that override
        /// variables for it, and a line that has no command -- empty, assignments alone, or
        /// assignments before an operator -- has none (`doc_src/language.rst`, "Overriding
        /// variables for a single command").
        #[test]
        fn a_command_s_name_follows_its_variable_overrides() {
            let commands = [
                (L!("GIT_DIR=somerepo git status"), "git"),
                (L!("A=1 B=2 make -j"), "make"),
                (L!("echo hi"), "echo"),
                (L!("'A=1' x"), "'A=1'"),
                (L!(""), ""),
                (L!("A=1"), ""),
                (L!("A=1 | cat"), ""),
                (L!("A=1; echo"), ""),
            ];
            for (source, command) in commands {
                assert_eq!(tok_command(source), command, "{source}");
            }
        }
    }

    mod pipes {
        use crate::prelude::*;
        use crate::tokenizer::{Error, Tok, TokFlags, TokenType, Tokenizer};

        /// Each token of `source` read with `flags`.
        fn tokens(source: &wstr, flags: TokFlags) -> Vec<Tok> {
            Tokenizer::new(source, flags).collect()
        }

        /// Verifies: REQ-SHELL-5. Technique: boundary. Oracle: observation.
        ///
        /// A pipe from descriptor 0 is an error over its three characters that ends the
        /// tokens, or that is stepped over where errors are continued after, while a pipe from
        /// descriptor 1, its neighbour, is a pipe.
        #[test]
        fn a_pipe_from_standard_input_is_an_error() {
            let source = L!("echo 0>| cat");
            let read = tokens(source, TokFlags::default());
            assert_eq!(read.len(), 2);
            let error = &read[1];
            assert_eq!(error.type_, TokenType::Error);
            assert_eq!(error.error, Error::InvalidPipe);
            assert_eq!(error.range(), 5..8);
            assert_eq!(error.error_offset_within_token(), 0);
            assert_eq!(error.error_length(), 3);

            let continued = TokFlags {
                continue_after_error: true,
                ..TokFlags::default()
            };
            let kinds: Vec<_> = tokens(source, continued)
                .iter()
                .map(|token| (token.type_, token.range()))
                .collect();
            assert_eq!(
                kinds,
                [
                    (TokenType::String, 0..4),
                    (TokenType::Error, 5..8),
                    (TokenType::String, 9..12),
                ]
            );

            let kinds: Vec<_> = tokens(L!("echo 1>| cat"), TokFlags::default())
                .iter()
                .map(|token| token.type_)
                .collect();
            assert_eq!(
                kinds,
                [TokenType::String, TokenType::Pipe, TokenType::String]
            );
        }

        /// Verifies: REQ-SHELL-5. Technique: partition. Oracle: reference.
        ///
        /// A double quote that a command substitution interrupts and nothing closes after it is
        /// an unterminated quote at the quote, its word read to the end of the source
        /// (`tests/checks/syntax-error-location.fish`: the caret under the quote of
        /// `echo foo"bar$(echo)$(echo)bur`); where unfinished tokens are accepted, the word is
        /// a string to the end.
        #[test]
        fn a_quote_left_open_after_a_substitution_is_an_unterminated_quote() {
            let source = L!("echo foo\"bar$(echo)$(echo)bur");
            let read = tokens(source, TokFlags::default());
            assert_eq!(read.len(), 2);
            let error = &read[1];
            assert_eq!(error.type_, TokenType::Error);
            assert_eq!(error.error, Error::UnterminatedQuote);
            assert_eq!(error.range(), 5..source.len());
            assert_eq!(error.offset() + error.error_offset_within_token(), 8);

            let unfinished = TokFlags {
                accept_unfinished: true,
                ..TokFlags::default()
            };
            let kinds: Vec<_> = tokens(source, unfinished)
                .iter()
                .map(|token| (token.type_, token.range()))
                .collect();
            assert_eq!(
                kinds,
                [
                    (TokenType::String, 0..4),
                    (TokenType::String, 5..source.len())
                ]
            );
        }
    }

    mod operators {
        use atomos_aosh_feature_flags::{FeatureFlag, with_overridden_feature};
        use atomos_syscall::fs::OFlags;

        use crate::prelude::*;
        use crate::tokenizer::{
            PipeOrRedir, TokFlags, TokenType, Tokenizer, tok_is_string_character,
        };

        /// The kinds of the tokens of `source`.
        fn kinds(source: &wstr) -> Vec<TokenType> {
            Tokenizer::new(source, TokFlags::default())
                .map(|token| token.type_)
                .collect()
        }

        /// Verifies: REQ-SHELL-4. Technique: decision-table. Oracle: specification.
        ///
        /// With `ampersand-nobg-in-token` on, an `&` inside a word is part of it; with it
        /// off, every `&` backgrounds, inside a word too (`doc_src/language.rst`, "Feature
        /// flags").
        #[test]
        fn an_ampersand_in_a_word_backgrounds_only_without_the_feature() {
            with_overridden_feature(FeatureFlag::AmpersandNoBgInToken, true, || {
                assert!(tok_is_string_character('&', Some('b')));
                assert!(!tok_is_string_character('&', Some(' ')));
                assert_eq!(
                    kinds(L!("echo a&b")),
                    [TokenType::String, TokenType::String]
                );
            });
            with_overridden_feature(FeatureFlag::AmpersandNoBgInToken, false, || {
                assert!(!tok_is_string_character('&', Some('b')));
                assert_eq!(
                    kinds(L!("echo a&b")),
                    [
                        TokenType::String,
                        TokenType::String,
                        TokenType::Background,
                        TokenType::String,
                    ]
                );
            });
        }

        /// Verifies: REQ-SHELL-4. Technique: decision-table. Oracle: specification.
        ///
        /// A redirection opens its file as its operator asks: `>` writes over it, `>>`
        /// appends, `>?` refuses a file that exists, `<` and `<?` read; a redirection to a
        /// descriptor opens no file (`doc_src/language.rst`, "Input and output redirection").
        #[test]
        fn a_redirection_opens_its_file_as_its_operator_asks() {
            let write = OFlags::CREATE | OFlags::WRONLY;
            let cases = [
                (L!(">"), Some(write | OFlags::TRUNC)),
                (L!(">>"), Some(write | OFlags::APPEND)),
                (L!(">?"), Some(write | OFlags::EXCL)),
                (L!("<"), Some(OFlags::RDONLY)),
                (L!("<?"), Some(OFlags::RDONLY)),
                (L!(">&2"), None),
                (L!("<&3"), None),
            ];
            for (text, oflags) in cases {
                let redirection = PipeOrRedir::try_from(text).expect("a redirection");
                assert_eq!(redirection.oflags(), oflags, "{text}");
            }
        }
    }

    mod debug {
        use crate::prelude::*;
        use crate::tokenizer::{TokFlags, Tokenizer};

        /// Verifies: REQ-SHELL-4. Technique: partition. Oracle: observation.
        ///
        /// A tokenizer prints where its cursor stands, whether tokens remain, its brace state
        /// and whether it has a quote callback, without the callback itself.
        #[test]
        fn a_tokenizer_prints_its_cursor_and_state() {
            let mut toggled = Vec::new();
            let mut on_quote = |position: usize| toggled.push(position);
            let mut tokenizer =
                Tokenizer::with_quote_events(L!("ab 'c'"), TokFlags::default(), &mut on_quote);
            let first = tokenizer.next().expect("the first word");
            assert_eq!(first.range(), 0..2);
            let printed = format!("{tokenizer:?}");
            for field in [
                "Tokenizer { token_cursor: 2,",
                "has_next: true,",
                "unclosed_brace_statements: 0",
                "continue_line_after_comment: false,",
                "on_quote_toggle: true }",
            ] {
                assert!(printed.contains(field), "{field} in {printed}");
            }
            let second = tokenizer.next().expect("the quoted word");
            assert_eq!(second.range(), 3..6);
            assert_eq!(toggled, [3, 6]);

            let arguments = TokFlags {
                argument_list: true,
                ..TokFlags::default()
            };
            let printed = format!("{:?}", Tokenizer::new(L!("x"), arguments));
            assert!(
                printed.contains("brace_statement_parser: None,"),
                "{printed}"
            );
            assert!(printed.contains("on_quote_toggle: false }"), "{printed}");
        }
    }
}

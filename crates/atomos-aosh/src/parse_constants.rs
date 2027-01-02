// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/parse_constants.rs`; the message catalogue's
//! look-up cut, English only; its offsets saturated and an empty source's error
//! mended.
//!
//! The vocabulary the tokenizer, the parser, the indenter and the executor
//! share about a script: positions in its source ([`SourceRange`]), the
//! types and keywords of its tokens, the parser's flags, the parse errors
//! with their codes and their presentation, and the texts and limits of the
//! errors the language reports. A module of its own because each of those
//! modules names these, and none of them owns the others.

use atomos_aosh_fallback::{fish_wcswidth, fish_wcwidth};

use crate::prelude::*;

/// A position or a length in a script's source as the tokenizer and the
/// syntax tree hold it: `u32`, which keeps a token and a node small.
pub type SourceOffset = u32;

// `usize` is wider than `u32` on every target aosh is built for (64-bit
// x86 and ARM), so a `SourceOffset` widens to `usize` without loss and two of
// them add up without overflow.
const _: () = assert!(
    usize::BITS > SourceOffset::BITS,
    "aosh holds source offsets as u32 and widens them to a wider usize"
);

/// A `SourceOffset` as a `usize`, without loss (see the assertion above).
const fn widened(offset: SourceOffset) -> usize {
    offset as usize
}

/// The offset that marks a token or a node as having no source.
pub const SOURCE_OFFSET_INVALID: usize = widened(SourceOffset::MAX);

/// The offset of a parse error whose place in the source is unknown.
pub const SOURCE_LOCATION_UNKNOWN: usize = usize::MAX;

/// How the parser reads a script: the switches its callers -- the
/// executor, the highlighter, the indenter, `fish_indent` -- set for what
/// each needs of the tree.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is an independent switch a caller sets by name in a struct literal, and \
              no two of them make a state machine an enum would name"
)]
#[derive(Debug, Clone, Copy, Default)]
pub struct ParseTreeFlags {
    /// Attempt to build a "parse tree" no matter what. This may result in a 'forest' of
    /// disconnected trees. This is intended to be used by syntax highlighting.
    pub continue_after_error: bool,
    /// Include comment tokens.
    pub include_comments: bool,
    /// Indicate that the tokenizer should accept incomplete tokens.
    pub accept_incomplete_tokens: bool,
    /// Indicate that the parser should not generate the terminate token, allowing an 'unfinished'
    /// tree where some nodes may have no productions.
    pub leave_unterminated: bool,
    /// Indicate that the parser should generate `job_list` entries for blank lines.
    pub show_blank_lines: bool,
    /// Indicate that extra semicolons should be generated.
    pub show_extra_semis: bool,
}

/// Represents parse issues found during validation.
/// If this is returned as the error of a Result, then either `error` or `incomplete` (or both) is set.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct ParseIssue {
    /// An error was found.
    pub error: bool,
    /// Incomplete input, such as unclosed block or pipe.
    pub incomplete: bool,
}

impl ParseIssue {
    /// The result of a validation that found an error.
    pub const ERROR: Result<(), Self> = Err(Self {
        error: true,
        incomplete: false,
    });

    /// The result of a validation that found the input incomplete, such as an unclosed block.
    pub const INCOMPLETE: Result<(), Self> = Err(Self {
        error: false,
        incomplete: true,
    });
}

/// A range of source code: where a token or a node starts and how many
/// characters it spans, as `u32`s, as the tokenizer's offsets are.
///
/// A position beyond `u32::MAX` cannot be held: [`SourceRange::new`] holds
/// it as `u32::MAX`, which no character of a script shorter than that has.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct SourceRange {
    /// The offset of the range's first character.
    pub start: u32,
    /// The number of characters in the range.
    pub length: u32,
}

impl SourceRange {
    /// The range as a `Range<usize>`, to index the source with.
    #[must_use]
    pub fn as_usize(self) -> std::ops::Range<usize> {
        self.into()
    }
}

/// The type of a token as the parser sees it: what the tokenizer's token
/// is to the grammar.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum ParseTokenType {
    /// No token: the default of a node's token before it is read.
    #[default]
    Invalid = 1,

    // Terminal types.
    /// A word: a command, an argument or a keyword.
    String,
    /// A pipe, `|` or one that redirects a descriptor such as `2>|`.
    Pipe,
    /// An opening brace `{` of a brace statement.
    LeftBrace,
    /// A closing brace `}` of a brace statement.
    RightBrace,
    /// A redirection such as `>file` or `2>&1`.
    Redirection,
    /// The `&` that puts a job in the background.
    Background,
    /// The `&&` conjunction.
    AndAnd,
    /// The `||` conjunction.
    OrOr,
    /// The end of a statement: a newline or a semicolon.
    End,
    /// Special terminal type that means no more tokens forthcoming.
    Terminate,
    // Very special terminal types that don't appear in the production list.
    /// A token the parser could not use.
    Error,
    /// A token the tokenizer reported an error in.
    TokenizerError,
    /// A comment.
    Comment,
}

/// The keyword a word is, if it is one; the grammar reads words by it.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum ParseKeyword {
    /// Not a keyword: a sentinel indicating nothing.
    // It proves convenient to keep this as a value rather than using Option.
    #[default]
    None,
    /// `and`
    And,
    /// `begin`
    Begin,
    /// `builtin`
    Builtin,
    /// `case`
    Case,
    /// `command`
    Command,
    /// `else`
    Else,
    /// `end`
    End,
    /// `!`, the short form of `not`.
    Exclam,
    /// `exec`
    Exec,
    /// `for`
    For,
    /// `function`
    Function,
    /// `if`
    If,
    /// `in`
    In,
    /// `not`
    Not,
    /// `or`
    Or,
    /// `switch`
    Switch,
    /// `time`
    Time,
    /// `while`
    While,
}

/// Statement decorations like 'command' or 'exec': how a statement's
/// command is to be looked up and run.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum StatementDecoration {
    /// No decoration: a function, a builtin or a command, as found.
    None,
    /// `command`: an external command only.
    Command,
    /// `builtin`: a builtin only.
    Builtin,
    /// `exec`: the command replaces the shell.
    Exec,
}

/// What kind of parse error a [`ParseError`] is.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum ParseErrorCode {
    /// No error.
    #[default]
    None,

    // Matching values from enum parser_error.
    /// A syntax error.
    Syntax,
    /// An error in a command substitution.
    CmdSubst,

    /// An unclassified error.
    Generic,

    // Tokenizer errors.
    /// A quote that is not closed.
    TokenizerUnterminatedQuote,
    /// A command substitution that is not closed.
    TokenizerUnterminatedSubshell,
    /// A slice, `[`, that is not closed.
    TokenizerUnterminatedSlice,
    /// A backslash at the end of the input.
    TokenizerUnterminatedEscape,
    /// Another error the tokenizer reported.
    TokenizerOther,

    /// `end` outside of a block.
    UnbalancingEnd,
    /// `else` outside of `if`.
    UnbalancingElse,
    /// `case` outside of `switch`.
    UnbalancingCase,
    /// `}` outside of `{`.
    UnbalancingBrace,
    /// `a=b` without a command.
    BareVariableAssignment,
    /// `and` or `or` after a pipe.
    AndOrInPipeline,
}

/// The location of a statement in its pipeline, which decides what may
/// stand there.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PipelinePosition {
    /// Not part of a pipeline.
    None,
    /// The first command in a pipeline.
    First,
    /// The second or a further command in a pipeline.
    Subsequent,
}

impl SourceRange {
    /// The range from `start` spanning `length` characters. A `start` or a
    /// `length` beyond `u32::MAX` is held as `u32::MAX`.
    #[must_use]
    pub fn new(start: usize, length: usize) -> Self {
        SourceRange {
            start: SourceOffset::try_from(start).unwrap_or(SourceOffset::MAX),
            length: SourceOffset::try_from(length).unwrap_or(SourceOffset::MAX),
        }
    }

    /// The offset of the range's first character.
    #[must_use]
    pub fn start(self) -> usize {
        widened(self.start)
    }

    /// The number of characters in the range.
    #[must_use]
    pub fn length(self) -> usize {
        widened(self.length)
    }

    /// The offset one past the range's last character.
    #[must_use]
    pub fn end(self) -> usize {
        self.start() + self.length()
    }

    /// The smallest range that covers both this range and `other`.
    #[must_use]
    pub fn combine(self, other: Self) -> Self {
        let start = std::cmp::min(self.start(), other.start());
        // Each range ends at or after its start, so the later end is at or after `start`.
        let end = std::cmp::max(self.end(), other.end());
        SourceRange::new(start, end - start)
    }

    /// Return true if a location is in this range, including one-past-the-end.
    #[must_use]
    pub fn contains_inclusive(self, location: usize) -> bool {
        self.start() <= location && location - self.start() <= self.length()
    }
}

impl From<SourceRange> for std::ops::Range<usize> {
    fn from(value: SourceRange) -> Self {
        value.start()..value.end()
    }
}

impl ParseTokenType {
    /// Return a string describing the token type.
    #[must_use]
    pub fn to_wstr(self) -> &'static wstr {
        match self {
            ParseTokenType::Comment => L!("ParseTokenType::comment"),
            ParseTokenType::Error => L!("ParseTokenType::error"),
            ParseTokenType::TokenizerError => L!("ParseTokenType::tokenizer_error"),
            ParseTokenType::Background => L!("ParseTokenType::background"),
            ParseTokenType::End => L!("ParseTokenType::end"),
            ParseTokenType::Pipe => L!("ParseTokenType::pipe"),
            ParseTokenType::LeftBrace => L!("ParseTokenType::lbrace"),
            ParseTokenType::RightBrace => L!("ParseTokenType::rbrace"),
            ParseTokenType::Redirection => L!("ParseTokenType::redirection"),
            ParseTokenType::String => L!("ParseTokenType::string"),
            ParseTokenType::AndAnd => L!("ParseTokenType::andand"),
            ParseTokenType::OrOr => L!("ParseTokenType::oror"),
            ParseTokenType::Terminate => L!("ParseTokenType::terminate"),
            ParseTokenType::Invalid => L!("ParseTokenType::invalid"),
        }
    }
}

impl ParseKeyword {
    /// Return the keyword as a string.
    #[must_use]
    pub fn to_wstr(self) -> &'static wstr {
        match self {
            ParseKeyword::And => L!("and"),
            ParseKeyword::Begin => L!("begin"),
            ParseKeyword::Builtin => L!("builtin"),
            ParseKeyword::Case => L!("case"),
            ParseKeyword::Command => L!("command"),
            ParseKeyword::Else => L!("else"),
            ParseKeyword::End => L!("end"),
            ParseKeyword::Exclam => L!("!"),
            ParseKeyword::Exec => L!("exec"),
            ParseKeyword::For => L!("for"),
            ParseKeyword::Function => L!("function"),
            ParseKeyword::If => L!("if"),
            ParseKeyword::In => L!("in"),
            ParseKeyword::Not => L!("not"),
            ParseKeyword::Or => L!("or"),
            ParseKeyword::Switch => L!("switch"),
            ParseKeyword::Time => L!("time"),
            ParseKeyword::While => L!("while"),
            ParseKeyword::None => L!("unknown_keyword"),
        }
    }
}

impl atomos_aosh_printf::ToArg<'static> for ParseKeyword {
    fn to_arg(self) -> atomos_aosh_printf::Arg<'static> {
        atomos_aosh_printf::Arg::WStr(self.to_wstr())
    }
}

impl From<&wstr> for ParseKeyword {
    fn from(s: &wstr) -> Self {
        // Note this is called in hot loops.
        let c0 = s.as_char_slice().first().copied().unwrap_or('\0');
        match c0 {
            '!' if s == L!("!") => ParseKeyword::Exclam,
            'a' if s == L!("and") => ParseKeyword::And,
            'b' if s == L!("begin") => ParseKeyword::Begin,
            'b' if s == L!("builtin") => ParseKeyword::Builtin,
            'c' if s == L!("case") => ParseKeyword::Case,
            'c' if s == L!("command") => ParseKeyword::Command,
            'e' if s == L!("else") => ParseKeyword::Else,
            'e' if s == L!("end") => ParseKeyword::End,
            'e' if s == L!("exec") => ParseKeyword::Exec,
            'f' if s == L!("for") => ParseKeyword::For,
            'f' if s == L!("function") => ParseKeyword::Function,
            'i' if s == L!("if") => ParseKeyword::If,
            'i' if s == L!("in") => ParseKeyword::In,
            'n' if s == L!("not") => ParseKeyword::Not,
            'o' if s == L!("or") => ParseKeyword::Or,
            's' if s == L!("switch") => ParseKeyword::Switch,
            't' if s == L!("time") => ParseKeyword::Time,
            'w' if s == L!("while") => ParseKeyword::While,
            _ => ParseKeyword::None,
        }
    }
}

/// A parse error: its text, its code and the part of the source it is
/// about, which [`ParseError::describe`] shows a person with the line and a
/// caret.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ParseError {
    /// Text of the error.
    pub text: WString,
    /// Code for the error.
    pub code: ParseErrorCode,
    /// Offset of the token in the source code that triggered this error.
    pub source_start: usize,
    /// Length of the token in the source code that triggered this error.
    pub source_length: usize,
}

impl ParseError {
    /// Return a string describing the error, suitable for presentation to the user. If
    /// `is_interactive` is true, the offending line with a caret is printed as well.
    #[must_use]
    pub fn describe(self: &ParseError, src: &wstr, is_interactive: bool) -> WString {
        self.describe_with_prefix(src, L!(""), is_interactive, false)
    }

    /// Return a string describing the error, suitable for presentation to the user, with the given
    /// prefix. If `skip_caret` is false, the offending line with a caret is printed as well.
    ///
    /// # Panics
    ///
    /// On an internal inconsistency of the line it located, which no range makes (fish's
    /// assertions).
    #[must_use]
    pub fn describe_with_prefix(
        self: &ParseError,
        src: &wstr,
        prefix: &wstr,
        is_interactive: bool,
        skip_caret: bool,
    ) -> WString {
        if skip_caret && self.text.is_empty() {
            return L!("").to_owned();
        }

        let mut result = if prefix.is_empty() {
            self.text.clone()
        } else {
            sprintf!("%s: %s", prefix, &self.text)
        };

        if skip_caret {
            return result;
        }

        // An empty source has no line to show, and no character to put a caret under (fish
        // computed `src.len() - 1` here, which underflows).
        if src.is_empty() {
            return result;
        }

        let mut start = self.source_start;
        let mut len = self.source_length;
        if start >= src.len() {
            // If we are past the source, we clamp it to the end.
            start = src.len() - 1;
            len = 0;
        }

        if start + len > src.len() {
            len = src.len() - self.source_start;
        }

        // Locate the beginning of this line of source.
        let mut line_start = 0;

        // Look for a newline prior to source_start. If we don't find one, start at the beginning of
        // the string; otherwise start one past the newline. Note that source_start may itself point
        // at a newline; we want to find the newline before it.
        if start > 0 {
            let prefix = &src.as_char_slice()[..start];
            let newline_left_of_start = prefix.iter().rev().position(|c| *c == '\n');
            if let Some(left_of_start) = newline_left_of_start {
                line_start = start - left_of_start;
            }
        }
        // Look for the newline after the source range. If the source range itself includes a
        // newline, that's the one we want, so start just before the end of the range.
        let last_char_in_range = if len == 0 { start } else { start + len - 1 };
        let line_end = src.as_char_slice()[last_char_in_range..]
            .iter()
            .position(|c| *c == '\n')
            .map_or(src.len(), |pos| pos + last_char_in_range);
        // We can only report squiggles on one line
        if start + len > line_end {
            len = line_end - start;
        }

        // The line starts after the last newline before `start`, and ends at the first newline
        // at or after the range's last character, which is at or after `start`.
        assert!(line_end >= line_start);
        assert!(start >= line_start);

        // Don't include the caret and line if we're interactive and this is the first line, because
        // then it's obvious.
        let interactive_skip_caret = is_interactive && start == 0;
        if interactive_skip_caret {
            return result;
        }

        // Append the line of text.
        if !result.is_empty() {
            result += "\n";
        }
        result += wstr::from_char_slice(&src.as_char_slice()[line_start..line_end]);

        // Append the caret line. The input source may include tabs; for that reason we
        // construct a "caret line" that has tabs in corresponding positions.
        let mut caret_space_line = WString::new();
        caret_space_line.reserve(start - line_start);
        for i in line_start..start {
            let wc = src.as_char_slice()[i];
            if wc == '\t' {
                caret_space_line += "\t";
            } else if wc == '\n' {
                // It's possible that the start points at a newline itself. In that case,
                // pretend it's a space. We only expect this to be at the end of the string.
                caret_space_line += " ";
            } else if let Some(width) = fish_wcwidth(wc) {
                caret_space_line += " ".repeat(width).as_str();
            }
        }
        result += "\n";
        result.push_utfstr(&caret_space_line);
        result += "^";
        if len > 1 {
            // Add a squiggle under the error location.
            // We do it like this
            //               ^~~^
            // With a "^" under the start and end, and squiggles in-between.
            let width = fish_wcswidth(&src[start..start + len]).unwrap_or_default();
            if width >= 2 {
                // Subtract one for each of the carets - this is important in case
                // the starting char has a width of > 1.
                result += "~".repeat(width - 2).as_str();
                result += "^";
            }
        }
        result
    }
}

/// The text that names a token of the given type and keyword to a person,
/// in a parse error such as "Expected a string, but found end of the input".
#[must_use]
pub fn token_type_user_presentable_description(
    type_: ParseTokenType,
    keyword: ParseKeyword,
) -> WString {
    if keyword != ParseKeyword::None {
        return sprintf!("keyword: '%s'", keyword.to_wstr());
    }
    match type_ {
        ParseTokenType::String => L!("a string").to_owned(),
        ParseTokenType::Pipe => L!("a pipe").to_owned(),
        ParseTokenType::Redirection => L!("a redirection").to_owned(),
        ParseTokenType::Background => L!("a '&'").to_owned(),
        ParseTokenType::LeftBrace => L!("a '{'").to_owned(),
        ParseTokenType::RightBrace => L!("a '}'").to_owned(),
        ParseTokenType::AndAnd => L!("'&&'").to_owned(),
        ParseTokenType::OrOr => L!("'||'").to_owned(),
        ParseTokenType::End => L!("end of the statement").to_owned(),
        ParseTokenType::Terminate => L!("end of the input").to_owned(),
        ParseTokenType::Error => L!("a parse error").to_owned(),
        ParseTokenType::TokenizerError => L!("an incomplete token").to_owned(),
        ParseTokenType::Comment => L!("a comment").to_owned(),
        ParseTokenType::Invalid => sprintf!("a %s", type_.to_wstr()),
    }
}

/// The parse errors of one script, in the order they were found.
pub type ParseErrorList = Vec<ParseError>;

/// Helper function to offset error positions by the given amount. This is used when determining
/// errors in a substring of a larger source buffer.
pub fn parse_error_offset_source_start(errors: &mut ParseErrorList, amt: usize) {
    if amt > 0 {
        for ref mut error in errors.iter_mut() {
            // Preserve the special meaning of -1 as 'unknown'.
            if error.source_start != SOURCE_LOCATION_UNKNOWN {
                error.source_start += amt;
            }
        }
    }
}

/// Maximum number of function calls.
pub const FISH_MAX_STACK_DEPTH: isize = 128;

/// Maximum number of nested string substitutions (in lieu of evals).
#[cfg(not(feature = "tsan"))]
pub const FISH_MAX_EVAL_DEPTH: isize = 500;

/// Maximum number of nested string substitutions (in lieu of evals), lowered
/// in the ThreadSanitizer build, as fish lowers it: the check of the limit
/// starts 500 jobs, which the sanitizer makes very slow.
#[cfg(feature = "tsan")]
pub const FISH_MAX_EVAL_DEPTH: isize = 250;

/// Error message on a function that calls itself immediately.
pub const INFINITE_FUNC_RECURSION_MESSAGE: &wstr =
    L!("The function '%s' calls itself immediately, which would result in an infinite loop.");

/// Error message on reaching maximum call stack depth.
pub const CALL_STACK_LIMIT_EXCEEDED_MESSAGE: &wstr =
    L!("The call stack limit has been exceeded. Do you have an accidental infinite loop?");

/// Error message when encountering an unknown builtin name.
pub const UNKNOWN_BUILTIN_ERROR_MESSAGE: &wstr = L!("Unknown builtin '%s'");

/// Error message when encountering a failed expansion, e.g. for the variable name in for loops.
pub const FAILED_EXPANSION_VARIABLE_NAME_MESSAGE: &wstr = L!("Unable to expand variable name '%s'");

/// Error message when encountering an illegal file descriptor.
pub const ILLEGAL_FD_MESSAGE: &wstr = L!("Illegal file descriptor in redirection '%s'");

/// Error message for wildcards with no matches: `%s` the wildcard.
pub const WILDCARD_MESSAGE: &wstr = L!("No matches for wildcard '%s'.");

/// Error when using break outside of loop.
pub const INVALID_BREAK_MESSAGE: &wstr = L!("'break' while not inside of loop");

/// Error when using continue outside of loop.
pub const INVALID_CONTINUE_MESSAGE: &wstr = L!("'continue' while not inside of loop");

/// Error message when a command may not be in a pipeline.
pub const INVALID_PIPELINE_CMD_MESSAGE: &wstr =
    L!("The '%s' command can not be used in a pipeline");

// Error messages. The number is a reminder of how many format specifiers are contained.

/// Error for $^.
pub const ERROR_BAD_VAR_CHAR1: &wstr = L!("$%c is not a valid variable in aosh.");

/// Error for ${a}.
pub const ERROR_BRACKETED_VARIABLE1: &wstr =
    L!("Variables cannot be bracketed. In aosh, please use {$%s}.");

/// Error for "${a}".
pub const ERROR_BRACKETED_VARIABLE_QUOTED1: &wstr =
    L!("Variables cannot be bracketed. In aosh, please use \"$%s\".");

/// Error issued on $?.
pub const ERROR_NOT_STATUS: &wstr = L!("$? is not the exit status. In aosh, please use $status.");

/// Error issued on $$.
pub const ERROR_NOT_PID: &wstr = L!("$$ is not the pid. In aosh, please use $fish_pid.");

/// Error issued on $#.
pub const ERROR_NOT_ARGV_COUNT: &wstr =
    L!("$# is not supported. In aosh, please use 'count $argv'.");

/// Error issued on $@.
pub const ERROR_NOT_ARGV_AT: &wstr = L!("$@ is not supported. In aosh, please use $argv.");

/// Error issued on $*.
pub const ERROR_NOT_ARGV_STAR: &wstr = L!("$* is not supported. In aosh, please use $argv.");

/// Error issued on $.
pub const ERROR_NO_VAR_NAME: &wstr = L!("Expected a variable name after this $.");

/// Error message for Posix-style assignment: foo=bar.
pub const BAD_COMMAND_ASSIGNMENT_MESSAGE: &wstr =
    L!("Unsupported use of '='. In aosh, please use 'set %s %s'.");

/// Error message for a command like `time foo &`.
pub const ERROR_TIME_BACKGROUND: &wstr =
    L!("'time' is not supported for background jobs. Consider using 'command time'.");

#[cfg(test)]
mod tests {
    use super::{
        ParseError, ParseErrorCode, SOURCE_LOCATION_UNKNOWN, parse_error_offset_source_start,
    };
    use crate::prelude::*;

    /// A script of two lines, the second with a tab before its third word.
    const SCRIPT: &str = "echo a\nfor x in\tbcd e";

    /// An error of the text "Unexpected word" at `start`, `length` characters long.
    fn error(start: usize, length: usize) -> ParseError {
        ParseError {
            text: L!("Unexpected word").to_owned(),
            code: ParseErrorCode::Syntax,
            source_start: start,
            source_length: length,
        }
    }

    /// What `error` describes for `SCRIPT`.
    fn report(error: &ParseError, is_interactive: bool) -> String {
        error
            .describe(&WString::from(SCRIPT), is_interactive)
            .to_string()
    }

    /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: specification.
    ///
    /// An error is its text, the line it lies on -- here the second -- and a caret under the
    /// first and the last character of its range with squiggles between, a tab before it kept
    /// as a tab so that the caret stands under the range however tabs are shown.
    #[test]
    fn an_error_shows_its_line_with_a_caret_under_its_range() {
        assert_eq!(
            report(&error(16, 3), false),
            "Unexpected word\nfor x in\tbcd e\n        \t^~^"
        );
        assert_eq!(report(&error(0, 4), false), "Unexpected word\necho a\n^~~^");
    }

    /// Verifies: REQ-SHELL-7. Technique: boundary. Oracle: specification.
    ///
    /// A range of one character, or of none, is marked by the caret alone; a range past the
    /// script's end is marked at its last character.
    #[test]
    fn a_range_of_one_character_or_none_has_the_caret_alone() {
        let caret_alone = "Unexpected word\nfor x in\tbcd e\n^";
        assert_eq!(report(&error(7, 1), false), caret_alone);
        assert_eq!(report(&error(7, 0), false), caret_alone);
        assert_eq!(
            report(&error(SCRIPT.len() + 5, 2), false),
            "Unexpected word\nfor x in\tbcd e\n        \t    ^"
        );
    }

    /// Verifies: REQ-SHELL-7. Technique: decision-table. Oracle: specification.
    ///
    /// Interactively, an error at the first character leaves out the line and the caret, which
    /// the person sees as they typed them; one further on keeps them. A prefix stands before the
    /// text, and with the caret skipped the text alone is left.
    #[test]
    fn the_line_and_caret_are_left_out_where_the_person_sees_them() {
        assert_eq!(report(&error(0, 4), true), "Unexpected word");
        assert_eq!(
            report(&error(5, 1), true),
            "Unexpected word\necho a\n     ^"
        );
        let source = WString::from(SCRIPT);
        let prefixed = error(0, 4).describe_with_prefix(&source, L!("aosh"), false, false);
        assert_eq!(prefixed.to_string(), "aosh: Unexpected word\necho a\n^~~^");
        let skipped = error(0, 4).describe_with_prefix(&source, L!("aosh"), false, true);
        assert_eq!(skipped.to_string(), "aosh: Unexpected word");
    }

    /// Verifies: REQ-SHELL-7. Technique: boundary. Oracle: specification.
    ///
    /// A range that runs past the script's end is cut at the end, and one that runs over a
    /// newline is cut at the newline: the caret marks one line, the range's first.
    #[test]
    fn a_range_is_cut_at_the_end_of_its_line_and_of_the_script() {
        assert_eq!(
            report(&error(20, 5), false),
            "Unexpected word\nfor x in\tbcd e\n        \t    ^"
        );
        assert_eq!(
            report(&error(5, 2), false),
            "Unexpected word\necho a\n     ^"
        );
    }

    /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: specification.
    ///
    /// A character of no width before the range takes no room in the caret line, and a range
    /// of two characters that are no wider than one column is marked by the caret alone.
    #[test]
    fn characters_of_no_width_take_no_room_under_the_line() {
        let source = WString::from("a\u{1}bc\nd");
        let two_wide = error(2, 2).describe(&source, false);
        assert_eq!(two_wide.to_string(), "Unexpected word\na\u{1}bc\n ^^");
        let unprintable = error(1, 2).describe(&source, false);
        assert_eq!(unprintable.to_string(), "Unexpected word\na\u{1}bc\n ^");
    }

    /// Verifies: REQ-SHELL-7. Technique: boundary. Oracle: specification.
    ///
    /// An error about an empty source -- one whose offsets no longer match the text it is
    /// shown with -- is its text alone: there is no line to show, and no character to put the
    /// caret under, wherever its range points.
    #[test]
    fn an_error_about_an_empty_source_is_its_text_alone() {
        let empty = WString::new();
        for (start, length) in [(0, 0), (0, 3), (7, 1), (SOURCE_LOCATION_UNKNOWN, 0)] {
            let shown = error(start, length).describe(&empty, false);
            assert_eq!(
                shown.to_string(),
                "Unexpected word",
                "a range at {start}, {length} long"
            );
        }
        let prefixed = error(4, 2).describe_with_prefix(&empty, L!("aosh"), true, false);
        assert_eq!(prefixed.to_string(), "aosh: Unexpected word");
    }

    /// Verifies: REQ-SHELL-7. Technique: decision-table. Oracle: specification.
    ///
    /// An error of no text is shown as its line and caret alone, with no empty line before
    /// them, and with the caret skipped as nothing at all, its prefix neither.
    #[test]
    fn an_error_of_no_text_is_its_line_and_caret_alone() {
        let source = WString::from(SCRIPT);
        let textless = ParseError {
            text: WString::new(),
            ..error(0, 4)
        };
        assert_eq!(
            textless.describe(&source, false).to_string(),
            "echo a\n^~~^"
        );
        let skipped = textless.describe_with_prefix(&source, L!("aosh"), false, true);
        assert!(skipped.is_empty(), "{skipped}");
    }

    /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: relation.
    ///
    /// The errors of a command substitution are moved by its place in the script, but for one
    /// at an unknown place, which stays unknown; a move by nothing moves none.
    #[test]
    fn moving_errors_keeps_an_unknown_place_unknown() {
        let unplaced = ParseError {
            source_start: SOURCE_LOCATION_UNKNOWN,
            ..error(0, 1)
        };
        let mut errors = vec![error(3, 1), unplaced];
        let starts = |errors: &[ParseError]| -> Vec<usize> {
            errors.iter().map(|error| error.source_start).collect()
        };
        parse_error_offset_source_start(&mut errors, 0);
        assert_eq!(starts(&errors), [3, SOURCE_LOCATION_UNKNOWN]);
        parse_error_offset_source_start(&mut errors, 10);
        assert_eq!(starts(&errors), [13, SOURCE_LOCATION_UNKNOWN]);
    }

    mod names {
        use crate::parse_constants::{
            ParseKeyword, ParseTokenType, token_type_user_presentable_description,
        };
        use crate::prelude::*;

        /// Every keyword of the language with its word.
        const KEYWORDS: [(ParseKeyword, &str); 18] = [
            (ParseKeyword::And, "and"),
            (ParseKeyword::Begin, "begin"),
            (ParseKeyword::Builtin, "builtin"),
            (ParseKeyword::Case, "case"),
            (ParseKeyword::Command, "command"),
            (ParseKeyword::Else, "else"),
            (ParseKeyword::End, "end"),
            (ParseKeyword::Exclam, "!"),
            (ParseKeyword::Exec, "exec"),
            (ParseKeyword::For, "for"),
            (ParseKeyword::Function, "function"),
            (ParseKeyword::If, "if"),
            (ParseKeyword::In, "in"),
            (ParseKeyword::Not, "not"),
            (ParseKeyword::Or, "or"),
            (ParseKeyword::Switch, "switch"),
            (ParseKeyword::Time, "time"),
            (ParseKeyword::While, "while"),
        ];

        /// The keyword `word` is read as.
        fn keyword_of(word: &str) -> ParseKeyword {
            let word = WString::from(word);
            let word: &wstr = &word;
            ParseKeyword::from(word)
        }

        /// Verifies: REQ-SHELL-6. Technique: exhaustive. Oracle: specification.
        ///
        /// Each keyword's text is its word in the language, `!` that of `not`, and the word
        /// reads back as the keyword; a word that is none, or only begins like one, is no
        /// keyword, whose text is `unknown_keyword`.
        #[test]
        fn each_keyword_reads_back_from_its_own_word() {
            for (keyword, word) in KEYWORDS {
                assert_eq!(keyword.to_wstr().to_string(), word, "{keyword:?}");
                assert_eq!(keyword_of(word), keyword, "{word}");
            }
            assert_eq!(ParseKeyword::None.to_wstr().to_string(), "unknown_keyword");
            for word in ["", "unknown_keyword", "ends", "!!", "iff"] {
                assert_eq!(keyword_of(word), ParseKeyword::None, "{word}");
            }
        }

        /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: reference.
        ///
        /// The token types fish's own checks show in "Expected ..., but found ..." are named as
        /// they show them, and a keyword is named as a keyword whatever its token's type.
        #[test]
        fn found_tokens_are_named_as_fish_names_them() {
            for (type_, name) in [
                (ParseTokenType::LeftBrace, "a '{'"),
                (ParseTokenType::TokenizerError, "an incomplete token"),
                (ParseTokenType::Background, "a '&'"),
                (ParseTokenType::End, "end of the statement"),
                (ParseTokenType::String, "a string"),
            ] {
                let named = token_type_user_presentable_description(type_, ParseKeyword::None);
                assert_eq!(named.to_string(), name, "{type_:?}");
            }
            let keyword = token_type_user_presentable_description(
                ParseTokenType::String,
                ParseKeyword::Begin,
            );
            assert_eq!(keyword.to_string(), "keyword: 'begin'");
        }

        /// Verifies: REQ-SHELL-6. Technique: exhaustive. Oracle: observation.
        ///
        /// Every token type has its own internal name and its own name for a person; the
        /// invalid type, which no token read has, is named by its internal name.
        #[test]
        fn every_token_type_has_its_two_names() {
            for (type_, internal, presentable) in [
                (
                    ParseTokenType::Invalid,
                    "invalid",
                    "a ParseTokenType::invalid",
                ),
                (ParseTokenType::String, "string", "a string"),
                (ParseTokenType::Pipe, "pipe", "a pipe"),
                (ParseTokenType::LeftBrace, "lbrace", "a '{'"),
                (ParseTokenType::RightBrace, "rbrace", "a '}'"),
                (ParseTokenType::Redirection, "redirection", "a redirection"),
                (ParseTokenType::Background, "background", "a '&'"),
                (ParseTokenType::AndAnd, "andand", "'&&'"),
                (ParseTokenType::OrOr, "oror", "'||'"),
                (ParseTokenType::End, "end", "end of the statement"),
                (ParseTokenType::Terminate, "terminate", "end of the input"),
                (ParseTokenType::Error, "error", "a parse error"),
                (
                    ParseTokenType::TokenizerError,
                    "tokenizer_error",
                    "an incomplete token",
                ),
                (ParseTokenType::Comment, "comment", "a comment"),
            ] {
                let internal = format!("ParseTokenType::{internal}");
                assert_eq!(type_.to_wstr().to_string(), internal);
                let named = token_type_user_presentable_description(type_, ParseKeyword::None);
                assert_eq!(named.to_string(), presentable, "{type_:?}");
            }
        }
    }
}

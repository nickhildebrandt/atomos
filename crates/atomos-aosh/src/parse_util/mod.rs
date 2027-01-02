// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/parse_util.rs`; the indenter moved to a module of
//! its own, the message catalogue's look-up cut and long functions split;
//! English only.
//!
//! What the reader, the highlighter, the completer and `fish_indent` ask of
//! a script's text beside its syntax tree: where command substitutions,
//! slices, processes, jobs and tokens begin and end under a cursor, lines
//! and offsets, wildcards escaped and unescaped, the indentation of each
//! character (`fish_indent`'s, in the child module `indent`), and the errors
//! a script holds before it runs (`detect_parse_errors`). A module of its own
//! because these read the text and the tree together and serve several
//! modules, none of which owns the others.

use std::{
    iter,
    ops::{self, Range},
};

use atomos_aosh_common::{UnescapeFlags, UnescapeStringStyle, unescape_string};
use atomos_aosh_feature_flags::{FeatureFlag, feature_test};
use atomos_aosh_wcstringutil::{count_newlines, truncate};
use atomos_aosh_widestring::{
    ANY_CHAR, ANY_STRING, ANY_STRING_RECURSIVE, BRACE_BEGIN, BRACE_END, BRACE_SEP,
    INTERNAL_SEPARATOR, VARIABLE_EXPAND, VARIABLE_EXPAND_EMPTY, VARIABLE_EXPAND_SINGLE,
};

use crate::{
    ast::{self, Ast, Keyword as _, Kind, Leaf as _, Node, Token as _, Traversal, is_same_node},
    builtins::builtin_exists,
    common::{valid_var_name, valid_var_name_char},
    expand::{ExpandFlags, expand_command_name_for_check, expand_one, holds_brace_expansion},
    operation_context::OperationContext,
    parse_constants::{
        ERROR_BAD_VAR_CHAR1, ERROR_BRACKETED_VARIABLE_QUOTED1, ERROR_BRACKETED_VARIABLE1,
        ERROR_NO_VAR_NAME, ERROR_NOT_ARGV_AT, ERROR_NOT_ARGV_COUNT, ERROR_NOT_ARGV_STAR,
        ERROR_NOT_PID, ERROR_NOT_STATUS, INVALID_BREAK_MESSAGE, INVALID_CONTINUE_MESSAGE,
        INVALID_PIPELINE_CMD_MESSAGE, ParseError, ParseErrorCode, ParseErrorList, ParseIssue,
        ParseKeyword, ParseTokenType, ParseTreeFlags, PipelinePosition, StatementDecoration,
        UNKNOWN_BUILTIN_ERROR_MESSAGE, parse_error_offset_source_start,
    },
    prelude::*,
    tokenizer::{Tok, TokFlags, TokenType, Tokenizer, comment_end, is_token_delimiter, quote_end},
};

pub use self::indent::{SPACES_PER_INDENT, apply_indents, compute_indents};

mod indent;

/// Handles slices: the square brackets in an expression like `$foo[5..4]`.
/// Return the length of the slice starting at `input`, or 0 if there is no slice, or None on error.
/// This never accepts incomplete slices.
///
/// # Panics
///
/// On an internal inconsistency of its bracket count, which no input makes (fish's assertion).
#[must_use]
pub fn slice_length(input: &wstr) -> Option<usize> {
    const OPENC: char = '[';
    const CLOSEC: char = ']';

    // Check for initial opening [
    let mut chars = input.chars().enumerate();
    if chars.next() != Some((0, OPENC)) {
        return Some(0);
    }
    let mut bracket_count = 1;

    while let Some((pos, c)) = chars.next() {
        match c {
            '\'' | '"' => {
                let q_pos = quote_end(input, pos, c)?;
                // We need to advance the iterator as well.
                // Subtract 1 because `nth(0)` advances by 1.
                chars.nth(q_pos - pos - 1);
            }
            OPENC => {
                bracket_count += 1;
            }
            CLOSEC => {
                bracket_count -= 1;
                if bracket_count == 0 {
                    // pos points at the closing ], so add 1.
                    return Some(pos + 1);
                }
            }
            '\\' => {
                // Escape sequence, skip the next char
                _ = chars.next();
            }
            _ => {}
        }
    }
    // The count starts at 1 and the loop returns when it falls to 0, so it is still open here.
    assert!(bracket_count > 0, "Should have unclosed brackets");

    None
}

/// A command substitution found in a string: where its opening parenthesis
/// is and where it ends, closed or not, which the highlighter, the expander
/// and the indenter each read.
#[derive(Debug, PartialEq, Default)]
pub struct CommandSubstitution {
    range: Range<usize>,
    num_closing: usize,
}

impl CommandSubstitution {
    /// The offset of the opening parenthesis.
    #[must_use]
    pub fn opening_paren_offset(&self) -> usize {
        self.range.start
    }

    /// The offset one past the closing parenthesis, or the end of the string if it is not closed.
    #[must_use]
    pub fn end(&self) -> usize {
        self.range.end
    }

    /// The range of the opening parenthesis.
    #[must_use]
    pub fn opening_paren_range(&self) -> Range<usize> {
        self.range.start..self.range.start + 1
    }

    /// The range of the closing parenthesis, empty if it is not closed.
    #[must_use]
    pub fn closing_paren_range(&self) -> Range<usize> {
        self.range.end - self.num_closing..self.range.end
    }

    /// The range of the command between the parentheses.
    #[must_use]
    pub fn command_range(&self) -> Range<usize> {
        self.range.start + 1..self.range.end - self.num_closing
    }
}

/// Alternative API. Iterate over command substitutions.
///
/// Searches `s` for a command substitution from `inout_cursor_offset` on, and on success moves
/// `inout_cursor_offset` to just after its closing parenthesis, or to the end of the string if it
/// is not closed. `accept_incomplete` permits a missing closing parenthesis; `inout_is_quoted`
/// says whether the cursor is in a double-quoted context, and is set to whether the substitution
/// found is; `out_has_dollar` is set to whether the substitution has the optional leading `$`.
/// Returns the substitution found, or None if there is none.
///
/// # Errors
///
/// `Err(())` on a syntax error: a closing parenthesis without its opening one, or, unless
/// `accept_incomplete`, an opening one without its closing one.
#[expect(
    clippy::result_unit_err,
    reason = "the one error is a mismatched parenthesis, which every caller across the crate \
              matches as `Err(())` and none needs described"
)]
pub fn locate_cmdsubst_range(
    s: &wstr,
    inout_cursor_offset: &mut usize,
    accept_incomplete: bool,
    inout_is_quoted: Option<&mut bool>,
    out_has_dollar: Option<&mut bool>,
) -> Result<Option<CommandSubstitution>, ()> {
    // Nothing to do if the offset is at or past the end of the string.
    if *inout_cursor_offset >= s.len() {
        return Ok(None);
    }

    // Defer to the wonky version.
    let ret = locate_cmdsub(
        s,
        *inout_cursor_offset,
        accept_incomplete,
        inout_is_quoted,
        out_has_dollar,
    );
    match &ret {
        Err(()) | Ok(None) => (),
        Ok(Some(cmdsub)) => {
            *inout_cursor_offset = cmdsub.end();
        }
    }
    ret
}

/// Find the beginning and end of the command substitution under the cursor. If no subshell is
/// found, the entire string is returned. If the current command substitution is not ended, i.e. the
/// closing parenthesis is missing, then the string from the beginning of the substitution to the
/// end of the string is returned.
///
/// `buff` is the string to search for subshells, `cursor` the position of the cursor.
///
/// # Panics
///
/// On an internal inconsistency of the substitutions it located, which no input makes
/// (fish's assertions).
#[must_use]
pub fn get_cmdsubst_extent(buff: &wstr, cursor: usize) -> ops::Range<usize> {
    // The tightest command substitution found so far.
    let mut result = 0..buff.len();
    let mut pos = 0;
    // Each level is a scan to its closing parenthesis: no deeper than the nesting bound, so
    // that the extent costs the line's length times the bound, not its square (security review
    // S2's S2-14); a cursor deeper still gets the substitution at the bound.
    let mut levels = 0;
    loop {
        if levels == NESTING_DEPTH_LIMIT {
            break;
        }
        let cmdsub = match locate_cmdsub(buff, pos, true, None, None) {
            // No subshell found, all done.
            Err(()) | Ok(None) => break,
            Ok(Some(cmdsub)) => cmdsub,
        };

        let command = cmdsub.command_range();
        if command.start <= cursor && command.end >= cursor {
            // This command substitution surrounds the cursor, so it's a tighter fit.
            result = command;
            levels += 1;
            // pos is where to begin looking for the next one. But if we reached the end there's no
            // next one.
            if result.start >= result.end {
                break;
            }
            pos = result.start + 1;
        } else if cursor < command.start {
            // This command substitution starts at or after the cursor. Since it was the first
            // command substitution in the string, we're done.
            break;
        } else {
            // This command substitution ends before the cursor. Skip it.
            // It neither surrounds the cursor nor starts after it, so it ends before it; and a
            // substitution ends within the string.
            assert!(command.end < cursor);
            pos = cmdsub.end();
            assert!(pos <= buff.len());
        }
    }
    result
}

/// A quote that opens a quoted part of a word: a real one, or the double quote a quoted command
/// substitution's closing parenthesis acts as if it had.
#[derive(Clone, Copy)]
enum Quote {
    Real(char),
    VirtualDouble,
}

/// What `locate_cmdsub`'s scan keeps of the quotes and dollars it has passed.
struct QuoteScan<'a> {
    input: &'a [char],
    inout_is_quoted: Option<&'a mut bool>,
    /// The parenthesis counts at which the quoted command substitutions still open began.
    quoted_cmdsubs: Vec<i32>,
    /// The offset of the last `$` passed.
    last_dollar: Option<usize>,
}

impl QuoteScan<'_> {
    /// Skip the quoted part `quote` opens at `pos`, and return the offset of its closing quote,
    /// or None if it is not closed.
    fn process_opening_quote(
        &mut self,
        paren_count: i32,
        mut pos: usize,
        quote: Quote,
    ) -> Option<usize> {
        let input = self.input;
        let quote = match quote {
            Quote::Real(q) => q,
            Quote::VirtualDouble => {
                pos = pos.saturating_sub(1);
                '"'
            }
        };
        let q_end = quote_end(input.into(), pos, quote)?;
        // Found a valid closing quote.
        if input[q_end] == '$' {
            // The closing quote is another quoted command substitution.
            self.last_dollar = Some(q_end);
            self.quoted_cmdsubs.push(paren_count);
        }
        // We want to report whether the outermost command substitution between
        // paren_begin..paren_end is quoted.
        if paren_count == 0
            && let Some(is_quoted) = self.inout_is_quoted.as_mut()
        {
            **is_quoted = input[q_end] == '$';
        }
        Some(q_end)
    }
}

/// The command substitution `locate_cmdsub`'s scan found: from the opening parenthesis at
/// `paren_begin` to the closing one at `paren_end`, or to the end of the input when
/// `paren_count` parentheses are left open.
fn located_cmdsub(
    input_length: usize,
    allow_incomplete: bool,
    paren_count: i32,
    paren_begin: Option<usize>,
    paren_end: Option<usize>,
) -> Result<Option<CommandSubstitution>, ()> {
    let syntax_error = paren_count < 0 || (paren_count > 0 && !allow_incomplete);
    if syntax_error {
        return Err(());
    }

    let Some(paren_begin) = paren_begin else {
        return Ok(None);
    };

    // The scan sets `paren_end` exactly when the count falls back to 0, and stops there.
    let end = match paren_end {
        Some(paren_end) if paren_count == 0 => paren_end + 1,
        _ => input_length,
    };

    Ok(Some(CommandSubstitution {
        range: paren_begin..end,
        num_closing: usize::from(paren_count == 0),
    }))
}

fn locate_cmdsub(
    input: &wstr,
    cursor: usize,
    allow_incomplete: bool,
    inout_is_quoted: Option<&mut bool>,
    mut out_has_dollar: Option<&mut bool>,
) -> Result<Option<CommandSubstitution>, ()> {
    let input = input.as_char_slice();

    let mut escaped = false;
    let mut is_token_begin = true;
    let mut paren_count = 0;
    let mut scan = QuoteScan {
        input,
        inout_is_quoted,
        quoted_cmdsubs: vec![],
        last_dollar: None,
    };

    let mut pos = cursor;
    let mut paren_begin = None;
    let mut paren_end = None;

    if scan
        .inout_is_quoted
        .as_ref()
        .is_some_and(|is_quoted| **is_quoted)
        && !input.is_empty()
    {
        pos = scan
            .process_opening_quote(paren_count, pos, Quote::VirtualDouble)
            .map_or(input.len(), |pos| pos + 1);
    }

    while pos < input.len() {
        if escaped {
            escaped = false;
            is_token_begin = false;
        } else {
            let c = input[pos];
            if ['\'', '"'].contains(&c) {
                match scan.process_opening_quote(paren_count, pos, Quote::Real(c)) {
                    Some(q_end) => pos = q_end,
                    None => break,
                }
            } else if c == '\\' {
                escaped = true;
            } else if c == '#' && is_token_begin {
                pos = comment_end(input.into(), pos) - 1;
            } else if c == '$' {
                scan.last_dollar = Some(pos);
            } else if c == '(' {
                if paren_count == 0 && paren_begin.is_none() {
                    paren_begin = Some(pos);
                    if let Some(has_dollar) = out_has_dollar.as_mut() {
                        **has_dollar = scan.last_dollar == Some(pos.wrapping_sub(1));
                    }
                }

                paren_count += 1;
            } else if c == ')' {
                paren_count -= 1;

                if paren_count == 0 {
                    // The scan stops the first time the count falls back to 0.
                    assert!(paren_end.is_none());
                    paren_end = Some(pos);
                    break;
                }

                if paren_count < 0 {
                    // A syntax error, which `located_cmdsub` reports.
                    break;
                }

                // Check if the ) did complete a quoted command substitution.
                if scan.quoted_cmdsubs.last() == Some(&paren_count) {
                    scan.quoted_cmdsubs.pop();
                    // Quoted command substitutions temporarily close double quotes.
                    // In "foo$(bar)baz$(qux)", after the ), we need to act as if there was a double quote.
                    match scan.process_opening_quote(paren_count, pos, Quote::VirtualDouble) {
                        Some(q_end) => pos = q_end,
                        None => break,
                    }
                }
            }
            is_token_begin = is_token_delimiter(c, input.get(pos + 1).copied());
        }
        pos += 1;
    }

    located_cmdsub(
        input.len(),
        allow_incomplete,
        paren_count,
        paren_begin,
        paren_end,
    )
}

/// Find the beginning and end of the process definition under the cursor
///
/// `buff` is the string to search, `cursor_pos` the position of the cursor; `out_tokens`, if
/// given, receives the tokens in the process.
#[expect(
    clippy::must_use_candidate,
    reason = "the completer and the reader call it for the tokens it gives `out_tokens` alone, \
              and leave the range"
)]
pub fn get_process_extent(
    buff: &wstr,
    cursor_pos: usize,
    out_tokens: Option<&mut Vec<Tok>>,
) -> ops::Range<usize> {
    get_job_or_process_extent(true, buff, cursor_pos, out_tokens)
}

/// The offset of the first token of the process under the cursor, if it has one: where the
/// highlighter looks for the process's command.
#[must_use]
pub fn get_process_first_token_offset(buff: &wstr, cursor_pos: usize) -> Option<usize> {
    let mut tokens = vec![];
    get_job_or_process_extent(true, buff, cursor_pos, Some(&mut tokens));
    tokens.first().map(Tok::offset)
}

/// Find the beginning and end of the job definition under the cursor
///
/// `buff` is the string to search, `cursor_pos` the position of the cursor; `out_tokens`, if
/// given, receives the tokens in the job.
#[must_use]
pub fn get_job_extent(
    buff: &wstr,
    cursor_pos: usize,
    out_tokens: Option<&mut Vec<Tok>>,
) -> ops::Range<usize> {
    get_job_or_process_extent(false, buff, cursor_pos, out_tokens)
}

/// Get the beginning and end of the job or process definition under the cursor.
fn get_job_or_process_extent(
    process: bool,
    buff: &wstr,
    cursor_pos: usize,
    mut out_tokens: Option<&mut Vec<Tok>>,
) -> ops::Range<usize> {
    let mut finished = false;

    let cmdsub_range = get_cmdsubst_extent(buff, cursor_pos);
    assert!(cursor_pos >= cmdsub_range.start);
    let pos = cursor_pos - cmdsub_range.start;

    let mut result = cmdsub_range.clone();
    for token in Tokenizer::new(
        &buff[cmdsub_range.clone()],
        TokFlags {
            accept_unfinished: true,
            show_comments: true,
            ..Default::default()
        },
    ) {
        let tok_begin = token.offset();
        if finished {
            break;
        }
        match token.type_ {
            TokenType::Pipe
            | TokenType::End
            | TokenType::Background
            | TokenType::AndAnd
            | TokenType::OrOr
            | TokenType::LeftBrace
            | TokenType::RightBrace
                if (token.type_ != TokenType::Pipe || process) =>
            {
                if tok_begin >= pos {
                    finished = true;
                    result.end = cmdsub_range.start + tok_begin;
                } else if token.end() <= pos {
                    // Statement at cursor might start after this token.
                    result.start = cmdsub_range.start + tok_begin + token.length();
                    if let Some(tokens) = out_tokens.as_mut() {
                        tokens.clear();
                    }
                } else {
                    finished = true;
                    result = cursor_pos..cursor_pos;
                    if let Some(tokens) = out_tokens.as_mut() {
                        tokens.clear();
                    }
                }
                continue; // Do not add this to tokens
            }
            _ => (),
        }
        if let Some(tokens) = out_tokens.as_mut() {
            tokens.push(token);
        }
    }
    result
}

/// Find the beginning and end of the token under the cursor and the token before the current token.
///
/// `buff` is the string to search, `cursor_pos` the position of the cursor.
///
/// # Panics
///
/// On an internal inconsistency of the extents it computed, which no input makes (fish's
/// assertions).
#[must_use]
pub fn get_token_extent(buff: &wstr, cursor_pos: usize) -> (Range<usize>, Range<usize>) {
    let cmdsubst_range = get_cmdsubst_extent(buff, cursor_pos);
    let cmdsubst_begin = cmdsubst_range.start;

    // pos is equivalent to cursor_pos within the range of the command substitution {begin, end}.
    let offset_within_cmdsubst = cursor_pos - cmdsubst_range.start;

    let mut cur_begin = cmdsubst_begin + offset_within_cmdsubst;
    let mut cur_end = cur_begin;
    let mut prev_begin = cur_begin;
    let mut prev_end = cur_begin;

    // The command substitution under the cursor lies within the string, or is the whole string.
    assert!(cmdsubst_begin <= buff.len());
    assert!(cmdsubst_range.end <= buff.len());

    for token in Tokenizer::new(
        &buff[cmdsubst_range],
        TokFlags {
            accept_unfinished: true,
            ..Default::default()
        },
    ) {
        let tok_begin = token.offset();
        let mut tok_end = tok_begin;

        // Calculate end of token.
        if token.type_ == TokenType::String {
            tok_end += token.length();
        }

        // Cursor was before beginning of this token, means that the cursor is between two tokens,
        // so we set it to a zero element string and break.
        if tok_begin > offset_within_cmdsubst {
            cur_begin = cmdsubst_begin + offset_within_cmdsubst;
            cur_end = cur_begin;
            break;
        }

        // If cursor is inside the token, this is the token we are looking for. If so, set
        // cur_begin and cur_end and break.
        if token.type_ == TokenType::String && tok_end >= offset_within_cmdsubst {
            cur_begin = cmdsubst_begin + token.offset();
            cur_end = cur_begin + token.length();
            break;
        }

        // Remember previous string token.
        if token.type_ == TokenType::String {
            prev_begin = cmdsubst_begin + token.offset();
            prev_end = prev_begin + token.length();
        }
    }

    // The previous token is one of the command substitution's, or the empty one at the cursor.
    assert!(prev_begin <= buff.len());
    assert!(prev_end >= prev_begin);
    assert!(prev_end <= buff.len());
    (cur_begin..cur_end, prev_begin..prev_end)
}

/// Get the line number at the specified character offset.
#[must_use]
pub fn lineno(s: &wstr, offset: usize) -> usize {
    // Return the line number of position offset, starting with 1.
    if s.is_empty() {
        return 1;
    }

    let end = offset.min(s.len());
    count_newlines(&s[..end]) + 1
}

/// Calculate the line number of the specified cursor position.
#[must_use]
pub fn get_line_from_offset(s: &wstr, pos: usize) -> isize {
    // Return the line pos is on, or -1 if it's after the end.
    if pos > s.len() {
        return -1;
    }
    isize::try_from(count_newlines(&s[..pos])).unwrap_or_else(|_| {
        unreachable!("a string holds at most isize::MAX bytes, so fewer newlines than that")
    })
}

/// Get the offset of the first character on the specified line.
#[must_use]
pub fn get_offset_from_line(s: &wstr, line: i32) -> Option<usize> {
    // Return the first position on line X, counting from 0.
    if line < 0 {
        return None;
    }
    if line == 0 {
        return Some(0);
    }

    let mut count = 0;
    for (pos, _) in s.chars().enumerate().filter(|(_, c)| *c == '\n') {
        count += 1;
        if count == line {
            return Some(pos + 1);
        }
    }
    None
}

/// Return the total offset of the buffer for the cursor position nearest to the specified position.
#[must_use]
pub fn get_offset(s: &wstr, line: i32, line_offset: isize) -> Option<usize> {
    let off = get_offset_from_line(s, line)?;
    let off2 = get_offset_from_line(s, line + 1).unwrap_or(s.len() + 1);

    // A negative offset becomes a very large one, which the end of the line bounds below.
    let mut line_offset = line_offset.cast_unsigned();
    if line_offset >= off2 - off - 1 {
        line_offset = off2 - off - 1;
    }

    Some(off + line_offset)
}

/// Return the given string, unescaping wildcard characters but not performing any other character
/// transformation.
#[must_use]
pub fn unescape_wildcards(s: &wstr) -> WString {
    let mut result = WString::with_capacity(s.len());
    let unesc_qmark = !feature_test(FeatureFlag::QuestionMarkNoGlob);

    let mut i = 0;
    while i < s.len() {
        let c = s.char_at(i);
        if c == '*' {
            result.push(ANY_STRING);
        } else if c == '?' && unesc_qmark {
            result.push(ANY_CHAR);
        } else if (c == '\\' && s.char_at(i + 1) == '*')
            || (unesc_qmark && c == '\\' && s.char_at(i + 1) == '?')
        {
            result.push(s.char_at(i + 1));
            i += 1;
        } else if c == '\\' && s.char_at(i + 1) == '\\' {
            // Not a wildcard, but ensure the next iteration doesn't see this escaped backslash.
            result.push_utfstr(L!("\\\\"));
            i += 1;
        } else {
            result.push(c);
        }
        i += 1;
    }
    result
}

/// Return if the given string contains wildcard characters.
#[must_use]
pub fn contains_wildcards(s: &wstr) -> bool {
    let unesc_qmark = !feature_test(FeatureFlag::QuestionMarkNoGlob);

    let mut i = 0;
    while i < s.len() {
        let c = s.as_char_slice()[i];
        if c == '*' || (unesc_qmark && c == '?') {
            return true;
        } else if c == '\\' {
            let next = s.char_at(i + 1);
            // An escaped wildcard is none; an escaped backslash is not a wildcard either, but
            // ensure the next iteration doesn't see it.
            if next == '*' || (unesc_qmark && next == '?') || next == '\\' {
                i += 1;
            }
        }
        i += 1;
    }
    false
}

/// Escape any wildcard characters in the given string. e.g. convert
/// "a*b" to "a\*b".
#[must_use]
pub fn escape_wildcards(s: &wstr) -> WString {
    let mut result = WString::with_capacity(s.len());
    let unesc_qmark = !feature_test(FeatureFlag::QuestionMarkNoGlob);

    for c in s.chars() {
        if c == '*' {
            result.push_str("\\*");
        } else if unesc_qmark && c == '?' {
            result.push_str("\\?");
        } else if c == '\\' {
            result.push_str("\\\\");
        } else {
            result.push(c);
        }
    }
    result
}

/// Checks if the specified string is a help option.
#[must_use]
pub fn argument_is_help(s: &wstr) -> bool {
    [L!("-h"), L!("--help")].contains(&s)
}

/// Returns true if the specified command is a builtin that may not be used in a pipeline.
fn parser_is_pipe_forbidden(word: &wstr) -> bool {
    [
        L!("exec"),
        L!("case"),
        L!("break"),
        L!("return"),
        L!("continue"),
    ]
    .contains(&word)
}

// Return a pointer to the first argument node of an argument_or_redirection_list_t, or nullptr if
// there are no arguments.
fn get_first_arg(list: &ast::ArgumentOrRedirectionList) -> Option<&ast::Argument> {
    for v in list {
        if v.is_argument() {
            return Some(v.argument());
        }
    }
    None
}

/// Given a wide character immediately after a dollar sign, return the appropriate error message.
/// For example, if wc is @, then the variable name was $@ and we suggest $argv.
fn error_for_character(c: char) -> WString {
    match c {
        '?' => ERROR_NOT_STATUS.to_owned(),
        '#' => ERROR_NOT_ARGV_COUNT.to_owned(),
        '@' => ERROR_NOT_ARGV_AT.to_owned(),
        '*' => ERROR_NOT_ARGV_STAR.to_owned(),
        _ if [
            '$',
            VARIABLE_EXPAND,
            VARIABLE_EXPAND_SINGLE,
            VARIABLE_EXPAND_EMPTY,
        ]
        .contains(&c) =>
        {
            ERROR_NOT_PID.to_owned()
        }
        _ if [BRACE_END, '}', ',', BRACE_SEP].contains(&c) => ERROR_NO_VAR_NAME.to_owned(),
        _ => sprintf!(ERROR_BAD_VAR_CHAR1, c),
    }
}

/// How deep command substitutions may nest in what the Shell checks, highlights and indents:
/// the one nesting bound of the Shell's parsing (04-aoshparsedepth's parser takes it for blocks
/// and brace groups). Each level of a substitution is a recursion of the check, the highlighter
/// and the indenter, and the highlighter runs on threads of 2 MiB stacks: past the bound, the
/// check refuses the line, and the highlighter and the indenter go no deeper, where 1,000
/// nested levels pasted at the prompt overflowed a thread's stack and ended the session
/// (security review S2's S2-02). Measured on a 2 MiB thread in the test build without the bound
/// (2026-12-31, a build VM): the check overflowed between 1,024 and 2,048 levels, the
/// highlighter between 512 and 1,024, the indenter between 256 and 512; 128 keeps the
/// indenter, the deepest per level, at half of what it survived, and lies below the 500 levels
/// a substitution may run at (REQ-SHELL-10).
pub const NESTING_DEPTH_LIMIT: usize = 128;

/// The error of a command substitution nested deeper than [`NESTING_DEPTH_LIMIT`].
const NESTING_TOO_DEEP_MESSAGE: &wstr = L!("Command substitutions nest deeper than %d levels");

/// Given a string, detect parse errors in it. If `allow_incomplete` is set, then if the string is
/// incomplete (e.g. an unclosed quote), an error is not returned and `ParseIssue::incomplete`
/// is set in the return value. If `allow_incomplete` is not set, then incomplete strings result in an
/// error.
///
/// # Errors
///
/// The [`ParseIssue`] found: an error, whose texts are appended to `out_errors` if given, or
/// incomplete input.
///
/// # Panics
///
/// Where a script holds an unclosed quote or substitution and `allow_incomplete` is false,
/// which the parse it makes rules out (fish's assertion).
pub fn detect_parse_errors(
    buff_src: &wstr,
    out_errors: Option<&mut ParseErrorList>,
    allow_incomplete: bool, /*=false*/
) -> Result<(), ParseIssue> {
    detect_parse_errors_at(buff_src, out_errors, allow_incomplete, 0)
}

/// [`detect_parse_errors`] of a script `depth` command substitutions deep.
fn detect_parse_errors_at(
    buff_src: &wstr,
    mut out_errors: Option<&mut ParseErrorList>,
    allow_incomplete: bool,
    depth: usize,
) -> Result<(), ParseIssue> {
    // Whether there's an unclosed quote or subshell, and therefore unfinished. This is only set if
    // allow_incomplete is set.
    let mut has_unclosed_quote_or_subshell = false;

    let parse_flags = ParseTreeFlags {
        leave_unterminated: allow_incomplete,
        ..Default::default()
    };

    // Parse the input string into an ast. Some errors are detected here.
    let mut parse_errors = ParseErrorList::new();
    let ast = ast::parse(buff_src, parse_flags, Some(&mut parse_errors));
    if allow_incomplete {
        // fish-shell issue 1238: If the only error was unterminated quote, then consider this to
        // have parsed successfully.
        parse_errors.retain(|parse_error| {
            if [
                ParseErrorCode::TokenizerUnterminatedQuote,
                ParseErrorCode::TokenizerUnterminatedSubshell,
            ]
            .contains(&parse_error.code)
            {
                // Remove this error, since we don't consider it a real error.
                has_unclosed_quote_or_subshell = true;
                false
            } else {
                true
            }
        });
    }

    // has_unclosed_quote_or_subshell may only be set if allow_incomplete is true.
    assert!(!has_unclosed_quote_or_subshell || allow_incomplete);
    if has_unclosed_quote_or_subshell {
        // We do not bother to validate the rest of the tree in this case.
        return ParseIssue::INCOMPLETE;
    }

    // Early parse error, stop here.
    if !parse_errors.is_empty() {
        if let Some(errors) = out_errors.as_mut() {
            errors.extend(parse_errors);
        }
        return ParseIssue::ERROR;
    }

    // Defer to the tree-walking version.
    detect_parse_errors_in_ast_at(&ast, buff_src, out_errors, depth)
}

/// Like [`detect_parse_errors`] but accepts an already-parsed ast.
/// The top of the ast is assumed to be a job list.
///
/// # Errors
///
/// The [`ParseIssue`] found: an error, whose texts are appended to `out_errors` if given, or
/// incomplete input.
pub fn detect_parse_errors_in_ast(
    ast: &Ast,
    buff_src: &wstr,
    out_errors: Option<&mut ParseErrorList>,
) -> Result<(), ParseIssue> {
    detect_parse_errors_in_ast_at(ast, buff_src, out_errors, 0)
}

/// [`detect_parse_errors_in_ast`] of a script `depth` command substitutions deep.
fn detect_parse_errors_in_ast_at(
    ast: &Ast,
    buff_src: &wstr,
    mut out_errors: Option<&mut ParseErrorList>,
    depth: usize,
) -> Result<(), ParseIssue> {
    // The issue to return.
    // We break out various reasons for incompleteness to be explicit.
    let mut issue = ParseIssue::default();

    // Whether we encountered an unclosed block. We detect this via an 'end_command' block without
    // source.
    let mut has_unclosed_block = false;

    // Whether we encounter a missing statement, i.e. a newline after a pipe. This is found by
    // detecting job_continuations that have source for pipes but not the statement.
    let mut has_unclosed_pipe = false;

    // Whether we encounter a missing job, i.e. a newline after && or ||. This is found by
    // detecting job_conjunction_continuations that have source for && or || but not the job.
    let mut has_unclosed_conjunction = false;

    // Expand all commands.
    // Verify 'or' and 'and' not used inside pipelines.
    // Verify return only within a function.
    // Verify no variable expansions.

    let mut traversal = ast::Traversal::new(ast.top());
    while let Some(node) = traversal.next() {
        match node.kind() {
            Kind::JobContinuation(jc)
                // Somewhat clumsy way of checking for a statement without source in a pipeline.
                // See if our pipe has source but our statement does not.
                if jc.pipe.has_source() && jc.statement.try_source_range().is_none() => {
                    has_unclosed_pipe = true;
                }
            Kind::JobConjunction(job_conjunction) => {
                issue.error |= detect_errors_in_job_conjunction(job_conjunction, &mut out_errors);
            }
            Kind::JobConjunctionContinuation(jcc)
                // Somewhat clumsy way of checking for a job without source in a conjunction.
                // See if our conjunction operator (&& or ||) has source but our job does not.
                if jcc.conjunction.has_source() && jcc.job.try_source_range().is_none() => {
                    has_unclosed_conjunction = true;
                }
            Kind::Argument(arg) => {
                let arg_src = arg.source(buff_src);
                if let Err(error) = detect_errors_in_argument_at(arg, arg_src, &mut out_errors, depth)
                {
                    issue.error |= error.error;
                    issue.incomplete |= error.incomplete;
                }
            }
            Kind::JobPipeline(job)
                // Disallow background in the following cases:
                //
                // foo & ; and bar
                // foo & ; or bar
                // if foo & ; end
                // while foo & ; end
                // If it's not a background job, nothing to do.
                if job.bg.is_some() => {
                    issue.error |=
                        detect_errors_in_backgrounded_job(&traversal, job, &mut out_errors);
                }
            Kind::DecoratedStatement(stmt) => {
                issue.error |= detect_errors_in_decorated_statement(
                    buff_src,
                    &traversal,
                    stmt,
                    &mut out_errors,
                );
            }
            Kind::BlockStatement(block) => {
                // If our 'end' had no source, we are unsourced.
                if !block.end.has_source() {
                    has_unclosed_block = true;
                }
                issue.error |= detect_errors_in_block_redirection_list(
                    node,
                    &block.args_or_redirs,
                    &mut out_errors,
                );
            }
            Kind::BraceStatement(brace_statement) => {
                // If our closing brace had no source, we are unsourced.
                if !brace_statement.right_brace.has_source() {
                    has_unclosed_block = true;
                }
                issue.error |= detect_errors_in_block_redirection_list(
                    node,
                    &brace_statement.args_or_redirs,
                    &mut out_errors,
                );
            }
            Kind::IfStatement(ifs) => {
                // If our 'end' had no source, we are unsourced.
                if !ifs.end.has_source() {
                    has_unclosed_block = true;
                }
                issue.error |= detect_errors_in_block_redirection_list(
                    node,
                    &ifs.args_or_redirs,
                    &mut out_errors,
                );
            }
            Kind::SwitchStatement(switchs) => {
                // If our 'end' had no source, we are unsourced.
                if !switchs.end.has_source() {
                    has_unclosed_block = true;
                }
                issue.error |= detect_errors_in_block_redirection_list(
                    node,
                    &switchs.args_or_redirs,
                    &mut out_errors,
                );
            }
            _ => {}
        }
    }

    issue.incomplete |= has_unclosed_block || has_unclosed_pipe || has_unclosed_conjunction;
    if issue.error || issue.incomplete {
        Err(issue)
    } else {
        Ok(())
    }
}

/// Detect errors in the specified string when parsed as an argument list. Returns the text of an
/// error, or none if no error occurred.
///
/// # Errors
///
/// The description of the first error found, with `prefix` before it, the line and a caret.
pub fn detect_errors_in_argument_list(arg_list_src: &wstr, prefix: &wstr) -> Result<(), WString> {
    // Helper to return a description of the first error.
    let get_error_text = |errors: &ParseErrorList| {
        let Some(first) = errors.first() else {
            unreachable!("Expected an error: a parse or an argument that failed records one");
        };
        Err(first.describe_with_prefix(
            arg_list_src,
            prefix,
            false, /* not interactive */
            false, /* don't skip caret */
        ))
    };

    // Parse the string as a freestanding argument list.
    let mut errors = ParseErrorList::new();
    let ast = ast::parse_argument_list(arg_list_src, ParseTreeFlags::default(), Some(&mut errors));
    if !errors.is_empty() {
        return get_error_text(&errors);
    }

    // Get the root argument list and extract arguments from it.
    // Test each of these.
    let arg_list: &ast::FreestandingArgumentList = ast.top();
    let args = &arg_list.arguments;
    for arg in args {
        let arg_src = arg.source(arg_list_src);
        if detect_errors_in_argument(arg, arg_src, &mut Some(&mut errors)).is_err() {
            return get_error_text(&errors);
        }
    }
    Ok(())
}

/// Append a syntax error to the given error list, if there is one, with the text `text` makes,
/// which it makes only then; and return true, the error found.
fn append_syntax_error(
    errors: &mut Option<&mut ParseErrorList>,
    source_location: usize,
    source_length: usize,
    text: impl FnOnce() -> WString,
) -> bool {
    if let Some(errors) = errors.as_mut() {
        errors.push(ParseError {
            text: text(),
            code: ParseErrorCode::Syntax,
            source_start: source_location,
            source_length,
        });
    }
    true
}

/// Check if a subtoken, `begin..end` of the argument `arg_src` at `source_start`, contains errors.
/// Returns true if there is an error, and appends to `out_errors` if provided.
fn check_subtoken(
    arg_src: &wstr,
    source_start: usize,
    begin: usize,
    end: usize,
    initial_double_quotes: bool,
    out_errors: &mut Option<&mut ParseErrorList>,
) -> bool {
    let Some(unesc) = unescape_string(
        &arg_src[begin..end],
        UnescapeStringStyle::Script(UnescapeFlags {
            special: true,
            initial_double_quotes,
            ..Default::default()
        }),
    ) else {
        if out_errors.is_some() {
            let src = arg_src.as_char_slice();
            if src.len() == 2
                && src[0] == '\\'
                && (src[1] == 'c'
                    || src[1].eq_ignore_ascii_case(&'u')
                    || src[1].eq_ignore_ascii_case(&'x'))
            {
                append_syntax_error(out_errors, source_start + begin, end - begin, || {
                    sprintf!("Incomplete escape sequence '%s'", arg_src)
                });
                return true;
            }
            append_syntax_error(out_errors, source_start + begin, end - begin, || {
                sprintf!("Invalid token '%s'", arg_src)
            });
        }
        return true;
    };

    let mut errored = false;
    // Check for invalid variable expansions.
    let unesc = unesc.as_char_slice();
    for (index, c) in unesc.iter().enumerate() {
        if ![VARIABLE_EXPAND, VARIABLE_EXPAND_SINGLE].contains(c) {
            continue;
        }
        let next_char = unesc.get(index + 1).copied().unwrap_or('\0');
        if !matches!(next_char, VARIABLE_EXPAND | VARIABLE_EXPAND_SINGLE | '(')
            && !valid_var_name_char(next_char)
        {
            errored = true;
            if let Some(out_errors) = out_errors {
                let mut first_dollar = index;
                while first_dollar > 0
                    && [VARIABLE_EXPAND, VARIABLE_EXPAND_SINGLE].contains(&unesc[first_dollar - 1])
                {
                    first_dollar -= 1;
                }
                expand_variable_error(unesc.into(), source_start, first_dollar, out_errors);
            }
        }
    }

    errored
}

/// Test if this argument contains any errors. Detected errors include syntax errors in command
/// substitutions, improperly escaped characters and improper use of the variable expansion
/// operator.
///
/// # Errors
///
/// The [`ParseIssue`] found: an error, whose texts are appended to `out_errors` if given, or
/// incomplete input in a command substitution.
pub fn detect_errors_in_argument(
    arg: &ast::Argument,
    arg_src: &wstr,
    out_errors: &mut Option<&mut ParseErrorList>,
) -> Result<(), ParseIssue> {
    detect_errors_in_argument_at(arg, arg_src, out_errors, 0)
}

/// [`detect_errors_in_argument`] of an argument `depth` command substitutions deep: one
/// deeper than [`NESTING_DEPTH_LIMIT`] is refused at its opening parenthesis, its contents not
/// checked.
fn detect_errors_in_argument_at(
    arg: &ast::Argument,
    arg_src: &wstr,
    out_errors: &mut Option<&mut ParseErrorList>,
    depth: usize,
) -> Result<(), ParseIssue> {
    let Some(source_range) = arg.try_source_range() else {
        return Ok(());
    };

    let source_start = source_range.start();
    let mut issue = ParseIssue::default();

    let mut cursor = 0;
    let mut checked = 0;
    let mut checked_quoted = false;

    let mut do_loop = true;
    let mut is_quoted = false;
    while do_loop {
        let mut has_dollar = false;
        match locate_cmdsubst_range(
            arg_src,
            &mut cursor,
            false,
            Some(&mut is_quoted),
            Some(&mut has_dollar),
        ) {
            Err(()) => {
                issue.error = true;
                append_syntax_error(out_errors, source_start, 1, || {
                    sprintf!("Mismatched parenthesis")
                });
                return Err(issue);
            }
            Ok(None) => {
                do_loop = false;
            }
            Ok(Some(cmdsub)) => {
                issue.error |= check_subtoken(
                    arg_src,
                    source_start,
                    checked,
                    cmdsub.opening_paren_offset() - usize::from(has_dollar),
                    checked_quoted,
                    out_errors,
                );
                if depth >= NESTING_DEPTH_LIMIT {
                    issue.error = true;
                    append_syntax_error(
                        out_errors,
                        source_start + cmdsub.opening_paren_offset(),
                        1,
                        || sprintf!(NESTING_TOO_DEEP_MESSAGE, NESTING_DEPTH_LIMIT),
                    );
                    return Err(issue);
                }
                let mut subst_errors = ParseErrorList::new();
                if let Err(error) = detect_parse_errors_at(
                    &arg_src[cmdsub.command_range()],
                    Some(&mut subst_errors),
                    false,
                    depth + 1,
                ) {
                    issue.error |= error.error;
                    issue.incomplete |= error.incomplete;
                }

                // Our command substitution produced error offsets relative to its source. Tweak the
                // offsets of the errors in the command substitution to account for both its offset
                // within the string, and the offset of the node.
                let error_offset = cmdsub.opening_paren_offset() + 1 + source_start;
                parse_error_offset_source_start(&mut subst_errors, error_offset);
                if let Some(out_errors) = out_errors {
                    out_errors.extend(subst_errors);
                }

                checked = cmdsub.end();
                checked_quoted = is_quoted;
            }
        }
    }

    issue.error |= check_subtoken(
        arg_src,
        source_start,
        checked,
        arg_src.len(),
        checked_quoted,
        out_errors,
    );
    if issue.error || issue.incomplete {
        Err(issue)
    } else {
        Ok(())
    }
}

fn detect_errors_in_job_conjunction(
    job_conjunction: &ast::JobConjunction,
    parse_errors: &mut Option<&mut ParseErrorList>,
) -> bool {
    // Disallow background immediately before conjunction continuations. For example:
    // foo & && bar
    // foo & || baz
    let continuations = &job_conjunction.continuations;
    let jobs = iter::once(&job_conjunction.job)
        .chain(continuations.iter().map(|continuation| &continuation.job));
    for (job, continuation) in jobs.zip(continuations.iter()) {
        if job.bg.is_some() {
            let conjunction = &continuation.conjunction;
            return append_syntax_error(
                parse_errors,
                conjunction.source_range().start(),
                conjunction.source_range().length(),
                || {
                    sprintf!(
                        BOOL_AFTER_BACKGROUND_MESSAGE,
                        if conjunction.token_type() == ParseTokenType::AndAnd {
                            L!("&&")
                        } else {
                            L!("||")
                        }
                    )
                },
            );
        }
    }

    false
}

/// Given that the job should be backgrounded, return true if we detect any errors.
fn detect_errors_in_backgrounded_job(
    traversal: &Traversal,
    job: &ast::JobPipeline,
    parse_errors: &mut Option<&mut ParseErrorList>,
) -> bool {
    let Some(source_range) = job.try_source_range() else {
        return false;
    };

    let mut errored = false;
    // Disallow background in the following cases:
    // foo & ; and bar
    // foo & ; or bar
    // if foo & ; end
    // while foo & ; end
    let Kind::JobConjunction(job_conj) = traversal.parent(job).kind() else {
        return false;
    };

    let job_conj_parent = traversal.parent(job_conj);
    if matches!(
        job_conj_parent.kind(),
        Kind::IfClause(_) | Kind::WhileHeader(_)
    ) {
        errored = append_syntax_error(
            parse_errors,
            source_range.start(),
            source_range.length(),
            || sprintf!(BACKGROUND_IN_CONDITIONAL_MESSAGE),
        );
    } else if let Kind::JobList(jlist) = job_conj_parent.kind() {
        // This isn't very complete, e.g. we don't catch 'foo & ; not and bar'.
        // Find the index of ourselves in the job list.
        let Some(index) = jlist.iter().position(|job| is_same_node(job, job_conj)) else {
            unreachable!("Should have found the job in the list: it is the list's child");
        };

        // Try getting the next job and check its decorator.
        if let Some(next) = jlist.get(index + 1)
            && let Some(deco) = &next.decorator
        {
            assert!(
                [ParseKeyword::And, ParseKeyword::Or].contains(&deco.keyword()),
                "Unexpected decorator keyword"
            );
            let deco_name = if deco.keyword() == ParseKeyword::And {
                L!("and")
            } else {
                L!("or")
            };
            errored = append_syntax_error(
                parse_errors,
                deco.source_range().start(),
                deco.source_range().length(),
                || sprintf!(BOOL_AFTER_BACKGROUND_MESSAGE, deco_name),
            );
        }
    }
    errored
}

/// Where the decorated statement `dst` stands in its job's pipeline.
fn pipeline_position(
    traversal: &ast::Traversal,
    dst: &ast::DecoratedStatement,
) -> PipelinePosition {
    // Get the statement we are part of.
    let Kind::Statement(st) = traversal.parent(dst).kind() else {
        unreachable!("a decorated statement is a statement's child");
    };

    // Walk up to the job.
    let Some(job) = traversal.parent_nodes().find_map(|n| match n.kind() {
        Kind::JobPipeline(job) => Some(job),
        _ => None,
    }) else {
        unreachable!("should have found the job: every statement is part of one");
    };

    // Check our pipeline position.
    if job.continuation.is_empty() {
        PipelinePosition::None
    } else if is_same_node(&job.statement, st) {
        PipelinePosition::First
    } else {
        PipelinePosition::Subsequent
    }
}

/// Given the decorated statement `dst` at `pipe_pos` in its pipeline, return true if it is a
/// command that may not stand there: `exec` in a pipeline, or an undecorated `and`, `or` or
/// `time` after a pipeline's first command.
fn detect_errors_in_pipeline_position(
    buff_src: &wstr,
    dst: &ast::DecoratedStatement,
    pipe_pos: PipelinePosition,
    parse_errors: &mut Option<&mut ParseErrorList>,
) -> bool {
    let mut errored = false;
    let source_start = dst.source_range().start();
    let source_length = dst.source_range().length();

    // Check that we don't try to pipe through exec.
    if pipe_pos != PipelinePosition::None && dst.decoration() == StatementDecoration::Exec {
        errored = append_syntax_error(parse_errors, source_start, source_length, || {
            sprintf!(INVALID_PIPELINE_CMD_MESSAGE, "exec")
        });
    }

    // This is a somewhat stale check that 'and' and 'or' are not in pipelines, except at the
    // beginning. We can't disallow them as commands entirely because we need to support 'and
    // --help', etc.
    // We only reject it if we have no decoration.
    // `echo foo | command time something`
    // is entirely fair and valid.
    // Other current decorations like "exec"
    // are already forbidden.
    if pipe_pos == PipelinePosition::Subsequent && dst.decoration() == StatementDecoration::None {
        // check if our command is 'and' or 'or'. This is very clumsy; we don't catch e.g. quoted
        // commands.
        let command = dst.command.source(buff_src);
        if [L!("and"), L!("or")].contains(&command) {
            errored = append_syntax_error(parse_errors, source_start, source_length, || {
                sprintf!(INVALID_PIPELINE_CMD_MESSAGE, command)
            });
        }

        // Similarly for time (fish-shell issue 8841).
        if command == "time" {
            errored = append_syntax_error(parse_errors, source_start, source_length, || {
                sprintf!(TIME_IN_PIPELINE_MESSAGE)
            });
        }
    }
    errored
}

/// Given `command`, `break` or `continue`, at `source_start` with `source_length`, return true if
/// it is outside a loop, which it can then neither break nor continue.
fn detect_errors_in_loop_control(
    traversal: &ast::Traversal,
    command: &wstr,
    source_start: usize,
    source_length: usize,
    parse_errors: &mut Option<&mut ParseErrorList>,
) -> bool {
    // Walk up until we hit a 'for' or 'while' loop. If we hit a function first,
    // stop the search; we can't break an outer loop from inside a function.
    // This is a little funny because we can't tell if it's a 'for' or 'while'
    // loop from the ancestor alone; we need the header. That is, we hit a
    // block_statement, and have to check its header.
    let mut found_loop = false;
    for block in traversal.parent_nodes().filter_map(|anc| match anc.kind() {
        Kind::BlockStatement(block) => Some(block),
        _ => None,
    }) {
        match block.header {
            ast::BlockStatementHeader::For(_) | ast::BlockStatementHeader::While(_) => {
                // This is a loop header, so we can break or continue.
                found_loop = true;
                break;
            }
            ast::BlockStatementHeader::Function(_) => {
                // This is a function header, so we cannot break or
                // continue. We stop our search here.
                found_loop = false;
                break;
            }
            ast::BlockStatementHeader::Begin(_) => {}
        }
    }

    if found_loop {
        return false;
    }
    if command == "break" {
        append_syntax_error(parse_errors, source_start, source_length, || {
            sprintf!(INVALID_BREAK_MESSAGE)
        })
    } else {
        append_syntax_error(parse_errors, source_start, source_length, || {
            sprintf!(INVALID_CONTINUE_MESSAGE)
        })
    }
}

/// Given a source buffer `buff_src` and decorated statement `dst` within it, return true if there
/// is an error and false if not.
fn detect_errors_in_decorated_statement(
    buff_src: &wstr,
    traversal: &ast::Traversal,
    dst: &ast::DecoratedStatement,
    parse_errors: &mut Option<&mut ParseErrorList>,
) -> bool {
    let source_start = dst.source_range().start();
    let source_length = dst.source_range().length();
    let decoration = dst.decoration();

    // Determine if the first argument is help.
    let mut first_arg_is_help = false;
    if let Some(arg) = get_first_arg(&dst.args_or_redirs) {
        let arg_src = arg.source(buff_src);
        first_arg_is_help = argument_is_help(arg_src);
    }

    let pipe_pos = pipeline_position(traversal, dst);
    let is_in_pipeline = pipe_pos != PipelinePosition::None;
    let mut errored = detect_errors_in_pipeline_position(buff_src, dst, pipe_pos, parse_errors);

    // $status specifically is invalid as a command,
    // to avoid people trying `if $status`.
    // We see this surprisingly regularly.
    let com = dst.command.source(buff_src);
    if com == "$status" {
        errored = append_syntax_error(parse_errors, source_start, source_length, || {
            L!("$status is not valid as a command. See `if --help`").to_owned()
        });
    }

    let unexp_command = com;
    if !unexp_command.is_empty() {
        // Check that we can expand the command.
        // Make a new error list so we can fix the offset for just those, then append later.
        let mut new_errors = ParseErrorList::new();
        let mut command = WString::new();
        if expand_command_name_for_check(
            unexp_command,
            &mut OperationContext::empty(),
            &mut command,
            Some(&mut new_errors),
        )
        .failed()
        {
            errored = true;
        }

        // Check that pipes are sound.
        if !errored && parser_is_pipe_forbidden(&command) && is_in_pipeline {
            errored = append_syntax_error(parse_errors, source_start, source_length, || {
                sprintf!(INVALID_PIPELINE_CMD_MESSAGE, command)
            });
        }

        // Check that we don't break or continue from outside a loop.
        if !errored && (command == "break" || command == "continue") && !first_arg_is_help {
            errored = detect_errors_in_loop_control(
                traversal,
                &command,
                source_start,
                source_length,
                parse_errors,
            );
        }

        // Check that we don't do an invalid builtin (fish-shell issue 1252). A name holding a
        // brace expansion is the run's to check, as above: the check expands no brace
        // (security review S2's S2-03), and `builtin {echo,printf} x` runs `echo`.
        if !errored
            && decoration == StatementDecoration::Builtin
            && !holds_brace_expansion(unexp_command)
        {
            let mut command = unexp_command.to_owned();
            if expand_one(
                &mut command,
                ExpandFlags::FAIL_ON_CMDSUBST,
                &mut OperationContext::empty(),
                match parse_errors {
                    Some(pe) => Some(pe),
                    None => None,
                },
            ) && !builtin_exists(unexp_command)
            {
                errored = append_syntax_error(parse_errors, source_start, source_length, || {
                    sprintf!(UNKNOWN_BUILTIN_ERROR_MESSAGE, unexp_command)
                });
            }
        }

        if let Some(parse_errors) = parse_errors {
            // The expansion errors here go from the *command* onwards,
            // so we need to offset them by the *command* offset,
            // excluding the decoration.
            parse_error_offset_source_start(&mut new_errors, dst.command.source_range().start());
            parse_errors.extend(new_errors);
        }
    }
    errored
}

// Given we have a trailing ArgumentOrRedirectionList, like `begin; end > /dev/null`, verify that
// there are no arguments in the list. The parent of the list is provided.
fn detect_errors_in_block_redirection_list(
    parent: &dyn Node,
    args_or_redirs: &ast::ArgumentOrRedirectionList,
    out_errors: &mut Option<&mut ParseErrorList>,
) -> bool {
    let Some(first_arg) = get_first_arg(args_or_redirs) else {
        return false;
    };
    let r = first_arg.source_range();
    if let Kind::BraceStatement(_) = parent.kind() {
        append_syntax_error(out_errors, r.start(), r.length(), || {
            sprintf!(RIGHT_BRACE_ARG_MESSAGE)
        });
    } else {
        append_syntax_error(out_errors, r.start(), r.length(), || {
            sprintf!(END_ARG_MESSAGE)
        });
    }
    true
}

/// Given a string containing a variable expansion error, append an appropriate error to the errors
/// list. The `global_token_pos` is the offset of the token in the larger source, and the
/// `dollar_pos` is the offset of the offending dollar sign within the token.
///
/// # Panics
///
/// Where no error was added for the misused `$`, which every path of it adds (fish's assertion).
pub fn expand_variable_error(
    token: &wstr,
    global_token_pos: usize,
    dollar_pos: usize,
    errors: &mut ParseErrorList,
) {
    let start_error_count = errors.len();
    let mut out_errors = Some(&mut *errors);
    // Note that dollar_pos is probably VARIABLE_EXPAND or VARIABLE_EXPAND_SINGLE, not a literal
    // dollar sign.
    let token = token.as_char_slice();
    let double_quotes = token[dollar_pos] == VARIABLE_EXPAND_SINGLE;
    let global_dollar_pos = global_token_pos + dollar_pos;
    let global_after_dollar_pos = global_dollar_pos + 1;
    let char_after_dollar = token.get(dollar_pos + 1).copied().unwrap_or('\0');

    match char_after_dollar {
        BRACE_BEGIN | '{' => {
            // The BRACE_BEGIN is for unquoted, the { is for quoted. Anyways we have (possible
            // quoted) ${. See if we have a }, and the stuff in between is variable material. If so,
            // report a bracket error. Otherwise just complain about the ${.
            let mut looks_like_variable = false;
            let closing_bracket = token
                .iter()
                .skip(dollar_pos + 2)
                .position(|c| {
                    *c == if char_after_dollar == '{' {
                        '}'
                    } else {
                        BRACE_END
                    }
                })
                .map(|p| p + dollar_pos + 2);
            let mut var_name = L!("");
            if let Some(var_end) = closing_bracket {
                let var_start = dollar_pos + 2;
                var_name = (&token[var_start..var_end]).into();
                looks_like_variable = valid_var_name(var_name);
            }
            if looks_like_variable {
                let format = if double_quotes {
                    ERROR_BRACKETED_VARIABLE_QUOTED1
                } else {
                    ERROR_BRACKETED_VARIABLE1
                };
                append_syntax_error(&mut out_errors, global_after_dollar_pos, 1, || {
                    sprintf!(format, truncate(var_name, ERROR_VARIABLE_NAME_LENGTH))
                });
            } else {
                append_syntax_error(&mut out_errors, global_after_dollar_pos, 1, || {
                    sprintf!(ERROR_BAD_VAR_CHAR1, '{')
                });
            }
        }
        INTERNAL_SEPARATOR => {
            // e.g.: echo foo"$"baz
            // These are only ever quotes, not command substitutions. Command substitutions are
            // handled earlier.
            append_syntax_error(&mut out_errors, global_dollar_pos, 1, || {
                sprintf!(ERROR_NO_VAR_NAME)
            });
        }
        '\0' => {
            append_syntax_error(&mut out_errors, global_dollar_pos, 1, || {
                sprintf!(ERROR_NO_VAR_NAME)
            });
        }
        _ => {
            let mut token_stop_char = char_after_dollar;
            // Unescape (see fish-shell issue 50).
            if token_stop_char == ANY_CHAR {
                token_stop_char = '?';
            } else if [ANY_STRING, ANY_STRING_RECURSIVE].contains(&token_stop_char) {
                token_stop_char = '*';
            }

            // Determine which error message to use. The format string may not consume all the
            // arguments we pass but that's harmless.
            append_syntax_error(&mut out_errors, global_after_dollar_pos, 1, || {
                error_for_character(token_stop_char)
            });
        }
    }

    // We should have appended exactly one error: each branch above appends one.
    assert_eq!(errors.len(), start_error_count + 1);
}

/// Error message for use of backgrounded commands before and/or.
pub(crate) const BOOL_AFTER_BACKGROUND_MESSAGE: &wstr =
    L!("The '%s' command can not be used immediately after a backgrounded job");

/// Error message for backgrounded commands as conditionals.
const BACKGROUND_IN_CONDITIONAL_MESSAGE: &wstr =
    L!("Backgrounded commands can not be used as conditionals");

/// Error message for arguments to 'end'
const END_ARG_MESSAGE: &wstr = L!("'end' does not take arguments. Did you forget a ';'?");

/// Error message for arguments to '}'
const RIGHT_BRACE_ARG_MESSAGE: &wstr = L!("'}' does not take arguments. Did you forget a ';'?");

/// Error message when 'time' is in a pipeline.
const TIME_IN_PIPELINE_MESSAGE: &wstr =
    L!("The 'time' command may only be at the beginning of a pipeline");

/// Maximum length of a variable name to show in error reports before truncation
const ERROR_VARIABLE_NAME_LENGTH: usize = 16;

#[cfg(test)]
mod tests {
    use std::ops::Range;

    use atomos_aosh_pcre2::utf32::Regex;

    use super::{
        BOOL_AFTER_BACKGROUND_MESSAGE, detect_parse_errors, get_cmdsubst_extent,
        get_process_extent, slice_length,
    };
    use crate::parse_constants::{
        ERROR_BAD_VAR_CHAR1, ERROR_BRACKETED_VARIABLE_QUOTED1, ERROR_BRACKETED_VARIABLE1,
        ERROR_NO_VAR_NAME, ERROR_NOT_ARGV_AT, ERROR_NOT_ARGV_COUNT, ERROR_NOT_ARGV_STAR,
        ERROR_NOT_PID, ERROR_NOT_STATUS,
    };
    use crate::prelude::*;
    use crate::tests::prelude::{serial, test_init};

    /// Given a format string, returns a list of non-empty strings separated by format
    /// specifiers. The format specifiers themselves are omitted.
    fn separate_by_format_specifiers(format: &wstr) -> Vec<&wstr> {
        let format_specifier_regex = Regex::new(L!(r"%[cds]").as_char_slice()).unwrap();
        let mut result = vec![];
        let mut offset = 0;
        for mtch in format_specifier_regex.find_iter(format.as_char_slice()) {
            let mtch = mtch.unwrap();
            let component = &format[offset..mtch.start()];
            result.push(component);
            offset = mtch.end();
        }
        result.push(&format[offset..]);
        // Avoid mismatch from localised  quotes.
        for component in &mut result {
            *component = component.trim_matches('\'');
        }
        result
    }

    /// Given a format string 'format', return true if the string may have been produced by that
    /// format string. We do this by splitting the format string around the format specifiers, and
    /// then ensuring that each of the remaining chunks is found (in order) in the string.
    fn string_matches_format(s: &wstr, format: &wstr) -> bool {
        let components = separate_by_format_specifiers(format);
        let mut index = 0;
        for component in components {
            let Some(relpos) = s[index..].find(component) else {
                return false;
            };
            index += relpos + component.len();
            assert!(index <= s.len());
        }
        true
    }

    /// Assert that `src` has a parse error, the first of which `error_text_format` may have
    /// produced.
    fn validate_error(src: &str, error_text_format: &wstr) {
        let mut errors = vec![];
        let res = detect_parse_errors(&WString::from(src), Some(&mut errors), false);
        assert!(res.is_err());
        assert!(
            string_matches_format(&errors[0].text, error_text_format),
            "command '{}' is expected to match error pattern '{}' but is '{}'",
            src,
            error_text_format,
            errors[0].text
        );
    }

    /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: reference.
    ///
    /// Each misuse of `$` and each background job before a conjunction is reported with its
    /// own message, fish's.
    #[test]
    fn each_misuse_is_reported_with_its_own_message() {
        let _serial = serial();
        test_init();
        validate_error("echo $^", ERROR_BAD_VAR_CHAR1);
        validate_error("echo foo${a}bar", ERROR_BRACKETED_VARIABLE1);
        validate_error("echo foo\"${a}\"bar", ERROR_BRACKETED_VARIABLE_QUOTED1);
        validate_error("echo foo\"${\"bar", ERROR_BAD_VAR_CHAR1);
        validate_error("echo $?", ERROR_NOT_STATUS);
        validate_error("echo $$", ERROR_NOT_PID);
        validate_error("echo $#", ERROR_NOT_ARGV_COUNT);
        validate_error("echo $@", ERROR_NOT_ARGV_AT);
        validate_error("echo $*", ERROR_NOT_ARGV_STAR);
        validate_error("echo $", ERROR_NO_VAR_NAME);
        validate_error("echo foo\"$\"bar", ERROR_NO_VAR_NAME);
        validate_error("echo \"foo\"$\"bar\"", ERROR_NO_VAR_NAME);
        validate_error("echo foo $ bar", ERROR_NO_VAR_NAME);
        validate_error("echo 1 & && echo 2", BOOL_AFTER_BACKGROUND_MESSAGE);
        validate_error(
            "echo 1 && echo 2 & && echo 3",
            BOOL_AFTER_BACKGROUND_MESSAGE,
        );
    }

    /// Assert that the process under `cursor` in `commandline` spans `expected_range`.
    fn validate_process_extent(commandline: &str, cursor: usize, expected_range: Range<usize>) {
        assert_eq!(
            get_process_extent(&WString::from(commandline), cursor, None),
            expected_range
        );
    }

    /// Verifies: REQ-SHELL-447. Technique: partition. Oracle: reference.
    ///
    /// The process under the cursor ends at the separators that end a statement, and is empty
    /// at a separator.
    #[test]
    fn process_extent_under_the_cursor_ends_at_separators() {
        validate_process_extent("for file in (path base\necho", 22, 13..22);
        validate_process_extent("begin\n\n\nec", 10, 6..10);
        validate_process_extent("begin; echo; end", 12, 12..16);
        validate_process_extent("echo hi &| less", 9, 9..9);
    }

    /// Verifies: REQ-SHELL-447. Technique: boundary. Oracle: reference.
    ///
    /// The command substitution extent around the cursor is the innermost unclosed one that
    /// surrounds it, or the whole line outside them.
    #[test]
    fn command_substitution_extent_is_the_innermost_around_the_cursor() {
        let _serial = serial();
        test_init();
        let a = L!("echo (echo (echo hi");
        assert_eq!(get_cmdsubst_extent(a, 0), 0..a.len());
        assert_eq!(get_cmdsubst_extent(a, 1), 0..a.len());
        assert_eq!(get_cmdsubst_extent(a, 2), 0..a.len());
        assert_eq!(get_cmdsubst_extent(a, 3), 0..a.len());
        assert_eq!(get_cmdsubst_extent(a, 8), "echo (".chars().count()..a.len());
        assert_eq!(
            get_cmdsubst_extent(a, 17),
            "echo (echo (".chars().count()..a.len()
        );
    }

    /// Verifies: REQ-SHELL-4, REQ-SHELL-5. Technique: partition, boundary. Oracle: reference.
    ///
    /// A slice's length runs through its closing bracket, past quoted and escaped brackets,
    /// and an unclosed slice has none.
    #[test]
    fn slice_length_runs_through_the_closing_bracket() {
        let _serial = serial();
        test_init();
        assert_eq!(slice_length(L!("")), Some(0));
        assert_eq!(slice_length(L!("foo]bar")), Some(0));
        assert_eq!(slice_length(L!("[2]bar")), Some(3));
        assert_eq!(slice_length(L!("[12]bar")), Some(4));

        assert_eq!(slice_length(L!("[\"foo\"]bar")), Some(7));
        assert_eq!(slice_length(L!("[\"fo]o\"]bar")), Some(8));
        assert_eq!(slice_length(L!("[\"foo\"")), None);

        assert_eq!(slice_length(L!("['foo']bar")), Some(7));
        assert_eq!(slice_length(L!("['fo]o']bar")), Some(8));
        assert_eq!(slice_length(L!("['foo'")), None);

        assert_eq!(slice_length(L!("[fo\\]o]bar")), Some(7));
        assert_eq!(slice_length(L!("[foo\\")), None);
    }

    /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: relation.
    ///
    /// The matcher fish's message test rests on takes a text the format made, and refuses one
    /// that lacks a part of the format, so that a wrong message fails that test.
    #[test]
    fn the_format_matcher_refuses_a_text_the_format_did_not_make() {
        let format = L!("$%c is not the exit status.");
        assert!(string_matches_format(
            L!("$? is not the exit status."),
            format
        ));
        assert!(!string_matches_format(L!("$? is the exit status."), format));
    }

    /// The pieces of an error's caret line: `at` spaces, and a caret under each end of `width`
    /// characters, squiggles between.
    fn caret(at: usize, width: usize) -> String {
        let squiggles = "~".repeat(width.saturating_sub(2));
        let end = if width > 1 { "^" } else { "" };
        format!("{}^{squiggles}{end}", " ".repeat(at))
    }

    mod locating {
        use std::ops::Range;

        use crate::parse_util::{get_cmdsubst_extent, locate_cmdsubst_range, slice_length};
        use crate::prelude::*;

        /// A command substitution found: the range of its command and of its closing
        /// parenthesis, and where the cursor is left.
        type Found = (Range<usize>, Range<usize>, usize);

        /// What `locate_cmdsubst_range` finds in `text` from its start.
        fn located(text: &str, accept_incomplete: bool) -> Result<Option<Found>, ()> {
            let text = WString::from(text);
            let mut cursor = 0;
            let found = locate_cmdsubst_range(&text, &mut cursor, accept_incomplete, None, None)?;
            Ok(found.map(|cmdsub| (cmdsub.command_range(), cmdsub.closing_paren_range(), cursor)))
        }

        /// Verifies: REQ-SHELL-4. Technique: partition. Oracle: specification.
        ///
        /// A slice holding a slice runs through the outer closing bracket.
        #[test]
        fn a_slice_runs_through_its_outer_closing_bracket() {
            assert_eq!(slice_length(L!("[a[1]]x")), Some(6));
            assert_eq!(slice_length(L!("[a[1]x")), None);
        }

        /// Verifies: REQ-SHELL-4. Technique: partition. Oracle: specification.
        ///
        /// A substitution holding a substitution ends at the parenthesis that closes the outer
        /// one; one in double quotes reopens them at its `)`, so a `)` within the quotes is no
        /// parenthesis; and a comment's parentheses are none.
        #[test]
        fn a_substitution_ends_at_the_parenthesis_that_balances_it() {
            assert_eq!(located("((a))", false), Ok(Some((1..4, 4..5, 5))));
            assert_eq!(
                located("(echo \"$(b)c)\")", false),
                Ok(Some((1..14, 14..15, 15)))
            );
            assert_eq!(located("#(a)\n(b)", false), Ok(Some((6..7, 7..8, 8))));
        }

        /// Verifies: REQ-SHELL-5. Technique: decision-table. Oracle: specification.
        ///
        /// A substitution left open is found up to the end only where an incomplete one is
        /// accepted, a quoted one left open in its quotes too; a `)` with no `(` is an error
        /// either way.
        #[test]
        fn an_unbalanced_substitution_is_an_error_unless_accepted_as_incomplete() {
            assert_eq!(
                located("(echo \"$(b)c", true),
                Ok(Some((1..12, 12..12, 12)))
            );
            assert_eq!(located("(echo \"$(b)c", false), Err(()));
            assert_eq!(located("a) (b", true), Err(()));
            assert_eq!(located("a) (b", false), Err(()));
        }

        /// Verifies: REQ-SHELL-447. Technique: boundary. Oracle: specification.
        ///
        /// The extent under the cursor is an empty substitution's empty command where the cursor
        /// stands in it, the whole text past a closed substitution, and the whole text where a
        /// `)` has no `(`.
        #[test]
        fn the_extent_is_the_whole_text_outside_every_substitution() {
            assert_eq!(get_cmdsubst_extent(L!("echo ()"), 6), 6..6);
            assert_eq!(get_cmdsubst_extent(L!("echo (a) b"), 9), 0..10);
            assert_eq!(get_cmdsubst_extent(L!("a) (b"), 4), 0..5);
        }
    }

    mod extents {
        use crate::parse_util::{get_job_extent, get_process_first_token_offset, get_token_extent};
        use crate::prelude::*;
        use crate::tokenizer::Tok;

        /// Verifies: REQ-SHELL-447. Technique: partition. Oracle: specification.
        ///
        /// A job runs over its pipes to the end of its statement, with its tokens, pipes among
        /// them; the job after a `;` begins after it.
        #[test]
        fn a_job_runs_over_its_pipes_to_the_end_of_its_statement() {
            let text = L!("a | b; c");
            let mut tokens: Vec<Tok> = vec![];
            assert_eq!(get_job_extent(text, 2, Some(&mut tokens)), 0..5);
            let places: Vec<(usize, usize)> = tokens
                .iter()
                .map(|token| (token.offset(), token.length()))
                .collect();
            assert_eq!(places, [(0, 1), (2, 1), (4, 1)]);
            assert_eq!(get_job_extent(text, 7, None), 6..8);
        }

        /// Verifies: REQ-SHELL-447. Technique: partition. Oracle: specification.
        ///
        /// The first token of the process under the cursor is the one after the last pipe
        /// before it; a cursor within a `&&` stands in no process, which has no token.
        #[test]
        fn a_process_begins_after_the_last_separator_before_the_cursor() {
            assert_eq!(get_process_first_token_offset(L!("a | b c"), 6), Some(4));
            assert_eq!(get_process_first_token_offset(L!("a && b"), 3), None);
        }

        /// Verifies: REQ-SHELL-447. Technique: boundary. Oracle: specification.
        ///
        /// Between two words the token under the cursor is the empty one at it, after the word
        /// before; a pipe between is no word, and is neither the token nor the one before.
        #[test]
        fn between_words_the_token_under_the_cursor_is_empty() {
            assert_eq!(get_token_extent(L!("a   b"), 2), (2..2, 0..1));
            assert_eq!(get_token_extent(L!("a | b"), 4), (4..5, 0..1));
        }
    }

    mod lines {
        use crate::parse_util::{get_line_from_offset, get_offset, get_offset_from_line, lineno};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-448. Technique: boundary. Oracle: specification.
        ///
        /// The line of an offset counts from 1, an offset past the end being on the last line,
        /// and an empty text's every offset on line 1.
        #[test]
        fn line_numbers_count_from_one_up_to_the_last_line() {
            let text = L!("a\nb\nc");
            let numbers: Vec<usize> = [0, 2, 4, 100]
                .into_iter()
                .map(|offset| lineno(text, offset))
                .collect();
            assert_eq!(numbers, [1, 2, 3, 3]);
            assert_eq!(lineno(L!(""), 7), 1);
        }

        /// Verifies: REQ-SHELL-448. Technique: boundary. Oracle: specification.
        ///
        /// The line a cursor is on counts from 0, the end of the text included, and is -1 past
        /// it; a line's first offset is that of the character after the newline before it, and
        /// none for a line the text does not have.
        #[test]
        fn lines_and_offsets_map_onto_each_other_from_zero() {
            let text = L!("a\nb");
            let lines: Vec<isize> = [0, 2, 3, 4]
                .into_iter()
                .map(|offset| get_line_from_offset(text, offset))
                .collect();
            assert_eq!(lines, [0, 1, 1, -1]);

            let text = L!("a\nbc\nd");
            let starts: Vec<Option<usize>> = [-1, 0, 1, 2, 3]
                .into_iter()
                .map(|line| get_offset_from_line(text, line))
                .collect();
            assert_eq!(starts, [None, Some(0), Some(2), Some(5), None]);
        }

        /// Verifies: REQ-SHELL-448. Technique: boundary. Oracle: specification.
        ///
        /// A column on a line is held to the line: one past its end, or a negative one, is the
        /// line's end, the last line's being the end of the text.
        #[test]
        fn a_column_is_held_to_its_line() {
            let text = L!("a\nbc\nd");
            let offsets: Vec<Option<usize>> = [(1, 1), (1, 5), (1, -1), (2, 9), (0, 0), (3, 0)]
                .into_iter()
                .map(|(line, column)| get_offset(text, line, column))
                .collect();
            assert_eq!(offsets, [Some(3), Some(4), Some(4), Some(6), Some(0), None]);
        }
    }

    mod wildcards {
        use atomos_aosh_feature_flags::{FeatureFlag, with_overridden_feature};
        use atomos_aosh_widestring::{ANY_CHAR, ANY_STRING};

        use crate::parse_util::{contains_wildcards, escape_wildcards, unescape_wildcards};
        use crate::prelude::*;

        /// `text` with the wildcard of any string in the place of each `%`, and that of any
        /// character in the place of each `#`.
        fn with_wildcards(text: &str) -> WString {
            text.chars()
                .map(|c| match c {
                    '%' => ANY_STRING,
                    '#' => ANY_CHAR,
                    _ => c,
                })
                .collect()
        }

        /// Verifies: REQ-SHELL-449. Technique: decision-table. Oracle: specification.
        ///
        /// `*` is a wildcard and `\*` a star; `?` is a wildcard only where the `qmark-noglob`
        /// feature is off, `\?` then a question mark; an escaped backslash stays escaped.
        #[test]
        fn stars_and_question_marks_are_wildcards_unless_escaped() {
            let text = L!("a*b?\\*\\?\\\\c");
            with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, true, || {
                assert_eq!(unescape_wildcards(text), with_wildcards("a%b?*\\?\\\\c"));
            });
            with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, false, || {
                assert_eq!(unescape_wildcards(text), with_wildcards("a%b#*?\\\\c"));
            });
        }

        /// Verifies: REQ-SHELL-449. Technique: decision-table. Oracle: specification.
        ///
        /// A text holds a wildcard where a `*`, or with `qmark-noglob` off a `?`, stands
        /// unescaped, a backslash before it escaped itself.
        #[test]
        fn a_text_holds_wildcards_only_where_they_stand_unescaped() {
            let holds = |text: &str| contains_wildcards(&WString::from(text));
            with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, true, || {
                let found: Vec<bool> = ["a*", "a\\*", "a\\\\*", "a?", "a\\", ""]
                    .into_iter()
                    .map(holds)
                    .collect();
                assert_eq!(found, [true, false, true, false, false, false]);
            });
            with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, false, || {
                let found: Vec<bool> = ["a?", "a\\?"].into_iter().map(holds).collect();
                assert_eq!(found, [true, false]);
            });
        }

        /// Verifies: REQ-SHELL-449. Technique: metamorphic. Oracle: relation.
        ///
        /// Escaping puts a backslash before each wildcard and each backslash, after which the
        /// text holds no wildcard.
        #[test]
        fn escaped_wildcards_are_wildcards_no_more() {
            let text = L!("a*b?c\\");
            with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, true, || {
                let escaped = escape_wildcards(text);
                assert_eq!(escaped.to_string(), "a\\*b?c\\\\");
                assert!(!contains_wildcards(&escaped));
            });
            with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, false, || {
                let escaped = escape_wildcards(text);
                assert_eq!(escaped.to_string(), "a\\*b\\?c\\\\");
                assert!(!contains_wildcards(&escaped));
            });
        }
    }

    mod errors {
        use atomos_aosh_feature_flags::{FeatureFlag, with_overridden_feature};

        use super::caret;
        use crate::ast::{Argument, Node as _, parse_argument_list};
        use crate::parse_constants::{ParseIssue, ParseTreeFlags};
        use crate::parse_util::{
            detect_errors_in_argument, detect_errors_in_argument_list, detect_parse_errors,
        };
        use crate::prelude::*;
        use crate::tests::prelude::{serial, test_init};

        /// Each error `detect_parse_errors` finds in `src`, as a person is shown it: its text,
        /// its line, and the caret under its range.
        fn reports(src: &str) -> Vec<String> {
            let source = WString::from(src);
            let mut errors = vec![];
            let issue = detect_parse_errors(&source, Some(&mut errors), false);
            assert_eq!(issue, ParseIssue::ERROR, "{src} holds an error");
            errors
                .iter()
                .map(|error| error.describe(&source, false).to_string())
                .collect()
        }

        /// Each error `detect_parse_errors` finds in `src`, as its text, start and length.
        fn places(src: &str) -> Vec<(String, usize, usize)> {
            let mut errors = vec![];
            let issue = detect_parse_errors(&WString::from(src), Some(&mut errors), false);
            assert_eq!(issue, ParseIssue::ERROR, "{src} holds an error");
            errors
                .iter()
                .map(|error| {
                    (
                        error.text.to_string(),
                        error.source_start,
                        error.source_length,
                    )
                })
                .collect()
        }

        /// The report of an error of `text` on `line`, `width` characters from `at` on.
        fn report(text: &str, line: &str, at: usize, width: usize) -> String {
            format!("{text}\n{line}\n{}", caret(at, width))
        }

        /// What `detect_parse_errors` makes of `src`, errors not kept.
        fn verdict(src: &str, allow_incomplete: bool) -> Result<(), ParseIssue> {
            detect_parse_errors(&WString::from(src), None, allow_incomplete)
        }

        /// Runs `work` on a thread of the 2 MiB stack the highlighter's threads have, and
        /// gives back what it returned: a stack overflow there would end the test process.
        fn on_a_small_stack<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
            std::thread::Builder::new()
                .stack_size(2 * 1024 * 1024)
                .spawn(work)
                .unwrap()
                .join()
                .unwrap()
        }

        /// `depth` command substitutions nested in one another on one line.
        fn nested(depth: usize) -> WString {
            WString::from(format!(
                "{}echo x{}",
                "echo (".repeat(depth),
                ")".repeat(depth)
            ))
        }

        /// Verifies: REQ-SHELL-505 (S2-02, its reproduction: probe 2, 1,000 levels pasted at the
        /// prompt ended the session; without the bound the check overflowed a 2 MiB stack at
        /// 2,048 levels, the highlighter at 1,024, the indenter at 512). Technique: boundary (the
        /// bound, one past it, sixteen times it). Oracle: specification (past the bound the check
        /// refuses the line at the first parenthesis past it, and nothing overflows).
        #[test]
        fn substitutions_nest_to_the_bound_and_past_it_are_refused_on_a_small_stack() {
            let _serial = serial();
            test_init();
            let limit = crate::parse_util::NESTING_DEPTH_LIMIT;
            let at_limit =
                on_a_small_stack(move || detect_parse_errors(&nested(limit), None, false));
            assert_eq!(at_limit, Ok(()));
            for depth in [limit + 1, 16 * limit] {
                let (issue, errors) = on_a_small_stack(move || {
                    let mut errors = vec![];
                    let issue = detect_parse_errors(&nested(depth), Some(&mut errors), false);
                    (issue, errors)
                });
                assert_eq!(issue, ParseIssue::ERROR, "{depth}");
                let found: Vec<(String, usize)> = errors
                    .iter()
                    .map(|error| (error.text.to_string(), error.source_start))
                    .collect();
                // The parenthesis of level `limit + 1` stands after `limit + 1` of `echo `
                // and `limit` of `(`.
                assert_eq!(
                    found,
                    [(
                        format!("Command substitutions nest deeper than {limit} levels"),
                        "echo (".len() * limit + "echo ".len()
                    )],
                    "{depth}"
                );
            }
        }

        /// Verifies: REQ-SHELL-505 (S2-02). Technique: boundary (sixteen times the bound).
        /// Oracle: specification (the highlighter and the indenter go no deeper than the bound,
        /// the highlighter colouring what lies past it as an error).
        #[test]
        fn the_highlighter_and_the_indenter_stop_at_the_bound_on_a_small_stack() {
            let _serial = serial();
            test_init();
            let limit = crate::parse_util::NESTING_DEPTH_LIMIT;
            let depth = 16 * limit;
            let colours = on_a_small_stack(move || {
                let text = nested(depth);
                let mut colours = vec![];
                let mut ctx = crate::operation_context::OperationContext::empty();
                crate::highlight::highlight_shell(&text, &mut colours, &mut ctx, false, None);
                colours
            });
            let deepest = "echo (".len() * depth;
            assert_eq!(
                colours[deepest],
                crate::highlight::HighlightSpec::with_fg(crate::highlight::HighlightRole::Error)
            );
            let indents = on_a_small_stack(move || {
                let lined = format!("{}echo x{}", "echo (\n".repeat(depth), "\n)".repeat(depth));
                crate::parse_util::compute_indents(&WString::from(lined))
            });
            // The levels past the bound stand one level in from it, wherever the visitor of
            // that level stood.
            let deepest = indents.iter().copied().max().unwrap();
            let limit = i32::try_from(limit).unwrap();
            assert!((limit..=limit + 2).contains(&deepest), "{deepest}");
        }

        /// Verifies: REQ-SHELL-505 (S2-02, blocks within each level). Technique: boundary (two
        /// levels, below the bound together; one level short of the bound, each within sixteen
        /// blocks). Oracle: specification (the highlighter descends into a substitution only
        /// while its blocks and substitutions together lie within the bound; past it the
        /// substitution keeps its argument's colours, the check taking it).
        #[test]
        fn the_highlighter_counts_blocks_and_substitutions_together_on_a_small_stack() {
            use crate::highlight::{HighlightRole, HighlightSpec};
            let _serial = serial();
            test_init();
            let limit = crate::parse_util::NESTING_DEPTH_LIMIT;
            let blocked = |levels: usize| {
                let mut text = String::from("echo x");
                for _ in 0..levels {
                    text = format!(
                        "{}echo ({text}){}",
                        "begin; ".repeat(16),
                        "; end".repeat(16)
                    );
                }
                WString::from(text)
            };
            let innermost_colour = |levels: usize| {
                on_a_small_stack(move || {
                    let text = blocked(levels);
                    let mut colours = vec![];
                    let mut ctx = crate::operation_context::OperationContext::empty();
                    crate::highlight::highlight_shell(&text, &mut colours, &mut ctx, false, None);
                    let innermost = text.find(L!("echo x")).unwrap();
                    colours[innermost]
                })
            };
            assert_eq!(
                innermost_colour(2),
                HighlightSpec::with_fg(HighlightRole::Command)
            );
            assert_eq!(
                innermost_colour(limit - 1),
                HighlightSpec::with_fg(HighlightRole::Param)
            );
            let deep = blocked(limit - 1);
            assert_eq!(detect_parse_errors(&deep, None, false), Ok(()));
        }

        /// Verifies: REQ-SHELL-505 (S2-14). Technique: boundary (sixteen times the bound, the
        /// cursor in the innermost). Oracle: specification (the substitution under the cursor,
        /// found no deeper than the bound).
        #[test]
        fn the_substitution_under_the_cursor_is_found_no_deeper_than_the_bound() {
            let limit = crate::parse_util::NESTING_DEPTH_LIMIT;
            let text = nested(16 * limit);
            let extent = crate::parse_util::get_cmdsubst_extent(&text, text.len() / 2);
            let start = "echo (".len() * limit;
            assert_eq!(extent, start..text.len() - ")".len() * limit);
            let shallow = nested(3);
            let innermost = "echo (".len() * 3;
            assert_eq!(
                crate::parse_util::get_cmdsubst_extent(&shallow, innermost + 1),
                innermost..innermost + "echo x".len()
            );
        }

        /// Verifies: REQ-SHELL-500 (S2-03, its reproduction: probe 3, `aosh -n -c 'x{a,b}...'`
        /// cost 4 GB at 24 lists). Technique: boundary (40 lists in a command's name, 2^40
        /// words were they expanded). Oracle: specification (the check asks of a command's name
        /// only what it is; its variables are checked as before, its braces are the run's).
        #[test]
        fn a_check_expands_no_brace_of_a_command_s_name() {
            let _serial = serial();
            test_init();
            let lists = "{a,b}".repeat(40);
            assert_eq!(verdict(&format!("x{lists} arg; echo done"), false), Ok(()));
            assert_eq!(verdict(&format!("echo | x{lists}"), false), Ok(()));
            // `break` written with braces is the run's to find outside a loop, as a name
            // from a variable is.
            assert_eq!(verdict("brea{k,}", false), Ok(()));
            // A brace's spaces are kept as written too.
            assert_eq!(verdict("x{a, b} arg", false), Ok(()));
            let texts: Vec<String> = places(&format!("$foo[0]{lists}"))
                .into_iter()
                .map(|(text, _, _)| text)
                .collect();
            assert_eq!(texts, ["array indices start at 1, not 0."]);
            // A builtin's name holding braces is the run's to check too: `builtin
            // ech{o,} x` runs `echo ech x`. Quoted, a brace is the name's own.
            assert_eq!(verdict(&format!("builtin x{lists}"), false), Ok(()));
            assert_eq!(verdict("builtin ech{o,} x", false), Ok(()));
            assert_eq!(
                places("builtin 'x{a,b}'"),
                [("Unknown builtin ''x{a,b}''".to_owned(), 0, 16)]
            );
            assert_eq!(
                places("builtin nosuch"),
                [("Unknown builtin 'nosuch'".to_owned(), 0, 14)]
            );
        }

        /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: reference.
        ///
        /// `exec`, `time` and, after a pipe and a newline, `and` and `or` are refused after a
        /// pipe, each with fish's text, the line and a caret under the statement.
        #[test]
        fn commands_out_of_their_place_in_a_pipeline_are_refused() {
            let _serial = serial();
            test_init();
            let exec = "echo notprinted; echo foo | exec true; echo banana";
            let in_pipeline =
                |command: &str| format!("The '{command}' command can not be used in a pipeline");
            assert_eq!(reports(exec), [report(&in_pipeline("exec"), exec, 28, 9)]);
            let time = "The 'time' command may only be at the beginning of a pipeline";
            assert_eq!(
                reports("true | time false"),
                [report(time, "true | time false", 7, 10)]
            );
            assert_eq!(
                reports("true |\nand false"),
                [report(&in_pipeline("and"), "and false", 0, 9)]
            );
            assert_eq!(
                reports("true |\nor false"),
                [report(&in_pipeline("or"), "or false", 0, 8)]
            );
            assert_eq!(
                reports("echo|return"),
                [report(&in_pipeline("return"), "echo|return", 5, 6)]
            );
        }

        /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: reference.
        ///
        /// An argument after a block's `}` or `end`, and `$status` as a command, are refused
        /// with fish's texts, under the argument and the command.
        #[test]
        fn words_where_none_may_stand_are_refused() {
            let _serial = serial();
            test_init();
            let brace = "'}' does not take arguments. Did you forget a ';'?";
            assert_eq!(reports("{ :; } true"), [report(brace, "{ :; } true", 7, 4)]);
            let end = "'end' does not take arguments. Did you forget a ';'?";
            assert_eq!(
                reports("begin ; end arg"),
                [report(end, "begin ; end arg", 12, 3)]
            );
            let status = "$status is not valid as a command. See `if --help`";
            let script = "if $status; echo foo; end";
            assert_eq!(reports(script)[0], report(status, script, 3, 7));
        }

        /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: reference.
        ///
        /// An escape that cannot be read is refused under the whole word: one cut short as
        /// incomplete, the others as invalid; without a list to append to, still refused.
        #[test]
        fn escapes_that_cannot_be_read_are_refused() {
            let _serial = serial();
            test_init();
            for word in ["\\xtest", "\\utest"] {
                let line = format!("echo {word}");
                let text = format!("Invalid token '{word}'");
                assert_eq!(reports(&line), [report(&text, &line, 5, 6)]);
            }
            for word in ["\\c", "\\U", "\\x"] {
                let line = format!("echo {word}");
                let text = format!("Incomplete escape sequence '{word}'");
                assert_eq!(reports(&line), [report(&text, &line, 5, 2)]);
            }
            assert_eq!(verdict("echo \\c", false), ParseIssue::ERROR);
        }

        /// Verifies: REQ-SHELL-9. Technique: decision-table. Oracle: reference.
        ///
        /// `break` and `continue` are refused outside a loop, a `begin` block being none, and
        /// taken inside a `begin` block inside a loop.
        #[test]
        fn loop_control_is_refused_outside_a_loop_only() {
            let _serial = serial();
            test_init();
            assert_eq!(
                reports("break"),
                [report("'break' while not inside of loop", "break", 0, 5)]
            );
            let script = "begin; continue; end";
            let text = "'continue' while not inside of loop";
            assert_eq!(reports(script), [report(text, script, 7, 8)]);
            assert_eq!(verdict("while true; begin; break; end; end", false), Ok(()));
            assert_eq!(
                verdict("for i in a; begin; continue; end; end", false),
                Ok(())
            );
        }

        /// Verifies: REQ-SHELL-9. Technique: decision-table. Oracle: reference.
        ///
        /// A job put in the background is refused as a condition and before `&&`, `||`, `and`
        /// or `or`, each under the job or the word after it; one after an `if`'s `and` is
        /// taken, a case fish does not catch.
        #[test]
        fn background_jobs_are_refused_where_a_status_is_awaited() {
            let _serial = serial();
            test_init();
            let conditional = "Backgrounded commands can not be used as conditionals";
            assert_eq!(
                reports("if true &\nend"),
                [report(conditional, "if true &", 3, 6)]
            );
            assert_eq!(
                reports("while false &\nend"),
                [report(conditional, "while false &", 6, 7)]
            );
            let after = |word: &str| {
                format!(
                    "The '{word}' command can not be used immediately after a backgrounded \
                     job"
                )
            };
            for (script, word) in [
                ("echo 1 & || echo 2", "||"),
                ("true & ; or cat", "or"),
                ("true & ; and cat", "and"),
            ] {
                let width = word.len();
                assert_eq!(reports(script), [report(&after(word), script, 9, width)]);
            }
            assert_eq!(verdict("if true\nand false &\nend", false), Ok(()));
        }

        /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: specification.
        ///
        /// `builtin` before a name no builtin has is refused under the statement, with or
        /// without a list for the error; before a builtin's name it is taken.
        #[test]
        fn builtin_before_an_unknown_name_is_refused() {
            let _serial = serial();
            test_init();
            let script = "builtin no_such_builtin_d";
            let text = "Unknown builtin 'no_such_builtin_d'";
            assert_eq!(reports(script), [report(text, script, 0, 25)]);
            assert_eq!(verdict(script, false), ParseIssue::ERROR);
            assert_eq!(verdict("builtin echo hi", false), Ok(()));
        }

        /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: specification.
        ///
        /// A variable misused as a command is refused under the character after its `$`, a
        /// bracketed name holding a comma names the brace, and `$?` read as a wildcard where
        /// `qmark-noglob` is off still names the exit status.
        #[test]
        fn misused_variables_are_refused_under_the_character_after_the_dollar() {
            let _serial = serial();
            test_init();
            let status = "$? is not the exit status. In aosh, please use $status.";
            assert_eq!(places("true; $?"), [(status.to_owned(), 7, 1)]);
            let brace = "${ is not a valid variable in aosh.";
            assert_eq!(places("echo ${a,b}"), [(brace.to_owned(), 6, 1)]);
            with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, false, || {
                assert_eq!(places("echo $?"), [(status.to_owned(), 6, 1)]);
            });
        }

        /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: specification.
        ///
        /// A brace group or a `switch` left open is incomplete where that is accepted, not an
        /// error.
        #[test]
        fn open_blocks_are_incomplete_where_that_is_accepted() {
            let _serial = serial();
            test_init();
            assert_eq!(verdict("{ echo", true), ParseIssue::INCOMPLETE);
            assert_eq!(verdict("switch a\ncase b\n", true), ParseIssue::INCOMPLETE);
        }

        /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: reference.
        ///
        /// An argument list is refused with its first error, the prefix before it -- a parse
        /// error or one in an argument -- and taken where it holds none.
        #[test]
        fn an_argument_list_is_refused_with_its_first_error() {
            let _serial = serial();
            test_init();
            let refusal =
                |list: &str| detect_errors_in_argument_list(&WString::from(list), L!("complete"));
            let text = |shown: String| -> Result<(), WString> { Err(WString::from(shown)) };
            let incomplete = "complete: Expected a string, but found an incomplete token";
            assert_eq!(refusal("foo\\"), text(format!("{incomplete}\nfoo\\\n   ^")));
            let no_name = "complete: Expected a variable name after this $.";
            assert_eq!(refusal("a $"), text(format!("{no_name}\na $\n  ^")));
            assert_eq!(refusal("a 'b' (c)"), Ok(()));
        }

        /// Verifies: REQ-SHELL-5. Technique: partition. Oracle: specification.
        ///
        /// An argument read as a word though its substitution is left open is refused as a
        /// mismatched parenthesis at its start; an argument of no source holds no error.
        #[test]
        fn an_argument_with_an_open_substitution_is_refused() {
            let _serial = serial();
            test_init();
            let source = L!("foo(");
            let flags = ParseTreeFlags {
                accept_incomplete_tokens: true,
                ..ParseTreeFlags::default()
            };
            let ast = parse_argument_list(source, flags, None);
            let argument = ast
                .top()
                .arguments
                .first()
                .expect("foo( is read as one word");
            let mut errors = vec![];
            let issue = detect_errors_in_argument(
                argument,
                argument.source(source),
                &mut Some(&mut errors),
            );
            assert_eq!(issue, ParseIssue::ERROR);
            let found: Vec<(String, usize, usize)> = errors
                .iter()
                .map(|error| {
                    (
                        error.text.to_string(),
                        error.source_start,
                        error.source_length,
                    )
                })
                .collect();
            assert_eq!(found, [("Mismatched parenthesis".to_owned(), 0, 1)]);
            let unsourced = Argument::default();
            assert_eq!(
                detect_errors_in_argument(&unsourced, L!("x"), &mut None),
                Ok(())
            );
        }
    }
}

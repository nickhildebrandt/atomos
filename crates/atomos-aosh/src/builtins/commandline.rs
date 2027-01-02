// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/commandline.rs`; its modes one request,
//! split by concern without `unwrap`, the message catalogue's look-up cut, its
//! names by atomos's rules and its tests added.
//!
//! `commandline`, the builtin that reads and changes the line editor's
//! command line: its text, a job, process or token of it, its cursor,
//! line and column, its selection and search field, the state of its
//! pager and search, and the editor's input functions queued. A module of
//! its own, since it is the language's one way into the line editor.

use std::collections::BTreeSet;
use std::ops::Range;

use atomos_aosh_common::{UnescapeFlags, UnescapeStringStyle, unescape_string};
use atomos_aosh_wcstringutil::join_strings;

use super::prelude::*;
use super::read::TokenOutputMode;
use crate::{
    ast::{self, Kind, Leaf as _},
    builtins::Error,
    complete::Completion,
    error_format, error_text,
    expand::{self, ExpandFlags, ExpandResultCode, expand_string},
    input::{CharEvent, ReadlineCmd, input_function_get_code},
    operation_context::{OperationContext, no_cancel},
    parse_constants::{ParseTreeFlags, SourceRange},
    parse_util::{
        detect_parse_errors, get_job_extent, get_offset_from_line, get_process_extent,
        get_token_extent, lineno,
    },
    prelude::*,
    proc::is_interactive_session,
    reader::{
        CommandlineState, JumpDirection, JumpPrecision, commandline_get_state,
        commandline_set_buffer, commandline_set_search_field, reader_execute_readline_cmd,
        reader_jump, reader_showing_suggestion,
    },
    tokenizer::{TokFlags, TokenType, Tokenizer},
};

/// Which part of the command line `commandline` reads or changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextScope {
    /// The whole command line (`-b`, the default).
    String,
    /// The job under the cursor (`-j`).
    Job,
    /// The process under the cursor (`-p`).
    Process,
    /// The token under the cursor (`-t`).
    Token,
}

/// How `commandline` puts its arguments into the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppendMode {
    /// In place of the part (`-r`, the default).
    Replace,
    /// At the cursor (`-i`).
    Insert,
    /// At the cursor, a `$ ` that starts a process's line dropped
    /// (`--insert-smart`).
    InsertSmart,
    /// At the end of the part (`-a`).
    Append,
}

/// A switch of `commandline` that takes no argument but the jumps'
/// target, each asking for one thing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Switch {
    /// `-c`: only up to the cursor.
    CutAtCursor,
    /// `-f`: the arguments are input functions to queue.
    Function,
    /// `-s`: the selection.
    Selection,
    /// `-C`: the cursor.
    Cursor,
    /// `-B`: where the selection starts.
    SelectionStart,
    /// `-E`: where the selection ends.
    SelectionEnd,
    /// `-L`: the cursor's line.
    Line,
    /// `--column`: the cursor's column.
    Column,
    /// `-S`: whether a history search runs.
    SearchMode,
    /// `-P`: whether the pager shows.
    PagingMode,
    /// `--paging-full-mode`: whether the pager shows all it has.
    PagingFullMode,
    /// `--search-field`: the pager's search field instead of the line.
    SearchField,
    /// `--is-valid`: whether the line is complete and valid code.
    IsValid,
    /// `--showing-suggestion`: whether a suggestion shows.
    ShowingSuggestion,
    /// `--forward-jump`: the cursor to the next target character.
    ForwardJump,
    /// `--backward-jump`: the cursor to the previous target character.
    BackwardJump,
    /// `--forward-jump-till`: the cursor to just before the next target.
    ForwardJumpTill,
    /// `--backward-jump-till`: the cursor to just after the previous one.
    BackwardJumpTill,
}

/// What `commandline`'s options ask.
struct Request<'args> {
    /// The switches given.
    switches: BTreeSet<Switch>,
    /// The part of the command line, where one is named.
    scope: Option<TextScope>,
    /// How arguments go in, where one way is named.
    append: Option<AppendMode>,
    /// How the part is printed as tokens, where it is.
    tokens: Option<TokenOutputMode>,
    /// The text to work on instead of the command line (`--input`).
    input: Option<WString>,
    /// The character a jump goes to: the last jump's, where one is asked.
    jump_target: Option<&'args wstr>,
    /// Where the arguments that are not options start.
    first: usize,
}

impl Request<'_> {
    /// Whether `switch` was given.
    fn has(&self, switch: Switch) -> bool {
        self.switches.contains(&switch)
    }

    /// Whether any of `switches` was given.
    fn has_any(&self, switches: &[Switch]) -> bool {
        switches.iter().any(|switch| self.has(*switch))
    }
}

/// What reading `commandline`'s options came to.
enum Asked<'args> {
    /// The request the options make.
    Request(Request<'args>),
    /// The builtin is done, with this result: it printed its help, or
    /// refused an option.
    Done(BuiltinResult),
}

/// The text a part is replaced with, put in at `range` of `buffer` as
/// `insert_mode` says, with the cursor at `cursor_pos`; into the search
/// field where `search_field_mode` holds, else into the command line.
fn replace_part(
    parser: &Parser,
    range: Range<usize>,
    insert: &wstr,
    insert_mode: AppendMode,
    buffer: &wstr,
    cursor_pos: usize,
    search_field_mode: bool,
) {
    let mut out_pos = cursor_pos;
    let mut out = buffer[..range.start].to_owned();

    match insert_mode {
        AppendMode::Replace => {
            out.push_utfstr(insert);
            out_pos = out.len();
        }
        AppendMode::Append => {
            out.push_utfstr(&buffer[range.clone()]);
            out.push_utfstr(insert);
        }
        AppendMode::Insert | AppendMode::InsertSmart => {
            assert!(cursor_pos >= range.start);
            assert!(cursor_pos <= range.end);
            let insert =
                strip_dollar_prefixes(insert_mode, &buffer[range.start..cursor_pos], insert)
                    .map_or(Cow::Borrowed(insert), Cow::Owned);
            out.push_utfstr(&buffer[range.start..cursor_pos]);
            out.push_utfstr(&insert);
            out.push_utfstr(&buffer[cursor_pos..range.end]);
            out_pos += insert.len();
        }
    }

    out.push_utfstr(&buffer[range.end..]);
    if search_field_mode {
        commandline_set_search_field(parser, out, Some(out_pos));
    } else {
        commandline_set_buffer(parser, Some(out), Some(out_pos));
    }
}

/// `insert` without the `$ ` that starts each line's first command, read
/// after `prefix`, where `insert_mode` is `--insert-smart`; `None` where
/// nothing is to be stripped.
fn strip_dollar_prefixes(insert_mode: AppendMode, prefix: &wstr, insert: &wstr) -> Option<WString> {
    if insert_mode != AppendMode::InsertSmart {
        return None;
    }
    insert.find(L!("$ "))?; // Early return.
    let source = prefix.to_owned() + insert;
    let flags = ParseTreeFlags {
        accept_incomplete_tokens: true,
        leave_unterminated: true,
        ..Default::default()
    };
    let ast = ast::parse(&source, flags, None);
    let mut stripped = WString::new();
    let mut have = prefix.len();
    let commands = ast
        .walk()
        .filter_map(|node| match node.kind() {
            Kind::DecoratedStatement(statement) => statement.command.range(),
            _ => None,
        })
        .map(SourceRange::start)
        .filter(|&pos| pos >= prefix.len());
    for pos in commands {
        if (pos == 0 || source.as_char_slice()[pos - 1] == '\n')
            && source.as_char_slice()[pos] == '$'
            && source.char_at(pos + 1) == ' '
        {
            stripped.push_utfstr(&source[have..pos]);
            have = pos + "$ ".len();
        }
    }
    stripped.push_utfstr(&source[have..]);
    Some(stripped)
}

/// The part of a command line `commandline` prints.
struct Part<'buffer> {
    /// Where the part lies in the buffer.
    range: Range<usize>,
    /// Whether the part is one token, printed as one.
    single_token: bool,
    /// Whether it is printed only up to the cursor.
    cut_at_cursor: bool,
    /// How it is printed as tokens, or as text where `None`.
    tokens: Option<TokenOutputMode>,
    /// The whole command line.
    buffer: &'buffer wstr,
    /// The cursor's place in it.
    cursor_pos: usize,
}

/// One token of a printed part, as `tokens` asks, added to `printed`.
fn add_token(
    parser: &mut Parser,
    tokens: TokenOutputMode,
    token_text: &wstr,
    printed: &mut Vec<Completion>,
) {
    match tokens {
        TokenOutputMode::Expanded => {
            const COMMANDLINE_TOKENS_MAX_EXPANSION: usize = 512;

            match expand_string(
                token_text.to_owned(),
                printed,
                ExpandFlags {
                    cmdsubst: expand::CmdsubstMode::Skip,
                    ..Default::default()
                },
                &mut OperationContext::foreground(
                    parser,
                    Box::new(no_cancel),
                    COMMANDLINE_TOKENS_MAX_EXPANSION,
                ),
                None,
            )
            .result
            {
                ExpandResultCode::Error
                | ExpandResultCode::Overflow
                | ExpandResultCode::WildcardNoMatch => {
                    // Maybe hit expansion limit, forward the unexpanded string.
                    printed.push(Completion::from_completion(token_text.to_owned()));
                }
                ExpandResultCode::Cancel | ExpandResultCode::Ok => (),
            }
        }
        TokenOutputMode::Raw => {
            printed.push(Completion::from_completion(token_text.to_owned()));
        }
        TokenOutputMode::Unescaped => {
            // A token that does not unescape is printed as it stands.
            let unescaped = unescape_string(
                token_text,
                UnescapeStringStyle::Script(UnescapeFlags {
                    incomplete: true,
                    ..Default::default()
                }),
            )
            .unwrap_or_else(|| token_text.to_owned());
            printed.push(Completion::from_completion(unescaped));
        }
    }
}

/// The part printed, as text or one token a line: a redirection's target
/// is no token of it, and with `--cut-at-cursor` the token under the
/// cursor is left out.
fn write_part(parser: &mut Parser, part: Part<'_>, streams: &mut IoStreams) {
    let pos = part.cursor_pos - part.range.start;

    let Some(tokens) = part.tokens else {
        let range = if part.cut_at_cursor {
            part.range.start..part.range.start + pos
        } else {
            part.range
        };
        streams.out.appendln(&part.buffer[range]);
        return;
    };

    let mut printed = vec![];
    let text = &part.buffer[part.range];
    if part.single_token {
        add_token(parser, tokens, text, &mut printed);
    } else {
        let mut tokenizer = Tokenizer::new(
            text,
            TokFlags {
                accept_unfinished: true,
                ..Default::default()
            },
        );
        let mut in_redirection = false;
        while let Some(token) = tokenizer.next() {
            if part.cut_at_cursor && token.end() >= pos {
                break;
            }
            let is_redirection_target = in_redirection;
            in_redirection = token.type_ == TokenType::Redirect;
            if is_redirection_target && token.type_ == TokenType::String {
                continue;
            }
            if token.type_ != TokenType::String {
                continue;
            }

            add_token(parser, tokens, tokenizer.text_of(&token), &mut printed);
        }
    }

    for token in printed {
        streams.out.appendln(&token.completion);
    }
}

/// The builtin `commandline`: the line editor's command line read or
/// changed as its options say (fish's `doc_src/cmds/commandline.rst`).
/// The table of builtins calls it by its name.
///
/// # Errors
///
/// The status `commandline` ends with where it does not succeed: 2 for
/// options it refuses, 1 where there is no command line or nothing to
/// add, or a question it answers is false.
pub fn commandline(
    parser: &mut Parser,
    streams: &mut IoStreams,
    argv: &mut [&wstr],
) -> BuiltinResult {
    answer(parser, streams, argv, commandline_get_state(true))
}

/// `commandline`'s answer over `state`, the line editor's state when it
/// was called.
fn answer(
    parser: &mut Parser,
    streams: &mut IoStreams,
    argv: &mut [&wstr],
    state: CommandlineState,
) -> BuiltinResult {
    let request = match read_request(parser, streams, argv) {
        Asked::Request(request) => request,
        Asked::Done(result) => return result,
    };
    let cmd = argv[0];
    let arguments = &argv[request.first..];

    if let Some(target) = request.jump_target {
        return jump(&request, target);
    }
    if request.has(Switch::Function) {
        return queue_functions(parser, streams, cmd, &request, arguments);
    }
    if request.has(Switch::Selection) {
        if let Some(selection) = state.selection {
            streams.out.append(&state.text[selection]);
        }
        return Ok(SUCCESS);
    }
    let (append_mode, scope) = refuse_combinations(parser, streams, cmd, &request, arguments)?;
    if request.has_any(&[Switch::Line, Switch::Column]) {
        return line_or_column(parser, streams, cmd, &request, arguments, &state);
    }
    if let Some(result) = state_asked(&request, &state, streams) {
        return result;
    }

    // At this point we have (nearly) exhausted the options which always operate on the true command
    // line. Now we respect the possibility of a transient command line due to evaluating a wrapped
    // completion.
    let search_field_mode = request.has(Switch::SearchField);
    let (buffer, cursor_pos) =
        current_buffer(parser, streams, cmd, &request, arguments.len(), state)?;

    if request.has(Switch::IsValid) {
        if buffer.is_empty() {
            return Err(STATUS_CMD_ERROR);
        }
        return match detect_parse_errors(&buffer, None, /*accept_incomplete=*/ true) {
            Ok(()) => Ok(SUCCESS),
            Err(issue) if issue.incomplete => Err(STATUS_INVALID_ARGS),
            Err(_) => Err(STATUS_CMD_ERROR),
        };
    }

    if request.has(Switch::ShowingSuggestion) {
        return status_of(reader_showing_suggestion(parser));
    }

    let range = if search_field_mode {
        0..buffer.len()
    } else {
        match scope {
            TextScope::String => 0..buffer.len(),
            TextScope::Job => get_job_extent(&buffer, cursor_pos, None),
            TextScope::Process => get_process_extent(&buffer, cursor_pos, None),
            TextScope::Token => get_token_extent(&buffer, cursor_pos).0,
        }
    };

    if request.has(Switch::Cursor) {
        if let Some(&argument) = arguments.first() {
            let offset = read_number(parser, streams, cmd, argument);
            let offset =
                isize::try_from(offset).unwrap_or(if offset < 0 { isize::MIN } else { isize::MAX });
            let new_pos = range.start.saturating_add_signed(offset).min(buffer.len());
            commandline_set_buffer(parser, None, Some(new_pos));
        } else {
            streams
                .out
                .append(&sprintf!("%u\n", cursor_pos - range.start));
        }
        return Ok(SUCCESS);
    }

    if arguments.is_empty() {
        let part = Part {
            range,
            single_token: scope == TextScope::Token,
            cut_at_cursor: request.has(Switch::CutAtCursor),
            tokens: request.tokens,
            buffer: &buffer,
            cursor_pos,
        };
        write_part(parser, part, streams);
    } else {
        let replacement = if let [argument] = arguments {
            Cow::Borrowed(*argument)
        } else {
            Cow::Owned(join_strings(arguments, '\n'))
        };
        replace_part(
            parser,
            range,
            &replacement,
            append_mode,
            &buffer,
            cursor_pos,
            search_field_mode,
        );
    }

    Ok(SUCCESS)
}

/// `commandline`'s short options.
const SHORT_OPTIONS: &wstr = L!("abijpctfxorhI:CBELSsP");

/// `commandline`'s long options.
const LONG_OPTIONS: &[WOption] = &[
    wopt(L!("append"), ArgType::NoArgument, 'a'),
    wopt(L!("insert"), ArgType::NoArgument, 'i'),
    wopt(L!("insert-smart"), ArgType::NoArgument, '\x06'),
    wopt(L!("replace"), ArgType::NoArgument, 'r'),
    wopt(L!("current-buffer"), ArgType::NoArgument, 'b'),
    wopt(L!("current-job"), ArgType::NoArgument, 'j'),
    wopt(L!("current-process"), ArgType::NoArgument, 'p'),
    wopt(L!("current-selection"), ArgType::NoArgument, 's'),
    wopt(L!("current-token"), ArgType::NoArgument, 't'),
    wopt(L!("cut-at-cursor"), ArgType::NoArgument, 'c'),
    wopt(L!("function"), ArgType::NoArgument, 'f'),
    wopt(L!("tokens-expanded"), ArgType::NoArgument, 'x'),
    wopt(L!("tokens-raw"), ArgType::NoArgument, '\x02'),
    wopt(L!("tokenize"), ArgType::NoArgument, 'o'),
    wopt(L!("help"), ArgType::NoArgument, 'h'),
    wopt(L!("input"), ArgType::RequiredArgument, 'I'),
    wopt(L!("cursor"), ArgType::NoArgument, 'C'),
    wopt(L!("selection-start"), ArgType::NoArgument, 'B'),
    wopt(L!("selection-end"), ArgType::NoArgument, 'E'),
    wopt(L!("line"), ArgType::NoArgument, 'L'),
    wopt(L!("column"), ArgType::NoArgument, '\x05'),
    wopt(L!("search-mode"), ArgType::NoArgument, 'S'),
    wopt(L!("paging-mode"), ArgType::NoArgument, 'P'),
    wopt(L!("paging-full-mode"), ArgType::NoArgument, 'F'),
    wopt(L!("search-field"), ArgType::NoArgument, '\x03'),
    wopt(L!("is-valid"), ArgType::NoArgument, '\x01'),
    wopt(L!("showing-suggestion"), ArgType::NoArgument, '\x04'),
    wopt(L!("forward-jump"), ArgType::RequiredArgument, '\x07'),
    wopt(L!("backward-jump"), ArgType::RequiredArgument, '\x08'),
    wopt(L!("forward-jump-till"), ArgType::RequiredArgument, '\x09'),
    wopt(L!("backward-jump-till"), ArgType::RequiredArgument, '\x0a'),
];

/// `commandline`'s options read from `argv`, or the result it ends with
/// where one asks for its help or is refused.
fn read_request<'args>(
    parser: &mut Parser,
    streams: &mut IoStreams,
    argv: &mut [&'args wstr],
) -> Asked<'args> {
    let mut request = Request {
        switches: BTreeSet::new(),
        scope: None,
        append: None,
        tokens: None,
        input: None,
        jump_target: None,
        first: 0,
    };
    let mut w = WGetopter::new(SHORT_OPTIONS, LONG_OPTIONS, argv);
    let cmd = w.argv[0];
    while let Some(option) = w.next_opt() {
        let switch = match option {
            'a' | 'i' | '\x06' | 'r' => {
                request.append = Some(match option {
                    'a' => AppendMode::Append,
                    'i' => AppendMode::Insert,
                    '\x06' => AppendMode::InsertSmart,
                    _ => AppendMode::Replace,
                });
                continue;
            }
            'b' | 't' | 'j' | 'p' => {
                request.scope = Some(match option {
                    'b' => TextScope::String,
                    't' => TextScope::Token,
                    'j' => TextScope::Job,
                    _ => TextScope::Process,
                });
                continue;
            }
            'x' | '\x02' | 'o' => {
                if request.tokens.is_some() {
                    error_format!(
                        Error::INVALID_OPT_COMBO_WITH_CTX,
                        L!("--tokens options are mutually exclusive")
                    )
                    .cmd(cmd)
                    .full_trailer(parser)
                    .finish(streams);
                    return Asked::Done(Err(STATUS_INVALID_ARGS));
                }
                request.tokens = Some(match option {
                    'x' => TokenOutputMode::Expanded,
                    '\x02' => TokenOutputMode::Raw,
                    _ => TokenOutputMode::Unescaped,
                });
                continue;
            }
            'I' => {
                // A historical feature, which the documentation now names.
                request.input = w.woptarg.map(ToOwned::to_owned);
                continue;
            }
            '\x07' | '\x08' | '\x09' | '\x0a' => {
                request.jump_target = w.woptarg;
                match option {
                    '\x07' => Switch::ForwardJump,
                    '\x08' => Switch::BackwardJump,
                    '\x09' => Switch::ForwardJumpTill,
                    _ => Switch::BackwardJumpTill,
                }
            }
            'h' => {
                builtin_print_help(parser, streams, cmd);
                return Asked::Done(Ok(SUCCESS));
            }
            ':' => {
                builtin_missing_argument(
                    parser,
                    streams,
                    cmd,
                    None,
                    w.argv[w.wopt_index - 1],
                    true,
                );
                return Asked::Done(Err(STATUS_INVALID_ARGS));
            }
            ';' => {
                builtin_unexpected_argument(parser, streams, cmd, w.argv[w.wopt_index - 1], true);
                return Asked::Done(Err(STATUS_INVALID_ARGS));
            }
            '?' => {
                builtin_unknown_option(parser, streams, cmd, w.argv[w.wopt_index - 1], true);
                return Asked::Done(Err(STATUS_INVALID_ARGS));
            }
            other => switch_of(other),
        };
        request.switches.insert(switch);
    }
    request.first = w.wopt_index;
    Asked::Request(request)
}

/// The switch an option letter of `commandline` that takes no argument
/// stands for.
fn switch_of(option: char) -> Switch {
    match option {
        'c' => Switch::CutAtCursor,
        'f' => Switch::Function,
        's' => Switch::Selection,
        'C' => Switch::Cursor,
        'B' => Switch::SelectionStart,
        'E' => Switch::SelectionEnd,
        'L' => Switch::Line,
        '\x05' => Switch::Column,
        'S' => Switch::SearchMode,
        'P' => Switch::PagingMode,
        'F' => Switch::PagingFullMode,
        '\x03' => Switch::SearchField,
        '\x01' => Switch::IsValid,
        '\x04' => Switch::ShowingSuggestion,
        _ => unreachable!(
            "wgetopt returns only the options commandline declares, and ':', ';' and '?'"
        ),
    }
}

/// The cursor moved to `target`, the first character of the last jump's
/// argument, forwards where any forward jump is asked, onto it where a
/// jump without `-till` is: success where the editor found it.
fn jump(request: &Request<'_>, target: &wstr) -> BuiltinResult {
    let direction = if request.has_any(&[Switch::ForwardJump, Switch::ForwardJumpTill]) {
        JumpDirection::Forward
    } else {
        JumpDirection::Backward
    };
    let precision = if request.has_any(&[Switch::ForwardJump, Switch::BackwardJump]) {
        JumpPrecision::To
    } else {
        JumpPrecision::Till
    };
    let Some(target) = target.chars().next() else {
        return Err(STATUS_INVALID_ARGS);
    };
    status_of(reader_jump(direction, precision, target))
}

/// The answer to a yes-or-no question: success where `holds`, else the
/// status of a failed command.
fn status_of(holds: bool) -> BuiltinResult {
    if holds {
        Ok(SUCCESS)
    } else {
        Err(STATUS_CMD_ERROR)
    }
}

/// The input functions named by `arguments` queued for the line editor
/// (`--function`), which takes no other option.
fn queue_functions(
    parser: &mut Parser,
    streams: &mut IoStreams,
    cmd: &wstr,
    request: &Request<'_>,
    arguments: &[&wstr],
) -> BuiltinResult {
    // Check for invalid switch combinations.
    if request.scope.is_some()
        || request.append.is_some()
        || request.tokens.is_some()
        || request.has_any(&[
            Switch::CutAtCursor,
            Switch::Cursor,
            Switch::Line,
            Switch::Column,
            Switch::SearchMode,
            Switch::PagingMode,
            Switch::SelectionStart,
            Switch::SelectionEnd,
        ])
    {
        error_text!(Error::INVALID_OPT_COMBO)
            .cmd(cmd)
            .full_trailer(parser)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    if arguments.is_empty() {
        builtin_missing_argument(parser, streams, cmd, None, L!("--function"), true);
        return Err(STATUS_INVALID_ARGS);
    }

    for &argument in arguments {
        let Some(function) = input_function_get_code(argument) else {
            error_format!("Unknown input function '%s'", argument)
                .cmd(cmd)
                .full_trailer(parser)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        };
        // Don't enqueue a repaint if we're currently in the middle of one,
        // because that's an infinite loop.
        if matches!(
            function,
            ReadlineCmd::RepaintMode | ReadlineCmd::ForceRepaint | ReadlineCmd::Repaint
        ) && parser.is_repainting()
        {
            continue;
        }

        // Inserts the readline function at the back of the queue.
        reader_execute_readline_cmd(parser, CharEvent::from_readline(function, vec![]));
    }

    Ok(SUCCESS)
}

/// `error` said for `commandline` with where it was called and the hint
/// to its help; the status of a refused invocation.
fn refused(parser: &Parser, streams: &mut IoStreams, cmd: &wstr, error: Error<'_>) -> ErrorCode {
    error.cmd(cmd).full_trailer(parser).finish(streams);
    STATUS_INVALID_ARGS
}

/// The way arguments go in and the part they go into, the defaults where
/// none is named; or the status `commandline` ends with where `request`
/// combines what cannot be combined.
fn refuse_combinations(
    parser: &Parser,
    streams: &mut IoStreams,
    cmd: &wstr,
    request: &Request<'_>,
    arguments: &[&wstr],
) -> Result<(AppendMode, TextScope), ErrorCode> {
    let count = arguments.len();
    if request.has_any(&[Switch::SelectionStart, Switch::SelectionEnd]) && count != 0 {
        return Err(refused(
            parser,
            streams,
            cmd,
            error_text!(Error::TOO_MANY_ARGUMENTS),
        ));
    }

    if request.has_any(&[
        Switch::SearchMode,
        Switch::Line,
        Switch::Column,
        Switch::Cursor,
        Switch::PagingMode,
    ]) && count > 1
    {
        return Err(refused(
            parser,
            streams,
            cmd,
            error_text!(Error::TOO_MANY_ARGUMENTS),
        ));
    }

    let search_field = request.has(Switch::SearchField);
    let part_named = request.scope.is_some()
        || request.tokens.is_some()
        || request.has(Switch::CutAtCursor)
        || search_field;
    let position_asked = request.has_any(&[
        Switch::Cursor,
        Switch::Line,
        Switch::Column,
        Switch::SearchMode,
        Switch::PagingMode,
        Switch::PagingFullMode,
    ]);
    // Special case - we allow to get/set cursor position relative to the process/job/token.
    let relative_cursor = (request.scope.is_some() || search_field) && request.has(Switch::Cursor);
    if part_named && position_asked && !relative_cursor {
        return Err(refused(
            parser,
            streams,
            cmd,
            error_text!(Error::INVALID_OPT_COMBO),
        ));
    }

    if (request.tokens.is_some() || request.has(Switch::CutAtCursor)) && count != 0 {
        return Err(refused(
            parser,
            streams,
            cmd,
            error_format!(
                Error::INVALID_OPT_COMBO_WITH_CTX,
                "--cut-at-cursor and token options can not be used when setting the commandline"
            ),
        ));
    }

    if search_field && (request.scope.is_some() || request.tokens.is_some()) {
        return Err(refused(
            parser,
            streams,
            cmd,
            error_text!(Error::INVALID_OPT_COMBO),
        ));
    }

    if request.append.is_some() && count == 0 {
        // No tokens in insert mode just means we do nothing.
        return Err(STATUS_CMD_ERROR);
    }

    // Set default modes.
    let append_mode = request.append.unwrap_or(AppendMode::Replace);
    let scope = request.scope.unwrap_or(TextScope::String);

    if append_mode == AppendMode::InsertSmart {
        if search_field {
            return Err(refused(
                parser,
                streams,
                cmd,
                error_format!(Error::COMBO_EXCLUSIVE, "--insert-smart", "--search-field"),
            ));
        }
        if scope == TextScope::Token {
            // To-do: we can support it in command position.
            return Err(refused(
                parser,
                streams,
                cmd,
                error_format!(Error::COMBO_EXCLUSIVE, "--insert-smart", "--current-token"),
            ));
        }
    }
    Ok((append_mode, scope))
}

/// That `argument` is no whole number, said for `commandline`, which
/// goes on as fish 4.10.0 does.
fn not_a_number(parser: &Parser, streams: &mut IoStreams, cmd: &wstr, argument: &wstr) {
    error_format!(Error::NOT_NUMBER, argument)
        .cmd(cmd)
        .full_trailer(parser)
        .finish(streams);
}

/// `argument` read as a whole number; where it is none, that is said and
/// nought taken.
fn read_number(parser: &Parser, streams: &mut IoStreams, cmd: &wstr, argument: &wstr) -> i64 {
    fish_wcstol(argument).unwrap_or_else(|_| {
        not_a_number(parser, streams, cmd, argument);
        0
    })
}

/// Where the line the cursor at `cursor` is on starts in `text`: past the
/// last newline before the cursor.
fn line_start(text: &wstr, cursor: usize) -> usize {
    text.as_char_slice()[..cursor.min(text.len())]
        .iter()
        .rposition(|&c| c == '\n')
        .map_or(0, |newline| newline + 1)
}

/// The cursor's line or column (`--line`, `--column`) printed, counted
/// from 1, or the cursor moved to the line or column the argument names.
fn line_or_column(
    parser: &Parser,
    streams: &mut IoStreams,
    cmd: &wstr,
    request: &Request<'_>,
    arguments: &[&wstr],
    state: &CommandlineState,
) -> BuiltinResult {
    let line_mode = request.has(Switch::Line);
    let Some(&argument) = arguments.first() else {
        let counted = if line_mode {
            lineno(&state.text, state.cursor_pos)
        } else {
            state.cursor_pos + 1 - line_start(&state.text, state.cursor_pos)
        };
        streams.out.append(&sprintf!("%d\n", counted));
        return Ok(SUCCESS);
    };
    // A coordinate counted from nought; where the argument is no number,
    // that is said and the first line or column taken.
    let coordinate = if let Ok(number) = fish_wcstol(argument) {
        number
            .checked_sub(1)
            .and_then(|coordinate| usize::try_from(coordinate).ok())
    } else {
        not_a_number(parser, streams, cmd, argument);
        Some(0)
    };
    let Some(new_coord) = coordinate else {
        return Err(refused(
            parser,
            streams,
            cmd,
            error_text!("line/column index starts at 1"),
        ));
    };

    let new_pos = if line_mode {
        let offset = i32::try_from(new_coord)
            .ok()
            .and_then(|line| get_offset_from_line(&state.text, line));
        let Some(offset) = offset else {
            return Err(refused(
                parser,
                streams,
                cmd,
                error_format!("there is no line %s", argument),
            ));
        };
        offset
    } else {
        let line_offset = line_start(&state.text, state.cursor_pos);
        let next_line_offset = state.text.as_char_slice()[line_offset..]
            .iter()
            .position(|&c| c == '\n')
            .map_or(state.text.len(), |newline| line_offset + newline + 1);
        if line_offset + new_coord > next_line_offset {
            return Err(refused(
                parser,
                streams,
                cmd,
                error_format!("column %s exceeds line length", argument),
            ));
        }
        line_offset + new_coord
    };
    commandline_set_buffer(parser, None, Some(new_pos));
    Ok(SUCCESS)
}

/// The answer to a question of the editor's state the request asks --
/// a history search, the pager, the selection's ends -- or `None` where
/// it asks none.
fn state_asked(
    request: &Request<'_>,
    state: &CommandlineState,
    streams: &mut IoStreams,
) -> Option<BuiltinResult> {
    if request.has(Switch::SearchMode) {
        return Some(status_of(state.search_mode));
    }
    if request.has(Switch::PagingMode) {
        return Some(status_of(state.pager_mode));
    }
    if request.has(Switch::PagingFullMode) {
        return Some(status_of(state.pager_mode && state.pager_fully_disclosed));
    }
    let end = if request.has(Switch::SelectionStart) {
        state.selection.as_ref().map(|selection| selection.start)
    } else if request.has(Switch::SelectionEnd) {
        state.selection.as_ref().map(|selection| selection.end)
    } else {
        return None;
    };
    let Some(end) = end else {
        return Some(Err(STATUS_CMD_ERROR));
    };
    streams.out.append(&sprintf!("%u\n", end));
    Some(Ok(SUCCESS))
}

/// The text `commandline` works on and its cursor: the search field's,
/// `--input`'s, the completion's that runs, or the command line's; or the
/// status it ends with where there is none.
fn current_buffer(
    parser: &Parser,
    streams: &mut IoStreams,
    cmd: &wstr,
    request: &Request<'_>,
    count: usize,
    state: CommandlineState,
) -> Result<(WString, usize), ErrorCode> {
    if request.has(Switch::SearchField) {
        let Some((text, cursor_pos)) = state.search_field else {
            return Err(STATUS_CMD_ERROR);
        };
        return Ok((text, cursor_pos));
    }
    if let Some(input) = &request.input {
        return Ok((input.clone(), input.len()));
    }
    let transient = parser.libdata().transient_commandline.borrow().clone();
    if let Some(transient) = transient {
        if request.has(Switch::Cursor) && count != 0 {
            error_text!(
                "setting cursor while evaluating 'complete --arguments' is not yet supported"
            )
            .cmd(cmd)
            .full_trailer(parser)
            .finish(streams);
            return Err(STATUS_CMD_ERROR);
        }
        let cursor_pos = transient.len();
        return Ok((transient, cursor_pos));
    }
    if parser.interactive_initialised || is_interactive_session() {
        return Ok((state.text, state.cursor_pos));
    }
    // There is no command line because we are not interactive.
    error_text!("Can not set commandline in non-interactive mode")
        .cmd(cmd)
        .full_trailer(parser)
        .finish(streams);
    Err(STATUS_CMD_ERROR)
}

#[cfg(test)]
mod tests {
    use std::ffi::c_int;

    use super::{answer, commandline};
    use crate::builtins::BuiltinResultExt as _;
    use crate::builtins::shared::tests::{Answer, run, script};
    use crate::io::{IoChain, IoStreams, OutputStream, StringOutputStream};
    use crate::prelude::*;
    use crate::reader::{CommandlineState, commandline_get_state, commandline_set_buffer};
    use crate::tests::prelude::*;

    /// The line editor's state a test of `commandline` starts from.
    #[derive(Debug, Clone, Copy)]
    struct Line<'text> {
        /// Whether the parser is an interactive one's.
        interactive: bool,
        /// The command line's text.
        text: &'text str,
        /// Its cursor.
        cursor: usize,
        /// The command line of a completion that runs, where one does.
        completing: Option<&'text str>,
        /// Whether the editor is repainting.
        repainting: bool,
        /// What the editor shows besides the line: a search, the pager, a
        /// selection, a search field.
        showing: fn(&mut CommandlineState),
    }

    /// An editor that shows nothing but its command line.
    fn nothing_shown(_: &mut CommandlineState) {}

    /// An interactive editor's command line `text`, its cursor at `cursor`.
    fn interactive(text: &str, cursor: usize) -> Line<'_> {
        Line {
            interactive: true,
            text,
            cursor,
            completing: None,
            repainting: false,
            showing: nothing_shown,
        }
    }

    /// A parser that is no interactive one's, its command line empty.
    const NOT_INTERACTIVE: Line<'static> = Line {
        interactive: false,
        text: "",
        cursor: 0,
        completing: None,
        repainting: false,
        showing: nothing_shown,
    };

    /// What `commandline` said with `arguments` over `line`, and the
    /// command line and its cursor after it.
    fn edited(line: Line<'_>, arguments: &[&str]) -> (Answer, String, usize) {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        parser.interactive_initialised = line.interactive;
        parser.libdata_mut().is_repaint = line.repainting;
        commandline_set_buffer(
            parser,
            Some(WString::from_str(line.text)),
            Some(line.cursor),
        );
        let _completing = parser
            .libdata()
            .transient_commandline
            .scoped_replace(line.completing.map(WString::from_str));
        let mut output = OutputStream::String(StringOutputStream::new());
        let mut error = OutputStream::String(StringOutputStream::new());
        let chain = IoChain::new();
        let mut streams = IoStreams::new(&mut output, &mut error, &chain);
        let words: Vec<WString> = arguments.iter().copied().map(WString::from_str).collect();
        let mut argv: Vec<&wstr> = vec![L!("commandline")];
        argv.extend(words.iter().map(WString::as_utfstr));
        let mut state = commandline_get_state(true);
        (line.showing)(&mut state);
        let status = answer(parser, &mut streams, &mut argv, state).builtin_status_code();
        drop(streams);
        let state = commandline_get_state(false);
        (
            Answer {
                output: output.contents().to_string(),
                error: error.contents().to_string(),
                status,
            },
            state.text.to_string(),
            state.cursor_pos,
        )
    }

    /// What `commandline` printed and its status over `line`.
    fn printed(line: Line<'_>, arguments: &[&str]) -> (c_int, String) {
        let (answer, _, _) = edited(line, arguments);
        assert_eq!(answer.error, "", "for {arguments:?}");
        (answer.status, answer.output)
    }

    /// Whether `commandline` refused `arguments` with `message`, the hint
    /// to its help after it, and the status `status`.
    fn refused(line: Line<'_>, arguments: &[&str], message: &str, status: c_int) {
        let (answer, _, _) = edited(line, arguments);
        assert_eq!(answer.status, status, "for {arguments:?}: {answer:?}");
        assert!(
            answer
                .error
                .starts_with(&format!("commandline: {message}\n")),
            "for {arguments:?}: {answer:?}"
        );
        assert!(
            answer
                .error
                .ends_with("(Type 'help commandline' for related documentation)\n"),
            "for {arguments:?}: {answer:?}"
        );
    }

    /// The command line of `doc_src/cmds/commandline.rst`'s example, the
    /// cursor on the "o" of "flounder".
    const FLOUNDER: &str = "echo $flounder >&2 | less; and echo $catfish";

    /// Verifies: REQ-SHELL-246. Technique: partition. Oracle: specification.
    /// The examples of `doc_src/cmds/commandline.rst`: the whole line, its
    /// job, its process and its token under the cursor, and the token up to
    /// the cursor.
    #[test]
    fn the_line_its_job_process_and_token_are_printed() {
        let line = interactive(FLOUNDER, 8);
        let cases: &[(&[&str], &str)] = &[
            (&[], "echo $flounder >&2 | less; and echo $catfish\n"),
            (&["-b"], "echo $flounder >&2 | less; and echo $catfish\n"),
            (&["-t"], "$flounder\n"),
            (&["-ct"], "$fl\n"),
            // The process ends before the pipe: the space before it is its
            // (the documentation's example cannot show a space at a line's
            // end).
            (&["-p"], "echo $flounder >&2 \n"),
            (&["-j"], "echo $flounder >&2 | less\n"),
            (&["-c"], "echo $fl\n"),
        ];
        for &(arguments, expected) in cases {
            assert_eq!(
                printed(line, arguments),
                (0, expected.to_owned()),
                "for {arguments:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-247. Technique: scenario. Oracle: specification.
    /// fish 4.10.0's check of an interactive session's edits
    /// (`tests/checks/commandline.fish`): a line set, a word inserted at the
    /// cursor after it, the cursor moved, a space inserted there.
    #[test]
    fn a_line_is_set_and_text_inserted_at_its_cursor() {
        let (_, text, cursor) = edited(interactive("", 0), &["hello"]);
        assert_eq!((text.as_str(), cursor), ("hello", 5));
        let (_, text, cursor) = edited(interactive(&text, cursor), &["-i", "world"]);
        assert_eq!((text.as_str(), cursor), ("helloworld", 10));
        let (_, text, cursor) = edited(interactive(&text, cursor), &["--cursor", "5"]);
        assert_eq!((text.as_str(), cursor), ("helloworld", 5));
        let (answer, text, _) = edited(interactive(&text, cursor), &["-i", " "]);
        assert_eq!((answer.status, text.as_str()), (0, "hello world"));
    }

    /// Verifies: REQ-SHELL-247. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/commandline.rst`: `-r` (the default) replaces the part,
    /// `-a` appends to it, `-i` inserts at the cursor; several arguments
    /// are one line each; `-a` with nothing to add does nothing and fails.
    #[test]
    fn arguments_replace_append_to_or_go_into_the_part() {
        let line = interactive("echo a; echo b", 9);
        let cases: &[(&[&str], &str)] = &[
            (&["x"], "x"),
            (&["-r", "x", "y"], "x\ny"),
            (&["-a", "c"], "echo a; echo bc"),
            (&["-j", "-a", " c"], "echo a; echo b c"),
            (&["-t", "-i", "X"], "echo a; eXcho b"),
        ];
        // The job under the cursor stops at its terminator.
        let (answer, text, _) = edited(interactive("echo a; echo b", 2), &["-j", "-r", "ls"]);
        assert_eq!((answer.status, text.as_str()), (0, "ls; echo b"));
        for &(arguments, expected) in cases {
            let (answer, text, _) = edited(line, arguments);
            assert_eq!(
                (answer.status, text.as_str()),
                (0, expected),
                "for {arguments:?}"
            );
        }
        let (answer, text, _) = edited(line, &["-a"]);
        assert_eq!(
            (answer.status, answer.error.as_str(), text.as_str()),
            (1, "", "echo a; echo b")
        );
    }

    /// Verifies: REQ-SHELL-247. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/commandline.rst`: `--insert-smart` drops the `$` that
    /// starts each line's first command, as a pasted transcript has it, and
    /// nothing else.
    #[test]
    fn insert_smart_drops_the_prompt_that_starts_each_line() {
        let cases: &[(&str, usize, &str, &str)] = &[
            ("", 0, "$ echo 123", "echo 123"),
            ("", 0, "$ echo a\n$ echo b", "echo a\necho b"),
            ("", 0, "echo $ x", "echo $ x"),
            ("echo x; ", 8, "$ ls", "echo x; $ ls"),
            ("", 0, "echo plain", "echo plain"),
        ];
        for &(text, cursor, inserted, expected) in cases {
            let (answer, after, _) =
                edited(interactive(text, cursor), &["--insert-smart", inserted]);
            assert_eq!(
                (answer.status, after.as_str()),
                (0, expected),
                "for {inserted:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-248. Technique: partition. Oracle: specification.
    /// fish 4.10.0's checks of `--tokens-expanded` and `--tokens-raw`
    /// (`tests/checks/commandline.fish`) and `doc_src/cmds/commandline.rst`:
    /// one token a line, redirections' targets left out, command
    /// substitutions forwarded as they stand, `-o` unescaped, `-c` up to the
    /// token the cursor is in.
    #[test]
    fn tokens_are_printed_one_a_line_without_redirection_targets() {
        let cases: &[(&str, &str, &str)] = &[
            (
                "echo {arg1,arg2} <in >out",
                "--tokens-expanded",
                "echo\narg1\narg2\n",
            ),
            ("echo <", "--tokens-expanded", "echo\n"),
            ("echo >", "--tokens-expanded", "echo\n"),
            ("echo > > arg", "--tokens-expanded", "echo\n"),
            ("echo > {a,b}", "--tokens-expanded", "echo\n"),
            ("echo (date) x", "-x", "echo\n(date)\nx\n"),
            (
                "echo *.no-file-has-this-name",
                "-x",
                "echo\n*.no-file-has-this-name\n",
            ),
            (
                "echo {arg1,arg2} <in >out",
                "--tokens-raw",
                "echo\n{arg1,arg2}\n",
            ),
            ("echo 'a b' c\\ d", "-o", "echo\na b\nc d\n"),
            ("echo 'a b' c\\ d", "--tokenize", "echo\na b\nc d\n"),
            ("echo a b", "-cx", "echo\na\n"),
            // A token that does not unescape, a reserved code point's
            // escape, is printed as it stands.
            ("echo \\uFDD0", "-o", "echo\n\\uFDD0\n"),
        ];
        for &(input, option, expected) in cases {
            assert_eq!(
                printed(NOT_INTERACTIVE, &["--input", input, option]),
                (0, expected.to_owned()),
                "for {input:?} {option}"
            );
        }
        // The token under the cursor, expanded as one.
        assert_eq!(
            printed(NOT_INTERACTIVE, &["--input", "echo {x,y}", "-t", "-x"]),
            (0, "x\ny\n".to_owned())
        );
    }

    /// Verifies: REQ-SHELL-249. Technique: partition, boundary. Oracle: specification.
    /// `doc_src/cmds/commandline.rst`: `-C` prints the cursor or sets it,
    /// relative to the token with `-t`; a position past the line is its
    /// end, one before it its start; one that is no number is said and
    /// taken as nought.
    #[test]
    fn the_cursor_is_printed_and_set_relative_to_the_part() {
        let line = interactive("echo hello", 7);
        assert_eq!(printed(line, &["-C"]), (0, "7\n".to_owned()));
        assert_eq!(printed(line, &["-t", "-C"]), (0, "2\n".to_owned()));
        let cases: &[(&[&str], usize)] = &[
            (&["-C", "3"], 3),
            (&["-C", "100"], 10),
            (&["-C", "--", "-3"], 0),
            (&["-t", "-C", "1"], 6),
            (&["-t", "-C", "--", "-9"], 0),
        ];
        for &(arguments, expected) in cases {
            let (answer, _, cursor) = edited(line, arguments);
            assert_eq!((answer.status, cursor), (0, expected), "for {arguments:?}");
        }
        let (answer, _, cursor) = edited(line, &["-C", "abc"]);
        assert_eq!((answer.status, cursor), (0, 0));
        assert!(
            answer
                .error
                .starts_with("commandline: abc: invalid integer\n")
        );
        // fish 4.10.0's check: the cursor relative to an empty process.
        let line = interactive("echo hi &| less", 9);
        assert_eq!(printed(line, &["--current-process"]), (0, "\n".to_owned()));
        assert_eq!(
            printed(line, &["--cursor", "--current-process"]),
            (0, "0\n".to_owned())
        );
        let (answer, _, _) = edited(NOT_INTERACTIVE, &["-pC", "0", "--input", "test | test"]);
        assert_eq!(answer.status, 0);
    }

    /// Verifies: REQ-SHELL-249. Technique: partition, boundary. Oracle: specification.
    /// `doc_src/cmds/commandline.rst`: `--line` and `--column` print the
    /// cursor's line and its offset in it, counted from 1, or set the
    /// cursor to them; fish 4.10.0's checks (`tests/checks/commandline.fish`)
    /// for the refusals of nought, of a line past the last and of a column
    /// past the line's end, and for a word that is no number.
    #[test]
    fn line_and_column_are_printed_and_set_from_one() {
        let line = interactive("ab\ncd\nef", 4);
        assert_eq!(printed(line, &["--line"]), (0, "2\n".to_owned()));
        assert_eq!(printed(line, &["--column"]), (0, "2\n".to_owned()));
        assert_eq!(
            printed(interactive("ab", 0), &["--column"]),
            (0, "1\n".to_owned())
        );
        let cases: &[(&[&str], usize)] = &[
            (&["--line", "1"], 0),
            (&["--line", "3"], 6),
            (&["--column", "1"], 3),
            (&["--column", "3"], 5),
            (&["-L", "abc"], 0),
        ];
        for &(arguments, expected) in cases {
            let (answer, _, cursor) = edited(line, arguments);
            assert_eq!((answer.status, cursor), (0, expected), "for {arguments:?}");
        }
        refused(line, &["--line", "0"], "line/column index starts at 1", 2);
        refused(
            line,
            &["--line", "--", "-9223372036854775808"],
            "line/column index starts at 1",
            2,
        );
        refused(line, &["--line", "4"], "there is no line 4", 2);
        refused(
            line,
            &["--line", "99999999999"],
            "there is no line 99999999999",
            2,
        );
        refused(line, &["--column", "5"], "column 5 exceeds line length", 2);
        refused(
            interactive("ab\ncd", 4),
            &["--column", "4"],
            "column 4 exceeds line length",
            2,
        );
        let (answer, _, _) = edited(line, &["--column", "abc"]);
        assert_eq!(answer.status, 0);
        assert!(
            answer
                .error
                .starts_with("commandline: abc: invalid integer\n")
        );
    }

    /// Verifies: REQ-SHELL-250. Technique: decision-table. Oracle: specification.
    /// fish 4.10.0's checks of the combinations `commandline` refuses
    /// (`tests/checks/commandline.fish`), each with its message and status 2.
    #[test]
    fn combinations_that_cannot_hold_together_are_refused() {
        let line = interactive("echo a", 2);
        let cases: &[(&[&str], &str)] = &[
            (
                &["--tokens-expanded", "--tokens-raw"],
                "invalid option combination, --tokens options are mutually exclusive",
            ),
            (
                &["--tokens-expanded", "--tokenize"],
                "invalid option combination, --tokens options are mutually exclusive",
            ),
            (
                &["--function", "--current-buffer"],
                "invalid option combination",
            ),
            (&["--selection-start", "foo"], "too many arguments"),
            (&["--selection-end", "foo"], "too many arguments"),
            (&["--line", "1", "2"], "too many arguments"),
            (
                &["--cut-at-cursor", "--cursor"],
                "invalid option combination",
            ),
            (&["-t", "--line"], "invalid option combination"),
            (
                &["--cut-at-cursor", "--tokens-expanded", "abc"],
                "invalid option combination, --cut-at-cursor and token options can not be used when setting the commandline",
            ),
            (
                &["--search-field", "--tokens-expanded"],
                "invalid option combination",
            ),
            (
                &["--insert-smart", "0", "--search-field"],
                "--insert-smart --search-field: options cannot be used together",
            ),
            (
                &["--insert-smart", "0", "--current-token"],
                "--insert-smart --current-token: options cannot be used together",
            ),
            (&["--function"], "--function: option requires an argument"),
            (&["--input"], "--input: option requires an argument"),
            (
                &["--search-mode=x"],
                "--search-mode=x: option does not take an argument",
            ),
        ];
        for &(arguments, message) in cases {
            refused(line, arguments, message, 2);
        }
    }

    /// Verifies: REQ-SHELL-251. Technique: partition. Oracle: specification.
    /// fish 4.10.0's check of `fish -c 'commandline foo'`
    /// (`tests/checks/commandline.fish`): outside an interactive session there
    /// is no command line to read or set.
    #[test]
    fn outside_an_interactive_session_the_line_is_refused() {
        for arguments in [&["foo"][..], &[][..]] {
            refused(
                NOT_INTERACTIVE,
                arguments,
                "Can not set commandline in non-interactive mode",
                1,
            );
        }
        // --line works on the editor's state all the same (the check's
        // `commandline --line 1`).
        let (answer, _, _) = edited(NOT_INTERACTIVE, &["--line", "1"]);
        assert_eq!((answer.status, answer.error.as_str()), (0, ""));
    }

    /// Verifies: REQ-SHELL-252. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/commandline.rst`: `-f` queues input functions (bind's
    /// list); fish 4.10.0's check refuses an unknown one; a repaint asked
    /// during a repaint is accepted and not queued again.
    #[test]
    fn input_functions_are_queued_and_an_unknown_one_refused() {
        let line = interactive("echo a", 2);
        assert_eq!(
            printed(line, &["-f", "beginning-of-line", "repaint"]),
            (0, String::new())
        );
        let repainting = Line {
            repainting: true,
            ..line
        };
        assert_eq!(printed(repainting, &["-f", "repaint"]), (0, String::new()));
        refused(
            line,
            &["--function", "foo"],
            "Unknown input function 'foo'",
            2,
        );
    }

    /// Verifies: REQ-SHELL-253. Technique: partition. Oracle: specification.
    /// fish 4.10.0's checks of `--is-valid` (`tests/checks/commandline.fish`),
    /// for `doc_src/cmds/commandline.rst`: 0 valid and complete, 2 incomplete,
    /// 1 erroneous or empty.
    #[test]
    fn is_valid_tells_complete_incomplete_and_erroneous_lines_apart() {
        let cases: &[(&str, c_int)] = &[
            ("echo foo | bar", 0),
            ("echo foo | ", 2),
            ("", 1),
            ("echo $$", 1),
        ];
        for &(input, status) in cases {
            assert_eq!(
                printed(NOT_INTERACTIVE, &["--input", input, "--is-valid"]),
                (status, String::new()),
                "for {input:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-254. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/commandline.rst`: the questions of the editor's state
    /// are false where it shows no search, no pager, no suggestion, no
    /// selection and no search field; the selection is then empty.
    #[test]
    fn questions_of_the_editor_s_state_are_false_where_it_shows_nothing() {
        let line = interactive("echo a", 2);
        for arguments in [
            &["-S"][..],
            &["-P"][..],
            &["--paging-full-mode"][..],
            &["--showing-suggestion"][..],
            &["-B"][..],
            &["-E"][..],
            &["--search-field"][..],
            &["--search-field", "x"][..],
        ] {
            assert_eq!(
                printed(line, arguments),
                (1, String::new()),
                "for {arguments:?}"
            );
        }
        assert_eq!(printed(line, &["-s"]), (0, String::new()));
    }

    /// Verifies: REQ-SHELL-254. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/commandline.rst`: the questions of the editor's state
    /// are true where it shows what they ask; the selection is printed as
    /// it stands, its start and end one a line; the search field is the
    /// part, its cursor relative to it; the full pager only where the pager
    /// shows all it has.
    #[test]
    fn questions_of_the_editor_s_state_are_true_where_it_shows_it() {
        let showing: fn(&mut CommandlineState) = |state| {
            state.search_mode = true;
            state.pager_mode = true;
            state.selection = Some(2..4);
            state.search_field = Some((WString::from_str("needle"), 3));
        };
        let line = Line {
            showing,
            ..interactive("echo a", 2)
        };
        let cases: &[(&[&str], &str)] = &[
            (&["-S"], ""),
            (&["-P"], ""),
            (&["-s"], "ho"),
            (&["-B"], "2\n"),
            (&["-E"], "4\n"),
            (&["--search-field"], "needle\n"),
            (&["--search-field", "-C"], "3\n"),
        ];
        for &(arguments, expected) in cases {
            assert_eq!(
                printed(line, arguments),
                (0, expected.to_owned()),
                "for {arguments:?}"
            );
        }
        assert_eq!(printed(line, &["--paging-full-mode"]), (1, String::new()));
        let disclosed = Line {
            showing: |state| {
                state.pager_mode = true;
                state.pager_fully_disclosed = true;
            },
            ..line
        };
        assert_eq!(
            printed(disclosed, &["--paging-full-mode"]),
            (0, String::new())
        );
    }

    /// Verifies: REQ-SHELL-255. Technique: partition. Oracle: specification.
    /// A jump with no line editor to move is false; a jump to no character
    /// is refused with status 2, whichever jump it is.
    #[test]
    fn a_jump_is_false_without_an_editor_and_refused_without_a_target() {
        for option in [
            "--forward-jump",
            "--backward-jump",
            "--forward-jump-till",
            "--backward-jump-till",
        ] {
            assert_eq!(
                printed(NOT_INTERACTIVE, &[option, "x"]),
                (1, String::new()),
                "for {option}"
            );
            assert_eq!(
                printed(NOT_INTERACTIVE, &[option, ""]),
                (2, String::new()),
                "for {option}"
            );
        }
    }

    /// Verifies: REQ-SHELL-256. Technique: partition. Oracle: specification.
    /// `doc_src/cmds/commandline.rst`: during `complete -C STRING` the line
    /// is STRING, its cursor at its end, and the cursor cannot be set;
    /// `--input` is the line instead, in or out of a session.
    #[test]
    fn a_completion_s_line_and_input_s_text_stand_for_the_editor_s() {
        let completing = Line {
            completing: Some("git com"),
            ..interactive("echo a", 2)
        };
        assert_eq!(printed(completing, &[]), (0, "git com\n".to_owned()));
        assert_eq!(printed(completing, &["-C"]), (0, "7\n".to_owned()));
        assert_eq!(printed(completing, &["-t"]), (0, "com\n".to_owned()));
        refused(
            completing,
            &["-C", "1"],
            "setting cursor while evaluating 'complete --arguments' is not yet supported",
            1,
        );
        assert_eq!(
            printed(NOT_INTERACTIVE, &["--input", "a b"]),
            (0, "a b\n".to_owned())
        );
        let answer = script(
            "complete -c commandline_completed -a '(commandline -t)x'\ncomplete -C 'commandline_completed ab'",
            None,
        );
        assert_eq!((answer.status, answer.output.as_str()), (0, "abx\n"));
    }

    /// Verifies: REQ-SHELL-257. Technique: partition. Oracle: specification.
    /// fish 4.10.0's check of `commandline --help`
    /// (`tests/checks/commandline.fish`): the help is shown, status 0; an
    /// option it does not know is refused.
    #[test]
    fn help_is_shown_and_unknown_options_refused() {
        let answer = script(
            "function __fish_print_help\n echo help for $argv\nend\ncommandline --help\necho $status\n\
             functions -e __fish_print_help",
            None,
        );
        assert_eq!(
            (answer.status, answer.output.as_str()),
            (0, "help for commandline\n0\n")
        );
        let answer = run(commandline, &["commandline", "--bogus"]);
        assert_eq!(answer.status, 2);
        assert!(
            answer
                .error
                .starts_with("commandline: --bogus: unknown option\n"),
            "{answer:?}"
        );
    }
}

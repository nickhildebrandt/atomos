// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/read.rs`; its reading and storing split
//! into functions, its panics and unwraps cut, a reserved character skipped,
//! its names by atomos's rules and tests added.
//!
//! The `read` builtin: reads a line, a number of characters or a record
//! up to a NUL from standard input -- from the terminal through the line
//! editor -- and stores it in variables, split by `$IFS`, by a delimiter or
//! into the language's tokens, or prints it where no variable is named
//! (`doc_src/cmds/read.rst`).

use std::fs::File;
use std::io::{self, Seek as _, SeekFrom};
use std::num::NonZeroUsize;
use std::os::fd::RawFd;
use std::sync::atomic::Ordering;

use atomos_aosh_common::{UnescapeStringStyle, escape, read_blocked, unescape_string};
use atomos_aosh_wcstringutil::{split_about, split_string_tok};
use atomos_aosh_widestring::bytes2wcstring;
use nix::errno::Errno;

use super::prelude::*;
use crate::{
    builtins::{Error, set::set_export_mode},
    common::valid_var_name,
    env::{EnvMode, EnvVar, Environment as _, READ_BYTE_LIMIT},
    error_format, error_text,
    history::{HistoryId, MemoryHistoryId},
    input::{DecodeState, InvalidPolicy, decode_utf8},
    nix::isatty,
    parse_execution::varname_error,
    parser::ParserEnvSetMode,
    reader::{
        ReaderConfig, commandline_set_buffer, reader_pop, reader_push, reader_readline,
        set_shell_modes_temporarily,
    },
    tokenizer::{Tok, TokFlags, Tokenizer},
    wutil::{self, perror_nix},
};

/// How a command that splits text into the language's tokens gives each
/// token back: `commandline`'s `--tokens-expanded`, `--tokens-raw` and
/// `--tokens` (`read` itself knows the last two, as `Tokens`).
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum TokenOutputMode {
    /// Expanded as the language expands an argument.
    Expanded,
    /// As written, quotes and escapes kept.
    Raw,
    /// With its quotes and escapes taken away, nothing expanded.
    Unescaped,
}

/// How `read --tokenize` (`-t`) and `--tokenize-raw` store each token.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tokens {
    /// With its quotes and escapes taken away (`--tokenize`).
    Unescaped,
    /// As written (`--tokenize-raw`).
    Raw,
}

impl Tokens {
    /// The option that asks for this way of storing tokens.
    fn word(self) -> &'static wstr {
        match self {
            Self::Unescaped => L!("--tokenize"),
            Self::Raw => L!("--tokenize-raw"),
        }
    }
}

/// What `read`'s command line asks.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one independent switch of read's command line, as doc_src/cmds/read.rst lists them"
)]
#[derive(Default)]
struct Options {
    print_help: bool,
    set_mode: ParserEnvSetMode,
    prompt: Option<WString>,
    prompt_str: Option<WString>,
    right_prompt: Option<WString>,
    commandline: Option<WString>,
    /// The delimiter given: `None` splits by `$IFS`, an empty one splits
    /// into characters.
    delimiter: Option<WString>,
    tokens: Option<Tokens>,
    shell: bool,
    array: bool,
    silent: bool,
    split_null: bool,
    nchars: Option<NonZeroUsize>,
    one_line: bool,
}

impl Options {
    fn new() -> Self {
        Options {
            set_mode: ParserEnvSetMode::user(EnvMode::default()),
            ..Default::default()
        }
    }
}

const SHORT_OPTIONS: &wstr = L!("ac:d:fghLln:p:sStuxzP:UR:L");
const LONG_OPTIONS: &[WOption] = &[
    wopt(L!("array"), ArgType::NoArgument, 'a'),
    wopt(L!("command"), ArgType::RequiredArgument, 'c'),
    wopt(L!("delimiter"), ArgType::RequiredArgument, 'd'),
    wopt(L!("export"), ArgType::NoArgument, 'x'),
    wopt(L!("function"), ArgType::NoArgument, 'f'),
    wopt(L!("global"), ArgType::NoArgument, 'g'),
    wopt(L!("help"), ArgType::NoArgument, 'h'),
    wopt(L!("line"), ArgType::NoArgument, 'L'),
    wopt(L!("list"), ArgType::NoArgument, 'a'),
    wopt(L!("local"), ArgType::NoArgument, 'l'),
    wopt(L!("nchars"), ArgType::RequiredArgument, 'n'),
    wopt(L!("null"), ArgType::NoArgument, 'z'),
    wopt(L!("prompt"), ArgType::RequiredArgument, 'p'),
    wopt(L!("prompt-str"), ArgType::RequiredArgument, 'P'),
    wopt(L!("right-prompt"), ArgType::RequiredArgument, 'R'),
    wopt(L!("shell"), ArgType::NoArgument, 'S'),
    wopt(L!("silent"), ArgType::NoArgument, 's'),
    wopt(L!("tokenize"), ArgType::NoArgument, 't'),
    wopt(L!("tokenize-raw"), ArgType::NoArgument, '\x01'),
    wopt(L!("unexport"), ArgType::NoArgument, 'u'),
    wopt(L!("universal"), ArgType::NoArgument, 'U'),
];

/// Reads `read`'s options, and gives back what they ask and the index of
/// the first variable's name.
fn parse_cmd_opts(
    args: &mut [&wstr],
    parser: &Parser,
    streams: &mut IoStreams,
) -> Result<(Options, usize), ErrorCode> {
    let command = args[0];
    let mut options = Options::new();
    let mut w = WGetopter::new(SHORT_OPTIONS, LONG_OPTIONS, args);
    while let Some(opt) = w.next_opt() {
        match opt {
            'a' => options.array = true,
            'c' => options.commandline = w.woptarg.map(ToOwned::to_owned),
            'd' => options.delimiter = w.woptarg.map(ToOwned::to_owned),
            'f' => options.set_mode.mode.function = true,
            'g' => options.set_mode.mode.global = true,
            'h' => options.print_help = true,
            'L' => options.one_line = true,
            'l' => options.set_mode.mode.local = true,
            'n' => {
                let count = w
                    .woptarg
                    .map(|count| character_count(command, count, parser, streams));
                options.nchars = count.transpose()?.flatten();
            }
            'P' => options.prompt_str = w.woptarg.map(ToOwned::to_owned),
            'p' => options.prompt = w.woptarg.map(ToOwned::to_owned),
            'R' => options.right_prompt = w.woptarg.map(ToOwned::to_owned),
            's' => options.silent = true,
            'S' => options.shell = true,
            't' => {
                let tokens =
                    tokens_once(command, options.tokens, Tokens::Unescaped, parser, streams)?;
                options.tokens = Some(tokens);
            }
            '\x01' => {
                let tokens = tokens_once(command, options.tokens, Tokens::Raw, parser, streams)?;
                options.tokens = Some(tokens);
            }
            'U' => options.set_mode.mode.universal = true,
            'u' => set_export_mode(
                parser,
                streams,
                command,
                &mut options.set_mode.mode.export,
                false,
            )?,
            'x' => set_export_mode(
                parser,
                streams,
                command,
                &mut options.set_mode.mode.export,
                true,
            )?,
            'z' => options.split_null = true,
            ':' => {
                builtin_missing_argument(
                    parser,
                    streams,
                    command,
                    None,
                    args[w.wopt_index - 1],
                    true,
                );
                return Err(STATUS_INVALID_ARGS);
            }
            ';' => {
                builtin_unexpected_argument(parser, streams, command, args[w.wopt_index - 1], true);
                return Err(STATUS_INVALID_ARGS);
            }
            // '?', an unknown option: the only other answer WGetopter gives.
            _ => {
                builtin_unknown_option(parser, streams, command, args[w.wopt_index - 1], true);
                return Err(STATUS_INVALID_ARGS);
            }
        }
    }

    Ok((options, w.wopt_index))
}

/// The count `--nchars` asks for: none for 0, which reads a whole line,
/// and a refusal for a word that is no number, a negative one or one out
/// of range.
fn character_count(
    command: &wstr,
    count: &wstr,
    parser: &Parser,
    streams: &mut IoStreams,
) -> Result<Option<NonZeroUsize>, ErrorCode> {
    let refusal = match fish_wcstoi(count).map(usize::try_from) {
        Ok(Ok(count)) => return Ok(NonZeroUsize::new(count)),
        Err(wutil::Error::Overflow) => error_format!("Argument '%s' is out of range", count),
        Ok(Err(_)) | Err(_) => error_format!(Error::NOT_NUMBER, count),
    };
    refusal.cmd(command).full_trailer(parser).finish(streams);
    Err(STATUS_INVALID_ARGS)
}

/// The way of storing tokens `asked`, refused beside the other one given
/// before (`--tokenize` and `--tokenize-raw` exclude each other).
fn tokens_once(
    command: &wstr,
    before: Option<Tokens>,
    asked: Tokens,
    parser: &Parser,
    streams: &mut IoStreams,
) -> Result<Tokens, ErrorCode> {
    match before {
        Some(before) if before != asked => {
            error_format!(
                Error::INVALID_OPT_COMBO_WITH_CTX,
                sprintf!(
                    "%s and %s are mutually exclusive",
                    before.word(),
                    asked.word(),
                )
            )
            .cmd(command)
            .full_trailer(parser)
            .finish(streams);
            Err(STATUS_INVALID_ARGS)
        }
        _ => Ok(asked),
    }
}

/// What the line editor is told when `read` reads from a terminal: the
/// prompts, the line it starts with, whether it highlights and completes
/// as for the Shell's own lines (`--shell`) and whether it masks what is
/// typed (`--silent`); never an autosuggestion or an abbreviation.
fn interactive_configuration(options: &Options, prompt: &wstr, inputfd: RawFd) -> ReaderConfig {
    ReaderConfig {
        complete_ok: options.shell,
        highlight_ok: options.shell,
        syntax_check_ok: options.shell,
        autosuggest_ok: false,
        expand_abbrev_ok: false,
        exit_on_interrupt: true,
        read_prompt_str_is_empty: options.prompt_str.as_ref().is_some_and(WString::is_empty),
        in_silent_mode: options.silent,
        left_prompt_cmd: prompt.to_owned(),
        right_prompt_cmd: options.right_prompt.clone().unwrap_or_default(),
        event: L!("fish_read"),
        inputfd,
        ..Default::default()
    }
}

/// What `read` keeps of the line the editor gave back: none where the
/// editor gave none (the input ended or was interrupted), which fails;
/// else the line cut to `nchars` characters, since a key binding's
/// `commandline -i` may make it longer, and that tail was never typed, so
/// it is not given back to the input either.
fn take_line(
    line: Option<WString>,
    nchars: Option<NonZeroUsize>,
    buffer: &mut WString,
) -> BuiltinResult {
    let mut line = line.ok_or(STATUS_CMD_ERROR)?;
    if let Some(nchars) = nchars.map(usize::from) {
        line.truncate(nchars.min(line.len()));
    }
    *buffer = line;
    Ok(SUCCESS)
}

/// A line read from the terminal through the line editor, which keeps its
/// history in memory only; none where the input ended or was interrupted.
/// Every call here needs a terminal: the editor's first start asks the
/// terminal what it is, and the shell's modes are set on it. Only valid
/// when the stream is standard input, attached to a terminal, and no split
/// on NUL was asked.
fn edited_line(
    parser: &mut Parser,
    options: &Options,
    prompt: &wstr,
    inputfd: RawFd,
) -> Option<WString> {
    let conf = interactive_configuration(options, prompt, inputfd);
    let old_modes = set_shell_modes_temporarily(inputfd);
    reader_push(
        parser,
        HistoryId::Memory(MemoryHistoryId::BuiltinRead),
        conf,
    );
    let _modifiable_commandline = parser.scope().readonly_commandline.then(|| {
        parser.push_scope(|s| {
            s.readonly_commandline = false;
        })
    });
    if let Some(commandline) = &options.commandline {
        commandline_set_buffer(parser, Some(commandline.clone()), None);
    }

    let line = {
        let _interactive = parser.push_scope(|s| s.is_interactive = true);
        reader_readline(parser, old_modes, options.nchars)
    };
    reader_pop();
    line
}

/// Bash uses 128 bytes for its chunk size. Very informal testing I did suggested that a smaller
/// chunk size performed better. However, we're going to use the bash value under the assumption
/// they've done more extensive testing.
const READ_CHUNK_SIZE: usize = 128;

/// Reads from the descriptor in chunks until a newline, or a NUL where
/// asked, is seen. This is only used when the descriptor is seekable (so
/// not a terminal or a pipe), or `read`'s alone, and no number of
/// characters was asked. Where `give_back` holds the input, the bytes read
/// past the delimiter are given back to it by moving its offset.
///
/// Returns an exit status: 1 at the end of the input with nothing read,
/// 122 past `$fish_read_limit`.
fn read_in_chunks(
    fd: RawFd,
    buffer: &mut WString,
    split_null: bool,
    give_back: Option<&File>,
) -> BuiltinResult {
    let mut exit_res = Ok(SUCCESS);
    let mut narrow_buffer = vec![];
    let mut eof = false;
    let terminator = if split_null { b'\0' } else { b'\n' };

    loop {
        let mut inbuf = [0_u8; READ_CHUNK_SIZE];

        let bytes_read = match read_blocked(fd, &mut inbuf) {
            Ok(0) | Err(_) => {
                eof = true;
                break;
            }
            Ok(read) => read,
        };

        let bytes_consumed = inbuf[..bytes_read]
            .iter()
            .position(|byte| *byte == terminator)
            .unwrap_or(bytes_read);
        narrow_buffer.extend_from_slice(&inbuf[..bytes_consumed]);
        if bytes_consumed < bytes_read {
            // The terminator is consumed, but not stored; what follows it
            // goes back.
            if let Some(input) = give_back {
                // Fewer than READ_CHUNK_SIZE bytes are given back, so the
                // count converts; were it ever not to, the read fails as a
                // refused move does.
                let moved = i64::try_from(bytes_read - bytes_consumed - 1)
                    .map_err(io::Error::other)
                    .and_then(|back| offset_moved(input, -back));
                if let Err(error) = moved {
                    let errno = error
                        .raw_os_error()
                        .map_or(Errno::UnknownErrno, Errno::from_raw);
                    perror_nix("lseek", errno);
                    return Err(STATUS_CMD_ERROR);
                }
            }
            break;
        } else if narrow_buffer.len() > READ_BYTE_LIMIT.load(Ordering::Relaxed) {
            exit_res = Err(STATUS_READ_TOO_MUCH);
            break;
        }
    }

    *buffer = bytes2wcstring(&narrow_buffer);
    if buffer.is_empty() && eof {
        exit_res = Err(STATUS_CMD_ERROR);
    }

    exit_res
}

/// Moves `input`'s offset by `by` bytes from where it stands, as
/// `lseek(2)` with `SEEK_CUR` does, and gives back where it then stands;
/// `by` 0 asks only where it stands, and so whether it can be sought.
fn offset_moved(mut input: &File, by: i64) -> Result<u64, io::Error> {
    input.seek(SeekFrom::Current(by))
}

/// Reads the next character from the descriptor, a byte at a time, and
/// appends it to `buffer`; gives back the last character appended, or none
/// at the end of the input. A character the Shell reserves for itself is
/// dropped by the decoding, and the next one is read in its place.
fn next_character(
    fd: RawFd,
    buffer: &mut WString,
    unconsumed: &mut Vec<u8>,
    nbytes: &mut usize,
) -> Option<char> {
    loop {
        let mut byte = [0_u8; 1];
        if !matches!(read_blocked(fd, &mut byte), Ok(1..)) {
            return None;
        }
        unconsumed.push(byte[0]);
        *nbytes += 1;
        let before = buffer.len();
        // Under Passthrough the decoding ends either Incomplete or Complete,
        // bytes that are no character kept each as the byte it is.
        let state = decode_utf8(buffer, InvalidPolicy::Passthrough, unconsumed);
        if matches!(state, DecodeState::Incomplete) {
            // The first bytes of a character: the next byte may end it.
            continue;
        }
        unconsumed.clear();
        if let Some(&last) = buffer.as_char_slice()[before..].last() {
            return Some(last);
        }
    }
}

/// Reads from the descriptor one character at a time until the requested
/// number of characters, or a newline or a NUL, as asked, is seen. This is
/// slow, so it is used only where the descriptor is not seekable.
fn read_one_char_at_a_time(
    fd: RawFd,
    buffer: &mut WString,
    nchars: Option<NonZeroUsize>,
    split_null: bool,
) -> BuiltinResult {
    let mut nbytes = 0;
    let mut unconsumed = vec![];
    let terminator = if split_null { '\0' } else { '\n' };

    loop {
        let chars_read = buffer.len();
        let next = next_character(fd, buffer, &mut unconsumed, &mut nbytes);

        if nbytes > READ_BYTE_LIMIT.load(Ordering::Relaxed) {
            // Historical behavior: do not include the codepoint that made us overflow.
            buffer.truncate(chars_read);
            return Err(STATUS_READ_TOO_MUCH);
        }
        let Some(next) = next else {
            // The end of the input.
            return if buffer.is_empty() {
                Err(STATUS_CMD_ERROR)
            } else {
                Ok(SUCCESS)
            };
        };
        if next == terminator {
            buffer.pop();
            return Ok(SUCCESS);
        }
        if nchars.is_some_and(|nchars| usize::from(nchars) <= buffer.len()) {
            return Ok(SUCCESS);
        }
    }
}

/// Validates the arguments given to `read`, and gives back the command
/// that prints its prompt.
fn validate_read_args(
    command: &wstr,
    options: &Options,
    argv: &[&wstr],
    parser: &Parser,
    streams: &mut IoStreams,
) -> Result<WString, ErrorCode> {
    const OPTIONS_CANNOT_BE_COMBINED: &wstr = L!("Options %s and %s cannot be used together");
    if options.prompt.is_some() && options.prompt_str.is_some() {
        error_format!(OPTIONS_CANNOT_BE_COMBINED, "-p", "-P")
            .cmd(command)
            .full_trailer(parser)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    if options.delimiter.is_some() && options.one_line {
        error_format!(OPTIONS_CANNOT_BE_COMBINED, "--delimiter", "--line")
            .cmd(command)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }
    if options.one_line && options.split_null {
        error_format!(OPTIONS_CANNOT_BE_COMBINED, "-z", "--line")
            .cmd(command)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    let mode = options.set_mode.mode;
    if [mode.local, mode.function, mode.global, mode.universal]
        .into_iter()
        .filter(|selected| *selected)
        .count()
        > 1
    {
        error_text!(Error::MULTIPLE_SCOPES)
            .cmd(command)
            .full_trailer(parser)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    if options.array && argv.len() != 1 {
        error_format!(Error::UNEXP_ARG_COUNT, 1, argv.len())
            .cmd(command)
            .finish(streams);
        return Err(STATUS_INVALID_ARGS);
    }

    if let Some(tokens) = options.tokens {
        let other = if options.delimiter.is_some() {
            Some("--delimiter")
        } else if options.one_line {
            Some("--line")
        } else {
            None
        };
        if let Some(other) = other {
            error_format!(Error::COMBO_EXCLUSIVE, other, tokens.word())
                .cmd(command)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }
    }

    // Verify all variable names.
    for arg in argv {
        if !valid_var_name(arg) {
            varname_error(command, arg)
                .full_trailer(parser)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }
        if EnvVar::flags_for(arg).read_only {
            error_format!("%s: cannot overwrite read-only variable", arg)
                .cmd(command)
                .full_trailer(parser)
                .finish(streams);
            return Err(STATUS_INVALID_ARGS);
        }
    }

    Ok(prompt_command(options))
}

/// The command whose output is the prompt: one that echoes the text of
/// `--prompt-str`, the command of `--prompt`, or the default prompt.
fn prompt_command(options: &Options) -> WString {
    match (&options.prompt_str, &options.prompt) {
        (Some(prompt_str), _) => L!("echo ").to_owned() + &escape(prompt_str)[..],
        (None, Some(prompt)) => prompt.clone(),
        (None, None) => DEFAULT_READ_PROMPT.to_owned(),
    }
}

/// The variables `read` stores into, in their order, and how many of
/// them it has set.
struct Targets<'a> {
    names: &'a [&'a wstr],
    next: usize,
    mode: ParserEnvSetMode,
}

impl Targets<'_> {
    /// How many variables are still to be set.
    fn left(&self) -> usize {
        self.names.len() - self.next
    }

    /// Sets the next variable to `values`.
    fn set(&mut self, parser: &mut Parser, values: Vec<WString>) {
        parser.set_var_and_fire(self.names[self.next], self.mode, values);
        self.next += 1;
    }

    /// Sets every variable not yet set to the empty list.
    fn clear_rest(&mut self, parser: &mut Parser) {
        while self.left() != 0 {
            parser.set_empty(self.names[self.next], self.mode);
            self.next += 1;
        }
    }
}

/// Stores `buffer` split into the language's tokens: each token in a
/// variable of its own, the last variable taking the rest of the text as
/// written, or every token into the one variable of `--list`.
fn store_tokens(
    parser: &mut Parser,
    targets: &mut Targets<'_>,
    buffer: &wstr,
    tokens: Tokens,
    array: bool,
) {
    let mut splitter = Tokenizer::new(
        buffer,
        TokFlags {
            accept_unfinished: true,
            argument_list: true,
            ..Default::default()
        },
    );
    let text = |splitter: &Tokenizer<'_>, token: &Tok| -> WString {
        let written = splitter.text_of(token);
        match tokens {
            Tokens::Raw => written.to_owned(),
            Tokens::Unescaped => unescape_string(written, UnescapeStringStyle::default())
                .unwrap_or_else(|| written.to_owned()),
        }
    };
    if array {
        let mut values = vec![];
        while let Some(token) = splitter.next() {
            values.push(text(&splitter, &token));
        }
        targets.set(parser, values);
        return;
    }
    while targets.left() > 1 {
        let Some(token) = splitter.next() else {
            break;
        };
        let value = text(&splitter, &token);
        targets.set(parser, vec![value]);
    }
    // The tokens left are the last variable's, as written.
    if let Some(token) = splitter.next() {
        targets.set(parser, vec![buffer[token.offset()..].to_owned()]);
    }
}

/// Stores `buffer` with each character a token of its own: in `--list` every
/// character an element, else one character a variable and the rest of the
/// text the last variable's.
fn store_characters(parser: &mut Parser, targets: &mut Targets<'_>, buffer: &wstr, array: bool) {
    let mut values = Vec::with_capacity(buffer.len());
    for (index, character) in buffer.chars().enumerate() {
        if array || index + 1 < targets.left() {
            values.push(WString::from_chars([character]));
        } else {
            values.push(buffer[index..].to_owned());
            break;
        }
    }
    if array {
        targets.set(parser, values);
    } else {
        for value in values {
            targets.set(parser, vec![value]);
        }
    }
}

/// Stores `buffer` split by the delimiter given, as `string split` splits,
/// or else by each character of `$IFS`, as fish always split; an empty
/// delimiter splits into characters. Without `--list`, the last variable
/// takes the rest of the text.
fn store_split(
    parser: &mut Parser,
    targets: &mut Targets<'_>,
    buffer: &wstr,
    given: Option<&wstr>,
    array: bool,
) {
    let ifs;
    let delimiter = if let Some(given) = given {
        given
    } else {
        ifs = parser
            .vars()
            .get_unless_empty(L!("IFS"))
            .map_or_else(WString::new, |var| var.as_string());
        &ifs
    };

    if delimiter.is_empty() {
        store_characters(parser, targets, buffer, array);
    } else if array {
        let values = if given.is_some() {
            split_about(buffer, delimiter, usize::MAX, false)
        } else {
            split_string_tok(buffer, delimiter, None)
        };
        targets.set(parser, values.into_iter().map(ToOwned::to_owned).collect());
    } else if given.is_some() {
        // At most one split fewer than the variables left, so at most one
        // part for each: the last one takes the rest.
        let splits = targets.left().saturating_sub(1);
        for split in split_about(buffer, delimiter, splits, false) {
            targets.set(parser, vec![split.to_owned()]);
        }
    } else {
        let mut values = split_string_tok(buffer, delimiter, Some(targets.left())).into_iter();
        while targets.left() != 0 {
            let value = values.next().map_or_else(WString::new, ToOwned::to_owned);
            targets.set(parser, vec![value]);
        }
    }
}

/// Reads the next input into `buffer`: from the terminal through the line
/// editor, else in chunks where the bytes past the delimiter can be given
/// back, else a character at a time.
fn read_input(
    parser: &mut Parser,
    streams: &IoStreams,
    options: &Options,
    prompt: &wstr,
    stdin_is_a_tty: bool,
    buffer: &mut WString,
) -> BuiltinResult {
    let fd = streams.stdin_fd();
    if stdin_is_a_tty && !options.split_null {
        return take_line(
            edited_line(parser, options, prompt, fd),
            options.nchars,
            buffer,
        );
    }
    // "--line" reads a line for each variable; chunks could hold several,
    // so it reads a character at a time. A descriptor that is `read`'s
    // alone, or one whose offset can be moved back, is read in chunks.
    let in_chunks = options.nchars.is_none()
        && !stdin_is_a_tty
        && !options.one_line
        && (streams.stdin_is_directly_redirected
            || streams
                .stdin_file
                .as_ref()
                .is_some_and(|input| offset_moved(input, 0).is_ok()));
    if in_chunks {
        // The bytes are not given back where the input is `read`'s alone:
        // it is closed after this anyway.
        let give_back = if streams.stdin_is_directly_redirected {
            None
        } else {
            streams.stdin_file.as_deref()
        };
        read_in_chunks(fd, buffer, options.split_null, give_back)
    } else {
        read_one_char_at_a_time(fd, buffer, options.nchars, options.split_null)
    }
}

/// Runs `read`: reads from standard input and stores what it read in the
/// variables named, or prints it where none is named.
///
/// # Errors
///
/// 2 for options or variable names it refuses, 1 where standard input is
/// closed or ends before anything was read, and 122 where more than
/// `$fish_read_limit` bytes come before the delimiter.
pub fn read(parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> BuiltinResult {
    let (mut options, optind) = parse_cmd_opts(argv, parser, streams)?;

    let command = argv[0];
    let names = &argv[optind..];

    if options.print_help {
        builtin_print_help(parser, streams, command);
        return Ok(SUCCESS);
    }

    let prompt = validate_read_args(command, &options, names, parser, streams)?;

    // stdin may have been explicitly closed
    if streams.is_stdin_closed() {
        error_text!(Error::STDIN_CLOSED)
            .cmd(command)
            .finish(streams);
        return Err(STATUS_CMD_ERROR);
    }

    if options.one_line {
        // --line is the same as read -d \n repeated N times
        options.delimiter = Some(L!("\n").to_owned());
        options.split_null = false;
        options.shell = false;
    }

    let mut targets = Targets {
        names,
        next: 0,
        mode: options.set_mode,
    };
    let stdin_is_a_tty = streams.stdin_fd() >= 0 && isatty(streams.stdin_fd());

    // Normally, we either consume a line of input or all available input. But if we are reading a
    // line at a time, we need a middle ground where we only consume as many lines as we need to
    // fill the given vars.
    let mut buffer = WString::new();
    loop {
        buffer.clear();
        let exit_res = read_input(
            parser,
            streams,
            &options,
            &prompt,
            stdin_is_a_tty,
            &mut buffer,
        );
        if exit_res.is_err() {
            targets.clear_rest(parser);
            return exit_res;
        }

        if names.is_empty() {
            streams.out.append(&buffer);
            return exit_res;
        }

        if let Some(tokens) = options.tokens {
            store_tokens(parser, &mut targets, &buffer, tokens, options.array);
        } else {
            store_split(
                parser,
                &mut targets,
                &buffer,
                options.delimiter.as_deref(),
                options.array,
            );
        }

        if !options.one_line || targets.left() == 0 {
            break;
        }
    }

    if !options.array {
        // In case there were more args than splits
        targets.clear_rest(parser);
    }

    Ok(SUCCESS)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use crate::builtins::tests::ran;

    /// A file of the test's own below the build directory, holding `text`.
    fn input_file(name: &str, text: &[u8]) -> PathBuf {
        let directory = Path::new(crate::common::BUILD_DIR).join("builtins-g1");
        std::fs::create_dir_all(&directory).expect("the tests' directory");
        let path = directory.join(name);
        std::fs::write(&path, text).expect("the input file");
        path
    }

    /// The output of `script`, asserted to have succeeded silently.
    fn printed(script: &str) -> String {
        let ran = ran(script);
        assert_eq!((ran.errors.as_str(), ran.status), ("", 0), "{script}");
        ran.output
    }

    mod splitting {
        use super::printed;

        /// Verifies: REQ-SHELL-65. Technique: partition. Oracle: specification.
        #[test]
        fn a_line_is_split_on_spaces_and_tabs_the_last_variable_taking_the_rest() {
            assert_eq!(
                printed(
                    "set -l IFS \\n\\ \\t; echo 'a b  c\td' | read x y; echo $x; echo $y; echo hello | read foo; echo $foo"
                ),
                "a\nb  c\td\nhello\n"
            );
        }

        /// Verifies: REQ-SHELL-65. Technique: boundary. Oracle: specification.
        #[test]
        fn variables_beyond_the_tokens_hold_one_empty_element() {
            assert_eq!(
                printed(
                    "set -l IFS \\n\\ \\t; set y old; echo a | read x y z; echo $x (count $y) (count $z); set -q z; and echo set"
                ),
                "a 1 1\nset\n"
            );
        }

        /// Verifies: REQ-SHELL-66. Technique: boundary. Oracle: specification.
        #[test]
        fn variables_beyond_the_delimited_parts_are_set_to_the_empty_list() {
            assert_eq!(
                printed(
                    "set q old; echo a | read -d , p q; echo $p (count $q); set -q q; and echo set"
                ),
                "a 0\nset\n"
            );
        }

        /// Verifies: REQ-SHELL-65. Technique: partition. Oracle: specification.
        #[test]
        fn ifs_names_the_characters_to_split_on_and_empty_splits_characters() {
            assert_eq!(
                printed(
                    "begin; set -l IFS :; echo a:b:c | read x y; echo $x $y; echo a:b | read -a list; \
                     echo (count $list); end; begin; set -l IFS ''; echo abc | read x y; echo $x $y; \
                     echo abc | read -a list; echo $list; echo '' | read -a list; echo (count $list); end"
                ),
                "a b:c\n2\na bc\na b c\n0\n"
            );
        }

        /// Verifies: REQ-SHELL-68. Technique: partition. Oracle: specification.
        #[test]
        fn list_stores_every_token_in_its_one_variable() {
            assert_eq!(
                printed(
                    "set -l IFS \\n\\ \\t; echo 'a b  c' | read -a list; count $list; echo 'x y' | read --list l2; echo $l2[2]; \
                         echo 'p q' | read --array l3; echo $l3[1]"
                ),
                "3\ny\np\n"
            );
        }
    }

    mod delimiters {
        use super::printed;

        /// Verifies: REQ-SHELL-66. Technique: partition. Oracle: specification.
        #[test]
        fn a_delimiter_is_one_string_and_the_last_variable_takes_the_rest() {
            assert_eq!(
                printed(
                    "echo a==b==c | read -d == -l a b c; echo $a $b $c; \
                         echo a==b==c | read --delimiter == x y; echo $x $y"
                ),
                "a b c\na b==c\n"
            );
        }

        /// Verifies: REQ-SHELL-66. Technique: partition. Oracle: specification.
        #[test]
        fn a_delimiter_with_list_keeps_empty_parts_and_an_empty_one_splits_characters() {
            assert_eq!(
                printed(
                    "echo 'a,b,,c' | read -a -d , list; count $list; echo $list[3]x; \
                         echo abc | read -d '' x y; echo $x $y; echo abc | read -a -d '' l2; count $l2"
                ),
                "4\nx\na bc\n3\n"
            );
        }
    }

    mod tokens {
        use super::{printed, ran};

        /// Verifies: REQ-SHELL-67. Technique: partition. Oracle: specification.
        #[test]
        fn tokenising_honours_quotes_and_escapes_and_expands_nothing() {
            assert_eq!(
                printed(
                    r#"echo 'a\ b' | read -t first second; echo $first; echo (count $second); echo 'a"foo bar"b (command echo wurst)*" "{a,b}' | read -lt -l a b c; echo $a; echo $b; echo (count $c)"#
                ),
                "a b\n0\nafoo barb\n(command echo wurst)* {a,b}\n0\n"
            );
        }

        /// Verifies: REQ-SHELL-67. Technique: partition. Oracle: specification.
        #[test]
        fn the_last_variable_takes_the_rest_as_written_and_raw_keeps_quotes() {
            assert_eq!(
                printed(
                    r#"echo 'a "b c" d' | read -t x y; echo $x; echo $y; echo 'a\ b c' | read --tokenize-raw p q; echo $p; echo $q; echo 'x "y z"' | read -ta list; count $list; echo $list[2]; echo '"unclosed' | read -t u; echo $u"#
                ),
                "a\n\"b c\" d\na\\ b\nc\n2\ny z\n\"unclosed\n"
            );
        }

        /// Verifies: REQ-SHELL-67. Technique: boundary. Oracle: specification.
        #[test]
        fn a_token_that_cannot_be_unescaped_is_kept_and_variables_beyond_are_emptied() {
            assert_eq!(
                printed(
                    "echo 'a\\uFDD0 b' | read -ta list; echo $list[1]; set y old; echo a | read -t x y z; echo $x (count $y) (count $z)"
                ),
                "a\\uFDD0\na 0 0\n"
            );
        }

        /// Verifies: REQ-SHELL-72. Technique: partition. Oracle: specification.
        #[test]
        fn the_two_ways_of_tokenising_exclude_each_other_and_splitting_options() {
            let repeated = ran(
                "echo a | read -t -t x; echo $x; echo a | read --tokenize-raw --tokenize-raw x; echo $x",
            );
            assert_eq!((repeated.output.as_str(), repeated.status), ("a\na\n", 0));
            for (script, said) in [
                (
                    "read -t --tokenize-raw x",
                    "--tokenize and --tokenize-raw are mutually exclusive",
                ),
                (
                    "read --tokenize-raw -t x",
                    "--tokenize-raw and --tokenize are mutually exclusive",
                ),
                (
                    "read -t -d , x",
                    "--delimiter --tokenize: options cannot be used together",
                ),
                (
                    "read --tokenize-raw --line x",
                    "--line --tokenize-raw: options cannot be used together",
                ),
            ] {
                let ran = ran(script);
                assert_eq!(ran.status, 2, "{script}");
                assert!(ran.errors.contains(said), "{script}: {}", ran.errors);
            }
        }
    }

    mod amounts {
        use super::{input_file, printed, ran};

        /// Verifies: REQ-SHELL-69. Technique: partition. Oracle: specification.
        #[test]
        fn line_reads_one_line_into_each_variable() {
            assert_eq!(
                printed(
                    "printf '%s\\n' 'l 1' l2 l3 | read -L a b; echo $a; echo $b; \
                         printf '%s\\n' x y | read --line -a list; echo $list"
                ),
                "l 1\nl2\nx\n"
            );
            let ran = ran("printf 'only\\n' | read -L a b; echo $status $a (count $b)");
            assert_eq!(ran.output, "1 only 0\n");
        }

        /// Verifies: REQ-SHELL-70. Technique: boundary. Oracle: specification.
        #[test]
        fn nchars_ends_after_so_many_characters_or_the_line() {
            assert_eq!(
                printed(
                    "echo hello | read -n 3 x; echo $x; echo hi | read -n 3 x; echo $x; \
                         echo hello | read -n 0 x; echo $x; printf '\\u00e9\\u00e9\\u00e9' | read --nchars 2 x; echo $x"
                ),
                "hel\nhi\nhello\n\u{e9}\u{e9}\n"
            );
            let file = input_file("read-nchars", b"abcdef\n");
            assert_eq!(
                printed(&format!("read -n 4 x < {}; echo $x", file.display())),
                "abcd\n"
            );
        }

        /// Verifies: REQ-SHELL-347. Technique: partition. Oracle: specification.
        #[test]
        fn null_ends_the_input_at_a_nul_instead_of_a_newline() {
            assert_eq!(
                printed("printf 'a b\\nc\\0d' | read -z x; echo $x"),
                "a b\nc\n"
            );
            let file = input_file("read-null", b"one\ntwo\0three");
            assert_eq!(
                printed(&format!(
                    "set -l IFS \\n\\ \\t; read --null -a list < {}; count $list; echo $list[2]",
                    file.display()
                )),
                "2\ntwo\n"
            );
        }

        /// Verifies: REQ-SHELL-71. Technique: partition. Oracle: specification.
        #[test]
        fn without_a_variable_the_input_is_printed_unchanged() {
            assert_eq!(
                printed("echo 'a  b' | read; echo; echo (echo hello | read)"),
                "a  b\nhello\n"
            );
        }

        /// Verifies: REQ-SHELL-65. Technique: boundary. Oracle: specification.
        #[test]
        fn a_line_longer_than_a_chunk_is_read_whole() {
            let line = "x".repeat(300);
            let file = input_file("read-long", format!("{line}\nnext\n").as_bytes());
            assert_eq!(
                printed(&format!("read x < {}; string length $x", file.display())),
                "300\n"
            );
        }

        /// Verifies: REQ-SHELL-362. Technique: partition. Oracle: specification.
        #[test]
        fn a_character_the_shell_reserves_is_left_out_of_what_is_read() {
            assert_eq!(
                printed(r"printf '\ufdd0x\ufdd0y\n' | begin; read v; end; echo $v"),
                "xy\n"
            );
        }

        /// Verifies: REQ-SHELL-361. Technique: partition. Oracle: specification.
        #[test]
        fn bytes_that_are_no_character_are_read_as_the_bytes_they_are() {
            assert_eq!(
                printed(
                    r"printf 'a\xffb\n' | begin; read v; end; test $v = (printf 'a\xffb'); and echo same"
                ),
                "same\n"
            );
        }
    }

    mod input_ends {
        use std::sync::atomic::Ordering;

        use super::{input_file, printed, ran};
        use crate::builtins::tests::Shell;
        use crate::env::READ_BYTE_LIMIT;

        /// Verifies: REQ-SHELL-73. Technique: partition. Oracle: specification.
        #[test]
        fn an_input_that_ends_before_anything_is_read_fails_and_empties_the_variables() {
            let ran = ran(
                "set x old; printf '' | read x; echo $status (count $x); set y old; read y < /dev/null; \
                 echo $status (count $y)",
            );
            assert_eq!(ran.output, "1 0\n1 0\n");
        }

        /// Verifies: REQ-SHELL-73. Technique: boundary. Oracle: specification.
        #[test]
        fn a_last_line_without_its_newline_is_read_and_succeeds() {
            let file = input_file("read-unterminated", b"abc");
            assert_eq!(
                printed(&format!(
                    "printf abc | read x; echo $x; read y < {}; echo $y; printf abc | begin; read z; echo $status $z; end",
                    file.display()
                )),
                "abc\nabc\n0 abc\n"
            );
        }

        /// Verifies: REQ-SHELL-74. Technique: boundary. Oracle: specification.
        #[test]
        fn more_than_the_read_limit_fails_with_122_and_empties_the_variable() {
            // `$fish_read_limit` sets the limit through the principal
            // environment's dispatch, which a test's own does not run: the
            // test sets the limit it stands for.
            let file = input_file("read-limit", "x".repeat(200).as_bytes());
            let mut shell = Shell::new();
            // The limit is the process's: it is given back when the guard
            // drops, also where the test fails, and the Shell's lock keeps
            // every other test of `read` out until then.
            let _back = LimitBack(READ_BYTE_LIMIT.swap(4, Ordering::Relaxed));
            let ran = shell.ran(&format!(
                "echo 123456 | begin; read x; end; echo $status (count $x); read y < {}; \\
                 echo $status (count $y); echo 123 | read z; echo $status $z",
                file.display()
            ));
            assert_eq!(ran.output, "122 0\n122 0\n0 123\n");
        }

        /// The read limit before a test changed it, given back on drop.
        struct LimitBack(usize);

        impl Drop for LimitBack {
            fn drop(&mut self) {
                READ_BYTE_LIMIT.store(self.0, Ordering::Relaxed);
            }
        }

        /// Verifies: REQ-SHELL-358. Technique: partition. Oracle: specification.
        #[test]
        fn a_closed_standard_input_is_refused() {
            let ran = ran("read x <&-; echo $status");
            assert_eq!(ran.output, "1\n");
            assert!(ran.errors.contains("stdin is closed"), "{}", ran.errors);
        }
    }

    mod giving_back {
        use std::fs::File;
        use std::io::{Read as _, Write as _};
        use std::os::fd::{AsRawFd as _, OwnedFd};

        use nix::unistd::{dup, dup2_stderr};

        use super::super::read_in_chunks;
        use super::{input_file, printed};
        use crate::fds::make_fd_nonblocking;
        use crate::prelude::*;
        use crate::tests::prelude::serial;

        /// Verifies: REQ-SHELL-75. Technique: partition. Oracle: specification.
        #[test]
        fn reads_of_one_seekable_input_take_one_line_each() {
            let file = input_file("read-lines", b"first line\nsecond\nthird\n");
            assert_eq!(
                printed(&format!(
                    "begin; read a; read b; read c; end < {}; echo $a; echo $b; echo $c",
                    file.display()
                )),
                "first line\nsecond\nthird\n"
            );
        }

        /// Verifies: REQ-SHELL-75. Technique: partition. Oracle: relation.
        #[test]
        fn the_bytes_after_the_delimiter_are_given_back_to_the_input() {
            let _serial = serial();
            let path = input_file("read-give-back", b"ab\ncd\n");
            let mut file = File::open(&path).expect("the input");
            let mut line = WString::new();
            assert!(read_in_chunks(file.as_raw_fd(), &mut line, false, Some(&file)).is_ok());
            assert_eq!(line, "ab");
            let mut rest = String::new();
            file.read_to_string(&mut rest).expect("the rest");
            assert_eq!(rest, "cd\n");
        }

        /// Verifies: REQ-SHELL-348. Technique: fault-injection. Oracle: specification.
        #[test]
        fn bytes_that_cannot_be_given_back_are_said_and_fail_the_read_with_status_1() {
            // `read` gives bytes back only to an input whose offset it could
            // ask (`read_input`), and no input the kernel offers refuses
            // then a move back within what was just read; a pipe, whose
            // every move is refused, stands in for one, given to the
            // give-back step as `read_input` gives a seekable input.
            let _serial = serial();
            let (reader, mut writer) = std::io::pipe().expect("a pipe");
            writer.write_all(b"ab\ncd").expect("the input");
            drop(writer);
            let input = File::from(OwnedFd::from(reader));
            // The refusal is said on the process's own error output: it is
            // led into a pipe of the test's for the read, then put back.
            let (mut said, said_into) = std::io::pipe().expect("a pipe for the error output");
            #[expect(
                clippy::disallowed_methods,
                reason = "the test leads the process's own error output, where `perror_nix` says the refusal, into its pipe and back"
            )]
            let error_output = dup(std::io::stderr()).expect("the error output");
            dup2_stderr(&said_into).expect("the error output led into the pipe");
            drop(said_into);
            let mut line = WString::new();
            let status = read_in_chunks(input.as_raw_fd(), &mut line, false, Some(&input));
            dup2_stderr(&error_output).expect("the error output put back");
            // A child another test started meanwhile may hold the pipe's
            // other end, so what was said is taken without waiting for its
            // end: it is in the pipe already.
            make_fd_nonblocking(said.as_raw_fd()).expect("the pipe does not block");
            let mut text = [0_u8; 512];
            let length = said.read(&mut text).expect("what was said");
            assert_eq!(status, Err(1));
            let text = String::from_utf8_lossy(&text[..length]);
            let refusal = format!("lseek: {}\n", nix::errno::Errno::ESPIPE.desc());
            assert!(text.contains(&refusal), "{text}");
        }
    }

    mod terminal {
        use std::num::NonZeroUsize;

        use super::super::{Options, interactive_configuration, prompt_command, take_line};
        use super::printed;
        use crate::builtins::{DEFAULT_READ_PROMPT, STATUS_CMD_ERROR, SUCCESS};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-349. Technique: partition. Oracle: specification.
        #[test]
        fn the_terminal_s_options_change_nothing_of_what_is_read_from_no_terminal() {
            assert_eq!(
                printed(
                    "echo a b | read -c start -R 'echo right' -s -S -p 'echo left' v; echo $v; echo c | read -P '> ' w; echo $w"
                ),
                "a b\nc\n"
            );
        }

        /// Verifies: REQ-SHELL-76. Technique: decision-table. Oracle: specification.
        #[test]
        fn the_line_editor_completes_and_highlights_only_for_shell_and_masks_for_silent() {
            let mut options = Options::new();
            options.right_prompt = Some(L!("date").to_owned());
            let plain = interactive_configuration(&options, L!("prompt"), 7);
            assert!(!plain.complete_ok && !plain.highlight_ok && !plain.syntax_check_ok);
            assert!(!plain.autosuggest_ok && !plain.expand_abbrev_ok && plain.exit_on_interrupt);
            assert!(!plain.in_silent_mode && !plain.read_prompt_str_is_empty);
            assert_eq!(
                (
                    plain.left_prompt_cmd.as_utfstr(),
                    plain.right_prompt_cmd.as_utfstr()
                ),
                (L!("prompt"), L!("date"))
            );
            assert_eq!((plain.event, plain.inputfd), (L!("fish_read"), 7));
            options.shell = true;
            options.silent = true;
            options.prompt_str = Some(WString::new());
            options.right_prompt = None;
            let shell = interactive_configuration(&options, L!("p"), 0);
            assert!(shell.complete_ok && shell.highlight_ok && shell.syntax_check_ok);
            assert!(!shell.autosuggest_ok && !shell.expand_abbrev_ok);
            assert!(shell.in_silent_mode && shell.read_prompt_str_is_empty);
            assert!(shell.right_prompt_cmd.is_empty());
        }

        /// Verifies: REQ-SHELL-76. Technique: partition. Oracle: specification.
        #[test]
        fn the_prompt_echoes_prompt_str_runs_prompt_or_is_the_default() {
            let mut options = Options::new();
            assert_eq!(prompt_command(&options), DEFAULT_READ_PROMPT);
            options.prompt = Some(L!("echo hi").to_owned());
            assert_eq!(prompt_command(&options), "echo hi");
            options.prompt = None;
            options.prompt_str = Some(L!("a b").to_owned());
            assert_eq!(prompt_command(&options), "echo 'a b'");
        }

        /// Verifies: REQ-SHELL-70. Technique: boundary. Oracle: specification.
        #[test]
        fn a_line_from_the_editor_is_cut_to_nchars() {
            let mut buffer = WString::new();
            for (nchars, kept) in [
                (None, "abcdef"),
                (NonZeroUsize::new(10), "abcdef"),
                (NonZeroUsize::new(3), "abc"),
            ] {
                assert_eq!(
                    take_line(Some(L!("abcdef").to_owned()), nchars, &mut buffer),
                    Ok(SUCCESS)
                );
                assert_eq!(buffer, kept);
            }
        }

        /// Verifies: REQ-SHELL-73. Technique: boundary. Oracle: specification.
        #[test]
        fn no_line_from_the_editor_fails_and_keeps_the_buffer() {
            let mut buffer = L!("before").to_owned();
            assert_eq!(take_line(None, None, &mut buffer), Err(STATUS_CMD_ERROR));
            assert_eq!(buffer, "before");
        }
    }

    mod refusals {
        use super::ran;

        /// Verifies: REQ-SHELL-72. Technique: partition. Oracle: specification.
        #[test]
        fn options_that_exclude_each_other_are_refused() {
            for (script, said) in [
                (
                    "read -p x -P y v",
                    "Options -p and -P cannot be used together",
                ),
                (
                    "read -d , -L v",
                    "Options --delimiter and --line cannot be used together",
                ),
                (
                    "read -z -L v",
                    "Options -z and --line cannot be used together",
                ),
                ("read -l -g v", "scope"),
                ("read -f -U v", "scope"),
                ("read -a a b", "expected 1 arguments; got 2"),
                ("read -a", "expected 1 arguments; got 0"),
            ] {
                let ran = ran(script);
                assert_eq!((ran.output.as_str(), ran.status), ("", 2), "{script}");
                assert!(ran.errors.contains(said), "{script}: {}", ran.errors);
            }
        }

        /// Verifies: REQ-SHELL-72. Technique: partition. Oracle: specification.
        #[test]
        fn invalid_and_read_only_variable_names_are_refused() {
            for (script, said) in [
                ("read a-b", "a-b"),
                (
                    "read ok status",
                    "status: cannot overwrite read-only variable",
                ),
            ] {
                let ran = ran(script);
                assert_eq!(ran.status, 2, "{script}");
                assert!(ran.errors.contains(said), "{script}: {}", ran.errors);
            }
        }

        /// Verifies: REQ-SHELL-72. Technique: boundary. Oracle: specification.
        #[test]
        fn nchars_that_is_no_count_is_refused() {
            for (script, said) in [
                ("read -n x v", "x: invalid integer"),
                ("read -n -1 v", "-1: invalid integer"),
                (
                    "read -n 99999999999 v",
                    "Argument '99999999999' is out of range",
                ),
            ] {
                let ran = ran(script);
                assert_eq!(ran.status, 2, "{script}");
                assert!(ran.errors.contains(said), "{script}: {}", ran.errors);
            }
        }

        /// Verifies: REQ-SHELL-72. Technique: partition. Oracle: specification.
        #[test]
        fn unknown_options_missing_and_unexpected_arguments_are_refused() {
            for script in [
                "read -Y v",
                "read v -c",
                "read --array=1 v",
                "read -x -u -x -u",
            ] {
                let ran = ran(script);
                assert_eq!(ran.status, 2, "{script}");
                assert!(!ran.errors.is_empty(), "{script}");
            }
        }

        /// Verifies: REQ-SHELL-360. Technique: partition. Oracle: specification.
        #[test]
        fn scope_and_export_options_set_the_variable_so() {
            let ran = ran(
                "echo a | read -g -x gx; set -qgx gx; and echo exported; echo b | read -u gu; \
                 set -qgu gu; and echo unexported; function f; echo c | read -f fv; set -q fv; and echo $fv; end; f; \
                 set -q fv; or echo gone",
            );
            assert_eq!(
                (ran.output.as_str(), ran.status),
                ("exported\nunexported\nc\ngone\n", 0),
                "{}",
                ran.errors
            );
        }

        /// Verifies: REQ-SHELL-364. Technique: partition. Oracle: specification.
        #[test]
        fn help_shows_the_command_s_help() {
            let ran = ran(
                "function __fish_print_help; echo help for $argv; end; read -h\
                 ; set -l answered $status; functions -e __fish_print_help; echo $answered",
            );
            assert_eq!((ran.output.as_str(), ran.status), ("help for read\n0\n", 0));
        }
    }
}

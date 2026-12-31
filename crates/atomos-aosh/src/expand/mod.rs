// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/expand.rs`; the message catalogue's look-up cut,
//! its long functions split into helpers, its items documented and its tests
//! moved to `tests.rs`.
//!
//! The expansion of a word into the arguments it stands for: command
//! substitution, variables, braces, the home directory and `%self`, and
//! wildcards, in that order (fish 4.10.0 `doc_src/language.rst`, "Parameter
//! expansion"); and the opposite of the tilde's expansion, for display.
//!
//! A module of its own because every place a word becomes arguments -- the
//! parser's execution, completion, highlighting and the builtins that expand
//! their own arguments -- asks it, each with its own flags.

use std::ops::DerefMut as _;
use std::sync::Arc;

use atomos_aosh_common::{
    EscapeFlags, EscapeStringStyle, UnescapeFlags, UnescapeStringStyle, escape, escape_string,
    escape_string_for_double_quotes, unescape_string,
};
use atomos_aosh_feature_flags::{FeatureFlag, feature_test};
use atomos_aosh_util::wcsfilecmp_glob;
use atomos_aosh_wcstringutil::{join_strings, trim};
use atomos_aosh_widestring::{
    ANY_CHAR, ANY_STRING, ANY_STRING_RECURSIVE, BRACE_BEGIN, BRACE_END, BRACE_SEP, BRACE_SPACE,
    HOME_DIRECTORY, INTERNAL_SEPARATOR, PROCESS_EXPAND_SELF, SLICE_BEGIN, SLICE_END,
    VARIABLE_EXPAND, VARIABLE_EXPAND_EMPTY, VARIABLE_EXPAND_SINGLE, osstr2wcstring,
};
use nix::unistd::{User, getpid};

use crate::{
    builtins::{
        STATUS_CMD_ERROR, STATUS_CMD_UNKNOWN, STATUS_EXPAND_ERROR, STATUS_ILLEGAL_CMD,
        STATUS_INVALID_ARGS, STATUS_NOT_EXECUTABLE, STATUS_READ_TOO_MUCH,
        STATUS_UNMATCHED_WILDCARD,
    },
    common::valid_var_name_char,
    complete::{Completion, CompletionList, CompletionReceiver},
    env::{EnvVar, Environment},
    exec::exec_subshell_for_expand,
    history::{History, history_id},
    operation_context::{EXPANSION_LIMIT_DEFAULT, OperationContext},
    parse_constants::{
        ParseError, ParseErrorCode, ParseErrorList, SOURCE_LOCATION_UNKNOWN,
        parse_error_offset_source_start,
    },
    parse_util::{expand_variable_error, locate_cmdsubst_range},
    path::path_apply_working_directory,
    prelude::*,
    wildcard::{WildcardResult, wildcard_expand_string, wildcard_has_internal},
    wutil::{normalise_path, wcstoi, wcstoi_partial},
};

/// What expansion does with a command substitution: the parser's execution
/// expands them, completion and highlighting skip them, and a command's name
/// admits only `$(...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmdsubstMode {
    /// Expand command substitions, as usual.
    Expand,
    /// Fail expansion.
    Fail,
    /// Forward command substitutions as-is.
    Skip,
    /// Allow only `$()` command substitutions.
    DollarOnly {
        /// Forward `$()` command substitutions as-is.
        skip_expansion: bool,
    },
}

impl CmdsubstMode {
    /// Whether command substitutions are forwarded as they are.
    fn is_skip(self) -> bool {
        matches!(
            self,
            CmdsubstMode::Skip
                | CmdsubstMode::DollarOnly {
                    skip_expansion: true
                }
        )
    }
}

/// Do expansions specifically to support cd. This means using CDPATH as a list of potential
/// working directories, and to use logical instead of physical paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForCdArgument {
    /// Whether the expansion is for an autosuggestion, which descends a unique hierarchy of
    /// directories, rather than for tab completion.
    pub for_autosuggestion: bool,
}

/// Which files a path expansion offers: what completion of a command's name
/// and of `cd`'s argument ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathFilter {
    /// Do expansions specifically to support external command completions. This means using PATH as
    /// a list of potential working directories.
    ExecutableFile,
    /// Do expansions for directories only.
    Directory {
        /// Where the directory is `cd`'s argument, how to expand it.
        for_cd_argument: Option<ForCdArgument>,
    },
}

/// Flags controlling expansions.
#[derive(Debug, Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is an independent switch of fish's expansion that callers set by name"
)]
pub struct ExpandFlags {
    //# Which expansion stages to skip / fail.
    /// How to handle command substitutions.
    pub cmdsubst: CmdsubstMode,
    /// Skip variable expansion.
    pub skip_variables: bool,
    /// Skip wildcard expansion.
    pub skip_wildcards: bool,
    /// Skip brace expansion, the braces kept as they were written: for a
    /// syntax check, which asks of a command's name only what it is, not
    /// every word its braces make (security review S2's S2-03).
    pub skip_braces: bool,

    /// Which files a path expansion offers, where not every file.
    pub path_filter: Option<PathFilter>,

    //# Knobs for wildcard matching.
    /// Allow fuzzy matching.
    pub fuzzy_match: bool,
    /// Allows matching a leading dot even if the wildcard does not contain one.
    /// By default, wildcards only match a leading dot literally; this is why e.g. '*' does not
    /// match hidden files.
    pub allow_nonliteral_leading_dot: bool,

    //# Output options.
    /// The expansion is being done for tab or auto completions. Returned completions may have the
    /// wildcard as a prefix instead of a match.
    pub for_completions: bool,
    /// Generate descriptions, stored in the description field of completions.
    pub gen_descriptions: bool,
    /// Un-expand home directories to tildes after.
    pub preserve_home_tildes: bool,
    /// The token has an unclosed brace, so don't add a space.
    pub no_space_for_unclosed_brace: bool,
}

impl Default for ExpandFlags {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl ExpandFlags {
    const DEFAULT: Self = Self {
        cmdsubst: CmdsubstMode::Expand,
        skip_variables: false,
        skip_wildcards: false,
        skip_braces: false,
        for_completions: false,
        gen_descriptions: false,
        preserve_home_tildes: false,
        fuzzy_match: false,
        allow_nonliteral_leading_dot: false,
        path_filter: None,
        no_space_for_unclosed_brace: false,
    };
    /// The default flags, but failing on a command substitution: for words
    /// that may run nothing.
    pub(crate) const FAIL_ON_CMDSUBST: Self = Self {
        cmdsubst: CmdsubstMode::Fail,
        ..Self::DEFAULT
    };
    /// Failing on a command substitution and skipping wildcards: an
    /// expansion that reads no file and runs nothing.
    pub(crate) const NO_IO: Self = Self {
        skip_wildcards: true,
        ..Self::FAIL_ON_CMDSUBST
    };

    /// Whether only executable files are offered.
    pub(crate) fn executables_only(&self) -> bool {
        matches!(self.path_filter, Some(PathFilter::ExecutableFile))
    }
    /// Whether only directories are offered.
    pub(crate) fn directories_only(&self) -> bool {
        matches!(self.path_filter, Some(PathFilter::Directory { .. }))
    }
    /// Whether the word is `cd`'s argument.
    pub(crate) fn is_cd_argument(&self) -> bool {
        matches!(
            self.path_filter,
            Some(PathFilter::Directory {
                for_cd_argument: Some(_)
            })
        )
    }
}

impl ExpandResult {
    /// A result of the given code, with status 0.
    pub fn new(result: ExpandResultCode) -> Self {
        Self { result, status: 0 }
    }
    /// The result of an expansion that succeeded.
    pub fn ok() -> Self {
        Self::new(ExpandResultCode::Ok)
    }
    /// Make an error value with the given status.
    ///
    /// # Panics
    ///
    /// If `status` is 0, which says success: a caller's programming error.
    pub fn make_error(status: libc::c_int) -> Self {
        assert_ne!(status, 0, "status cannot be 0 for an error result");
        Self {
            result: ExpandResultCode::Error,
            status,
        }
    }
}

impl PartialEq<ExpandResultCode> for ExpandResult {
    fn eq(&self, other: &ExpandResultCode) -> bool {
        self.result == *other
    }
}

/// Perform various forms of expansion on `input`, such as tilde expansion (`~USER` becomes the
/// user's home directory), variable expansion (`$VAR_NAME` becomes the value of the variable
/// `VAR_NAME`), command substitution and wildcard expansion. The results are appended to
/// `out_completions`.
///
/// If the parameter does not need expansion, it is copied into the list.
///
/// `ctx` holds the parser, variables, and cancellation checker for this operation; it may lack a
/// parser where no command substitution is expanded. `errors` receives the errors, where given.
///
/// The result's `WildcardNoMatch` is a normal end, said only of words holding wildcards, that
/// tells that the wildcard matched nothing.
pub fn expand_string(
    input: WString,
    out_completions: &mut CompletionList,
    flags: ExpandFlags,
    ctx: &mut OperationContext,
    errors: Option<&mut ParseErrorList>,
) -> ExpandResult {
    let completions = std::mem::take(out_completions);
    let mut recv = CompletionReceiver::from_list(completions, ctx.expansion_limit);
    let result = expand_to_receiver(input, &mut recv, flags, ctx, errors);
    *out_completions = recv.take();
    result
}

/// Like [`expand_string`], but adding its results to a [`CompletionReceiver`].
pub fn expand_to_receiver(
    input: WString,
    out_completions: &mut CompletionReceiver,
    flags: ExpandFlags,
    ctx: &mut OperationContext,
    errors: Option<&mut ParseErrorList>,
) -> ExpandResult {
    Expander::expand_string(input, out_completions, flags, ctx, errors)
}

/// Like [`expand_string`], but expanding `s` in place, and failing where it expands to more than
/// one string. This is used for expanding command names.
///
/// Return whether expansion succeeded.
pub fn expand_one(
    s: &mut WString,
    flags: ExpandFlags,
    ctx: &mut OperationContext,
    errors: Option<&mut ParseErrorList>,
) -> bool {
    if !flags.for_completions && expand_is_clean(s) {
        return true;
    }

    let mut completions = CompletionList::new();
    let input = std::mem::take(s);

    let ok = expand_string(input, &mut completions, flags, ctx, errors) == ExpandResultCode::Ok;

    if ok && completions.len() == 1 {
        *s = std::mem::take(&mut completions[0].completion);
        return true;
    }

    false
}

/// Expand a command string like $HOME/bin/cmd into a command and list of arguments.
/// Return the command and arguments by reference.
/// If the expansion resulted in no or an empty command, the command will be an empty string. Note
/// that API does not distinguish between expansion resulting in an empty command (''), and
/// expansion resulting in no command (e.g. unset variable).
/// If `skip_wildcards` is true, then do not do wildcard expansion
/// Return an expand error.
pub fn expand_to_command_and_args(
    instr: &wstr,
    ctx: &mut OperationContext<'_>,
    out_cmd: &mut WString,
    out_args: Option<&mut Vec<WString>>,
    errors: Option<&mut ParseErrorList>,
    skip_cmdsubs: bool,
    skip_wildcards: bool,
) -> ExpandResult {
    let eflags = ExpandFlags {
        cmdsubst: CmdsubstMode::DollarOnly {
            skip_expansion: skip_cmdsubs,
        },
        skip_wildcards,
        ..Default::default()
    };
    expand_command_with(instr, eflags, ctx, out_cmd, out_args, errors)
}

/// The command a syntax check sees in `instr`, as
/// [`expand_to_command_and_args`] expands it but running no command
/// substitution and expanding no wildcard and no brace: the check asks of
/// the name only what it is (`break`, `continue`, a command that may not be
/// piped), and a brace's every alternative is the run's work, not the
/// check's (security review S2's S2-03: 26 `{a,b}` in a command's name
/// cost gigabytes in a check that runs nothing).
pub fn expand_command_name_for_check(
    instr: &wstr,
    ctx: &mut OperationContext<'_>,
    out_cmd: &mut WString,
    errors: Option<&mut ParseErrorList>,
) -> ExpandResult {
    let eflags = ExpandFlags {
        cmdsubst: CmdsubstMode::DollarOnly {
            skip_expansion: true,
        },
        skip_wildcards: true,
        skip_braces: true,
        ..Default::default()
    };
    expand_command_with(instr, eflags, ctx, out_cmd, None, errors)
}

/// Whether the word `instr` holds a brace expansion, an unquoted `{`, as
/// the expansion reads it: the syntax check leaves what such a command's
/// name names to the run, which expands it (security review S2's S2-03:
/// the check expands no brace).
#[must_use]
pub fn holds_brace_expansion(instr: &wstr) -> bool {
    unescape_string(
        instr,
        UnescapeStringStyle::Script(UnescapeFlags {
            special: true,
            incomplete: true,
            ..Default::default()
        }),
    )
    .is_some_and(|word| word.chars().any(|c| c == BRACE_BEGIN))
}

/// [`expand_to_command_and_args`] with the flags `eflags`: the first word
/// is the command, the others its arguments.
fn expand_command_with(
    instr: &wstr,
    eflags: ExpandFlags,
    ctx: &mut OperationContext<'_>,
    out_cmd: &mut WString,
    mut out_args: Option<&mut Vec<WString>>,
    errors: Option<&mut ParseErrorList>,
) -> ExpandResult {
    // Fast path.
    if expand_is_clean(instr) {
        *out_cmd = instr.to_owned();
        return ExpandResult::ok();
    }

    let mut completions = CompletionList::new();
    let expand_result = expand_string(instr.to_owned(), &mut completions, eflags, ctx, errors);
    if expand_result == ExpandResultCode::Ok {
        // The first completion is the command, any remaining are arguments.
        let mut completions = completions.into_iter();
        if let Some(comp) = completions.next() {
            *out_cmd = comp.completion;
        }
        if let Some(ref mut out_args) = out_args {
            for comp in completions {
                out_args.push(comp.completion);
            }
        }
    }

    expand_result
}

/// Convert the variable value to a human readable form, i.e. escape things, handle arrays, etc.
/// Suitable for pretty-printing.
#[must_use]
pub fn expand_escape_variable(var: &EnvVar) -> WString {
    let mut buff = WString::new();

    let lst = var.as_list();
    for el in lst {
        if !buff.is_empty() {
            buff.push_str(" ");
        }

        // We want to use quotes if we have more than one string, or the string contains a space.
        let prefer_quotes = lst.len() > 1 || el.contains(' ');
        if prefer_quotes && is_quotable(el) {
            buff.push('\'');
            buff.push_utfstr(el);
            buff.push('\'');
        } else {
            buff.push_utfstr(&escape(el));
        }
    }
    buff
}

/// Convert a string value to a human readable form, i.e. escape things, handle arrays, etc.
/// Suitable for pretty-printing.
#[must_use]
pub fn expand_escape_string(el: &wstr) -> WString {
    let mut buff = WString::new();
    let prefer_quotes = el.contains(' ');
    if prefer_quotes && is_quotable(el) {
        buff.push('\'');
        buff.push_utfstr(el);
        buff.push('\'');
    } else {
        buff.push_utfstr(&escape(el));
    }
    buff
}

/// Perform tilde expansion and nothing else on the specified string, which is modified in place.
pub fn expand_tilde(input: &mut WString, vars: &dyn Environment) {
    if input.chars().next() == Some('~') {
        input.replace_range(0..1, wstr::from_char_slice(&[HOME_DIRECTORY]));
        expand_home_directory(input, vars);
    }
}

/// Perform the opposite of tilde expansion on the string.
pub fn replace_home_directory_with_tilde(s: impl Into<WString>, vars: &dyn Environment) -> WString {
    let mut result = s.into();
    // Only absolute paths get this treatment.
    if result.starts_with(L!("/")) {
        let mut home_directory = L!("~").to_owned();
        expand_tilde(&mut home_directory, vars);
        // If we can't get a home directory, don't replace anything.
        // This is the case e.g. with --no-execute
        if home_directory.is_empty() {
            return result;
        }
        if !home_directory.ends_with(L!("/")) {
            home_directory.push('/');
        }

        // Now check if the home_directory prefixes the string.
        if result.starts_with(&home_directory) {
            // Success
            result.replace_range(0..home_directory.len(), L!("~/"));
        }
    }
    result
}

/// Characters which make a string unclean if they are the first character of the string. See
/// [`expand_is_clean`].
const UNCLEAN_FIRST: &wstr = L!("~%");
/// Unclean characters. See [`expand_is_clean`].
const UNCLEAN: &wstr = L!("$*?\\\"'({})");

/// Test if the specified argument is clean, i.e. it does not contain any tokens which need to be
/// expanded or otherwise altered. Clean strings can be passed through `expand_string` and
/// `expand_one` without changing them. About two thirds of all strings are clean, so skipping
/// expansion on them actually does save a small amount of time, since it avoids multiple memory
/// allocations during the expansion process.
fn expand_is_clean(input: &wstr) -> bool {
    if input.is_empty() {
        return true;
    }

    // Test characters that have a special meaning in the first character position.
    if UNCLEAN_FIRST.contains(input.as_char_slice()[0]) {
        return false;
    }

    // Test characters that have a special meaning in any character position.
    !input.chars().any(|c| UNCLEAN.contains(c))
}

/// Append a syntax error to the given error list.
fn append_syntax_error(errors: &mut Option<&mut ParseErrorList>, source_start: usize, text: &wstr) {
    if let Some(errors) = errors {
        errors.push(ParseError {
            source_start,
            source_length: 0,
            code: ParseErrorCode::Syntax,
            text: text.to_owned(),
        });
    }
}

/// Append a cmdsub error to the given error list. But only do so if the error hasn't already been
/// recorded. This is needed because command substitution is a recursive process and some errors
/// could consequently be recorded more than once.
fn append_cmdsub_error(
    errors: &mut Option<&mut ParseErrorList>,
    source_start: usize,
    source_end: usize,
    text: &wstr,
) {
    if let Some(errors) = errors
        && !errors.iter().any(|recorded| recorded.text == text)
    {
        errors.push(ParseError {
            source_start,
            source_length: source_end - source_start + 1,
            code: ParseErrorCode::CmdSubst,
            text: text.to_owned(),
        });
    }
}

/// Append an overflow error, when expansion produces too much data.
fn append_overflow_error(
    errors: &mut Option<&mut ParseErrorList>,
    source_start: Option<usize>,
) -> ExpandResult {
    if let Some(errors) = errors {
        errors.push(ParseError {
            // An error's unknown place is `SOURCE_LOCATION_UNKNOWN`, the
            // sentinel of a `ParseError`'s `usize` start, which every reader
            // of errors tests for. `SOURCE_OFFSET_INVALID` is another thing:
            // a token or a node of the syntax tree with no source, in the
            // tree's narrower `u32` offsets, the tree's and not an error's.
            source_start: source_start.unwrap_or(SOURCE_LOCATION_UNKNOWN),
            source_length: 0,
            code: ParseErrorCode::Generic,
            text: L!("Expansion produced too many results").to_owned(),
        });
    }
    ExpandResult::make_error(STATUS_EXPAND_ERROR)
}

/// Test if the specified string does not contain character which can not be used inside a quoted
/// string.
fn is_quotable(s: &wstr) -> bool {
    !s.chars().any(|c| "\n\t\r\x08\x1B".contains(c))
}

/// Why a slice of a list, `[...]`, could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MalformedSlice {
    /// An index is 0: the indices start at 1.
    ZeroIndex,
    /// An index is no integer.
    InvalidIndex,
}

impl MalformedSlice {
    /// The error's text, as the person sees it.
    fn text(self) -> &'static wstr {
        match self {
            MalformedSlice::ZeroIndex => L!("array indices start at 1, not 0."),
            MalformedSlice::InvalidIndex => L!("Invalid index value"),
        }
    }
}

/// Read a list's index at `pos`, and the whitespace after it: the index and
/// the position after them.
fn read_slice_index(input: &wstr, pos: usize) -> Result<(i64, usize), MalformedSlice> {
    let mut consumed = 0;
    let Ok(index) = wcstoi_partial(&input[pos..], wcstoi::Options::default(), &mut consumed) else {
        return Err(MalformedSlice::InvalidIndex);
    };
    if index == 0 {
        // Explicitly refuse $foo[0] as valid syntax, regardless of whether or
        // not we're going to show an error if the index ultimately evaluates
        // to zero. This will help newcomers to fish avoid a common off-by-one
        // error. See fish-shell issue 4862.
        return Err(MalformedSlice::ZeroIndex);
    }
    let mut end = pos + consumed;
    // Skip trailing whitespace.
    end += input[end..]
        .chars()
        .take_while(|c| c.is_whitespace())
        .count();
    Ok((index, end))
}

/// Why a slice was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SliceRefusal {
    /// An index at this position of the slice is malformed.
    Malformed(usize, MalformedSlice),
    /// The slice selects more elements than the expansion has room for.
    TooMany,
}

/// Appends the `count` indices of `selected` to `indices`, or refuses
/// where they would be more than `limit` in all.
fn push_indices(
    indices: &mut Vec<i64>,
    selected: impl Iterator<Item = i64>,
    count: usize,
    limit: usize,
) -> Result<(), SliceRefusal> {
    if count > limit.saturating_sub(indices.len()) {
        return Err(SliceRefusal::TooMany);
    }
    indices.extend(selected);
    Ok(())
}

/// Parse an array slicing specification, appending each index it selects to
/// `indices` (1-based, negative ones counted back from `array_size`), a
/// range's only where they lie in the list, and no more than `limit` in
/// all. Return the length of the specification read, or why it was
/// refused: the position of a bad index and why it is bad (0 can never be
/// a bad position because the string always starts with `[`), or that it
/// selects too many.
/// Internal separators are dropped like in a regular argument, so adjacent expansions combine into
/// one index instead of separating indices (fish-shell issue 12892).
fn parse_slice(
    input: &wstr,
    indices: &mut Vec<i64>,
    array_size: usize,
    unescaped: bool,
    limit: usize,
) -> Result<usize, SliceRefusal> {
    let source_len = input.len();
    let (input, source_positions): (WString, Vec<usize>) = input
        .chars()
        .enumerate()
        .filter(|&(_, c)| c != INTERNAL_SEPARATOR)
        .map(|(i, c)| (c, i))
        .unzip();
    let source_position = |pos: usize| source_positions.get(pos).copied().unwrap_or(source_len);
    // A list never holds more elements than an i64 counts.
    let size = i64::try_from(array_size).unwrap_or(i64::MAX);
    let mut pos = 1; // skip past the opening square bracket
    let end_char = if unescaped { SLICE_END } else { ']' };

    loop {
        while input.char_at(pos).is_whitespace() {
            pos += 1;
        }
        if input.char_at(pos) == end_char {
            pos += 1;
            break;
        }

        // While nothing is selected yet -- at the first expression, or after
        // ranges that selected nothing -- a missing start-index means the
        // range starts at the first item.
        let first =
            if indices.is_empty() && input.char_at(pos) == '.' && input.char_at(pos + 1) == '.' {
                1 // first index
            } else {
                let (index, end) = read_slice_index(&input, pos)
                    .map_err(|why| SliceRefusal::Malformed(source_position(pos), why))?;
                pos = end;
                index
            };

        let i1 = if first > -1 { first } else { size + first + 1 };
        if input.char_at(pos) == '.' && input.char_at(pos + 1) == '.' {
            pos += 2;
            while input.char_at(pos).is_whitespace() {
                pos += 1; // Allow the space in "[.. ]".
            }

            // If we are at the last index range expression  then a missing end-index means the
            // range spans until the last item.
            let last = if input.char_at(pos) == end_char {
                -1 // last index
            } else {
                let (index, end) = read_slice_index(&input, pos)
                    .map_err(|why| SliceRefusal::Malformed(source_position(pos), why))?;
                pos = end;
                index
            };

            let i2 = if last > -1 { last } else { size + last + 1 };
            // If only the beginning is negative, always go reverse.
            // If only the end, always go forward.
            // Prevents `[x..-1]` from going reverse if less than x elements are there.
            let forward = if (last > -1) == (first > -1) {
                i1 <= i2
            } else {
                last <= -1
            };
            // Only the indices of the list are pushed: the range's ends are
            // clamped to it first, so that a range reaching far past the
            // list -- `-3000000000..-1`, taken from a value -- costs no more
            // than the list (security review S2's S2-04: fish pushed every
            // index of it before any limit). An index past the list selects
            // nothing, so what is selected is the same.
            let (from, to) = if forward {
                (i1.max(1), i2.min(size))
            } else {
                (i1.min(size), i2.max(1))
            };
            // Both ends lie in 1..=size where the range is not empty, so
            // their distance is a count of the list's elements.
            let count = |low: i64, high: i64| usize::try_from(high - low + 1).unwrap_or(usize::MAX);
            if forward && from <= to {
                push_indices(indices, from..=to, count(from, to), limit)?;
            } else if !forward && from >= to {
                push_indices(indices, (to..=from).rev(), count(to, from), limit)?;
            }
            continue;
        }

        push_indices(indices, std::iter::once(i1), 1, limit)?;
    }

    Ok(source_positions[pos - 1] + 1)
}

/// Read the slice at the start of `input`, as [`parse_slice`] does, and
/// report its error at `slice_start` plus the bad position, or, where it
/// selects more than `limit` elements (the documented limit of an
/// expansion's results, `EXPANSION_LIMIT_DEFAULT`, for every slice), the
/// expansion's overflow at `slice_start`.
fn read_slice(
    input: &wstr,
    slice_start: usize,
    array_size: usize,
    unescaped: bool,
    limit: usize,
    errors: &mut Option<&mut ParseErrorList>,
) -> Result<(Vec<i64>, usize), ExpandResult> {
    let mut indices = vec![];
    match parse_slice(input, &mut indices, array_size, unescaped, limit) {
        Ok(length) => Ok((indices, length)),
        Err(SliceRefusal::Malformed(bad_pos, why)) => {
            append_syntax_error(errors, slice_start + bad_pos, why.text());
            Err(ExpandResult::make_error(STATUS_EXPAND_ERROR))
        }
        Err(SliceRefusal::TooMany) => Err(append_overflow_error(errors, Some(slice_start))),
    }
}

/// Add `item` to `out`, or say that the expansion produced too much.
fn add_expanded(
    out: &mut CompletionReceiver,
    item: WString,
    errors: &mut Option<&mut ParseErrorList>,
) -> ExpandResult {
    if out.add(item).is_err() {
        return append_overflow_error(errors, None);
    }
    ExpandResult::ok()
}

/// Where a variable expansion's values come from: a variable, or the
/// history, which `$history` reads without copying it whole
/// (fish-shell issue 4650).
enum VariableSource {
    /// A variable of the environment.
    Variable(EnvVar),
    /// The history, read only in env.rs, so that it cannot be shadowed.
    History(Arc<History>),
}

impl VariableSource {
    /// The number of values.
    fn len(&self) -> usize {
        match self {
            VariableSource::Variable(var) => var.as_list().len(),
            VariableSource::History(history) => history.size(),
        }
    }

    /// Every value, in order.
    fn all(&self) -> Vec<WString> {
        match self {
            VariableSource::Variable(var) => var.as_list().to_vec(),
            VariableSource::History(history) => history.get_history(),
        }
    }

    /// The values at the 1-based `indices`, in their order, those beyond
    /// the values left out.
    fn selected(&self, indices: impl Iterator<Item = usize> + Clone) -> Vec<WString> {
        match self {
            VariableSource::Variable(var) => {
                let values = var.as_list();
                indices
                    .filter(|&index| index >= 1 && index <= values.len())
                    .map(|index| values[index - 1].clone())
                    .collect()
            }
            VariableSource::History(history) => {
                // Ask history to map indexes to item strings.
                // Note this may have missing entries for out-of-bounds.
                let item_map = history.items_at_indexes(indices.clone());
                indices
                    .filter_map(|index| item_map.get(&index).cloned())
                    .collect()
            }
        }
    }

    /// What joins the values of a quoted expansion. Note history always has
    /// a space delimiter.
    fn delimiter(&self) -> char {
        match self {
            VariableSource::Variable(var) => var.delimiter(),
            VariableSource::History(_) => ' ',
        }
    }
}

/// One variable expansion in a string: the string, the position of its
/// expansion character and the end of its name and slice.
struct VariableExpansion<'s> {
    instr: &'s wstr,
    at: usize,
    end: usize,
}

/// The position of the last variable expansion character before `last_index`,
/// and whether it is a quoted one.
fn find_variable_expansion(instr: &wstr, last_index: usize) -> Option<(usize, bool)> {
    instr.as_char_slice()[..last_index]
        .iter()
        .rposition(|&c| c == VARIABLE_EXPAND || c == VARIABLE_EXPAND_SINGLE)
        .map(|at| (at, instr.char_at(at) == VARIABLE_EXPAND_SINGLE))
}

/// The end of the variable name that begins at `start`: its name characters,
/// or one `VARIABLE_EXPAND_EMPTY`.
fn variable_name_end(instr: &wstr, start: usize) -> usize {
    let mut end = start;
    while end < instr.len() {
        let c = instr.char_at(end);
        if c == VARIABLE_EXPAND_EMPTY {
            return end + 1;
        }
        if !valid_var_name_char(c) {
            break;
        }
        end += 1;
    }
    end
}

/// Expand all variables in the string `instr`.
///
/// This function is slow, fragile and complicated. There are lots of little corner cases, like
/// `$$foo` should do a double expansion, `$foo$bar` should not double expand bar, etc.
///
/// This function operates on strings backwards, starting at `last_index`.
///
/// Note: `last_index` is considered to be where it previously finished processing. This means it
/// actually starts operating on `last_index - 1`. As such, to process a string fully, pass the
/// string's length as `last_index`.
///
/// Return the result of expansion.
fn expand_variables(
    instr: WString,
    out: &mut CompletionReceiver,
    last_index: usize,
    vars: &dyn Environment,
    errors: &mut Option<&mut ParseErrorList>,
) -> ExpandResult {
    assert!(
        last_index <= instr.len(),
        "the expansion goes on from within the string or just past its end"
    );
    let Some((expansion_at, is_single)) = find_variable_expansion(&instr, last_index) else {
        // No variable expand char, we're done.
        return add_expanded(out, instr, errors);
    };

    // Get the variable name.
    let name_start = expansion_at + 1;
    let name_end = variable_name_end(&instr, name_start);
    let var_name = &instr[name_start..name_end];

    // It's an error if the name is empty.
    if var_name.is_empty() {
        if let Some(errors) = errors {
            expand_variable_error(&instr, 0 /* global_token_pos */, expansion_at, errors);
        }
        return ExpandResult::make_error(STATUS_EXPAND_ERROR);
    }

    // Do a dirty hack to make sliced history fast (fish-shell issue 4650). We expand from either a
    // variable, or a history. Note that "history" is read only in env.rs so it's safe to
    // special-case it in this way (it cannot be shadowed, etc).
    let source = if var_name == "history" {
        Some(VariableSource::History(History::new(history_id(vars))))
    } else if var_name.as_char_slice() == [VARIABLE_EXPAND_EMPTY] {
        None
    } else {
        vars.get(var_name).map(VariableSource::Variable)
    };

    // Parse out any following slice.
    // Record the end of the variable name and any following slice.
    let mut name_and_slice_end = name_end;
    let mut slice = None;
    if instr.as_char_slice().get(name_end) == Some(&SLICE_BEGIN) {
        // If a variable is missing, behave as though we have one value, so that $var[1] always
        // works.
        let value_count = source.as_ref().map_or(1, VariableSource::len);
        match read_slice(
            &instr[name_end..],
            name_end,
            value_count,
            true,
            EXPANSION_LIMIT_DEFAULT,
            errors,
        ) {
            Ok((indices, length)) => {
                name_and_slice_end = name_end + length;
                slice = Some(indices);
            }
            Err(result) => return result,
        }
    }

    let Some(source) = source else {
        // Expanding a non-existent variable.
        if !is_single {
            // Normal expansions of missing variables successfully expand to nothing.
            return ExpandResult::ok();
        }
        // Expansion to single argument.
        // Replace the variable name and slice with VARIABLE_EXPAND_EMPTY.
        let mut res = instr[..expansion_at].to_owned();
        if res.as_char_slice().last() == Some(&VARIABLE_EXPAND_SINGLE) {
            res.push(VARIABLE_EXPAND_EMPTY);
        }
        res.push_utfstr(&instr[name_and_slice_end..]);
        return expand_variables(res, out, expansion_at, vars, errors);
    };

    // Ok, we have a variable or a history. Let's expand it.
    // Start by respecting the sliced elements.
    let items = match slice {
        None => source.all(),
        // Indices below 1 (negative ones are already converted to positive ones) select nothing.
        Some(indices) => source.selected(
            indices
                .iter()
                .filter_map(|&index| usize::try_from(index).ok()),
        ),
    };
    let expansion = VariableExpansion {
        instr: &instr,
        at: expansion_at,
        end: name_and_slice_end,
    };

    if is_single {
        expand_quoted_variable(&expansion, &items, source.delimiter(), out, vars, errors)
    } else {
        expand_variable_product(&expansion, items, out, vars, errors)
    }
}

/// A quoted expansion: its values joined by the variable's delimiter into one
/// part of the string, which goes on to expand before it.
fn expand_quoted_variable(
    expansion: &VariableExpansion,
    items: &[WString],
    delimiter: char,
    out: &mut CompletionReceiver,
    vars: &dyn Environment,
    errors: &mut Option<&mut ParseErrorList>,
) -> ExpandResult {
    let mut res = expansion.instr[..expansion.at].to_owned();
    if !res.is_empty() {
        if res.as_char_slice().last() != Some(&VARIABLE_EXPAND_SINGLE) {
            res.push(INTERNAL_SEPARATOR);
        } else if items.first().is_none_or(WString::is_empty) {
            // First expansion is empty, but we need to recursively expand.
            res.push(VARIABLE_EXPAND_EMPTY);
        }
    }

    // Append all entries in items, separated by the delimiter.
    res.push_utfstr(&join_strings(items, delimiter));
    res.push_utfstr(&expansion.instr[expansion.end..]);
    expand_variables(res, out, expansion.at, vars, errors)
}

/// An unquoted expansion: the cartesian product of the values with the rest
/// of the string, each its own string.
fn expand_variable_product(
    expansion: &VariableExpansion,
    items: Vec<WString>,
    out: &mut CompletionReceiver,
    vars: &dyn Environment,
    errors: &mut Option<&mut ParseErrorList>,
) -> ExpandResult {
    let instr = expansion.instr;
    for item in items {
        if expansion.at == 0 && expansion.end == instr.len() {
            if out.add(item).is_err() {
                return append_overflow_error(errors, None);
            }
        } else {
            let mut new_in = instr[..expansion.at].to_owned();
            if !new_in.is_empty() {
                if new_in.as_char_slice().last() != Some(&VARIABLE_EXPAND) {
                    new_in.push(INTERNAL_SEPARATOR);
                } else if item.is_empty() {
                    new_in.push(VARIABLE_EXPAND_EMPTY);
                }
            }
            new_in.push_utfstr(&item);
            new_in.push_utfstr(&instr[expansion.end..]);
            let res = expand_variables(new_in, out, expansion.at, vars, errors);
            if res.result != ExpandResultCode::Ok {
                return res;
            }
        }
    }

    ExpandResult::ok()
}

/// Where the last brace pair at depth zero of a string lies, and the last
/// separator at depth one.
struct BraceScan {
    /// The last opening brace at depth zero, closed or not.
    open: Option<usize>,
    /// The last pair at depth zero that closed: its opening and its closing brace.
    pair: Option<(usize, usize)>,
    /// The last separator at depth one.
    last_separator: Option<usize>,
    /// The depth at the end of the string.
    depth: isize,
    /// Whether a closing brace went below depth zero.
    unbalanced: bool,
}

impl BraceScan {
    /// Scan `input` for its brace pairs.
    fn of(input: &wstr) -> Self {
        let mut scan = BraceScan {
            open: None,
            pair: None,
            last_separator: None,
            depth: 0,
            unbalanced: false,
        };
        for (pos, c) in input.chars().enumerate() {
            match c {
                BRACE_BEGIN => {
                    if scan.depth == 0 {
                        scan.open = Some(pos);
                    }
                    scan.depth += 1;
                }
                BRACE_END => {
                    scan.depth -= 1;
                    if scan.depth < 0 {
                        scan.unbalanced = true;
                    } else if scan.depth == 0
                        && let Some(open) = scan.open
                    {
                        scan.pair = Some((open, pos));
                    }
                }
                BRACE_SEP if scan.depth == 1 => {
                    scan.last_separator = Some(pos);
                }
                _ => {
                    // we ignore all other characters here
                }
            }
        }
        scan
    }
}

/// Perform brace expansion, placing the expanded strings into `out`.
///
/// The first item that fails -- past the result limit, or with a syntax
/// error -- ends the expansion with its result, and a cancellation is
/// answered before each item: the work stops where the results would
/// (security review S2's S2-03; fish went on through every alternative and
/// dropped their results, so that past the limit an argument was cut short
/// with status 0 while its work grew exponentially).
fn expand_braces(
    input: WString,
    flags: ExpandFlags,
    ctx: &OperationContext<'_>,
    out: &mut CompletionReceiver,
    errors: &mut Option<&mut ParseErrorList>,
) -> ExpandResult {
    // Locate the last non-nested brace pair.
    let scan = BraceScan::of(&input);
    let mut syntax_error = scan.unbalanced;

    if scan.depth > 0 {
        if flags.for_completions {
            // The user hasn't typed an end brace yet; make one up and append it, then expand
            // that.
            let mut synth = WString::new();
            if let (Some(last_separator), Some(brace_begin)) = (scan.last_separator, scan.open) {
                synth.push_utfstr(&input[..=brace_begin]);
                synth.push_utfstr(&input[last_separator + 1..]);
            } else {
                synth.push_utfstr(&input);
            }
            synth.push(BRACE_END);

            return expand_braces(synth, ExpandFlags::FAIL_ON_CMDSUBST, ctx, out, errors);
        }
        syntax_error = true;
    }

    if syntax_error {
        append_syntax_error(errors, SOURCE_LOCATION_UNKNOWN, L!("Mismatched braces"));
        return ExpandResult::make_error(STATUS_EXPAND_ERROR);
    }

    let Some((brace_begin, brace_end)) = scan.pair else {
        // No more brace expansions left; restore spaces that were protected while
        // expanding braces and return the value as-is.
        let mut input = input;
        for c in input.as_char_slice_mut() {
            if *c == BRACE_SPACE {
                *c = ' ';
            }
        }
        return add_expanded(out, input, errors);
    };

    expand_brace_items(&input, (brace_begin, brace_end), flags, ctx, out, errors)
}

/// Expand each item of the brace pair at `(brace_begin, brace_end)`, with
/// the text before and after the pair; the first item's failure or a
/// cancellation ends it, as [`expand_braces`] says.
fn expand_brace_items(
    input: &wstr,
    (brace_begin, brace_end): (usize, usize),
    flags: ExpandFlags,
    ctx: &OperationContext<'_>,
    out: &mut CompletionReceiver,
    errors: &mut Option<&mut ParseErrorList>,
) -> ExpandResult {
    let length_preceding_braces = brace_begin;
    let length_following_braces = input.len() - brace_end - 1;
    let tot_len = length_preceding_braces + length_following_braces;
    let mut depth = 0;
    let mut item_begin = brace_begin + 1;
    for (pos, c) in input.chars().enumerate().skip(brace_begin + 1) {
        if depth == 0 && (c == BRACE_SEP || pos == brace_end) {
            let item_len = pos - item_begin;
            let item = &input[item_begin..pos];
            let item = trim(item, Some(wstr::from_char_slice(&[BRACE_SPACE, '\0'])));

            // `whole_item` is a whitespace- and brace-stripped member of a single pass of brace
            // expansion, e.g. in `{ alpha , b,{c, d }}`, `alpha`, `b`, and `c, d` will, in the
            // first round of expansion, each in turn be a `whole_item` (with recursive commas
            // replaced by special placeholders).
            // We recursively call `expand_braces` with each item until it's been fully expanded.
            let mut whole_item = WString::new();
            whole_item.reserve(tot_len + item_len + 2);
            whole_item.push_utfstr(&input[..length_preceding_braces]);
            whole_item.push_utfstr(&item);
            whole_item.push_utfstr(&input[brace_end + 1..]);
            if ctx.check_cancel() {
                return ExpandResult::new(ExpandResultCode::Cancel);
            }
            let result = expand_braces(whole_item, flags, ctx, out, errors);
            if result.failed() || result == ExpandResultCode::Cancel {
                return result;
            }

            item_begin = pos + 1;
            if pos == brace_end {
                break;
            }
        }

        if c == BRACE_BEGIN {
            depth += 1;
        }

        if c == BRACE_END {
            depth -= 1;
        }
    }
    ExpandResult::ok()
}

/// The text a failed command substitution's exit status stands for.
fn cmdsub_failure_text(subshell_status: libc::c_int, ctx: &mut OperationContext) -> &'static wstr {
    // TODO: Ad-hoc switch, how can we enumerate the possible errors more safely?
    match subshell_status {
        STATUS_READ_TOO_MUCH => {
            L!("Too much data emitted by command substitution so it was discarded")
        }
        // TODO: STATUS_CMD_ERROR is overused and too generic. We shouldn't have to test things
        // to figure out what error to show after we've already been given an error code.
        STATUS_CMD_ERROR => {
            if ctx.parser().is_eval_depth_exceeded() {
                L!("Unable to evaluate string substitution")
            } else {
                L!("Too many active file descriptors")
            }
        }
        STATUS_CMD_UNKNOWN => L!("Unknown command"),
        STATUS_ILLEGAL_CMD => L!("Commandname was invalid"),
        STATUS_NOT_EXECUTABLE => L!("Command not executable"),
        // TODO: Also overused
        // This is sent for:
        // invalid redirections or pipes (like `<&foo`),
        // invalid variables (invalid name or read-only) for for-loops,
        // switch $foo if $foo expands to more than one argument
        // time in a background job.
        STATUS_INVALID_ARGS => L!("Invalid arguments"),
        // Sent in `for $foo in ...` if $foo expands to more than one word
        STATUS_EXPAND_ERROR => L!("Expansion error"),
        // Sent in `for $foo in ...` if $foo expands to more than one word
        STATUS_UNMATCHED_WILDCARD => L!("Unmatched wildcard"),
        _ => L!("Unknown error while evaluating command substitution"),
    }
}

/// Expand a command substitution `input`, executing on `ctx`, and inserting the results into
/// `out`, or any errors into `errors`. Return an expand result.
pub fn expand_cmdsubst(
    input: WString,
    ctx: &mut OperationContext,
    out: &mut CompletionReceiver,
    errors: &mut Option<&mut ParseErrorList>,
) -> ExpandResult {
    let mut cursor = 0;
    let mut is_quoted = false;
    let mut has_dollar = false;
    let cmdsub = match locate_cmdsubst_range(
        &input,
        &mut cursor,
        false,
        Some(&mut is_quoted),
        Some(&mut has_dollar),
    ) {
        Err(()) => {
            append_syntax_error(
                errors,
                SOURCE_LOCATION_UNKNOWN,
                L!("Mismatched parenthesis"),
            );
            return ExpandResult::make_error(STATUS_EXPAND_ERROR);
        }
        Ok(None) => return add_expanded(out, input, errors),
        Ok(Some(cmdsub)) => cmdsub,
    };

    let mut sub_res = vec![];
    let job_group = ctx.job_group.clone();
    let subshell_status = exec_subshell_for_expand(
        &input[cmdsub.command_range()],
        ctx.parser(),
        job_group.as_ref(),
        &mut sub_res,
    );

    if let Err(subshell_status) = subshell_status {
        let text = cmdsub_failure_text(subshell_status, ctx);
        append_cmdsub_error(
            errors,
            cmdsub.opening_paren_offset(),
            cmdsub.end() - 1,
            text,
        );
        return ExpandResult::make_error(subshell_status);
    }

    // Expand slices like (cat /var/words)[1]
    let mut tail_begin = cmdsub.end();
    if input.as_char_slice().get(tail_begin) == Some(&'[') {
        let (indices, length) = match read_slice(
            &input[tail_begin..],
            tail_begin,
            sub_res.len(),
            false,
            EXPANSION_LIMIT_DEFAULT,
            errors,
        ) {
            Ok(slice) => slice,
            Err(result) => return result,
        };
        tail_begin += length;
        sub_res = indices
            .iter()
            // -1 to convert from 1-based slice index to 0-based vector index.
            .filter_map(|&index| usize::try_from(index).ok()?.checked_sub(1))
            .filter_map(|index| sub_res.get(index).cloned())
            .collect();
    }

    // Recursively call ourselves to expand any remaining command substitutions. The result of this
    // recursive call using the tail of the string is inserted into the tail_expand array list
    let mut tail_expand_recv = out.subreceiver();
    let mut tail = input[tail_begin..].to_owned();
    // A command substitution inside double quotes magically closes the quoted string.
    // Reopen the quotes just after the command substitution.
    if is_quoted {
        tail.insert(0, '"');
    }

    // The tail's failure is the word's, as the head's is (security review
    // S2's S2-08: fish dropped it, and the word expanded to nothing with
    // status 0). Its errors' places are the tail's, moved to the input's:
    // the tail begins at `tail_begin`, after the quote put back in front.
    let mut tail_errors = errors.as_ref().map(|_| ParseErrorList::new());
    let tail_result = expand_cmdsubst(tail, ctx, &mut tail_expand_recv, &mut tail_errors.as_mut());
    if let (Some(errors), Some(tail_errors)) = (errors.as_mut(), tail_errors) {
        append_tail_errors(errors, tail_errors, tail_begin - usize::from(is_quoted));
    }
    if tail_result.failed() || tail_result == ExpandResultCode::Cancel {
        return tail_result;
    }
    let tail_expand = tail_expand_recv.take();

    // Combine the result of the current command substitution with the result of the recursive tail
    // expansion.
    let head = &input[..cmdsub.opening_paren_offset() - usize::from(has_dollar)];
    if is_quoted {
        // Instead of performing cartesian product expansion, we directly insert the command
        // substitution output into the current expansion results.
        let output = quoted_cmdsub_output(&sub_res);
        for tail_item in tail_expand {
            let whole_item = join_cmdsub(head, &output, &tail_item.completion["\"".len()..]);
            if out.add(whole_item).is_err() {
                return append_overflow_error(errors, None);
            }
        }

        return ExpandResult::ok();
    }

    for sub_item in sub_res {
        let sub_item2 = escape_string(
            &sub_item,
            EscapeStringStyle::Script(EscapeFlags {
                comma: true,
                ..Default::default()
            }),
        );
        for tail_item in &*tail_expand {
            let whole_item = join_cmdsub(head, &sub_item2, &tail_item.completion);
            if out.add(whole_item).is_err() {
                return append_overflow_error(errors, None);
            }
        }
    }

    ExpandResult::ok()
}

/// Appends to `errors` the errors of a word's tail, which begins at `tail_start` of the word:
/// their places moved from the tail's to the word's, and a substitution's error recorded
/// once, as `append_cmdsub_error` records it.
fn append_tail_errors(
    errors: &mut ParseErrorList,
    mut tail_errors: ParseErrorList,
    tail_start: usize,
) {
    parse_error_offset_source_start(&mut tail_errors, tail_start);
    for error in tail_errors {
        if error.code != ParseErrorCode::CmdSubst
            || !errors.iter().any(|recorded| recorded.text == error.text)
        {
            errors.push(error);
        }
    }
}

/// The output of a quoted command substitution as one string: its lines
/// escaped for double quotes, joined by newlines, every trailing newline
/// stripped as POSIX shells do.
fn quoted_cmdsub_output(lines: &[WString]) -> WString {
    // Awkwardly reconstruct the command output.
    let approx_size = lines.iter().map(|line| line.len() + 1).sum();
    let mut joined = WString::new();
    joined.reserve(approx_size);
    for line in lines {
        joined.push_utfstr(&escape_string_for_double_quotes(line));
        joined.push('\n');
    }
    // Mimic POSIX shells by stripping all trailing newlines.
    let kept = joined.len() - joined.chars().rev().take_while(|&c| c == '\n').count();
    joined.truncate(kept);
    joined
}

/// The text before a command substitution, its output and what follows it,
/// the output set apart by internal separators.
fn join_cmdsub(head: &wstr, output: &wstr, tail: &wstr) -> WString {
    let mut whole_item = WString::new();
    whole_item.reserve(head.len() + 1 + output.len() + 1 + tail.len());
    whole_item.push_utfstr(head);
    whole_item.push(INTERNAL_SEPARATOR);
    whole_item.push_utfstr(output);
    whole_item.push(INTERNAL_SEPARATOR);
    whole_item.push_utfstr(tail);
    whole_item
}

/// Given that `input` begins with `HOME_DIRECTORY` or a tilde, return the user's name -- empty
/// for a tilde alone -- and the index of the first character of the remaining part of the string
/// (e.g. the subsequent slash).
fn get_home_directory_name(input: &wstr) -> (&wstr, usize) {
    assert!(
        [HOME_DIRECTORY, '~'].contains(&input.char_at(0)),
        "a home directory's name follows a tilde"
    );
    // We get the position of the /, but we need to remove it as well.
    let tail_index = input.find_char('/').unwrap_or(input.len());
    (&input[1..tail_index], tail_index)
}

/// Attempts tilde expansion of the string specified, modifying it in place.
fn expand_home_directory(input: &mut WString, vars: &dyn Environment) {
    let starts_with_tilde = input.as_char_slice().first() == Some(&HOME_DIRECTORY);
    *input = input.replace([HOME_DIRECTORY], L!("~"));
    if !starts_with_tilde {
        return;
    }

    let (username, mut tail_index) = get_home_directory_name(input);
    let mut home = None;
    if username.is_empty() {
        // Current users home directory.
        match vars.get_unless_empty(L!("HOME")) {
            None => {
                input.clear();
                return;
            }
            Some(home_var) => {
                home = Some(home_var.as_string());
                tail_index = 1;
            }
        }
    } else {
        // POSIX-conforming usernames are ASCII-only
        if let Ok(Some(userinfo)) = User::from_name(&username.to_string()) {
            home = Some(osstr2wcstring(userinfo.dir));
        }
    }

    if let Some(home) = home {
        input.replace_range(..tail_index, &normalise_path(&home, true));
    }
}

/// Expand the %self escape. Note this can only come at the beginning of the string.
fn expand_percent_self(input: &mut WString) {
    if input.as_char_slice().first() == Some(&PROCESS_EXPAND_SELF) {
        input.replace_range(0..1, &getpid().as_raw().to_wstring());
    }
}

/// Remove any internal separators. Also optionally convert wildcard characters back to `?` and
/// `*`, a recursive `**` to one `*` as fish 4.10.0 does. This is done to support `skip_wildcards`.
fn remove_internal_separator(s: &mut WString, conv: bool) {
    // Remove all instances of INTERNAL_SEPARATOR.
    s.retain(|c| c != INTERNAL_SEPARATOR);

    if conv {
        for c in s.as_char_slice_mut() {
            match *c {
                ANY_CHAR => *c = '?',
                ANY_STRING | ANY_STRING_RECURSIVE => *c = '*',
                _ => {}
            }
        }
    }
}

/// Turn the slice's internal brackets back into the characters `[` and `]`.
fn restore_slice_operator(s: &mut WString) {
    for c in s.as_char_slice_mut() {
        match *c {
            SLICE_BEGIN => {
                *c = '[';
            }
            SLICE_END => {
                *c = ']';
            }
            _ => {
                // we ignore all other characters
            }
        }
    }
}

/// A type that knows how to perform expansions.
struct Expander<'a, 'b, 'c> {
    /// Operation context for this expansion.
    ctx: &'c mut OperationContext<'b>,

    /// Flags to use during expansion.
    flags: ExpandFlags,

    /// List to receive any errors generated during expansion, or null to ignore errors.
    errors: &'c mut Option<&'a mut ParseErrorList>,
}

impl<'a, 'b, 'c> Expander<'a, 'b, 'c> {
    /// An expander over `ctx` with `flags`, reporting to `errors`.
    fn new(
        ctx: &'c mut OperationContext<'b>,
        flags: ExpandFlags,
        errors: &'c mut Option<&'a mut ParseErrorList>,
    ) -> Self {
        Self { ctx, flags, errors }
    }

    /// Expand `input` through every stage, adding the results to `out_completions`.
    fn expand_string(
        input: WString,
        out_completions: &'a mut CompletionReceiver,
        flags: ExpandFlags,
        ctx: &'a mut OperationContext<'b>,
        mut errors: Option<&'a mut ParseErrorList>,
    ) -> ExpandResult {
        assert!(
            flags.cmdsubst == CmdsubstMode::Fail || flags.cmdsubst.is_skip() || ctx.has_parser(),
            "Must have a parser when expanding command substitutions"
        );
        // Early out. If we're not completing, and there's no magic in the input, we're done.
        if !flags.for_completions && expand_is_clean(&input) {
            if out_completions.add(input).is_err() {
                return append_overflow_error(&mut errors, None);
            }
            return ExpandResult::ok();
        }

        let mut expand = Expander::new(ctx, flags, &mut errors);

        // Our expansion stages.
        // An expansion stage is a member function pointer.
        // It accepts the input string (transferring ownership) and returns the list of output
        // completions by reference. It may return an error, which halts expansion.
        let stages = [
            Expander::stage_cmdsubst,
            Expander::stage_variables,
            Expander::stage_braces,
            Expander::stage_home_and_self,
            Expander::stage_wildcards,
        ];

        // Load up our single initial completion.
        let mut completions = vec![Completion::from_completion(input.clone())];

        let mut total_result = ExpandResult::ok();
        let mut output_storage = out_completions.subreceiver();
        for stage in stages {
            for comp in completions {
                if expand.ctx.check_cancel() {
                    total_result = ExpandResult::new(ExpandResultCode::Cancel);
                    break;
                }
                let this_result = (stage)(&mut expand, comp.completion, &mut output_storage);
                total_result = this_result;
                if total_result.failed() {
                    break;
                }
            }

            // Output becomes our next stage's input.
            completions = output_storage.take();
            if total_result.failed() {
                break;
            }
        }

        // This is a little tricky: if one wildcard failed to match but we still got output, it
        // means that a previous expansion resulted in multiple strings. For example:
        //   set dirs ./a ./b
        //   echo $dirs/*.txt
        // Here if ./a/*.txt matches and ./b/*.txt does not, then we don't want to report a failed
        // wildcard. So swallow failed-wildcard errors if we got any output.
        if total_result == ExpandResultCode::WildcardNoMatch && !completions.is_empty() {
            total_result = ExpandResult::ok();
        }

        if total_result == ExpandResultCode::Ok {
            // Unexpand tildes if we want to preserve them (see fish-shell issue 647).
            if flags.preserve_home_tildes {
                expand.unexpand_tildes(&input, &mut completions);
            }
            if out_completions.extend(completions).is_err() {
                total_result = append_overflow_error(expand.errors, None);
            }
        }

        total_result
    }

    /// The stage of command substitution: expanded, forwarded or refused, as the flags say.
    fn stage_cmdsubst(&mut self, input: WString, out: &mut CompletionReceiver) -> ExpandResult {
        if matches!(
            self.flags.cmdsubst,
            CmdsubstMode::Fail | CmdsubstMode::DollarOnly { .. }
        ) {
            let mut cursor = 0;
            let mut is_quoted = false;
            loop {
                let mut has_dollar = false;
                let cmdsub = match locate_cmdsubst_range(
                    &input,
                    &mut cursor,
                    true,
                    Some(&mut is_quoted),
                    Some(&mut has_dollar),
                ) {
                    Err(()) => return ExpandResult::make_error(STATUS_EXPAND_ERROR),
                    Ok(None) => break,
                    Ok(Some(cmdsub)) => cmdsub,
                };
                if self.flags.cmdsubst == CmdsubstMode::Fail || !has_dollar {
                    append_cmdsub_error(
                        self.errors,
                        cmdsub.opening_paren_offset(),
                        cmdsub.end() - 1,
                        L!(
                            "Only `$()` command substitutions are allowed in command position. Try `$(your-cmd) ...`"
                        ),
                    );
                    return ExpandResult::make_error(STATUS_EXPAND_ERROR);
                }
            }
        }
        if self.flags.cmdsubst.is_skip() || self.flags.cmdsubst == CmdsubstMode::Fail {
            return add_expanded(out, input, self.errors);
        }
        assert!(
            self.ctx.has_parser(),
            "Must have a parser to expand command substitutions"
        );
        expand_cmdsubst(input, self.ctx, out, self.errors)
    }

    /// The stage of variables: unescape the word, then expand its variables, or turn their
    /// characters back where variables are skipped.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "every stage takes its input by value, to be called through one function type"
    )]
    fn stage_variables(&mut self, input: WString, out: &mut CompletionReceiver) -> ExpandResult {
        // We accept incomplete strings here, since complete uses expand_string to expand incomplete
        // strings from the commandline.
        let mut next = unescape_string(
            &input,
            UnescapeStringStyle::Script(UnescapeFlags {
                special: true,
                incomplete: true,
                ..Default::default()
            }),
        )
        .unwrap_or_default();

        if self.flags.skip_variables {
            for i in next.as_char_slice_mut() {
                if [VARIABLE_EXPAND, VARIABLE_EXPAND_SINGLE].contains(i) {
                    *i = '$';
                } else if *i == SLICE_BEGIN {
                    *i = '[';
                } else if *i == SLICE_END {
                    *i = ']';
                }
            }
            add_expanded(out, next, self.errors)
        } else {
            let size = next.len();
            let before_count = out.len();
            let result = expand_variables(next, out, size, self.ctx.vars(), self.errors);
            if result.success() {
                for comp in out.deref_mut().iter_mut().skip(before_count) {
                    restore_slice_operator(&mut comp.completion);
                }
            }
            result
        }
    }

    /// The stage of braces: expand them, or turn their characters back
    /// where braces are skipped.
    fn stage_braces(&mut self, mut input: WString, out: &mut CompletionReceiver) -> ExpandResult {
        if self.flags.skip_braces {
            for c in input.as_char_slice_mut() {
                *c = match *c {
                    BRACE_BEGIN => '{',
                    BRACE_END => '}',
                    BRACE_SEP => ',',
                    BRACE_SPACE => ' ',
                    other => other,
                };
            }
            return add_expanded(out, input, self.errors);
        }
        expand_braces(input, self.flags, self.ctx, out, self.errors)
    }

    /// The stage of the home directory and `%self`, after the internal separators are removed.
    fn stage_home_and_self(
        &mut self,
        mut input: WString,
        out: &mut CompletionReceiver,
    ) -> ExpandResult {
        remove_internal_separator(&mut input, self.flags.skip_wildcards);

        expand_home_directory(&mut input, self.ctx.vars());
        if !feature_test(FeatureFlag::RemovePercentSelf) {
            expand_percent_self(&mut input);
        }
        add_expanded(out, input, self.errors)
    }

    /// The stage of wildcards: expand them over the file tree, or, for completion, complete the
    /// word as a path.
    fn stage_wildcards(
        &mut self,
        path_to_expand: WString,
        out: &mut CompletionReceiver,
    ) -> ExpandResult {
        let mut result = ExpandResult::ok();

        let has_wildcard = wildcard_has_internal(&path_to_expand); // e.g. ANY_STRING
        let for_completions = self.flags.for_completions;
        let skip_wildcards = self.flags.skip_wildcards;

        if has_wildcard && self.flags.executables_only() {
            // don't do wildcard expansion for executables, see fish-shell issue 785
        } else if (for_completions && !skip_wildcards) || has_wildcard {
            // We either have a wildcard, or we don't have a wildcard but we're doing completion
            // expansion (so we want to get the completion of a file path). Note that if
            // skip_wildcards is set, we stomped wildcards in remove_internal_separator above, so
            // there actually aren't any.
            //
            // So we're going to treat this input as a file path. Compute the "working directories",
            // which may be CDPATH if the special flag is set.
            let working_dir = self.ctx.vars().get_pwd_slash();
            let mut effective_working_dirs = vec![];

            // We can handle executables and cd arguments mostly the same way. There's the
            // following differences:
            //
            // 1. An empty CDPATH should be treated as '.', but an empty PATH should be left empty
            // (no commands can be found). Also, an empty element in either is treated as '.' for
            // consistency with POSIX shells. Note that we rely on the latter by having called
            // `munge_colon_delimited_array()` for these special env vars. Thus we do not
            // special-case them here.
            //
            // 2. PATH is only "one level," while CDPATH is multiple levels. That is, input like
            // 'foo/bar' should resolve against CDPATH, but not PATH.
            //
            // In either case, we ignore the path if we start with ./ or /. Also ignore it if we are
            // doing command completion and we contain a slash, per IEEE 1003.1, chapter 8 under
            // PATH.
            let for_cd = self.flags.is_cd_argument();
            let for_command = self.flags.executables_only();
            if (!for_cd && !for_command)
                || path_to_expand.starts_with(L!("/"))
                || path_to_expand.starts_with(L!("./"))
                || path_to_expand.starts_with(L!("../"))
                || (for_command && path_to_expand.contains('/'))
            {
                effective_working_dirs.push(working_dir);
            } else {
                // Get the PATH/CDPATH and CWD. Perhaps these should be passed in. An empty CDPATH
                // implies just the current directory, while an empty PATH is left empty.
                let mut paths = self
                    .ctx
                    .vars()
                    .get(if for_cd { L!("CDPATH") } else { L!("PATH") })
                    .map_or_else(Vec::new, |var| var.as_list().to_owned());

                // The current directory is always valid.
                paths.push(if for_cd { L!(".") } else { L!("") }.to_owned());
                for next_path in paths {
                    effective_working_dirs
                        .push(path_apply_working_directory(&next_path, &working_dir));
                }
            }

            result = ExpandResult::new(ExpandResultCode::WildcardNoMatch);
            let mut expanded_recv = out.subreceiver();
            for effective_working_dir in effective_working_dirs {
                let expand_res = wildcard_expand_string(
                    &path_to_expand,
                    &effective_working_dir,
                    self.flags,
                    &*self.ctx.cancel_checker,
                    &mut expanded_recv,
                );
                match expand_res {
                    WildcardResult::Match => result = ExpandResult::ok(),
                    WildcardResult::NoMatch => (),
                    WildcardResult::Overflow => return append_overflow_error(self.errors, None),
                    WildcardResult::Cancel => return ExpandResult::new(ExpandResultCode::Cancel),
                }
            }

            let mut expanded = expanded_recv.take();
            expanded.sort_by(|a, b| wcsfilecmp_glob(&a.completion, &b.completion));
            if out.extend(expanded).is_err() {
                result = ExpandResult::new(ExpandResultCode::Overflow);
            }
        } else {
            // Can't fully justify this check. I think it's that SKIP_WILDCARDS is used when completing
            // to mean don't do file expansions, so if we're not doing file expansions, just drop this
            // completion on the floor.
            if !for_completions && out.add(path_to_expand).is_err() {
                return append_overflow_error(self.errors, None);
            }
        }
        result
    }

    /// Given an original input string, if it starts with a tilde, "unexpand" the expanded home
    /// directory. Note this may be just a tilde or a user name like `~foo/`.
    fn unexpand_tildes(&self, input: &wstr, completions: &mut CompletionList) {
        // If input begins with tilde, then try to replace the corresponding string in each completion
        // with the tilde. If it does not, there's nothing to do.
        if input.as_char_slice().first() != Some(&'~') {
            return;
        }

        // This is a subtle kludge. We need to decide whether to unexpand tildes for all
        // completions, or only those which replace their tokens. The problem is that we're sloppy
        // about setting the COMPLETE_REPLACES_TOKEN flag, except when we're completing in the
        // wildcard stage, because no other clients of string expansion care. Example:
        //   HOME=/foo
        //   mkdir ~/foo # makes /foo/foo
        //   cd ~/<tab>
        // Here we are likely to get a completion 'foo' which may match $HOME, but it extends its token
        // instead of replacing it, so we don't modify it (it will just be appended to the original ~/).
        //
        // However if we are not completing, just expanding, then expansion just produces the full paths
        // so we should unconditionally unexpand tildes.
        let only_replacers = self.flags.for_completions;

        // Helper to decide whether to process a completion.
        let should_process = |c: &Completion| !only_replacers || c.replaces_token();

        // Early out if none qualify.
        if !completions.iter().any(should_process) {
            return;
        }

        // Get the username_with_tilde (like ~bert) and expand it into a home directory.
        let username_with_tilde = L!("~").to_owned() + get_home_directory_name(input).0;
        let mut home = username_with_tilde.clone();
        expand_tilde(&mut home, self.ctx.vars());

        // Now for each completion that starts with home, replace it with the username_with_tilde.
        for comp in completions {
            if should_process(comp) && comp.completion.starts_with(&home) {
                comp.completion
                    .replace_range(..home.len(), &username_with_tilde);

                // And mark that our tilde is literal, so it doesn't try to escape it.
                if comp.flags.wants_escaping() {
                    comp.flags.dont_escape_tildes();
                }
            }
        }
    }
}

/// How an expansion ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpandResultCode {
    /// There was an error, for example, unmatched braces.
    Error,
    /// Expansion would exceed the maximum number of elements.
    Overflow,
    /// Expansion succeeded.
    Ok,
    /// Expansion was cancelled (e.g. control-C).
    Cancel,
    /// Expansion succeeded, but a wildcard in the string matched no files,
    /// so the output is empty.
    WildcardNoMatch,
}

/// What an expansion returns: how it ended, and the status for `$status`.
#[must_use]
#[derive(Debug)]
pub struct ExpandResult {
    /// The result of expansion.
    pub result: ExpandResultCode,

    /// If expansion resulted in an error, this is an appropriate value with which to populate
    /// $status.
    pub status: libc::c_int,
}

impl ExpandResult {
    /// Whether the expansion failed: an error or an overflow, which halt it.
    #[must_use]
    #[inline]
    pub fn failed(&self) -> bool {
        matches!(
            self.result,
            ExpandResultCode::Error | ExpandResultCode::Overflow
        )
    }

    /// Whether the expansion did not fail.
    #[must_use]
    #[inline]
    pub fn success(&self) -> bool {
        !self.failed()
    }
}

#[cfg(test)]
mod tests;

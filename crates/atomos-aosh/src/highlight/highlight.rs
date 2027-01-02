// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/highlight/highlight.rs`; its names by atomos's
//! rules, its string colouring split into methods and its tests split by
//! concern.
//!
//! Syntax highlighting: the role of every character of a command line, from the line's syntax
//! tree and, where input and output are allowed, from the commands and files it names; and the
//! terminal faces those roles are drawn in, from the `fish_color_*` and `fish_pager_color_*`
//! variables.

use std::collections::{HashMap, hash_map::Entry};

use atomos_aosh_colour::Colour;
use atomos_aosh_feature_flags::{FeatureFlag, feature_test};
use atomos_aosh_wcstringutil::string_prefixes_string;
use atomos_aosh_widestring::{
    ASCII_MAX, EXPAND_RESERVED_BASE, EXPAND_RESERVED_END, L, PROCESS_EXPAND_SELF_STR, WExt as _,
    WString, wstr,
};

use super::file_tester::{FileTester, IsFile};
use crate::{
    abbrs::{self, with_abbrs},
    ast::{
        self, Argument, BlockStatement, BlockStatementHeader, BraceStatement, DecoratedStatement,
        Keyword, Kind, Node, NodeVisitor, Redirection, Token, VariableAssignment,
    },
    builtins::builtin_exists,
    common::{valid_var_name, valid_var_name_char},
    complete::complete_wrap_map,
    env::{EnvVar, Environment},
    expand::{ExpandFlags, ExpandResultCode, expand_one, expand_to_command_and_args},
    function,
    history::all_paths_are_valid,
    operation_context::OperationContext,
    parse_constants::{
        ParseKeyword, ParseTokenType, ParseTreeFlags, SourceRange, StatementDecoration,
    },
    parse_util::{
        NESTING_DEPTH_LIMIT, get_process_first_token_offset, locate_cmdsubst_range, slice_length,
    },
    path::{path_as_implicit_cd, path_get_cdpath, path_get_path, paths_are_same_file},
    terminal::Outputter,
    text_face::{ResettableStyle, SpecifiedTextFace, TextFace, UnderlineStyle, parse_text_face},
    threads::assert_is_background_thread,
    tokenizer::{PipeOrRedir, variable_assignment_equals_pos},
};

impl HighlightSpec {
    /// A character of no particular role: normal text on the normal background.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A character drawn in the foreground of `foreground` on the background of `background`.
    #[must_use]
    pub fn with_fg_bg(foreground: HighlightRole, background: HighlightRole) -> Self {
        Self {
            foreground,
            background,
            ..Default::default()
        }
    }

    /// A character drawn in the foreground of `role` on the normal background.
    #[must_use]
    pub fn with_fg(role: HighlightRole) -> Self {
        Self::with_fg_bg(role, HighlightRole::Normal)
    }

    /// A character drawn in the normal foreground on the background of `role`.
    #[must_use]
    pub fn with_bg(role: HighlightRole) -> Self {
        Self::with_fg_bg(HighlightRole::Normal, role)
    }

    /// A character drawn in both the foreground and the background of `role`.
    #[must_use]
    pub fn with_both(role: HighlightRole) -> Self {
        Self::with_fg_bg(role, role)
    }
}

/// Given a text and the highlighting of each of its characters, return the text with the
/// terminal's escape sequences that draw each character in its role's face, the faces read from
/// `vars`. The background is left the terminal's own, as fish has always drawn it; a final
/// newline is written after the face is reset, and the face is reset at the end.
///
/// # Panics
///
/// If `colours` does not hold one entry per character of `text`, which every caller's
/// highlighting of that text does.
#[must_use]
pub fn colourise(text: &wstr, colours: &[HighlightSpec], vars: &dyn Environment) -> Vec<u8> {
    assert_eq!(
        colours.len(),
        text.len(),
        "a highlighting has one entry per character of its text"
    );
    let mut resolver = HighlightColourResolver::new();
    let mut outputter = Outputter::new_buffering();

    let mut last_colour = HighlightSpec::with_fg(HighlightRole::Normal);
    let last_index = text.char_count().checked_sub(1);
    for (index, (character, colour)) in text.chars().zip(colours.iter().copied()).enumerate() {
        if colour != last_colour {
            let mut face = resolver.resolve_spec(&colour, vars);
            face.bg = Colour::Normal;
            outputter.set_text_face(face);
            last_colour = colour;
        }
        if Some(index) == last_index && character == '\n' {
            outputter.set_text_face(TextFace::terminal_default());
        }
        outputter.writech(character);
    }
    outputter.set_text_face(TextFace::terminal_default());
    outputter.contents().to_owned()
}

/// Highlight the command line `buff`: set `colours` to the role of each of its characters
/// (REQ-SHELL-54).
///
/// `ctx` gives the variables and the check for cancellation. With `io_ok`, input and output
/// that may block are allowed, so that commands that do not exist and paths that are no files
/// are found; the caller is then on a background thread. `cursor` is the position of the
/// cursor in the line, where a path being typed is checked as a prefix.
pub fn highlight_shell<'src>(
    buff: &'src wstr,
    colours: &mut Vec<HighlightSpec>,
    ctx: &mut OperationContext<'src>,
    io_ok: bool,
    cursor: Option<usize>,
) {
    let working_directory = ctx.vars().get_pwd_slash();
    *colours = Highlighter::new(buff, cursor, ctx, &working_directory, io_ok).highlight();
}

/// Highlight `text` without input and output, and return it with the escape sequences that draw
/// it in its roles' faces, as [`colourise`] writes them.
#[must_use]
pub fn highlight_and_colourise<'src>(
    text: &'src wstr,
    ctx: &mut OperationContext<'src>,
) -> Vec<u8> {
    let mut colours = Vec::new();
    highlight_shell(text, &mut colours, ctx, false, None);
    let vars = ctx.vars();
    colourise(text, &colours, vars)
}

/// Resolves highlighting (like "a command") to the terminal face it is drawn in, from the
/// `fish_color_*` variables (REQ-SHELL-110). It keeps every face it resolved and never forgets
/// one, so it lives for one drawing of the screen.
#[derive(Debug, Default)]
pub struct HighlightColourResolver {
    /// The faces resolved so far, by the highlighting they were resolved for.
    cache: HashMap<HighlightSpec, TextFace>,
}

impl HighlightColourResolver {
    /// A resolver that has resolved nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the face `highlight` is drawn in, as `vars` set the faces.
    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "screen.rs (M6) passes a reference; by value together with M6"
    )]
    pub(crate) fn resolve_spec(
        &mut self,
        highlight: &HighlightSpec,
        vars: &dyn Environment,
    ) -> TextFace {
        match self.cache.entry(*highlight) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => *entry.insert(Self::resolve_spec_uncached(*highlight, vars)),
        }
    }

    /// The face of `role`: the first of its variable, its fallback's (the table of
    /// `doc_src/interactive.rst`) and `fish_color_normal` that is set to a face, or the
    /// terminal's default face.
    fn resolve_role(role: HighlightRole, vars: &dyn Environment) -> TextFace {
        [role, get_fallback(role), HighlightRole::Normal]
            .into_iter()
            .find_map(|role| {
                vars.get_unless_empty(get_highlight_var_name(role))
                    .as_ref()
                    .and_then(parse_text_face_for_highlight)
            })
            .unwrap_or_else(TextFace::terminal_default)
    }

    /// The face of `highlight`, resolved from the variables without the cache.
    fn resolve_spec_uncached(highlight: HighlightSpec, vars: &dyn Environment) -> TextFace {
        let mut face = Self::resolve_role(highlight.foreground, vars);

        // No need to resolve the background again where it is the foreground's role.
        if highlight.background != highlight.foreground {
            let background_face = Self::resolve_role(highlight.background, vars);
            face.bg = background_face.bg;
            // Of a background role other than the foreground's, only the reverse mode is
            // taken, unless the foreground's face is reversed itself.
            if face.style.reverse != ResettableStyle::On(()) {
                face.style.reverse = background_face.style.reverse;
            }
        }

        // A valid path's face is the union of its role's and `fish_color_valid_path`.
        if highlight.valid_path
            && let Some(valid_path_var) = vars.get(L!("fish_color_valid_path"))
        {
            let valid_path_face = parse_text_face(valid_path_var.as_list());
            if valid_path_face.reset {
                face = TextFace::terminal_default();
            }
            if let Some(foreground) = valid_path_face.fg {
                face.fg = foreground;
            }
            if let Some(background) = valid_path_face.bg {
                face.bg = background;
            }
            if let Some(underline) = valid_path_face.underline_colour {
                face.underline_colour = underline;
            }
            face.style = face.style.union_prefer_right(valid_path_face.style);
        }

        if highlight.force_underline {
            face.style
                .inject_underline(ResettableStyle::On(UnderlineStyle::Single));
        }

        face
    }
}

/// The face a highlighting variable's value gives, or none where it sets nothing: what the
/// value leaves unset is the terminal's default (REQ-SHELL-110).
pub(crate) fn parse_text_face_for_highlight(var: &EnvVar) -> Option<TextFace> {
    let face = parse_text_face(var.as_list());
    (face != SpecifiedTextFace::default()).then(|| {
        let default = TextFace::terminal_default();
        let fg = face.fg.unwrap_or(default.fg);
        let bg = face.bg.unwrap_or(default.bg);
        let underline_colour = face.underline_colour.unwrap_or(default.underline_colour);
        let style = default.style.union_prefer_right(face.style);
        TextFace {
            fg,
            bg,
            underline_colour,
            style,
        }
    })
}

/// The role of the command `cmd` under `decoration`: a builtin, a function, an abbreviation, a
/// command found in `$PATH` or a directory an implicit `cd` enters, in that order of precedence,
/// as far as the decoration allows each; none where the command is none of them.
fn command_role(
    cmd: &wstr,
    decoration: StatementDecoration,
    working_directory: &wstr,
    vars: &dyn Environment,
) -> Option<HighlightRole> {
    use HighlightRole::{Builtin, Command, Function};

    // Determine which types we check, based on the decoration.
    let mut builtin_ok = true;
    let mut function_ok = true;
    let mut abbreviation_ok = true;
    let mut command_ok = true;
    let mut implicit_cd_ok = true;
    if matches!(
        decoration,
        StatementDecoration::Command | StatementDecoration::Exec
    ) {
        builtin_ok = false;
        function_ok = false;
        abbreviation_ok = false;
        command_ok = true;
        implicit_cd_ok = false;
    } else if decoration == StatementDecoration::Builtin {
        builtin_ok = true;
        function_ok = false;
        abbreviation_ok = false;
        command_ok = false;
        implicit_cd_ok = false;
    }

    // Builtins
    if builtin_ok && builtin_exists(cmd) {
        return Some(Builtin);
    }

    // Functions
    if function_ok && function::exists_no_autoload(cmd) {
        return Some(Function);
    }

    // Abbreviations
    if abbreviation_ok && with_abbrs(|set| set.has_match(cmd, abbrs::Position::Command, L!(""))) {
        return Some(Command);
    }

    // Regular commands
    if command_ok && path_get_path(cmd, vars).is_some() {
        return Some(Command);
    }

    // Implicit cd
    if implicit_cd_ok && path_as_implicit_cd(cmd, working_directory, vars).is_some() {
        return Some(Command);
    }

    None
}

/// Whether `text` holds a character of the range the expansion reserves for its own marks.
fn has_expand_reserved(text: &wstr) -> bool {
    text.chars()
        .any(|character| (EXPAND_RESERVED_BASE..=EXPAND_RESERVED_END).contains(&character))
}

/// Parse a command line and return its first command, expanded, and that command's first
/// argument as written (empty where it has none), for the check of an autosuggestion; none where
/// the line's first statement is no command or the command does not expand.
fn autosuggest_parse_command(
    buff: &wstr,
    ctx: &mut OperationContext<'_>,
) -> Option<(WString, WString)> {
    let flags = ParseTreeFlags {
        continue_after_error: true,
        accept_incomplete_tokens: true,
        ..Default::default()
    };
    let ast = ast::parse(buff, flags, None);

    // Find the first statement.
    let job_list: &ast::JobList = ast.top();
    let jc = job_list.first()?;
    let first_statement = jc.job.statement.as_decorated_statement()?;

    if let Some(expanded_command) = statement_get_expanded_command(buff, first_statement, ctx) {
        let mut arg = WString::new();
        // Check if the first argument or redirection is, in fact, an argument.
        if let Some(arg_or_redir) = first_statement.args_or_redirs.first()
            && arg_or_redir.is_argument()
        {
            arg = arg_or_redir.argument().source(buff).to_owned();
        }

        return Some((expanded_command, arg));
    }

    None
}

/// Whether `expanded_command` is the builtin `cd` itself, not a function that wraps it.
fn is_veritable_cd(expanded_command: &wstr) -> bool {
    expanded_command == L!("cd") && complete_wrap_map().get(L!("cd")).is_none()
}

/// Whether `candidate` is (a prefix of) one of `cd`'s options.
fn is_cd_option(candidate: &wstr) -> bool {
    [
        L!("--help"),
        L!("-h"),
        L!("--logical"),
        L!("-L"),
        L!("--physical"),
        L!("-P"),
    ]
    .into_iter()
    .any(|option| string_prefixes_string(candidate, option))
}

/// Whether the part `suggested_range` of the history item `item_commandline` may be offered as
/// an autosuggestion (REQ-SHELL-112): it starts a process of the line; its command exists; a
/// `cd` names one of its options or a directory other than `working_directory`; and the
/// arguments that were paths when it ran (`required_paths`) are paths still. A suggestion that
/// is no plain command, such as a function's definition, is always valid.
///
/// # Panics
///
/// On the main thread: the check reads files and so runs on a background thread.
pub fn autosuggest_validate_from_history(
    item_commandline: &wstr,
    suggested_range: std::ops::Range<usize>,
    required_paths: &[WString],
    working_directory: &wstr,
    ctx: &mut OperationContext<'_>,
) -> bool {
    assert_is_background_thread();

    if suggested_range != (0..item_commandline.char_count())
        && get_process_first_token_offset(item_commandline, suggested_range.start)
            .is_some_and(|offset| offset != suggested_range.start)
    {
        return false;
    }

    // Parse the string.
    let suggested_command = &item_commandline[suggested_range];
    let Some((parsed_command, mut cd_dir)) = autosuggest_parse_command(suggested_command, ctx)
    else {
        // This is for autosuggestions which are not decorated commands, e.g. function declarations.
        return true;
    };

    // We handle cd specially.
    if is_veritable_cd(&parsed_command)
        && !cd_dir.is_empty()
        && expand_one(&mut cd_dir, ExpandFlags::FAIL_ON_CMDSUBST, ctx, None)
    {
        if is_cd_option(&cd_dir) {
            // Its options are always valid.
            return true;
        }
        // The directory, found as CDPATH finds it, is valid where it is not the working
        // directory itself.
        let path = path_get_cdpath(&cd_dir, working_directory, ctx.vars());
        return path.is_some_and(|path| !paths_are_same_file(working_directory, &path));
    }

    // Not handled specially: the command must exist, and the arguments that were paths when
    // the command ran must be paths still.
    let command_exists = builtin_exists(&parsed_command)
        || function::exists_no_autoload(&parsed_command)
        || path_get_path(&parsed_command, ctx.vars()).is_some();
    command_exists && all_paths_are_valid(required_paths, ctx)
}

/// Highlight the variable expansion at the start of `input` (which begins with `$`) into
/// `colours`, and return the number of characters it takes: its run of `$`, its name -- across
/// an escaped newline -- and up to one index in brackets per `$`.
fn colour_variable(input: &wstr, colours: &mut [HighlightSpec]) -> usize {
    assert_eq!(input.char_at(0), '$', "a variable expansion begins with $");
    let operator = HighlightSpec::with_fg(HighlightRole::Operat);

    // The initial run of `$`: each is an operator where a name or another `$` follows.
    let mut index = 0;
    let mut dollar_count = 0;
    while input.char_at(index) == '$' {
        let next = input.char_at(index + 1);
        if next == '(' {
            colours[index] = operator;
            return index + 1;
        }
        colours[index] = if next == '$' || valid_var_name_char(next) {
            operator
        } else {
            HighlightSpec::with_fg(HighlightRole::Error)
        };
        index += 1;
        dollar_count += 1;
    }

    // The name, which may hold an escaped newline.
    loop {
        if valid_var_name_char(input.char_at(index)) {
            colours[index] = operator;
            index += 1;
        } else if input.char_at(index) == '\\' && input.char_at(index + 1) == '\n' {
            colours[index..index + 2].fill(operator);
            index += 2;
        } else {
            break;
        }
    }

    // Up to one index per `$`; what is inside the brackets is not checked.
    for _ in 0..dollar_count {
        match slice_length(&input[index..]) {
            Some(0) => break,
            Some(length) => {
                colours[index] = operator;
                colours[index + length - 1] = operator;
                index += length;
            }
            None => {
                // An unclosed index. A token in error is coloured whole elsewhere, but not
                // inside double quotes, so the variable and the index's start are marked here.
                colours[..=index].fill(HighlightSpec::with_fg(HighlightRole::Error));
                break;
            }
        }
    }
    index
}

/// The quoting a token's character stands in, with where an open quote began.
#[derive(Clone, Copy)]
enum Quoting {
    /// Outside quotes.
    Unquoted,
    /// Inside single quotes opened at the offset.
    Single(usize),
    /// Inside double quotes opened at the offset.
    Double(usize),
}

/// What a token's characters take, as [`colour_string`] walks them.
struct StringColourer<'text> {
    /// The token.
    text: &'text wstr,
    /// The highlighting of each, filled in as the walk goes.
    colours: &'text mut [HighlightSpec],
    /// The token's own role, which a character keeps where nothing else applies.
    base: HighlightSpec,
    /// The quoting the walk stands in.
    quoting: Quoting,
    /// The brace lists opened less those closed, as the walk counts them: it goes below zero
    /// after an unmatched `}`, as fish counts it.
    brace_count: isize,
}

impl StringColourer<'_> {
    /// The character at `index`, or NUL past the end, as the token's end reads.
    fn at(&self, index: usize) -> char {
        self.text
            .as_char_slice()
            .get(index)
            .copied()
            .unwrap_or('\0')
    }

    /// Colour the escape whose backslash is at `backslash`, outside quotes, and return the
    /// offset after it: one escaped character, or the digits of a numeric escape (an error
    /// where its value is beyond its kind's range), or an error for a backslash at the end.
    fn escape(&mut self, backslash: usize) -> usize {
        let escaped = backslash + 1;
        let character = self.at(escaped);
        let (end, role) = match character {
            '\0' => (escaped, HighlightRole::Error),
            '~' | '%' if escaped == 1 => (escaped + 1, HighlightRole::Escape),
            ',' if self.brace_count != 0 => (escaped + 1, HighlightRole::Escape),
            'u' | 'U' | 'x' | 'X' | '0'..='7' => self.numeric_escape(escaped, character),
            _ if "abefnrtv*?$(){}[]'\"<>^ \\#;|&c".contains(character) => {
                (escaped + 1, HighlightRole::Escape)
            }
            // `\~` and `\%` past the token's start, `\,` outside a brace list and an escape of
            // no meaning: the characters keep the token's role.
            _ => (backslash, HighlightRole::Escape),
        };
        self.colours[backslash..end].fill(HighlightSpec::with_fg(role));
        end.max(escaped + 1)
    }

    /// The end of the numeric escape whose kind is `kind` at `kind_offset`, and its role: an
    /// escape, or an error where its value is beyond the kind's range (`\u` four hexadecimal
    /// digits up to U+FFFF, `\U` eight up to U+10FFFF, `\x` two up to 0xFF, an octal escape
    /// three digits up to the largest ASCII character).
    fn numeric_escape(&self, kind_offset: usize, kind: char) -> (usize, HighlightRole) {
        let (digits_offset, digits, radix, max) = match kind {
            'u' => (kind_offset + 1, 4, 16, 0xFFFF),
            'U' => (kind_offset + 1, 8, 16, 0x0010_FFFF),
            'x' | 'X' => (kind_offset + 1, 2, 16, 0xFF),
            _ => (kind_offset, 3, 8, u32::from(ASCII_MAX)),
        };
        let mut value: u32 = 0;
        let mut end = digits_offset;
        while end < digits_offset + digits
            && let Some(digit) = self.at(end).to_digit(radix)
        {
            value = value * radix + digit;
            end += 1;
        }
        let role = if value > max {
            HighlightRole::Error
        } else {
            HighlightRole::Escape
        };
        (end, role)
    }

    /// Colour the character at `offset` outside quotes, and return the offset after what it
    /// takes.
    fn unquoted(&mut self, offset: usize) -> usize {
        let operator = HighlightSpec::with_fg(HighlightRole::Operat);
        match self.at(offset) {
            '\\' => return self.escape(offset),
            '$' => {
                return offset + colour_variable(&self.text[offset..], &mut self.colours[offset..]);
            }
            '~' if offset == 0 => self.colours[offset] = operator,
            '?' if !feature_test(FeatureFlag::QuestionMarkNoGlob) => {
                self.colours[offset] = operator;
            }
            '*' | '(' | ')' => self.colours[offset] = operator,
            '{' => {
                self.colours[offset] = operator;
                self.brace_count += 1;
            }
            '}' => {
                self.colours[offset] = operator;
                self.brace_count -= 1;
            }
            ',' if self.brace_count > 0 => self.colours[offset] = operator,
            '\'' => {
                self.colours[offset] = HighlightSpec::with_fg(HighlightRole::Quote);
                self.quoting = Quoting::Single(offset);
            }
            '"' => {
                self.colours[offset] = HighlightSpec::with_fg(HighlightRole::Quote);
                self.quoting = Quoting::Double(offset);
            }
            _ => {}
        }
        offset + 1
    }

    /// Colour the character at `offset` inside single quotes, and return the offset after what
    /// it takes: `\\` and `\'` are escapes there, a `'` closes the quotes.
    fn single_quoted(&mut self, offset: usize) -> usize {
        self.colours[offset] = HighlightSpec::with_fg(HighlightRole::Quote);
        match self.at(offset) {
            '\\' if matches!(self.at(offset + 1), '\\' | '\'') => {
                self.colours[offset..offset + 2]
                    .fill(HighlightSpec::with_fg(HighlightRole::Escape));
                offset + 2
            }
            '\'' => {
                self.quoting = Quoting::Unquoted;
                offset + 1
            }
            _ => offset + 1,
        }
    }

    /// Colour the character at `offset` inside double quotes, and return the offset after what
    /// it takes: `\\`, `\"`, `\$` and an escaped newline are escapes there, a variable expands,
    /// a `"` closes the quotes. An index a variable coloured ahead of the walk is kept.
    fn double_quoted(&mut self, offset: usize) -> usize {
        if self.colours[offset] == self.base {
            self.colours[offset] = HighlightSpec::with_fg(HighlightRole::Quote);
        }
        match self.at(offset) {
            '"' => {
                self.quoting = Quoting::Unquoted;
                offset + 1
            }
            '\\' if matches!(self.at(offset + 1), '\\' | '"' | '\n' | '$') => {
                self.colours[offset..offset + 2]
                    .fill(HighlightSpec::with_fg(HighlightRole::Escape));
                offset + 2
            }
            '$' => offset + colour_variable(&self.text[offset..], &mut self.colours[offset..]),
            _ => offset + 1,
        }
    }
}

/// Colour an argument or a command `text` into `colours`, every character of it, its command
/// substitutions aside: its quotes, escapes, expansions and operators, and an unclosed quote as
/// an error, on the token's own role `base`.
///
/// # Panics
///
/// If `base` is no role a command or an argument takes, which no caller passes.
fn colour_string(text: &wstr, base: HighlightSpec, colours: &mut [HighlightSpec]) {
    assert!(
        [
            HighlightRole::Param,
            HighlightRole::Option,
            HighlightRole::Command,
            HighlightRole::Builtin,
            HighlightRole::Function,
        ]
        .map(HighlightSpec::with_fg)
        .contains(&base),
        "a token is coloured on the role of a command or an argument"
    );
    colours.fill(base);

    // `%self` is an operator where it is the whole unquoted token.
    if text == PROCESS_EXPAND_SELF_STR {
        colours.fill(HighlightSpec::with_fg(HighlightRole::Operat));
        return;
    }

    let mut colourer = StringColourer {
        text,
        colours,
        base,
        quoting: Quoting::Unquoted,
        brace_count: 0,
    };
    let mut offset = 0;
    while offset < text.len() {
        offset = match colourer.quoting {
            Quoting::Unquoted => colourer.unquoted(offset),
            Quoting::Single(_) => colourer.single_quoted(offset),
            Quoting::Double(_) => colourer.double_quoted(offset),
        };
    }

    if let Quoting::Single(opened) | Quoting::Double(opened) = colourer.quoting {
        colourer.colours[opened] = HighlightSpec::with_fg(HighlightRole::Error);
    }
}

/// The highlighter of one command line, used once.
struct Highlighter<'src, 'wd, 'ctx> {
    /// The line.
    buff: &'src wstr,
    /// The position of the cursor in the line.
    cursor: Option<usize>,
    /// Whether input and output that may block are allowed.
    io_ok: bool,
    /// The working directory, which relative paths are read against.
    working_directory: &'wd wstr,
    /// The tester of tokens for paths.
    file_tester: FileTester<'src, 'wd, 'ctx>,
    /// The highlighting of each character of the line, filled in as the walk goes.
    colours: Vec<HighlightSpec>,
    /// The variables the line itself is likely to define as it runs (by `set`, `for` or an
    /// override): a redirection to one of them is taken as valid, not as an error.
    pending_variables: Vec<&'src wstr>,
    /// How many command substitutions deep the line lies in the line highlighted.
    substitutions: usize,
    /// How deep the walk stands: the command substitutions around the line and the blocks,
    /// `if`s, `switch`es and `not`s around the node visited, each a recursion on the stack.
    depth: usize,
}

impl<'src, 'wd, 'ctx> Highlighter<'src, 'wd, 'ctx> {
    /// A highlighter of `buff`, with the cursor at `cursor`, under `ctx`, reading relative paths
    /// against `working_directory`, allowed blocking input and output where `can_do_io`.
    fn new(
        buff: &'src wstr,
        cursor: Option<usize>,
        ctx: &'ctx mut OperationContext<'src>,
        working_directory: &'wd wstr,
        can_do_io: bool,
    ) -> Self {
        Self {
            buff,
            cursor,
            io_ok: can_do_io,
            working_directory,
            file_tester: FileTester::new(working_directory, ctx),
            colours: vec![HighlightSpec::default(); buff.len()],
            pending_variables: vec![],
            substitutions: 0,
            depth: 0,
        }
    }

    /// The operation's context.
    fn ctx(&self) -> &OperationContext<'src> {
        self.file_tester.ctx
    }

    /// Highlight the line and return the highlighting of each of its characters: its syntax
    /// tree's nodes, then its comments, its extra semicolons and its errors over them. Where the
    /// operation is cancelled, what was highlighted so far.
    fn highlight(mut self) -> Vec<HighlightSpec> {
        // Input and output that may block are done on a background thread alone.
        if self.io_ok {
            assert_is_background_thread();
        }

        let ast_flags = ParseTreeFlags {
            continue_after_error: true,
            include_comments: true,
            accept_incomplete_tokens: true,
            leave_unterminated: true,
            show_extra_semis: true,
            ..Default::default()
        };
        let ast = ast::parse(self.buff, ast_flags, None);

        self.visit_children(ast.top());
        if self.ctx().check_cancel() {
            return self.colours;
        }

        let extras = &ast.extras;
        for range in &extras.comments {
            self.colour_range(*range, HighlightSpec::with_fg(HighlightRole::Comment));
        }
        for range in &extras.semis {
            self.colour_range(
                *range,
                HighlightSpec::with_fg(HighlightRole::StatementTerminator),
            );
        }
        for range in &extras.errors {
            self.colour_range(*range, HighlightSpec::with_fg(HighlightRole::Error));
        }
        self.colours
    }

    /// The text of the line in `range`, which lies within the line.
    fn get_source(&self, range: SourceRange) -> &'src wstr {
        &self.buff[range.start()..range.end()]
    }

    /// Whether blocking input and output are allowed and the operation goes on.
    fn io_still_ok(&self) -> bool {
        self.io_ok && !self.ctx().check_cancel()
    }

    /// Colour the command `node` in `role`, its command substitutions highlighted within.
    fn colour_command(&mut self, node: &ast::String_, role: HighlightRole) {
        let source_range = node.source_range();
        let command = self.get_source(source_range);
        colour_string(
            command,
            HighlightSpec::with_fg(role),
            &mut self.colours[source_range.as_usize()],
        );
        self.colour_command_substitutions(node);
    }

    /// Colour `node` as an argument -- an option where `options_allowed` and it begins with
    /// `-`, a parameter otherwise -- its command substitutions highlighted within.
    fn colour_as_argument(&mut self, node: &dyn ast::Node, options_allowed: bool) {
        let source_range = node.source_range();
        let argument = self.get_source(source_range);
        let role = if options_allowed && argument.char_at(0) == '-' {
            HighlightRole::Option
        } else {
            HighlightRole::Param
        };
        colour_string(
            argument,
            HighlightSpec::with_fg(role),
            &mut self.colours[source_range.as_usize()],
        );
        self.colour_command_substitutions(node);
    }

    /// Highlight each command substitution of `node`: its parentheses as operators, its
    /// commands as a line of their own (an unclosed substitution to the token's end).
    fn colour_command_substitutions(&mut self, node: &dyn ast::Node) {
        let source_range = node.source_range();
        let argument = self.get_source(source_range);
        let argument_start = source_range.start();
        let mut cursor = 0;
        let mut is_quoted = false;
        while let Ok(Some(substitution)) =
            locate_cmdsubst_range(argument, &mut cursor, true, Some(&mut is_quoted), None)
        {
            let colours = &mut self.colours[argument_start..];
            colours[substitution.opening_paren_range()]
                .fill(HighlightSpec::with_fg(HighlightRole::Operat));
            colours[substitution.closing_paren_range()]
                .fill(HighlightSpec::with_fg(HighlightRole::Operat));

            // The cursor as the substitution's own line counts it; it wraps where the cursor
            // lies before the substitution, and so is found in none of its tokens.
            let substitution_cursor = self.cursor.map(|cursor| {
                cursor.wrapping_sub(argument_start + substitution.opening_paren_offset())
            });
            // A substitution deeper than the nesting bound, which the check refuses, is
            // coloured as the error it is, not highlighted level by level: each level is a
            // recursion on a thread of a 2 MiB stack (security review S2's S2-02). One within
            // it but below as many blocks and substitutions together, which the check takes,
            // keeps its argument's colours: the blocks within each level add to the stack.
            if self.substitutions >= NESTING_DEPTH_LIMIT {
                self.colours[argument_start..][substitution.command_range()]
                    .fill(HighlightSpec::with_fg(HighlightRole::Error));
                continue;
            }
            if self.depth >= NESTING_DEPTH_LIMIT {
                continue;
            }
            let contents = &argument[substitution.command_range()];
            let mut nested = Highlighter::new(
                contents,
                substitution_cursor,
                self.file_tester.ctx,
                self.working_directory,
                self.io_still_ok(),
            );
            nested.substitutions = self.substitutions + 1;
            nested.depth = self.depth + 1;
            let substitution_colours = nested.highlight();
            self.colours[argument_start..][substitution.command_range()]
                .copy_from_slice(&substitution_colours);
        }
    }

    /// Colour the source of `node` in `colour`.
    fn colour_node(&mut self, node: &dyn ast::Node, colour: HighlightSpec) {
        self.colour_range(node.source_range(), colour);
    }

    /// Colour `range` of the line in `colour`.
    fn colour_range(&mut self, range: SourceRange, colour: HighlightSpec) {
        self.colours[range.start()..range.end()].fill(colour);
    }

    /// Visit the children of `node`.
    fn visit_children(&mut self, node: &dyn Node) {
        node.accept(self);
    }

    /// Colour a keyword: a block's or a decoration's as a keyword, `and`, `or`, `not`, `!` and
    /// `time` as operators.
    fn visit_keyword(&mut self, node: &dyn Keyword) {
        let role = match node.keyword() {
            ParseKeyword::Begin
            | ParseKeyword::Builtin
            | ParseKeyword::Case
            | ParseKeyword::Command
            | ParseKeyword::Else
            | ParseKeyword::End
            | ParseKeyword::Exec
            | ParseKeyword::For
            | ParseKeyword::Function
            | ParseKeyword::If
            | ParseKeyword::In
            | ParseKeyword::Switch
            | ParseKeyword::While => HighlightRole::Keyword,
            ParseKeyword::And
            | ParseKeyword::Or
            | ParseKeyword::Not
            | ParseKeyword::Exclam
            | ParseKeyword::Time => HighlightRole::Operat,
            ParseKeyword::None => HighlightRole::Normal,
        };
        self.colour_node(node.as_node(), HighlightSpec::with_fg(role));
    }

    /// Colour a token: an end, a pipe or `&` as a statement's terminator, braces as keywords,
    /// `&&` and `||` as operators, and a string -- a `for`'s variable, a function's name, which
    /// no other visit colours -- as a parameter.
    fn visit_token(&mut self, token: &dyn Token) {
        let role = match token.token_type() {
            ParseTokenType::End | ParseTokenType::Pipe | ParseTokenType::Background => {
                HighlightRole::StatementTerminator
            }
            ParseTokenType::LeftBrace | ParseTokenType::RightBrace => HighlightRole::Keyword,
            ParseTokenType::AndAnd | ParseTokenType::OrOr => HighlightRole::Operat,
            ParseTokenType::String => HighlightRole::Param,
            _ => HighlightRole::Normal,
        };
        self.colour_node(token.as_node(), HighlightSpec::with_fg(role));
    }

    /// Colour an argument -- of `cd` where `command_is_cd` -- and mark it a valid path where it
    /// names one: an existing file, or for `cd` a directory, a prefix of one at the cursor; a
    /// `cd` argument that is neither one of its options nor a directory is an error.
    fn visit_argument(&mut self, argument: &Argument, command_is_cd: bool, options_allowed: bool) {
        self.colour_as_argument(argument, options_allowed);
        if !self.io_still_ok() {
            return;
        }

        let source_range = argument.source_range();
        let is_prefix = self
            .cursor
            .is_some_and(|cursor| source_range.contains_inclusive(cursor));
        let token = argument.source(self.buff).to_owned();
        let test_result = if !command_is_cd {
            Ok(IsFile(self.file_tester.test_path(&token, is_prefix)))
        } else if is_cd_option(&token) {
            Ok(IsFile(false))
        } else {
            self.file_tester.test_cd_path(&token, is_prefix)
        };
        match test_result {
            Ok(IsFile(false)) => (),
            Ok(IsFile(true)) => {
                for colour in &mut self.colours[source_range.as_usize()] {
                    colour.valid_path = true;
                }
            }
            Err(_) => self.colour_node(argument, HighlightSpec::with_fg(HighlightRole::Error)),
        }
    }

    /// Colour a redirection: its operator, and its target as valid where it is an existing
    /// file, as a redirection where it may be written or read, as an error where it may not (a
    /// file that does not exist to read, a directory, a descriptor that is no number); a target
    /// with a command substitution or a variable the line defines is taken as valid. An
    /// operator that reads as no valid redirection makes the whole an error.
    fn visit_redirection(&mut self, redirection: &Redirection) {
        let oper = match PipeOrRedir::try_from(redirection.oper.source(self.buff)) {
            Ok(oper) if oper.is_valid() => oper,
            // It may have been read as a redirection and yet be invalid (`9999999999999>&1`).
            _ => {
                self.colour_node(redirection, HighlightSpec::with_fg(HighlightRole::Error));
                return;
            }
        };
        let target = redirection.target.source(self.buff).to_owned();

        self.colour_node(
            &redirection.oper,
            HighlightSpec::with_fg(HighlightRole::Redirection),
        );

        // A target with a command substitution is no file to check without running it.
        if has_cmdsub(&target) {
            self.colour_as_argument(&redirection.target, true);
            return;
        }
        let (role, file_exists) =
            if !self.io_still_ok() || contains_pending_variable(&self.pending_variables, &target) {
                (HighlightRole::Redirection, false)
            } else if let Ok(IsFile(file_exists)) =
                self.file_tester.test_redirection_target(&target, oper.mode)
            {
                (HighlightRole::Redirection, file_exists)
            } else {
                (HighlightRole::Error, false)
            };
        self.colour_node(&redirection.target, HighlightSpec::with_fg(role));
        if file_exists {
            for colour in &mut self.colours[redirection.target.source_range().as_usize()] {
                colour.valid_path = true;
            }
        }
    }

    /// Colour a variable override `name=value` as an argument with its `=` as an operator, and
    /// note the variable as one the line defines.
    fn visit_variable_assignment(&mut self, assignment: &VariableAssignment) {
        self.colour_as_argument(assignment, true);
        if let Some(offset) = variable_assignment_equals_pos(assignment.source(self.buff)) {
            let equals = assignment.source_range().start() + offset;
            self.colours[equals] = HighlightSpec::with_fg(HighlightRole::Operat);
            self.pending_variables
                .push(&assignment.source(self.buff)[..offset]);
        }
    }

    /// Colour a statement's end, a semicolon or a newline.
    fn visit_semi_nl(&mut self, node: &dyn Node) {
        self.colour_node(
            node,
            HighlightSpec::with_fg(HighlightRole::StatementTerminator),
        );
    }

    /// The role of a statement's command and the command as expanded (empty where it was not
    /// expanded): a command with a command substitution that has no `$` is an error; one with a
    /// substitution, an override's `=` or no input and output allowed is taken as a command;
    /// another is expanded and found as [`command_role`] finds it, an error where it does not
    /// expand or is found nowhere.
    fn statement_command_role(
        &mut self,
        statement: &DecoratedStatement,
    ) -> (WString, HighlightRole) {
        let command = statement.command.source(self.buff);
        if has_cmdsub_without_dollar(command) {
            return (WString::new(), HighlightRole::Error);
        }
        // A command substitution cannot be checked without running it: it is taken as valid.
        if !self.io_still_ok()
            || variable_assignment_equals_pos(command).is_some()
            || has_cmdsub(command)
        {
            return (WString::new(), HighlightRole::Command);
        }
        let Some(expanded) =
            statement_get_expanded_command(self.buff, statement, self.file_tester.ctx)
        else {
            return (WString::new(), HighlightRole::Error);
        };
        let role = if has_expand_reserved(&expanded) {
            None
        } else {
            command_role(
                &expanded,
                statement.decoration(),
                self.working_directory,
                self.ctx().vars(),
            )
        };
        (expanded, role.unwrap_or(HighlightRole::Error))
    }

    /// Colour a plain statement: its decoration, its command, and its arguments and
    /// redirections -- `cd`'s arguments as directories, options until a `--` and parameters
    /// after it, and the first argument of `set` that is a variable's name noted as a variable
    /// the line defines.
    fn visit_decorated_statement(&mut self, statement: &DecoratedStatement) {
        if let Some(decoration) = statement.opt_decoration.as_ref() {
            self.visit_keyword(&decoration.keyword);
            if let Some(separator) = &decoration.separator {
                self.colour_node(separator, HighlightSpec::with_fg(HighlightRole::Option));
            }
        }

        // A statement with no command, as a decoration alone, has nothing more to colour.
        if statement.command.try_source_range().is_none() {
            return;
        }
        let (expanded_command, role) = self.statement_command_role(statement);
        if role == HighlightRole::Error {
            self.colour_node(&statement.command, HighlightSpec::with_fg(role));
        } else {
            self.colour_command(&statement.command, role);
        }

        let is_cd = is_veritable_cd(&expanded_command);
        let mut is_set = expanded_command == "set";
        let mut have_dashdash = false;
        for argument_or_redirection in &statement.args_or_redirs {
            if !argument_or_redirection.is_argument() {
                self.visit_redirection(argument_or_redirection.redirection());
                continue;
            }
            let argument = argument_or_redirection.argument();
            let text = argument.source(self.buff);
            if is_set && valid_var_name(text) {
                self.pending_variables.push(text);
                is_set = false;
            }
            self.visit_argument(argument, is_cd, !have_dashdash);
            if text == "--" {
                have_dashdash = true;
            }
        }
    }

    /// Colour a block: its header, its redirections, its jobs -- with a `for`'s variable noted
    /// as one the line defines while within it -- and its `end`.
    fn visit_block_statement(&mut self, block: &BlockStatement) {
        match &block.header {
            BlockStatementHeader::For(node) => self.visit(node),
            BlockStatementHeader::While(node) => self.visit(node),
            BlockStatementHeader::Function(node) => self.visit(node),
            BlockStatementHeader::Begin(node) => self.visit(node),
        }
        self.visit(&block.args_or_redirs);
        let pending_variables_count = self.pending_variables.len();
        if let BlockStatementHeader::For(header) = &block.header {
            self.pending_variables
                .push(header.var_name.source(self.buff));
        }
        self.visit(&block.jobs);
        self.visit(&block.end);
        self.pending_variables.truncate(pending_variables_count);
    }

    /// Colour a brace block: its braces, its redirections and its jobs.
    fn visit_brace_statement(&mut self, brace_statement: &BraceStatement) {
        self.visit(&brace_statement.left_brace);
        self.visit(&brace_statement.args_or_redirs);
        self.visit(&brace_statement.jobs);
        self.visit(&brace_statement.right_brace);
    }
}

/// Whether `text` holds a command substitution, closed or not.
fn has_cmdsub(text: &wstr) -> bool {
    let mut cursor = 0;
    matches!(
        locate_cmdsubst_range(text, &mut cursor, true, None, None),
        Ok(Some(_))
    )
}

/// Whether `text` holds a command substitution written without `$`, `(...)`, which a command's
/// name may not.
fn has_cmdsub_without_dollar(text: &wstr) -> bool {
    let mut cursor = 0;
    let mut is_quoted = false;
    loop {
        let mut has_dollar = false;
        match locate_cmdsubst_range(
            text,
            &mut cursor,
            true,
            Some(&mut is_quoted),
            Some(&mut has_dollar),
        ) {
            Err(()) | Ok(None) => return false,
            Ok(Some(_)) if !has_dollar => return true,
            Ok(Some(_)) => {}
        }
    }
}

/// Whether `haystack` expands one of `pending_variables` as a whole name: `$name` not followed
/// by a character a name may hold.
fn contains_pending_variable(pending_variables: &[&wstr], haystack: &wstr) -> bool {
    let characters = haystack.as_char_slice();
    pending_variables.iter().any(|name| {
        let name = name.as_char_slice();
        // An empty name is no variable's: `set` and `for` name none such.
        !name.is_empty()
            && characters
                .windows(name.len())
                .enumerate()
                .any(|(position, window)| {
                    window == name
                        && position > 0
                        && characters[position - 1] == '$'
                        && !characters
                            .get(position + name.len())
                            .is_some_and(|&next| valid_var_name_char(next))
                })
    })
}

impl<'a> NodeVisitor<'a> for Highlighter<'_, '_, '_> {
    fn visit(&mut self, node: &'a dyn Node) {
        if let Some(keyword) = node.as_keyword() {
            self.visit_keyword(keyword);
            return;
        }
        if let Some(token) = node.as_token() {
            if token.token_type() == ParseTokenType::End {
                self.visit_semi_nl(node);
            } else {
                self.visit_token(token);
            }
            return;
        }
        let nests = matches!(
            node.kind(),
            Kind::BlockStatement(_)
                | Kind::BraceStatement(_)
                | Kind::IfStatement(_)
                | Kind::SwitchStatement(_)
                | Kind::NotStatement(_)
        );
        self.depth += usize::from(nests);
        match node.kind() {
            Kind::Argument(node) => self.visit_argument(node, false, true),
            Kind::Redirection(node) => self.visit_redirection(node),
            Kind::VariableAssignment(node) => self.visit_variable_assignment(node),
            Kind::DecoratedStatement(node) => self.visit_decorated_statement(node),
            Kind::TimeDecorator(node) => {
                self.visit_keyword(&node.keyword);
                if let Some(separator) = &node.separator {
                    self.colour_node(separator, HighlightSpec::with_fg(HighlightRole::Option));
                }
            }
            Kind::BlockStatement(node) => self.visit_block_statement(node),
            Kind::BraceStatement(node) => self.visit_brace_statement(node),
            _ => self.visit_children(node),
        }
        self.depth -= usize::from(nests);
    }
}

/// The command of the plain statement `statement` of `src`, expanded as a command is (its
/// command substitutions not run), or none where it does not expand.
fn statement_get_expanded_command(
    src: &wstr,
    statement: &ast::DecoratedStatement,
    ctx: &mut OperationContext<'_>,
) -> Option<WString> {
    let command = statement.command.try_source(src)?;
    let mut expanded = WString::new();
    let result = expand_to_command_and_args(command, ctx, &mut expanded, None, None, true, false);
    (result == ExpandResultCode::Ok).then_some(expanded)
}

/// The variable that sets the face of `role`.
fn get_highlight_var_name(role: HighlightRole) -> &'static wstr {
    match role {
        HighlightRole::Normal => L!("fish_color_normal"),
        HighlightRole::Error => L!("fish_color_error"),
        HighlightRole::Command => L!("fish_color_command"),
        HighlightRole::Builtin => L!("fish_color_builtin"),
        HighlightRole::Function => L!("fish_color_function"),
        HighlightRole::Keyword => L!("fish_color_keyword"),
        HighlightRole::StatementTerminator => L!("fish_color_end"),
        HighlightRole::Param => L!("fish_color_param"),
        HighlightRole::Option => L!("fish_color_option"),
        HighlightRole::Comment => L!("fish_color_comment"),
        HighlightRole::SearchMatch => L!("fish_color_search_match"),
        HighlightRole::Operat => L!("fish_color_operator"),
        HighlightRole::Escape => L!("fish_color_escape"),
        HighlightRole::Quote => L!("fish_color_quote"),
        HighlightRole::Redirection => L!("fish_color_redirection"),
        HighlightRole::Autosuggestion => L!("fish_color_autosuggestion"),
        HighlightRole::Selection => L!("fish_color_selection"),
        HighlightRole::PagerProgress => L!("fish_pager_color_progress"),
        HighlightRole::PagerBackground => L!("fish_pager_color_background"),
        HighlightRole::PagerPrefix => L!("fish_pager_color_prefix"),
        HighlightRole::PagerCompletion => L!("fish_pager_color_completion"),
        HighlightRole::PagerDescription => L!("fish_pager_color_description"),
        HighlightRole::PagerSecondaryBackground => L!("fish_pager_color_secondary_background"),
        HighlightRole::PagerSecondaryPrefix => L!("fish_pager_color_secondary_prefix"),
        HighlightRole::PagerSecondaryCompletion => L!("fish_pager_color_secondary_completion"),
        HighlightRole::PagerSecondaryDescription => L!("fish_pager_color_secondary_description"),
        HighlightRole::PagerSelectedBackground => L!("fish_pager_color_selected_background"),
        HighlightRole::PagerSelectedPrefix => L!("fish_pager_color_selected_prefix"),
        HighlightRole::PagerSelectedCompletion => L!("fish_pager_color_selected_completion"),
        HighlightRole::PagerSelectedDescription => L!("fish_pager_color_selected_description"),
    }
}

/// The role whose face `role` takes where its own variable sets none, as
/// `doc_src/interactive.rst` lists them: a builtin, a function and a keyword the command's, an
/// option the parameter's, a secondary or selected pager role the plain one's (the selected
/// background the search match's), every other `fish_color_normal`'s.
fn get_fallback(role: HighlightRole) -> HighlightRole {
    match role {
        HighlightRole::Normal
        | HighlightRole::Error
        | HighlightRole::Command
        | HighlightRole::StatementTerminator
        | HighlightRole::Param
        | HighlightRole::SearchMatch
        | HighlightRole::Comment
        | HighlightRole::Operat
        | HighlightRole::Escape
        | HighlightRole::Quote
        | HighlightRole::Redirection
        | HighlightRole::Autosuggestion
        | HighlightRole::Selection
        | HighlightRole::PagerProgress
        | HighlightRole::PagerBackground
        | HighlightRole::PagerPrefix
        | HighlightRole::PagerCompletion
        | HighlightRole::PagerDescription => HighlightRole::Normal,
        HighlightRole::Builtin | HighlightRole::Function | HighlightRole::Keyword => {
            HighlightRole::Command
        }
        HighlightRole::Option => HighlightRole::Param,
        HighlightRole::PagerSecondaryBackground => HighlightRole::PagerBackground,
        HighlightRole::PagerSecondaryPrefix | HighlightRole::PagerSelectedPrefix => {
            HighlightRole::PagerPrefix
        }
        HighlightRole::PagerSecondaryCompletion | HighlightRole::PagerSelectedCompletion => {
            HighlightRole::PagerCompletion
        }
        HighlightRole::PagerSecondaryDescription | HighlightRole::PagerSelectedDescription => {
            HighlightRole::PagerDescription
        }
        HighlightRole::PagerSelectedBackground => HighlightRole::SearchMatch,
    }
}

/// The role of a character of a command line or of the pager, which sets the face it is drawn
/// in (REQ-SHELL-54).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum HighlightRole {
    /// Text of no other role.
    #[default]
    Normal,
    /// What cannot run as written.
    Error,
    /// A command found in `$PATH`, an abbreviation or a directory to enter.
    Command,
    /// A builtin command.
    Builtin,
    /// A function.
    Function,
    /// A keyword of the language.
    Keyword,
    /// What ends a statement: `;`, a newline, `&`, a pipe.
    StatementTerminator,
    /// A parameter of a command.
    Param,
    /// A parameter beginning with `-`, up to a `--`.
    Option,
    /// A comment.
    Comment,
    /// A match of a history search, and the selected item of the pager.
    SearchMatch,
    /// An operator of an expansion or a combiner.
    Operat,
    /// An escape sequence.
    Escape,
    /// Quoted text.
    Quote,
    /// A redirection.
    Redirection,
    /// An autosuggestion: the proposed rest of a command.
    Autosuggestion,
    /// Text selected in vi's visual mode.
    Selection,

    // The pager's roles; pager.rs relies on their order.
    /// The pager's progress bar.
    PagerProgress,
    /// The background of a pager's line.
    PagerBackground,
    /// The prefix of a completion: what is completed.
    PagerPrefix,
    /// A completion: the proposed rest.
    PagerCompletion,
    /// A completion's description.
    PagerDescription,
    /// The background of every second unselected completion.
    PagerSecondaryBackground,
    /// The prefix of every second unselected completion.
    PagerSecondaryPrefix,
    /// Every second unselected completion.
    PagerSecondaryCompletion,
    /// The description of every second unselected completion.
    PagerSecondaryDescription,
    /// The background of the selected completion.
    PagerSelectedBackground,
    /// The prefix of the selected completion.
    PagerSelectedPrefix,
    /// The selected completion.
    PagerSelectedCompletion,
    /// The description of the selected completion.
    PagerSelectedDescription,
}

impl HighlightRole {
    /// The role's word, as `fish_indent --pygments` writes it: the variant's name in snake
    /// case.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Error => "error",
            Self::Command => "command",
            Self::Builtin => "builtin",
            Self::Function => "function",
            Self::Keyword => "keyword",
            Self::StatementTerminator => "statement_terminator",
            Self::Param => "param",
            Self::Option => "option",
            Self::Comment => "comment",
            Self::SearchMatch => "search_match",
            Self::Operat => "operat",
            Self::Escape => "escape",
            Self::Quote => "quote",
            Self::Redirection => "redirection",
            Self::Autosuggestion => "autosuggestion",
            Self::Selection => "selection",
            Self::PagerProgress => "pager_progress",
            Self::PagerBackground => "pager_background",
            Self::PagerPrefix => "pager_prefix",
            Self::PagerCompletion => "pager_completion",
            Self::PagerDescription => "pager_description",
            Self::PagerSecondaryBackground => "pager_secondary_background",
            Self::PagerSecondaryPrefix => "pager_secondary_prefix",
            Self::PagerSecondaryCompletion => "pager_secondary_completion",
            Self::PagerSecondaryDescription => "pager_secondary_description",
            Self::PagerSelectedBackground => "pager_selected_background",
            Self::PagerSelectedPrefix => "pager_selected_prefix",
            Self::PagerSelectedCompletion => "pager_selected_completion",
            Self::PagerSelectedDescription => "pager_selected_description",
        }
    }
}

impl std::fmt::Display for HighlightRole {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.word())
    }
}

/// How a character is highlighted: the roles of its foreground and its background, and the
/// marks over them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct HighlightSpec {
    /// The role whose face's foreground the character is drawn in.
    pub foreground: HighlightRole,
    /// The role whose face's background the character is drawn on.
    pub background: HighlightRole,
    /// Whether the character is part of a path to an existing file, drawn in the union of its
    /// role's face and `fish_color_valid_path`'s.
    pub valid_path: bool,
    /// Whether the character is underlined, whatever its face says.
    pub force_underline: bool,
}

#[cfg(test)]
mod tests {
    use std::sync::MutexGuard;

    use atomos_aosh_feature_flags::{FeatureFlag, with_overridden_feature};

    use super::{
        HighlightColourResolver, HighlightRole, HighlightSpec, autosuggest_validate_from_history,
        colourise, highlight_and_colourise, highlight_shell,
    };
    use crate::env::{EnvMode, EnvSetMode, EnvVar, EnvVarFlags, Environment as _};
    use crate::highlight::parse_text_face_for_highlight;
    use crate::operation_context::{EXPANSION_LIMIT_BACKGROUND, OperationContext};
    use crate::prelude::*;
    use crate::tests::prelude::*;
    use crate::text_face::{ResettableStyle, TextFace, UnderlineStyle};

    /// A token of a line under test: its text, the highlighting expected of each of its
    /// characters, and whether a space stands before it.
    struct Component<'text> {
        /// The token's text.
        text: &'text str,
        /// The highlighting expected of its characters.
        colour: HighlightSpec,
        /// Whether a space separates it from the token before.
        spaced: bool,
    }

    /// A token a space separates from the one before.
    fn spaced(text: &str, colour: HighlightSpec) -> Component<'_> {
        Component {
            text,
            colour,
            spaced: true,
        }
    }

    /// A token joined to the one before.
    fn joined(text: &str, colour: HighlightSpec) -> Component<'_> {
        Component {
            text,
            colour,
            spaced: false,
        }
    }

    /// The highlighting of a character of role `role` and nothing else.
    fn fg(role: HighlightRole) -> HighlightSpec {
        HighlightSpec::with_fg(role)
    }

    /// The highlighting of a character of role `role` that is part of an existing path.
    fn valid_path(role: HighlightRole) -> HighlightSpec {
        HighlightSpec {
            valid_path: true,
            ..fg(role)
        }
    }

    /// The working directory of the highlighting tests, `test/fish_highlight_test/`, with the
    /// files and directories its lines name and the variables they read; the parser returns to
    /// its former directory when it ends.
    struct Fixture {
        /// The tests that touch the process's directory run one at a time.
        _serial: MutexGuard<'static, ()>,
        /// The parser whose variables the lines are highlighted with.
        test_parser: TestParser,
    }

    impl Fixture {
        fn new() -> Self {
            let serial = serial();
            test_init();
            let mut test_parser = TestParser::new();
            let TestParser {
                parser,
                pushed_dirs,
            } = &mut test_parser;
            parser.pushd(pushed_dirs, "test/fish_highlight_test/");
            std::fs::create_dir_all("dir").unwrap();
            std::fs::create_dir_all("cdpath-entry/dir-in-cdpath").unwrap();
            std::fs::write("foo", []).unwrap();
            std::fs::write("bar", []).unwrap();
            std::fs::write("-filename-starting-with-dash", []).unwrap();
            let vars = parser.vars();
            let local_mode = EnvSetMode::new_at_early_startup(EnvMode::LOCAL);
            vars.set_one(L!("CDPATH"), local_mode, L!("./cdpath-entry").to_owned());
            // `n` and `nv` complete /usr/bin/e to /usr/bin/env.
            vars.set_one(L!("VARIABLE_IN_COMMAND"), local_mode, L!("n").to_owned());
            vars.set_one(L!("VARIABLE_IN_COMMAND2"), local_mode, L!("nv").to_owned());
            Self {
                _serial: serial,
                test_parser,
            }
        }

        /// Highlight the line `components` make, with input and output and the cursor at its
        /// end, and assert each character's highlighting but the spaces'.
        fn assert_highlighted(&self, components: &[Component<'_>]) {
            let mut text = WString::new();
            let mut expected = vec![];
            for component in components {
                if !text.is_empty() && component.spaced {
                    text.push(' ');
                    expected.push(HighlightSpec::new());
                }
                text.push_str(component.text);
                expected.resize(text.len(), component.colour);
            }

            let vars = self.test_parser.vars();
            let mut colours = vec![];
            with_overridden_feature(FeatureFlag::AmpersandNoBgInToken, true, || {
                highlight_shell(
                    &text,
                    &mut colours,
                    &mut OperationContext::background(vars, EXPANSION_LIMIT_BACKGROUND),
                    true,
                    Some(text.len()),
                );
            });
            assert_eq!(colours.len(), expected.len());
            for (index, character) in text.chars().enumerate() {
                if character != ' ' {
                    assert_eq!(
                        colours[index], expected[index],
                        "{text}: at position {index}, character {character}"
                    );
                }
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let TestParser {
                parser,
                pushed_dirs,
            } = &mut self.test_parser;
            parser
                .vars()
                .remove(L!("VARIABLE_IN_COMMAND"), EnvSetMode::default());
            parser
                .vars()
                .remove(L!("VARIABLE_IN_COMMAND2"), EnvSetMode::default());
            parser.popd(pushed_dirs);
        }
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn commands_keywords_and_terminators_take_their_roles() {
        use HighlightRole::{Builtin, Command, Error, Keyword, Param, StatementTerminator};
        let fixture = Fixture::new();
        fixture.assert_highlighted(&[
            spaced("echo", fg(Builtin)),
            spaced("./foo", valid_path(Param)),
            spaced("&", fg(StatementTerminator)),
        ]);
        fixture.assert_highlighted(&[
            spaced("command", fg(Keyword)),
            spaced("echo", fg(Command)),
            spaced("abc", fg(Param)),
            spaced("foo", valid_path(Param)),
            spaced("&", fg(StatementTerminator)),
        ]);
        fixture.assert_highlighted(&[
            spaced("echo", fg(Builtin)),
            spaced("foo&bar", fg(Param)),
            joined("foo", fg(Param)),
            spaced("&", fg(StatementTerminator)),
            spaced("echo", fg(Builtin)),
            spaced("&>", fg(HighlightRole::Redirection)),
        ]);
        fixture.assert_highlighted(&[
            spaced("if command", fg(Keyword)),
            spaced("ls", fg(Command)),
            spaced("; ", fg(StatementTerminator)),
            spaced("echo", fg(Builtin)),
            spaced("abc", fg(Param)),
            spaced("; ", fg(StatementTerminator)),
            spaced("/bin/definitely_not_a_command", fg(Error)),
            spaced("; ", fg(StatementTerminator)),
            spaced("end", fg(Keyword)),
        ]);
        fixture.assert_highlighted(&[
            spaced("if", fg(Keyword)),
            spaced("true", fg(Builtin)),
            spaced(";", fg(StatementTerminator)),
            spaced("else", fg(Keyword)),
            spaced("true", fg(Builtin)),
            spaced(";", fg(StatementTerminator)),
            spaced("end", fg(Keyword)),
        ]);
        fixture.assert_highlighted(&[
            spaced("end", fg(Error)),
            spaced(";", fg(StatementTerminator)),
            spaced("if", fg(Keyword)),
            spaced("end", fg(Error)),
        ]);
        fixture.assert_highlighted(&[
            spaced("for", fg(Keyword)),
            spaced("i", fg(Param)),
            spaced("in", fg(Keyword)),
            spaced("1 2 3", fg(Param)),
            spaced(";", fg(StatementTerminator)),
            spaced("end", fg(Keyword)),
        ]);
        fixture.assert_highlighted(&[
            spaced("cat", fg(Command)),
            spaced("/dev/null", valid_path(Param)),
            spaced("|", fg(StatementTerminator)),
            spaced("cat", fg(Command)),
            spaced("2>", fg(HighlightRole::Redirection)),
        ]);
        fixture.assert_highlighted(&[
            spaced("false", fg(Builtin)),
            spaced("&|", fg(StatementTerminator)),
            spaced("true", fg(Builtin)),
        ]);
        fixture.assert_highlighted(&[
            spaced("echo", fg(Builtin)),
            spaced("stuff", fg(Param)),
            spaced("# comment", fg(HighlightRole::Comment)),
        ]);
        fixture.assert_highlighted(&[spaced(">", fg(Error)), spaced("echo", fg(Error))]);
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn combiners_decorations_and_options_take_their_roles() {
        use HighlightRole::{
            Builtin, Command, Keyword, Operat, Option, Param, StatementTerminator,
        };
        let fixture = Fixture::new();
        fixture.assert_highlighted(&[
            spaced("if", fg(Keyword)),
            spaced("true", fg(Builtin)),
            spaced("&&", fg(Operat)),
            spaced("false", fg(Builtin)),
            spaced(";", fg(StatementTerminator)),
            spaced("or", fg(Operat)),
            spaced("false", fg(Builtin)),
            spaced("||", fg(Operat)),
            spaced("true", fg(Builtin)),
            spaced(";", fg(StatementTerminator)),
            spaced("and", fg(Operat)),
            spaced("not", fg(Operat)),
            spaced("!", fg(Operat)),
            spaced("true", fg(Builtin)),
            spaced(";", fg(StatementTerminator)),
            spaced("end", fg(Keyword)),
        ]);
        fixture.assert_highlighted(&[
            spaced("echo", fg(Builtin)),
            spaced("--", fg(Option)),
            spaced("-s", fg(Param)),
        ]);
        for decorator in ["command", "exec"] {
            fixture.assert_highlighted(&[
                spaced(decorator, fg(Keyword)),
                spaced("--", fg(Option)),
                spaced("/bin/cat", fg(Command)),
                spaced("-n", fg(Option)),
                spaced("--", fg(Option)),
                spaced("-s", fg(Param)),
            ]);
        }
        for (decorator, role) in [("builtin", Keyword), ("time", Operat)] {
            fixture.assert_highlighted(&[
                spaced(decorator, fg(role)),
                spaced("--", fg(Option)),
                spaced("echo", fg(Builtin)),
                spaced("-n", fg(Option)),
            ]);
        }
        fixture.assert_highlighted(&[
            spaced("not", fg(Operat)),
            spaced("time", fg(Operat)),
            spaced("--", fg(Option)),
            spaced("{", fg(Keyword)),
            spaced("echo", fg(Builtin)),
            spaced("}", fg(Keyword)),
        ]);
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn cd_arguments_are_directories_or_errors() {
        use HighlightRole::{Builtin, Error, Option, Param};
        let fixture = Fixture::new();
        fixture.assert_highlighted(&[spaced("cd", fg(Builtin)), spaced("dir", valid_path(Param))]);
        fixture.assert_highlighted(&[spaced("cd", fg(Builtin)), spaced("foo", fg(Error))]);
        fixture.assert_highlighted(&[
            spaced("cd", fg(Builtin)),
            spaced("--help", fg(Option)),
            spaced("-h", fg(Option)),
            spaced("definitely_not_a_directory", fg(Error)),
        ]);
        fixture.assert_highlighted(&[
            spaced("cd", fg(Builtin)),
            spaced("--logical", fg(Option)),
            spaced("still_definitely_not_a_directory", fg(Error)),
        ]);
        fixture.assert_highlighted(&[
            spaced("cd", fg(Builtin)),
            spaced("dir-in-cdpath", valid_path(Param)),
        ]);
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn command_substitutions_are_highlighted_within() {
        use HighlightRole::{
            Builtin, Command, Error, Function, Operat, Option, Param, Quote, StatementTerminator,
        };
        let fixture = Fixture::new();
        fixture.assert_highlighted(&[
            spaced("echo", fg(Builtin)),
            spaced("param1", fg(Param)),
            spaced("-l", fg(Option)),
            spaced("--", fg(Option)),
            spaced("-l", fg(Param)),
            spaced("(", fg(Operat)),
            spaced("ls", fg(Function)),
            spaced("-l", fg(Option)),
            spaced("--", fg(Option)),
            spaced("-l", fg(Param)),
            spaced("param2", fg(Param)),
            spaced(")", fg(Operat)),
            spaced("|", fg(StatementTerminator)),
            spaced("cat", fg(Command)),
        ]);
        fixture.assert_highlighted(&[
            spaced("true", fg(Builtin)),
            spaced("$(", fg(Operat)),
            spaced("true", fg(Builtin)),
            spaced(")", fg(Operat)),
        ]);
        fixture.assert_highlighted(&[
            spaced("true", fg(Builtin)),
            spaced("\"before", fg(Quote)),
            spaced("$(", fg(Operat)),
            spaced("true", fg(Builtin)),
            spaced("param1", fg(Param)),
            spaced(")", fg(Operat)),
            spaced("after\"", fg(Quote)),
            spaced("param2", fg(Param)),
        ]);
        fixture.assert_highlighted(&[
            spaced("true", fg(Builtin)),
            spaced("\"", fg(Error)),
            spaced("unclosed quote", fg(Quote)),
            spaced("$(", fg(Operat)),
            spaced("true", fg(Builtin)),
            spaced(")", fg(Operat)),
        ]);
        fixture.assert_highlighted(&[
            spaced("$(", fg(Operat)),
            spaced("true", fg(Builtin)),
            spaced(")", fg(Operat)),
        ]);
        fixture.assert_highlighted(&[
            spaced("(", fg(Error)),
            spaced("true", fg(Error)),
            spaced(")", fg(Error)),
        ]);
        fixture.assert_highlighted(&[spaced("$(echo echo)(echo invalid)", fg(Error))]);
        fixture.assert_highlighted(&[spaced("echo", fg(Builtin)), spaced(")", fg(Error))]);
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn redirection_targets_are_checked_as_files() {
        use HighlightRole::{Builtin, Error, Operat, Param, Redirection};
        let fixture = Fixture::new();
        fixture.assert_highlighted(&[
            spaced("echo", fg(Builtin)),
            spaced("param1", fg(Param)),
            // Input from a readable file.
            spaced("<", fg(Redirection)),
            spaced("/dev/null", valid_path(Redirection)),
            // Output to a valid descriptor.
            spaced("1>&2", fg(Redirection)),
            // Output to an invalid descriptor.
            spaced("2>&", fg(Redirection)),
            joined("LO", fg(Error)),
            // A parameter, no redirection.
            spaced("test/blah", fg(Param)),
            // Input from a directory.
            spaced("<", fg(Redirection)),
            spaced("test/", fg(Error)),
            // Output to a path whose directory does not exist.
            spaced("3>", fg(Redirection)),
            spaced("/not/a/valid/path/nope", fg(Error)),
            // Output to a directory.
            spaced("3>", fg(Redirection)),
            spaced("test/nope/", fg(Error)),
            // Descriptors beyond the range of one.
            spaced("99999999999999999999>&2", fg(Error)),
            spaced("2>&", fg(Redirection)),
            joined("99999999999999999999", fg(Error)),
            // Output to a target with a command substitution.
            spaced("4>", fg(Redirection)),
            spaced("(", fg(Operat)),
            spaced("echo", fg(Builtin)),
            spaced("test/somewhere", fg(Param)),
            spaced(")", fg(Operat)),
            spaced("param2", fg(Param)),
        ]);
        fixture.assert_highlighted(&[
            spaced("echo", fg(Builtin)),
            spaced(">", fg(Redirection)),
            spaced("-no-such-file", fg(Redirection)),
            spaced(">", fg(Redirection)),
            spaced("-filename-starting-with-dash", valid_path(Redirection)),
        ]);
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn redirections_to_variables_the_line_defines_are_valid() {
        use HighlightRole::{
            Builtin, Error, Keyword, Operat, Param, Redirection, StatementTerminator,
        };
        let fixture = Fixture::new();
        fixture.assert_highlighted(&[
            spaced("for", fg(Keyword)),
            spaced("x", fg(Param)),
            spaced("in", fg(Keyword)),
            spaced("set-by-for-1", fg(Param)),
            spaced("set-by-for-2", fg(Param)),
            spaced(";", fg(StatementTerminator)),
            spaced("echo", fg(Builtin)),
            spaced(">", fg(Redirection)),
            spaced("$x", fg(Redirection)),
            spaced(";", fg(StatementTerminator)),
            spaced("end", fg(Keyword)),
        ]);
        fixture.assert_highlighted(&[
            spaced("set", fg(Builtin)),
            spaced("x", fg(Param)),
            spaced("set-by-set", fg(Param)),
            spaced(";", fg(StatementTerminator)),
            spaced("echo", fg(Builtin)),
            spaced(">", fg(Redirection)),
            spaced("$x", fg(Redirection)),
            spaced("2>", fg(Redirection)),
            spaced("$totally_not_x", fg(Error)),
            spaced("<", fg(Redirection)),
            spaced("$x_but_its_an_impostor", fg(Error)),
        ]);
        fixture.assert_highlighted(&[
            spaced("x", fg(Param)),
            joined("=", fg(Operat)),
            joined("set-by-variable-override", fg(Param)),
            spaced("echo", fg(Builtin)),
            spaced(">", fg(Redirection)),
            spaced("$x", fg(Redirection)),
        ]);
        fixture.assert_highlighted(&[
            spaced("HOME", fg(Param)),
            joined("=", fg(Operat)),
            joined(".", fg(Param)),
            spaced("VAR1", fg(Param)),
            joined("=", fg(Operat)),
            joined("VAL1", fg(Param)),
            spaced("VAR", fg(Param)),
            joined("=", fg(Operat)),
            spaced("false", fg(Builtin)),
            spaced("|&", fg(StatementTerminator)),
            spaced("true", fg(Builtin)),
            spaced("stuff", fg(Param)),
        ]);
        fixture.assert_highlighted(&[spaced("a", fg(Param)), joined("=", fg(Operat))]);
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn quotes_and_variables_take_their_roles() {
        use HighlightRole::{Builtin, Error, Operat, Param, Quote};
        let fixture = Fixture::new();
        fixture.assert_highlighted(&[
            spaced("echo", fg(Builtin)),
            spaced("'", fg(Error)),
            spaced("single_quote", fg(Quote)),
            spaced("$stuff", fg(Quote)),
        ]);
        fixture.assert_highlighted(&[
            spaced("echo", fg(Builtin)),
            spaced("\"", fg(Error)),
            spaced("double_quote", fg(Quote)),
            spaced("$stuff", fg(Operat)),
        ]);
        fixture.assert_highlighted(&[
            spaced("echo", fg(Builtin)),
            spaced("$foo", fg(Operat)),
            spaced("\"", fg(Quote)),
            spaced("$bar", fg(Operat)),
            spaced("\"", fg(Quote)),
            spaced("$baz[", fg(Operat)),
            spaced("1 2..3", fg(Param)),
            spaced("]", fg(Operat)),
        ]);
        // Two dollar signs take two indices; the third is a parameter.
        fixture.assert_highlighted(&[
            spaced("echo", fg(Builtin)),
            spaced("$$foo[", fg(Operat)),
            spaced("1", fg(Param)),
            spaced("][", fg(Operat)),
            spaced("2", fg(Param)),
            spaced("]", fg(Operat)),
            spaced("[3]", fg(Param)),
        ]);
        fixture.assert_highlighted(&[
            spaced("echo", fg(Builtin)),
            spaced("%self", fg(Operat)),
            spaced("not%self", fg(Param)),
            spaced("self%not", fg(Param)),
        ]);
        // An escaped newline continues a variable's name.
        fixture.assert_highlighted(&[
            spaced("echo", fg(Builtin)),
            spaced("$FISH_\\\n", fg(Operat)),
            joined("VERSION", fg(Operat)),
        ]);
        fixture.assert_highlighted(&[spaced("$EMPTY_VARIABLE", fg(Error))]);
        fixture.assert_highlighted(&[spaced("\"$EMPTY_VARIABLE\"", fg(Error))]);
    }

    /// Verifies: REQ-SHELL-54. Technique: boundary. Oracle: specification.
    #[test]
    fn unicode_escapes_beyond_the_largest_code_point_are_errors() {
        use HighlightRole::{Builtin, Error, Escape};
        let fixture = Fixture::new();
        fixture.assert_highlighted(&[spaced("echo", fg(Builtin)), spaced("\\UFDFD", fg(Escape))]);
        fixture.assert_highlighted(&[spaced("echo", fg(Builtin)), spaced("\\U10FFFF", fg(Escape))]);
        fixture.assert_highlighted(&[spaced("echo", fg(Builtin)), spaced("\\U110000", fg(Error))]);
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn commands_with_expansions_are_found_as_expanded() {
        use HighlightRole::{Command, Operat, Param};
        let fixture = Fixture::new();
        // An overlong path is no file to check, and no failure (fish-shell issue 7837).
        let overlong = "/overlong".repeat(usize::try_from(libc::PATH_MAX).unwrap() / 4);
        fixture.assert_highlighted(&[spaced("touch", fg(Command)), spaced(&overlong, fg(Param))]);
        // /usr/bin/env is found by the wildcard and the variables.
        fixture.assert_highlighted(&[joined("/usr/bin/en", fg(Command)), joined("*", fg(Operat))]);
        fixture.assert_highlighted(&[joined("/usr/bin/e", fg(Command)), joined("*", fg(Operat))]);
        fixture.assert_highlighted(&[
            joined("/usr/bin/e", fg(Command)),
            joined("{$VARIABLE_IN_COMMAND}", fg(Operat)),
            joined("*", fg(Operat)),
        ]);
        fixture.assert_highlighted(&[
            joined("/usr/bin/e", fg(Command)),
            joined("$VARIABLE_IN_COMMAND2", fg(Operat)),
        ]);
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn trailing_spaces_after_a_command_are_not_underlined() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        let vars = parser.vars();
        vars.set_one(
            L!("fish_color_command"),
            EnvSetMode::new_at_early_startup(EnvMode::LOCAL),
            L!("--underline").to_owned(),
        );

        let text = L!("echo   ").to_owned();
        let mut colours = vec![];
        highlight_shell(
            &text,
            &mut colours,
            &mut OperationContext::background(vars, EXPANSION_LIMIT_BACKGROUND),
            true,
            Some(text.len()),
        );
        assert_eq!(colours.len(), text.len());

        let mut resolver = HighlightColourResolver::new();
        for (index, colour) in colours.iter().enumerate() {
            let expected = if index < 4 {
                ResettableStyle::On(UnderlineStyle::Single)
            } else {
                ResettableStyle::Off
            };
            assert_eq!(
                resolver.resolve_spec(colour, vars).style.underline_style(),
                expected,
                "position {index}"
            );
        }
    }

    /// Verifies: REQ-SHELL-110. Technique: partition. Oracle: specification.
    #[test]
    fn a_keyword_falls_back_on_the_command_face() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        let vars = parser.vars();
        let set = |name: &wstr, value: Vec<WString>| {
            vars.set(name, EnvSetMode::new(EnvMode::LOCAL, false), value);
        };
        set(L!("fish_color_normal"), vec![L!("normal").into()]);
        set(
            L!("fish_color_command"),
            vec![L!("red").into(), L!("--bold").into()],
        );
        set(L!("fish_color_keyword"), vec![L!("--theme=default").into()]);

        let face = HighlightColourResolver::resolve_spec_uncached(
            HighlightSpec::with_both(HighlightRole::Keyword),
            vars,
        );
        let command_face =
            parse_text_face_for_highlight(&vars.get(L!("fish_color_command")).unwrap()).unwrap();
        assert_eq!(face, command_face);
    }

    /// Verifies: REQ-SHELL-110. Technique: partition. Oracle: specification.
    #[test]
    fn every_option_of_a_face_sets_the_whole_face() {
        for value in [
            "--reset",
            "normal",
            "green",
            "--foreground=normal",
            "--foreground=green",
            "--background=normal",
            "--background=green",
            "--underline-color=normal",
            "--underline-color=green",
            "--italics",
            "--italics=off",
            "--reverse",
            "--reverse=off",
            "--strikethrough",
            "--strikethrough=off",
            "--underline",
            "--underline=off",
        ] {
            let var = EnvVar::new_vec(vec![WString::from_str(value)], EnvVarFlags::default());
            let face = parse_text_face_for_highlight(&var);
            assert!(face.is_some_and(TextFace::all_set), "{value} => {face:?}");
        }
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn escapes_take_the_escape_role_and_bad_ones_the_error_role() {
        use HighlightRole::{Builtin, Error, Escape, Operat, Param};
        let fixture = Fixture::new();
        for components in [
            // Hexadecimal: two digits at most.
            vec![
                spaced("echo", fg(Builtin)),
                spaced("\\x41", fg(Escape)),
                spaced("\\xFF", fg(Escape)),
                joined("F", fg(Param)),
            ],
            vec![spaced("echo", fg(Builtin)), spaced("\\u00e9", fg(Escape))],
            // Octal: three digits at most, up to the largest ASCII character.
            vec![
                spaced("echo", fg(Builtin)),
                spaced("\\101", fg(Escape)),
                spaced("\\777", fg(Error)),
            ],
            // A control character's escape takes the `c`.
            vec![
                spaced("echo", fg(Builtin)),
                spaced("\\c", fg(Escape)),
                joined("A", fg(Param)),
            ],
            // `\~` and `\%` are escapes at the token's start alone.
            vec![
                spaced("echo", fg(Builtin)),
                spaced("\\~", fg(Escape)),
                joined("a", fg(Param)),
                spaced("a\\~", fg(Param)),
                spaced("\\%", fg(Escape)),
                spaced("a\\%", fg(Param)),
            ],
            // `\,` is an escape inside a brace list alone.
            vec![
                spaced("echo", fg(Builtin)),
                spaced("{", fg(Operat)),
                joined("a", fg(Param)),
                joined("\\,", fg(Escape)),
                joined("b", fg(Param)),
                joined(",", fg(Operat)),
                joined("c", fg(Param)),
                joined("}", fg(Operat)),
                spaced("a\\,b", fg(Param)),
            ],
            // An escape of no meaning is a parameter's character.
            vec![spaced("echo", fg(Builtin)), spaced("\\q", fg(Param))],
            vec![spaced("echo", fg(Builtin)), spaced("\\n\\$", fg(Escape))],
            // A backslash that ends the line escapes nothing.
            vec![
                spaced("echo", fg(Builtin)),
                spaced("a", fg(Param)),
                joined("\\", fg(Error)),
            ],
        ] {
            fixture.assert_highlighted(&components);
        }
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn escapes_inside_quotes_are_the_quotes_own() {
        use HighlightRole::{Builtin, Error, Escape, Operat, Param, Quote};
        let fixture = Fixture::new();
        fixture.assert_highlighted(&[
            spaced("echo", fg(Builtin)),
            spaced("'a", fg(Quote)),
            joined("\\'", fg(Escape)),
            joined("b", fg(Quote)),
            joined("\\\\", fg(Escape)),
            joined("\\n'", fg(Quote)),
        ]);
        fixture.assert_highlighted(&[
            spaced("echo", fg(Builtin)),
            spaced("\"a", fg(Quote)),
            joined("\\\"", fg(Escape)),
            joined("\\$", fg(Escape)),
            joined("\\\\", fg(Escape)),
            joined("\\n\"", fg(Quote)),
        ]);
        // An index left open inside double quotes marks the variable and its bracket.
        fixture.assert_highlighted(&[
            spaced("echo", fg(Builtin)),
            spaced("\"", fg(Quote)),
            joined("$foo[", fg(Error)),
            joined("1\"", fg(Quote)),
        ]);
        // A `$` before no name is an error; `$$` expands a variable's value as a name.
        fixture.assert_highlighted(&[
            spaced("echo", fg(Builtin)),
            spaced("$", fg(Error)),
            joined("-", fg(Param)),
            spaced("$$foo", fg(Operat)),
            spaced("~", fg(Operat)),
            joined("/a", fg(Param)),
            spaced("*", fg(Operat)),
        ]);
    }

    /// Verifies: REQ-SHELL-54. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_question_mark_is_a_wildcard_only_without_qmark_noglob() {
        use HighlightRole::{Builtin, Operat, Param};
        let fixture = Fixture::new();
        with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, false, || {
            fixture.assert_highlighted(&[
                spaced("echo", fg(Builtin)),
                spaced("a", fg(Param)),
                joined("?", fg(Operat)),
            ]);
        });
        with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, true, || {
            fixture.assert_highlighted(&[spaced("echo", fg(Builtin)), spaced("a?", fg(Param))]);
        });
    }

    /// Verifies: REQ-SHELL-54. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_decoration_limits_what_a_command_may_be() {
        use HighlightRole::{Builtin, Command, Error, Keyword, StatementTerminator};
        let fixture = Fixture::new();
        // A directory is entered by an implicit `cd`, but not under `command`.
        fixture.assert_highlighted(&[spaced("./dir", fg(Command))]);
        fixture.assert_highlighted(&[spaced("command", fg(Keyword)), spaced("./dir", fg(Error))]);
        // `builtin` names builtins alone.
        fixture.assert_highlighted(&[spaced("builtin", fg(Keyword)), spaced("echo", fg(Builtin))]);
        fixture.assert_highlighted(&[spaced("builtin", fg(Keyword)), spaced("cat", fg(Error))]);
        // A command that does not expand, as a wildcard that matches nothing, is an error, as
        // is one that holds a character the expansion reserves for its own marks.
        fixture.assert_highlighted(&[spaced("definitely_not_here*", fg(Error))]);
        fixture.assert_highlighted(&[spaced("a\u{FDD0}", fg(Error))]);
        // Extra semicolons end nothing and are terminators all the same.
        fixture.assert_highlighted(&[
            spaced("echo", fg(Builtin)),
            joined(";", fg(StatementTerminator)),
            joined(";", fg(StatementTerminator)),
        ]);
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn without_input_and_output_every_command_is_taken_as_valid() {
        let _serial = serial();
        test_init();
        let parser = TestParser::new();
        let text = L!("definitely_not_a_command arg");
        let mut colours = vec![];
        highlight_shell(
            text,
            &mut colours,
            &mut OperationContext::background(parser.vars(), EXPANSION_LIMIT_BACKGROUND),
            false,
            None,
        );
        assert_eq!(colours[0], fg(HighlightRole::Command));
        assert_eq!(colours[text.len() - 1], fg(HighlightRole::Param));
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn a_cancelled_highlighting_colours_no_comment() {
        let _serial = serial();
        test_init();
        let parser = TestParser::new();
        let text = L!("echo # comment");
        let mut colours = vec![];
        highlight_shell(
            text,
            &mut colours,
            &mut OperationContext::background_with_cancel_checker(
                parser.vars(),
                Box::new(|| true),
                EXPANSION_LIMIT_BACKGROUND,
            ),
            true,
            None,
        );
        assert_eq!(colours.len(), text.len());
        assert_ne!(colours[text.len() - 1], fg(HighlightRole::Comment));
    }

    /// Verifies: REQ-SHELL-54, REQ-SHELL-110. Technique: partition. Oracle: specification.
    #[test]
    fn a_coloured_line_draws_each_role_in_its_face() {
        let _serial = serial();
        test_init();
        let parser = TestParser::new();
        let vars = parser.vars();
        vars.set_one(
            L!("fish_color_command"),
            EnvSetMode::new_at_early_startup(EnvMode::LOCAL),
            L!("red").to_owned(),
        );
        // ECMA-48: SGR 31 is a red foreground, SGR 39 the default one.
        let coloured = highlight_and_colourise(
            L!("echo"),
            &mut OperationContext::background(vars, EXPANSION_LIMIT_BACKGROUND),
        );
        assert_eq!(coloured, b"\x1b[31mecho\x1b[39m");
        // A final newline is written after the face is reset.
        let coloured = colourise(L!("ls\n"), &[fg(HighlightRole::Command); 3], vars);
        assert_eq!(coloured, b"\x1b[31mls\x1b[39m\n");
    }

    /// Verifies: REQ-SHELL-110. Technique: decision-table. Oracle: specification.
    #[test]
    fn every_role_is_drawn_from_its_variable_or_its_fallback() {
        use HighlightRole as R;
        let _serial = serial();
        test_init();
        // The variables and the fallbacks `doc_src/interactive.rst` names.
        let table = [
            (R::Normal, "fish_color_normal", R::Normal),
            (R::Error, "fish_color_error", R::Normal),
            (R::Command, "fish_color_command", R::Normal),
            (R::Builtin, "fish_color_builtin", R::Command),
            (R::Function, "fish_color_function", R::Command),
            (R::Keyword, "fish_color_keyword", R::Command),
            (R::StatementTerminator, "fish_color_end", R::Normal),
            (R::Param, "fish_color_param", R::Normal),
            (R::Option, "fish_color_option", R::Param),
            (R::Comment, "fish_color_comment", R::Normal),
            (R::SearchMatch, "fish_color_search_match", R::Normal),
            (R::Operat, "fish_color_operator", R::Normal),
            (R::Escape, "fish_color_escape", R::Normal),
            (R::Quote, "fish_color_quote", R::Normal),
            (R::Redirection, "fish_color_redirection", R::Normal),
            (R::Autosuggestion, "fish_color_autosuggestion", R::Normal),
            (R::Selection, "fish_color_selection", R::Normal),
            (R::PagerProgress, "fish_pager_color_progress", R::Normal),
            (R::PagerBackground, "fish_pager_color_background", R::Normal),
            (R::PagerPrefix, "fish_pager_color_prefix", R::Normal),
            (R::PagerCompletion, "fish_pager_color_completion", R::Normal),
            (
                R::PagerDescription,
                "fish_pager_color_description",
                R::Normal,
            ),
            (
                R::PagerSecondaryBackground,
                "fish_pager_color_secondary_background",
                R::PagerBackground,
            ),
            (
                R::PagerSecondaryPrefix,
                "fish_pager_color_secondary_prefix",
                R::PagerPrefix,
            ),
            (
                R::PagerSecondaryCompletion,
                "fish_pager_color_secondary_completion",
                R::PagerCompletion,
            ),
            (
                R::PagerSecondaryDescription,
                "fish_pager_color_secondary_description",
                R::PagerDescription,
            ),
            (
                R::PagerSelectedBackground,
                "fish_pager_color_selected_background",
                R::SearchMatch,
            ),
            (
                R::PagerSelectedPrefix,
                "fish_pager_color_selected_prefix",
                R::PagerPrefix,
            ),
            (
                R::PagerSelectedCompletion,
                "fish_pager_color_selected_completion",
                R::PagerCompletion,
            ),
            (
                R::PagerSelectedDescription,
                "fish_pager_color_selected_description",
                R::PagerDescription,
            ),
        ];
        let variable_of = |role| {
            table
                .iter()
                .find(|(of, _, _)| *of == role)
                .map(|(_, variable, _)| WString::from_str(variable))
                .unwrap()
        };
        let mode = EnvSetMode::new(EnvMode::LOCAL, false);
        for (role, variable, fallback) in table {
            let parser = TestParser::new();
            let vars = parser.vars();
            let resolve = || {
                HighlightColourResolver::resolve_spec_uncached(HighlightSpec::with_fg(role), vars)
            };
            let green = parse_text_face_for_highlight(&EnvVar::new(
                L!("green").to_owned(),
                EnvVarFlags::default(),
            ))
            .unwrap();
            vars.set_one(&variable_of(fallback), mode, L!("green").to_owned());
            assert_eq!(resolve(), green, "{role} falls back on {fallback}");
            vars.set_one(&WString::from_str(variable), mode, L!("blue").to_owned());
            assert_ne!(resolve(), green, "{role} is drawn from {variable}");
            assert_eq!(role.word(), role.to_string());
        }
    }

    /// Verifies: REQ-SHELL-110. Technique: partition. Oracle: specification.
    #[test]
    fn a_valid_path_is_the_union_of_its_face_and_the_valid_path_face() {
        let _serial = serial();
        test_init();
        let parser = TestParser::new();
        let vars = parser.vars();
        let mode = EnvSetMode::new(EnvMode::LOCAL, false);
        let set = |name: &wstr, value: &[&str]| {
            vars.set(
                name,
                mode,
                value.iter().copied().map(WString::from_str).collect(),
            );
        };
        let face = || {
            HighlightColourResolver::new().resolve_spec(
                &HighlightSpec {
                    valid_path: true,
                    ..HighlightSpec::with_fg(HighlightRole::Param)
                },
                vars,
            )
        };
        set(L!("fish_color_param"), &["red", "--italics"]);
        let param = face();

        set(
            L!("fish_color_valid_path"),
            &[
                "--underline",
                "--background=blue",
                "--underline-color=green",
            ],
        );
        let union = face();
        assert_eq!(union.fg, param.fg);
        assert_eq!(union.style.italics, ResettableStyle::On(()));
        assert_eq!(
            union.style.underline_style(),
            ResettableStyle::On(UnderlineStyle::Single)
        );
        assert_ne!(union.bg, param.bg);
        assert_ne!(union.underline_colour, param.underline_colour);

        set(L!("fish_color_valid_path"), &["--reset", "yellow"]);
        let reset = face();
        assert_ne!(reset.fg, param.fg);
        assert_ne!(reset.style.italics, ResettableStyle::On(()));
    }

    /// Verifies: REQ-SHELL-110. Technique: partition. Oracle: specification.
    #[test]
    fn a_background_role_gives_its_background_and_its_reverse_mode_alone() {
        let _serial = serial();
        test_init();
        let parser = TestParser::new();
        let vars = parser.vars();
        let mode = EnvSetMode::new(EnvMode::LOCAL, false);
        vars.set(
            L!("fish_color_search_match"),
            mode,
            vec![
                L!("--background=blue").into(),
                L!("--reverse").into(),
                L!("--bold").into(),
            ],
        );
        vars.set(L!("fish_color_command"), mode, vec![L!("red").into()]);
        let spec = HighlightSpec::with_fg_bg(HighlightRole::Command, HighlightRole::SearchMatch);
        let face = HighlightColourResolver::new().resolve_spec(&spec, vars);
        let search_match = HighlightColourResolver::new()
            .resolve_spec(&HighlightSpec::with_bg(HighlightRole::SearchMatch), vars);
        assert_eq!(face.bg, search_match.bg);
        assert_eq!(face.style.reverse, ResettableStyle::On(()));
        assert!(!face.style.bold);

        // A foreground face that is reversed itself keeps its reverse mode.
        vars.set(
            L!("fish_color_command"),
            mode,
            vec![L!("red").into(), L!("--reverse").into()],
        );
        vars.set(
            L!("fish_color_search_match"),
            mode,
            vec![L!("--reverse=off").into()],
        );
        assert_eq!(
            HighlightColourResolver::new()
                .resolve_spec(&spec, vars)
                .style
                .reverse,
            ResettableStyle::On(())
        );

        // A forced underline underlines whatever the face says.
        let mut underlined = HighlightSpec::new();
        underlined.force_underline = true;
        assert_eq!(
            HighlightColourResolver::new()
                .resolve_spec(&underlined, vars)
                .style
                .underline_style(),
            ResettableStyle::On(UnderlineStyle::Single)
        );
    }

    /// Verifies: REQ-SHELL-112. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_history_suggestion_is_offered_where_it_can_run() {
        let fixture = Fixture::new();
        let vars = fixture.test_parser.vars();
        let working_directory = vars.get_pwd_slash();
        let valid = |line: &str, range: Option<std::ops::Range<usize>>, paths: &[&str]| {
            let line = WString::from_str(line);
            let range = range.unwrap_or(0..line.len());
            let paths: Vec<WString> = paths.iter().copied().map(WString::from_str).collect();
            autosuggest_validate_from_history(
                &line,
                range,
                &paths,
                &working_directory,
                &mut OperationContext::background(vars, EXPANSION_LIMIT_BACKGROUND),
            )
        };
        assert!(valid("cd dir", None, &[]));
        assert!(valid("cd dir-in-cdpath", None, &[]));
        assert!(!valid("cd definitely_not_a_directory", None, &[]));
        assert!(!valid("cd .", None, &[]));
        assert!(valid("cd --help", None, &[]));
        assert!(valid("echo foo", None, &["foo"]));
        assert!(!valid("echo foo", None, &["definitely_not_a_file"]));
        assert!(!valid("definitely_not_a_command", None, &[]));
        assert!(valid("cat foo", None, &[]));
        // A command that does not expand is no plain command: it is valid.
        assert!(valid("definitely_not_here* foo", None, &[]));
        // A suggestion that is no plain command is valid.
        assert!(valid("function f; end", None, &[]));
        // A part of a line is offered from the start of one of its processes alone.
        assert!(valid("echo a; echo b", Some(8..14), &[]));
        assert!(!valid("echo a; echo b", Some(1..6), &[]));
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn spec_constructors_set_the_roles_they_name() {
        let role = HighlightRole::Quote;
        assert_eq!(HighlightSpec::with_fg(role).foreground, role);
        assert_eq!(
            HighlightSpec::with_fg(role).background,
            HighlightRole::Normal
        );
        assert_eq!(HighlightSpec::with_bg(role).background, role);
        assert_eq!(
            HighlightSpec::with_bg(role).foreground,
            HighlightRole::Normal
        );
        assert_eq!(
            HighlightSpec::with_both(role),
            HighlightSpec::with_fg_bg(role, role)
        );
        assert_eq!(HighlightSpec::new(), HighlightSpec::default());
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn blocks_take_their_keywords_and_redirections() {
        use HighlightRole::{Builtin, Keyword, Operat, Param, Redirection, StatementTerminator};
        let fixture = Fixture::new();
        for header in [
            vec![spaced("while", fg(Keyword)), spaced("true", fg(Builtin))],
            vec![spaced("function", fg(Keyword)), spaced("f", fg(Param))],
            vec![spaced("begin", fg(Keyword))],
        ] {
            let mut components = header;
            components.extend([
                joined(";", fg(StatementTerminator)),
                spaced("end", fg(Keyword)),
                spaced(">", fg(Redirection)),
                spaced("/dev/null", valid_path(Redirection)),
            ]);
            fixture.assert_highlighted(&components);
        }
        // `time` without `--`.
        fixture.assert_highlighted(&[spaced("time", fg(Operat)), spaced("echo", fg(Builtin))]);
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn an_abbreviation_in_command_position_is_a_command() {
        use crate::abbrs::{Abbreviation, Position, with_abbrs_mut};
        let fixture = Fixture::new();
        let name = L!("highlight_test_abbreviation");
        with_abbrs_mut(|set| {
            set.add(Abbreviation::new(
                name.to_owned(),
                name.to_owned(),
                L!("echo").to_owned(),
                Position::Command,
                false,
            ));
        });
        fixture.assert_highlighted(&[spaced(
            "highlight_test_abbreviation",
            fg(HighlightRole::Command),
        )]);
        with_abbrs_mut(|set| set.erase(name, &[]));
    }

    /// Verifies: REQ-SHELL-54. Technique: partition. Oracle: specification.
    #[test]
    fn a_token_of_no_role_of_its_own_is_normal_text() {
        let _serial = serial();
        test_init();
        let parser = TestParser::new();
        let mut ctx = OperationContext::background(parser.vars(), EXPANSION_LIMIT_BACKGROUND);
        let text = L!("echo >x");
        let ast = crate::ast::parse(
            text,
            crate::parse_constants::ParseTreeFlags::default(),
            None,
        );
        let statement = ast
            .top()
            .first()
            .unwrap()
            .job
            .statement
            .as_decorated_statement()
            .unwrap();
        let redirection = statement.args_or_redirs.first().unwrap().redirection();
        let working_directory = L!("/");
        let mut highlighter =
            super::Highlighter::new(text, None, &mut ctx, working_directory, false);
        // A redirection's operator is coloured by its redirection; visited alone, as a token, it
        // has no role.
        crate::ast::NodeVisitor::visit(&mut highlighter, &redirection.oper);
        let colours = highlighter.colours;
        assert_eq!(colours[5], HighlightSpec::default());
    }
}

// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/reader.rs`; the tab completion split from
//! the reader, its long functions split into helpers, without `unwrap`, and
//! tested.
//!
//! Tab completion: computing completions and applying one to the command line.

use std::{borrow::Cow, cell::LazyCell, ops::Range};

use atomos_aosh_common::{EscapeFlags, EscapeStringStyle, escape_string, escape_string_with_quote};
use atomos_aosh_wcstringutil::count_preceding_backslashes;
use atomos_aosh_widestring::ELLIPSIS_CHAR;

use super::{CompletionAction, EditableLineTag, PREFIX_MAX_LEN, Reader};
use crate::{
    complete::{
        CompleteFlags, Completion, CompletionList, CompletionRequestOptions, ReplacementScope,
        SuffixType, WantsEscaping, WantsSuffix, WillReplaceToken, complete, sort_and_prioritise,
    },
    editable_line::Edit,
    expand::{self, ExpandFlags, ExpandResultCode, expand_one, expand_string},
    input::ReadlineCmd,
    operation_context::OperationContext,
    pager::SelectionMotion,
    parse_util::{get_cmdsubst_extent, get_token_extent},
    parser::Parser,
    prelude::*,
    signal::signal_check_cancel,
    tokenizer::{quote_end, variable_assignment_equals_pos},
    tty_handoff::get_tty_protocols_active,
    wildcard::wildcard_has,
    wutil::wstat,
};

/// Given that the user is tab-completing a token `wc` whose cursor is at `position` in the token,
/// tries expanding it as a wildcard, populating `result` with the expanded string.
///
/// Returns the expansion's result code: `WildcardNoMatch` when the token's
/// current path component holds no wildcard.
pub(super) fn try_expand_wildcard(
    parser: &Parser,
    wc: WString,
    position: usize,
    result: &mut WString,
) -> ExpandResultCode {
    /// When tab-completing with a wildcard, we expand the wildcard up to this many results.
    /// If expansion would exceed this many results, beep and do nothing.
    const TAB_COMPLETE_WILDCARD_MAX_EXPANSION: usize = 256;

    // Hacky from fish-shell issue 8593: only expand if there are wildcards in the "current path
    // component."
    // Find the "current path component" by looking for an unescaped slash before and after
    // our position.
    // This is quite naive; for example it mishandles brackets.
    let is_path_sep =
        |offset| wc.char_at(offset) == '/' && count_preceding_backslashes(&wc, offset) % 2 == 0;

    let mut comp_start = position;
    while comp_start > 0 && !is_path_sep(comp_start - 1) {
        comp_start -= 1;
    }
    let mut comp_end = position;
    while comp_end < wc.len() && !is_path_sep(comp_end) {
        comp_end += 1;
    }
    if !wildcard_has(&wc[comp_start..comp_end]) {
        return ExpandResultCode::WildcardNoMatch;
    }
    result.clear();
    // Have a low limit on the number of matches, otherwise we will overwhelm the command line.
    let ctx = &mut OperationContext::background_with_cancel_checker(
        &parser.variables,
        Box::new(|| signal_check_cancel() != 0),
        TAB_COMPLETE_WILDCARD_MAX_EXPANSION,
    );

    // We do wildcards only.

    let flags = ExpandFlags {
        cmdsubst: expand::CmdsubstMode::Fail,
        skip_variables: true,
        preserve_home_tildes: true,
        ..Default::default()
    };
    let mut expanded = CompletionList::new();
    let ret = expand_string(wc, &mut expanded, flags, ctx, None);
    if ret.result != ExpandResultCode::Ok {
        return ret.result;
    }

    // Insert all matches (escaped) and a trailing space.
    let mut joined = WString::new();
    for r#match in expanded {
        joined.push_utfstr(&if let WantsEscaping::Yes { escape_tildes } =
            r#match.flags.wants_escaping
        {
            escape_string(
                &r#match.completion,
                EscapeStringStyle::Script(EscapeFlags {
                    no_quoted: true,
                    no_tilde: !escape_tildes,
                    ..Default::default()
                }),
            )
        } else {
            r#match.completion
        });
        joined.push(' ');
    }

    *result = joined;
    ExpandResultCode::Ok
}

/// Returns whether the character at `pos` in `s` is backslashed. `pos` may be at the end of
/// the string, which tells whether there is a trailing backslash.
pub(crate) fn is_backslashed(s: &wstr, pos: usize) -> bool {
    // Note that `pos == s.len()` is fine.
    if pos > s.len() {
        return false;
    }

    let mut count = 0;
    for index in (0..pos).rev() {
        if s.as_char_slice()[index] != '\\' {
            break;
        }
        count += 1;
    }

    count % 2 == 1
}

/// Returns the quote character at `pos` in `s`, if there is one there that is
/// not backslashed.
pub(super) fn unescaped_quote(s: &wstr, pos: usize) -> Option<char> {
    let mut result = None;
    if pos < s.len() {
        let c = s.as_char_slice()[pos];
        if matches!(c, '\'' | '"') && !is_backslashed(s, pos) {
            result = Some(c);
        }
    }
    result
}

/// Returns `text` with the line the cursor `inout_cursor_pos` is on replaced by
/// `replacement`, and moves the cursor to the end of the replacement.
pub(super) fn replace_line_at_cursor(
    text: &wstr,
    inout_cursor_pos: &mut usize,
    replacement: &wstr,
) -> WString {
    let cursor = *inout_cursor_pos;
    let start = text[0..cursor]
        .as_char_slice()
        .iter()
        .rposition(|&c| c == '\n')
        .map_or(0, |newline| newline + 1);
    let end = text[cursor..]
        .as_char_slice()
        .iter()
        .position(|&c| c == '\n')
        .map_or(text.len(), |pos| cursor + pos);
    *inout_cursor_pos = start + replacement.len();
    text[..start].to_owned() + replacement + &text[end..]
}

/// Returns the quote left open at the end of the command `cmd_str`, if any.
pub(crate) fn get_quote(cmd_str: &wstr) -> Option<char> {
    let cmd = cmd_str.as_char_slice();
    let mut i = 0;
    while i < cmd.len() {
        if cmd[i] == '\\' {
            i += 1;
            if i == cmd_str.len() {
                return None;
            }
            i += 1;
        } else if cmd[i] == '\'' || cmd[i] == '"' {
            match quote_end(cmd_str, i, cmd[i]) {
                Some(end) => {
                    i = end + 1;
                }
                None => return Some(cmd[i]),
            }
        } else {
            i += 1;
        }
    }
    None
}

/// Applies a completion string. Exposed for testing only.
///
/// Inserts the string `val_str` in `command_line` at the cursor position. The function checks
/// whether the string is quoted or not and correctly escapes the string.
///
/// `flags` describe the completion to insert (see `CompleteFlags`). `inout_cursor_pos` is, on
/// input, the location of the cursor within the command line, and on output the new desired
/// position. `append_only` tells whether the function may only append to the command line, or
/// also modify previous characters; it decides whether the completion goes inside a trailing
/// quote. `is_unique` tells whether this is the only completion, which may then be quoted.
///
/// Returns the completed command line.
///
/// # Panics
///
/// Panics if `flags` replace the whole line and also want escaping, if they complete a variable
/// name before a slash at the cursor, or if they keep the variable override prefix of a token
/// that assigns no variable.
pub fn completion_apply_to_command_line(
    ctx: &mut OperationContext,
    val_str: &wstr,
    flags: CompleteFlags,
    command_line: &wstr,
    inout_cursor_pos: &mut usize,
    append_only: bool,
    is_unique: bool,
) -> WString {
    let cursor_pos = *inout_cursor_pos;

    let suffix_builder = flags.suffix_type().map(|suffix_type| {
        assert!(!suffix_type.for_variable_name || command_line.char_at(cursor_pos) != '/');
        (suffix_type, ' ')
    });
    let have_suffix = command_line.char_at(cursor_pos) == ' ';
    let escape_flags = match flags.wants_escaping {
        WantsEscaping::Yes { escape_tildes } => {
            let mut escape_flags = EscapeFlags::default();
            if append_only || !is_unique || suffix_builder.is_none() {
                escape_flags.no_quoted = true;
            }
            if !escape_tildes {
                escape_flags.no_tilde = true;
            }
            Some(escape_flags)
        }
        WantsEscaping::No => None,
    };
    let keep_variable_override = flags.keep_variable_override_prefix;

    if flags.replaces_line() {
        assert!(escape_flags.is_none(), "unsupported completion flag");
        let cmdsub = get_cmdsubst_extent(command_line, cursor_pos);
        return if command_line[cmdsub.clone()].contains('\n') {
            replace_line_at_cursor(command_line, inout_cursor_pos, val_str)
        } else {
            *inout_cursor_pos = cmdsub.start + val_str.len();
            command_line[..cmdsub.start].to_owned() + val_str + &command_line[cmdsub.end..]
        };
    }

    let application = CompletionApplication {
        val_str,
        command_line,
        cursor_pos,
        suffix_builder,
        have_suffix,
        escape_flags,
    };
    let (result, new_cursor_pos) = if flags.replaces_token() {
        application.replace_token(ctx, keep_variable_override)
    } else {
        application.insert_at_cursor(ctx, append_only)
    };
    *inout_cursor_pos = new_cursor_pos;
    result
}

/// What applying one completion to a command line works from, whether the completion replaces
/// the token at the cursor or is inserted there.
struct CompletionApplication<'a> {
    /// The completion's string.
    val_str: &'a wstr,
    /// The command line the completion is applied to.
    command_line: &'a wstr,
    /// The cursor's position in `command_line` before the completion is applied.
    cursor_pos: usize,
    /// The kind of suffix the completion wants and the suffix character, or `None` for no suffix.
    suffix_builder: Option<(SuffixType, char)>,
    /// Whether a space already follows the cursor.
    have_suffix: bool,
    /// How to escape the completion's string, or `None` to insert it as it is.
    escape_flags: Option<EscapeFlags>,
}

impl CompletionApplication<'_> {
    /// Replaces the token at the cursor by the completion, keeping the token's `NAME=` prefix if
    /// `keep_variable_override`. Returns the new command line and cursor position.
    fn replace_token(
        self,
        ctx: &mut OperationContext,
        keep_variable_override: bool,
    ) -> (WString, usize) {
        let Self {
            val_str,
            command_line,
            cursor_pos,
            mut suffix_builder,
            have_suffix,
            escape_flags,
        } = self;

        if let Some((suffix_type, suffix)) = suffix_builder.as_mut()
            && suffix_type.for_variable_name
        {
            assert!(escape_flags.is_none());
            add_slash_to_directory(ctx, suffix, val_str);
        }
        let mut move_cursor = 0;
        let range = get_token_extent(command_line, cursor_pos).0;

        let mut sb = command_line[..range.start].to_owned();

        if keep_variable_override {
            let tok = &command_line[range.clone()];
            let Some(separator_pos) = variable_assignment_equals_pos(tok) else {
                unreachable!(
                    "the completer keeps the variable override prefix only of a token that \
                     assigns a variable"
                );
            };
            let key = &tok[..=separator_pos];
            sb.push_utfstr(&key);
            move_cursor += key.len();
        }

        if let Some(escape_flags) = escape_flags {
            let escaped = escape_string(val_str, EscapeStringStyle::Script(escape_flags));
            sb.push_utfstr(&escaped);
            move_cursor += escaped.len();
        } else {
            sb.push_utfstr(val_str);
            move_cursor += val_str.len();
        }

        if let Some((_st, suffix)) = suffix_builder {
            if !have_suffix {
                sb.push(suffix);
            }
            move_cursor += 1;
        }
        sb.push_utfstr(&command_line[range.end..]);

        (sb, range.start + move_cursor)
    }

    /// Inserts the completion at the cursor, inside the token's open or trailing quote, unless
    /// `append_only` keeps it out of a trailing quote. Returns the new command line and cursor
    /// position.
    fn insert_at_cursor(self, ctx: &mut OperationContext, append_only: bool) -> (WString, usize) {
        let Self {
            val_str,
            command_line,
            cursor_pos,
            suffix_builder,
            have_suffix,
            escape_flags,
        } = self;
        let token_range = LazyCell::new(|| get_token_extent(command_line, cursor_pos).0);
        let mut back_into_trailing_quote = false;

        let mut quote = None;
        let replaced = if let Some(mut escape_flags) = escape_flags {
            // Find the last quote in the token to complete.
            let mut have_token = false;
            let tok = &token_range;
            if tok.contains(&cursor_pos) || cursor_pos == tok.end {
                quote = get_quote(&command_line[tok.start..cursor_pos]);
                have_token = !tok.is_empty();
            }

            // If the token is reported as unquoted, but ends with a (unescaped) quote, and we can
            // modify the command line, then delete the trailing quote so that we can insert within
            // the quotes instead of after them. See fish-shell issue 552.
            if quote.is_none() && !append_only && cursor_pos > 0 {
                // The entire token is reported as unquoted...see if the last character is an
                // unescaped quote.
                let trailing_quote = unescaped_quote(command_line, cursor_pos - 1);
                if trailing_quote.is_some() {
                    quote = trailing_quote;
                    back_into_trailing_quote = true;
                }
            }

            if have_token {
                escape_flags.no_quoted = true;
            }

            escape_string_with_quote(val_str, quote, escape_flags)
        } else {
            val_str.to_owned()
        };

        // Move the insertion back one character so we enter the terminal quote; it is only taken
        // when the cursor is past the start, so this cannot underflow.
        let insertion_point = if back_into_trailing_quote {
            cursor_pos - 1
        } else {
            cursor_pos
        };

        // Perform the insertion and compute the new location.
        let mut result = command_line.to_owned();
        result.insert_utfstr(insertion_point, &replaced);
        let mut new_cursor_pos =
            insertion_point + replaced.len() + usize::from(back_into_trailing_quote);
        if let Some((suffix_type, mut suffix)) = suffix_builder {
            if suffix_type.for_variable_name {
                add_slash_to_directory(
                    ctx,
                    &mut suffix,
                    &result[token_range.start..new_cursor_pos],
                );
            }
            if suffix != '/'
                && let Some(quote) = quote
                && unescaped_quote(command_line, insertion_point) != Some(quote)
            {
                // This is a quoted parameter, first print a quote.
                result.insert(new_cursor_pos, quote);
                new_cursor_pos += 1;
            }

            if !have_suffix {
                result.insert(new_cursor_pos, suffix);
            }
            new_cursor_pos += 1;
        }
        (result, new_cursor_pos)
    }
}

/// Makes `suffix` a slash if `token` expands to a directory, so that completing a variable whose
/// value is a directory leads on into it.
fn add_slash_to_directory(ctx: &mut OperationContext, suffix: &mut char, token: &wstr) {
    let mut expanded = token.to_owned();
    if expand_one(&mut expanded, ExpandFlags::FAIL_ON_CMDSUBST, ctx, None)
        && wstat(&expanded).is_ok_and(|md| md.is_dir())
    {
        *suffix = '/';
    }
}

/// Returns whether the token `s` can be replaced by a case-insensitive completion with the
/// `flags` given.
///
/// Advanced tokens like those containing `{}`-style expansion cannot at the moment be replaced,
/// other than if the new token is already an exact replacement, for example if the completion
/// does not want escaping.
pub(super) fn reader_can_replace(s: &wstr, flags: CompleteFlags) -> bool {
    if !flags.wants_escaping() {
        return true;
    }

    // Test characters that have a special meaning in any character position.
    !s.chars()
        .any(|c| matches!(c, '$' | '*' | '?' | '(' | '{' | '}' | ')'))
}

impl Reader<'_> {
    /// Computes completions and updates the pager and/or command line as needed.
    pub(super) fn compute_and_apply_completions(&mut self, c: ReadlineCmd) {
        assert!(matches!(
            c,
            ReadlineCmd::Complete | ReadlineCmd::CompleteAndSearch
        ));
        assert!(
            !get_tty_protocols_active(),
            "should not be called with TTY protocols active"
        );

        // Remove a trailing backslash. This may trigger an extra repaint, but this is
        // rare.
        let el = &self.command_line;
        if is_backslashed(el.text(), el.position()) {
            self.delete_char(true);
        }

        // Figure out the extent of the command substitution surrounding the cursor.
        // This is because we only look at the current command substitution to form
        // completions - stuff happening outside of it is not interesting.
        let el = &self.command_line;
        let cmdsub_range = get_cmdsubst_extent(el.text(), el.position());
        let position_in_cmdsub = el.position() - cmdsub_range.start;

        // Figure out the extent of the token within the command substitution. Note we
        // pass cmdsub_begin here, not buff.
        let (mut token_range, _) =
            get_token_extent(&el.text()[cmdsub_range.clone()], position_in_cmdsub);
        let position_in_token = position_in_cmdsub - token_range.start;

        // Hack: the token may extend past the end of the command substitution, e.g. in
        // (echo foo) the last token is 'foo)'. Don't let that happen.
        if token_range.end > cmdsub_range.len() {
            token_range.end = cmdsub_range.len();
        }
        token_range.start += cmdsub_range.start;
        token_range.end += cmdsub_range.start;

        // Check if we have a wildcard within this string; if so we first attempt to expand the
        // wildcard; if that succeeds we don't then apply user completions (fish-shell issue 8593).
        let mut wc_expanded = WString::new();
        match try_expand_wildcard(
            self.parser(),
            self.command_line.text()[token_range.clone()].to_owned(),
            position_in_token,
            &mut wc_expanded,
        ) {
            ExpandResultCode::Error | ExpandResultCode::WildcardNoMatch => {}
            ExpandResultCode::Overflow => {
                // This may come about if we exceeded the max number of matches.
                // Return "success" to suppress normal completions.
                self.flash(token_range);
                return;
            }
            ExpandResultCode::Cancel => {
                // For example, the user hit control-C. Suppress normal completions.
                return;
            }
            ExpandResultCode::Ok => {
                self.rls_mut().completion_action = None;
                self.push_edit(
                    EditableLineTag::Commandline,
                    Edit::new(token_range, wc_expanded),
                );
                return;
            }
        }

        // Construct a copy of the string from the beginning of the command substitution
        // up to the end of the token we're completing.

        let complete_options = CompletionRequestOptions::default();
        // Completions run fish script, which reaches the reader.
        let cmdsub = self.command_line.text()[cmdsub_range.start..token_range.end].to_owned();
        let (mut comp, _needs_load) =
            self.with_parser(|parser| complete(&cmdsub, complete_options, &mut parser.context()));

        let el = &self.command_line;
        // User-supplied completions may have changed the commandline - prevent buffer
        // overflow.
        token_range.start = std::cmp::min(token_range.start, el.text().len());
        token_range.end = std::cmp::min(token_range.end, el.text().len());

        // Munge our completions.
        sort_and_prioritise(&mut comp, complete_options);

        let el = &self.command_line;
        // Record our cycle_command_line.
        self.cycle_command_line = el.text().to_owned();
        self.cycle_cursor_pos = token_range.end;

        let inserted_unique = self.handle_completions(token_range, comp);
        self.rls_mut().completion_action = if inserted_unique {
            Some(CompletionAction::InsertedUnique)
        } else {
            (!self.pager.is_empty()).then_some(CompletionAction::ShownAmbiguous)
        };

        // Show the search field if requested and if we printed a list of completions.
        if c == ReadlineCmd::CompleteAndSearch && !inserted_unique && !self.pager.is_empty() {
            self.pager.set_search_field_shown(true);
            self.select_completion_in_direction(SelectionMotion::Next, false);
        }
    }

    /// Inserts the single completion `c` for the token `tok` at the end of `token_range`, unless
    /// it replaces the token and `tok` cannot be replaced.
    pub(super) fn try_insert(&mut self, c: &Completion, tok: &wstr, token_range: Range<usize>) {
        // If this is a replacement completion, check that we know how to replace it, e.g. that
        // the token doesn't contain evil operators like {}.
        if !c.replaces_token() || reader_can_replace(tok, c.flags) {
            self.completion_insert(
                &c.completion,
                token_range.end,
                c.flags,
                /*is_unique=*/ true,
            );
        }
    }

    /// Handles the list of completions `comp` for the token in `token_range`. This means the
    /// following:
    ///
    /// - If the list is empty, flash the terminal.
    /// - If the list contains one element, write the whole element, and if the element does not end
    ///   on a '/', '@', ':', '.', ',', '-' or a '=', also write a trailing space.
    /// - If the list contains multiple elements, insert their common prefix, if any and display
    ///   the list in the pager.  Depending on terminal size and the length of the list, the
    ///   pager may either show less than a screenful and exit or use an interactive pager to
    ///   allow the user to scroll through the completions.
    ///
    /// Returns `true` if text was inserted into the command line, `false` if not.
    pub(super) fn handle_completions(
        &mut self,
        token_range: Range<usize>,
        mut comp: Vec<Completion>,
    ) -> bool {
        let tok = self.command_line.text()[token_range.clone()].to_owned();

        let will_replace_token = keep_best_completions(&mut comp, &tok);

        let len = comp.len();
        if len == 0 {
            // No suitable completions found, flash screen and return.
            if token_range.is_empty() {
                self.flash(0..self.command_line.len());
            } else {
                self.flash(token_range);
            }
            return false;
        } else if len == 1 {
            // Exactly one suitable completion found - insert it.
            self.try_insert(&comp[0], &tok, token_range);
            return true;
        }

        let mut use_prefix = false;
        let mut common_prefix = L!("");
        let all_matches_exact_or_prefix = comp.iter().all(|c| c.r#match.is_exact_or_prefix());
        assert!(will_replace_token || all_matches_exact_or_prefix);
        if all_matches_exact_or_prefix {
            // Try to find a common prefix to insert among the surviving completions.
            let (shared_prefix, mut flags) = shared_completion_prefix(&comp);
            common_prefix = shared_prefix;

            // Determine if we use the prefix. We use it if it's non-empty and it will actually make
            // the command line longer. It may make the command line longer by virtue of not using
            // REPLACE_TOKEN (so it always appends to the command line), or by virtue of replacing
            // the token but being longer than it.
            use_prefix = common_prefix.len() > if will_replace_token { tok.len() } else { 0 };
            assert!(!use_prefix || !common_prefix.is_empty());

            if use_prefix {
                // More than one completion contributed, so don't insert a space after it.
                flags.wants_suffix = WantsSuffix::No;
                self.completion_insert(
                    common_prefix,
                    token_range.end,
                    flags,
                    /*is_unique=*/ false,
                );
                self.cycle_command_line = self.command_line.text().to_owned();
                self.cycle_cursor_pos = self.command_line.position();
            }
        }

        // Print the completion list.
        let prefix = pager_prefix(tok, common_prefix, will_replace_token, use_prefix, &comp);

        if use_prefix {
            let common_prefix_len = common_prefix.len();
            for c in &mut comp {
                if !c.wants_pager_prefix() {
                    // Keep replacement semantics and the original prefix so these completions can
                    // fix casing when selected.
                    continue;
                }
                c.flags.replaces = None;
                c.completion.replace_range(0..common_prefix_len, L!(""));
            }
        }

        // Update the pager data.
        self.pager.set_prefix(prefix, true);
        self.pager.set_completions(&comp, true);
        // Modify the command line to reflect the new pager.
        self.pager_selection_changed();
        false
    }

    /// Inserts the string `val` at the end of the token, `token_end`, moving the cursor there
    /// first. The function checks whether the string is quoted or not and correctly escapes the
    /// string. `flags` describe the completion to insert (see `CompleteFlags`), and `is_unique`
    /// tells whether it is the only completion.
    pub(super) fn completion_insert(
        &mut self,
        val: &wstr,
        token_end: usize,
        flags: CompleteFlags,
        is_unique: bool,
    ) {
        let (elt, el) = self.active_edit_line();

        // Move the cursor to the end of the token.
        if el.position() != token_end {
            self.update_buff_pos(elt, Some(token_end));
        }

        let (_elt, el) = self.active_edit_line();
        let mut cursor = el.position();
        let new_command_line = completion_apply_to_command_line(
            &mut OperationContext::background_interruptible(self.parser().vars()),
            val,
            flags,
            el.text(),
            &mut cursor,
            /*append_only=*/ false,
            is_unique,
        );
        self.set_buffer_maintaining_pager(&new_command_line, cursor);
    }
}

/// Keeps in `comp` only the completions of the best match rank that can be applied to the token
/// `tok`. Returns whether the completions replace the token: if any of them does not, those that
/// would replace it are made to keep the pager's prefix hidden.
fn keep_best_completions(comp: &mut Vec<Completion>, tok: &wstr) -> bool {
    comp.retain({
        let best_rank = comp.iter().map(Completion::rank).min().unwrap_or(u32::MAX);
        move |c| {
            // Ignore completions with a less suitable match rank than the best.
            assert!(c.rank() >= best_rank);
            c.rank() == best_rank
        }
    });

    // Determine whether we are going to replace the token or not. If any commands of the best
    // rank do not require replacement, then ignore all those that want to use replacement.
    let will_replace_token = comp.iter().all(Completion::replaces_token);

    comp.retain(|c| !c.replaces_token() || reader_can_replace(tok, c.flags));

    if !will_replace_token {
        for c in &mut *comp {
            if c.replaces_token() {
                c.flags.replaces = Some(ReplacementScope::Token(WillReplaceToken {
                    show_pager_prefix: false,
                }));
            }
        }
    }
    will_replace_token
}

/// Returns the prefix shared by the completions in `comp` that want the pager to show it, and the
/// flags of the first of them.
fn shared_completion_prefix(comp: &[Completion]) -> (&wstr, CompleteFlags) {
    let mut common_prefix = L!("");
    let mut flags = CompleteFlags::default();
    let mut first = true;
    for c in comp {
        if !c.wants_pager_prefix() {
            continue;
        }
        if first {
            // First entry, use the whole string.
            common_prefix = &c.completion;
            flags = c.flags;
            first = false;
        } else {
            // Determine the shared prefix length.
            let max = std::cmp::min(common_prefix.len(), c.completion.len());
            let mut index = 0;
            while index < max {
                if common_prefix.as_char_slice()[index] != c.completion.as_char_slice()[index] {
                    break;
                }
                index += 1;
            }

            // The index is now the length of the new common prefix.
            common_prefix = common_prefix.slice_to(index);

            // Early out if we decide there's no common prefix.
            if index == 0 {
                break;
            }
        }
    }
    (common_prefix, flags)
}

/// Returns the prefix the pager shows before the completions `comp`: none where they replace the
/// token `tok` and `common_prefix` is not used, else the token and the prefix, shortened to the
/// last path components after an ellipsis where they are long.
fn pager_prefix(
    tok: WString,
    common_prefix: &wstr,
    will_replace_token: bool,
    use_prefix: bool,
    comp: &[Completion],
) -> Cow<'static, wstr> {
    if will_replace_token && !use_prefix {
        return Cow::Borrowed(L!(""));
    }
    let mut prefix = WString::new();
    let full = if will_replace_token {
        common_prefix.to_owned()
    } else {
        tok + common_prefix
    };
    if full.len() <= PREFIX_MAX_LEN {
        prefix = full;
    } else {
        // Collapse parent directories and append end of string
        prefix.push(ELLIPSIS_CHAR);

        let truncated = &full[full.len() - PREFIX_MAX_LEN..];

        let last_slash = truncated.chars().rposition(|c| c == '/');
        match last_slash {
            None => {
                // No path separators were found in the common prefix, so we can't collapse
                // any further
                prefix.push_utfstr(&truncated);
            }
            Some(last_slash) => {
                let last_component_start = if last_slash + 1 == truncated.len()
                    && comp
                        .iter()
                        .any(|c| c.wants_pager_prefix() && c.completion == common_prefix)
                {
                    let penultimate_slash = truncated[..last_slash].chars().rposition(|c| c == '/');
                    penultimate_slash.unwrap_or_default()
                } else {
                    last_slash
                };
                let last_component = &truncated[last_component_start..truncated.len()];
                prefix.push_utfstr(last_component);
            }
        }
    }
    Cow::Owned(prefix)
}

#[cfg(test)]
mod tests {
    use atomos_aosh_wcstringutil::{CaseSensitivity, ContainType, StringFuzzyMatch};

    use super::super::tests::{line_and_cursor, with_cursor_marked, with_reader};
    use super::{
        completion_apply_to_command_line, get_quote, is_backslashed, pager_prefix,
        reader_can_replace, replace_line_at_cursor, unescaped_quote,
    };
    use crate::{
        complete::{
            CompleteFlags, Completion, ReplacementScope, SuffixType, WantsEscaping, WantsSuffix,
            WillReplaceToken,
        },
        input::ReadlineCmd,
        operation_context::{EXPANSION_LIMIT_DEFAULT, OperationContext, no_cancel},
        parse_util::get_token_extent,
        parser::Parser,
        prelude::*,
        tests::prelude::*,
        tty_handoff::XTVERSION,
    };

    /// Applies `completion` with `flags` to `line`, whose caret `^` marks the cursor, and checks
    /// the result against `expected`, whose caret marks the cursor after it.
    fn validate(
        parser: &mut Parser,
        line: &str,
        completion: &str,
        flags: CompleteFlags,
        append_only: bool,
        expected: &str,
    ) {
        assert_eq!(
            applied(parser, line, completion, flags, (append_only, false)),
            expected,
            "{line:?} {completion:?}"
        );
    }

    /// The text `text` with `^` at the cursor `cursor`.
    fn with_cursor(text: &wstr, cursor: usize) -> String {
        let text = text.to_string();
        let byte = text
            .char_indices()
            .nth(cursor)
            .map_or(text.len(), |(byte, _)| byte);
        format!("{}^{}", &text[..byte], &text[byte..])
    }

    /// Applies `completion` with `flags` to `line` (the cursor at `^`), appending only and as the
    /// unique completion as `append_only_and_unique` says, and gives the command line after it
    /// with `^` at the cursor.
    fn applied(
        parser: &mut Parser,
        line: &str,
        completion: &str,
        flags: CompleteFlags,
        (append_only, is_unique): (bool, bool),
    ) -> String {
        let (line, mut cursor) = line_and_cursor(line);
        let result = completion_apply_to_command_line(
            &mut OperationContext::foreground(parser, Box::new(no_cancel), EXPANSION_LIMIT_DEFAULT),
            &WString::from_str(completion),
            flags,
            &line,
            &mut cursor,
            append_only,
            is_unique,
        );
        with_cursor(&result, cursor)
    }

    /// A completion of `text` matching the token as `typ` and `case_fold` say, with `flags`.
    fn completion(
        text: &str,
        typ: ContainType,
        case_fold: CaseSensitivity,
        flags: CompleteFlags,
    ) -> Completion {
        Completion::new(
            WString::from_str(text),
            WString::new(),
            StringFuzzyMatch::new(typ, case_fold),
            flags,
        )
    }

    /// Flags of a completion that replaces the token at the cursor.
    fn replacing() -> CompleteFlags {
        CompleteFlags {
            replaces: Some(ReplacementScope::Token(WillReplaceToken::default())),
            ..CompleteFlags::default()
        }
    }

    /// Flags of a completion that completes a variable name, whose suffix becomes a slash where
    /// the completed token names a directory.
    fn variable_name(replaces: Option<ReplacementScope>) -> CompleteFlags {
        CompleteFlags {
            replaces,
            wants_suffix: WantsSuffix::Yes(SuffixType {
                for_variable_name: true,
            }),
            wants_escaping: WantsEscaping::No,
            ..CompleteFlags::default()
        }
    }

    /// Verifies: REQ-SHELL-280. Technique: decision-table. Oracle: specification.
    ///
    /// A completion is appended to the token escaped for the quote the token is in, the quote
    /// closed and a space added unless the completion asks for none, or replaces the token.
    #[test]
    fn a_completion_is_inserted_escaped_and_quoted_with_the_cursor_after_it() {
        let parser = &mut TestParser::new();
        let plain = CompleteFlags::default();
        let no_space = CompleteFlags::NO_SPACE;
        let replaces_token = replacing();

        validate(parser, "foo^", "bar", plain, false, "foobar ^");
        // An unambiguous completion of a token that is already trailed by a space character.
        // After completing, the cursor moves on to the next token, suggesting to the user that the
        // current token is finished.
        validate(parser, "foo^ baz", "bar", plain, false, "foobar ^baz");
        validate(parser, "'foo^", "bar", plain, false, "'foobar' ^");
        validate(parser, "'foo'^", "bar", plain, false, "'foobar' ^");
        validate(parser, "'foo\\'^", "bar", plain, false, "'foo\\'bar' ^");
        validate(parser, "foo\\'^", "bar", plain, false, "foo\\'bar ^");

        // Test append only.
        validate(parser, "foo^", "bar", plain, true, "foobar ^");
        validate(parser, "foo^ baz", "bar", plain, true, "foobar ^baz");
        validate(parser, "'foo^", "bar", plain, true, "'foobar' ^");
        validate(parser, "'foo'^", "bar", plain, true, "'foo'bar ^");
        validate(parser, "'foo\\'^", "bar", plain, true, "'foo\\'bar' ^");
        validate(parser, "foo\\'^", "bar", plain, true, "foo\\'bar ^");

        validate(parser, "foo^", "bar", no_space, false, "foobar^");
        validate(parser, "'foo^", "bar", no_space, false, "'foobar^");
        validate(parser, "'foo'^", "bar", no_space, false, "'foobar'^");
        validate(parser, "'foo\\'^", "bar", no_space, false, "'foo\\'bar^");
        validate(parser, "foo\\'^", "bar", no_space, false, "foo\\'bar^");

        validate(parser, "foo^", "bar", replaces_token, false, "bar ^");
        validate(parser, "'foo^", "bar", replaces_token, false, "bar ^");

        // See fish-shell issue 6130.
        validate(parser, ": (:^ ''", "", plain, false, ": (: ^''");

        // Completion inside quotes should not escape.
        validate(
            parser,
            "'fo^o'",
            "bar baz",
            no_space,
            false,
            "'fobar baz^o'",
        );

        // Regression test for the case where the cursor is just before the closing quote
        // (fish-shell issue 12981).
        validate(
            parser,
            "'foo^'",
            "bar baz",
            no_space,
            false,
            "'foobar baz^'",
        );
        validate(
            parser,
            "\"foo^\"",
            "bar baz",
            no_space,
            false,
            "\"foobar baz^\"",
        );
        // And a test for off-by-one in the other direction so we don't regress that way.
        validate(
            parser,
            "'foo'^",
            "bar baz",
            no_space,
            true,
            "'foo'bar\\ baz^",
        );
    }

    /// A case of applying a completion: the command line, the completion, its flags, whether
    /// to append only and whether it is unique, and the command line after it.
    type ApplyCase = (
        &'static str,
        &'static str,
        CompleteFlags,
        (bool, bool),
        &'static str,
    );

    /// Verifies: REQ-SHELL-280. Technique: decision-table. Oracle: specification.
    ///
    /// Replacing a line or a token, keeping a `NAME=` prefix, escaping or not (a tilde too),
    /// quoting the unique completion and not doubling a following space each give the command
    /// line `complete` documents.
    #[test]
    fn line_and_token_replacements_escape_the_completion() {
        let parser = &mut TestParser::new();
        let line = CompleteFlags {
            replaces: Some(ReplacementScope::Line),
            wants_escaping: WantsEscaping::No,
            ..CompleteFlags::default()
        };
        let token = replacing();
        let keeping = CompleteFlags {
            keep_variable_override_prefix: true,
            ..replacing()
        };
        let unescaped = CompleteFlags {
            wants_escaping: WantsEscaping::No,
            ..replacing()
        };
        let plain = CompleteFlags::default();
        let tilde_kept = CompleteFlags {
            wants_escaping: WantsEscaping::Yes {
                escape_tildes: false,
            },
            ..CompleteFlags::default()
        };
        let alone = (false, false);
        let unique = (false, true);
        let cases: &[ApplyCase] = &[
            ("echo ab^", "ls -l", line, alone, "ls -l^"),
            ("echo (ab^)", "ls", line, alone, "echo (ls^)"),
            ("one\ntw^o", "TWO", line, alone, "one\nTWO^"),
            ("echo fo^", "a b", token, alone, "echo a\\ b ^"),
            ("echo fo^", "a b", token, unique, "echo 'a b' ^"),
            ("echo fo^ x", "foo", token, alone, "echo foo ^x"),
            ("A=fo^", "foo", keeping, alone, "A=foo ^"),
            ("echo fo^", "a b", unescaped, alone, "echo a b ^"),
            ("echo ^", "a b", plain, alone, "echo a\\ b ^"),
            ("echo ^", "~x", plain, alone, "echo \\~x ^"),
            ("echo ^", "~x", tilde_kept, alone, "echo ~x ^"),
        ];
        for &(before, completion, flags, mode, after) in cases {
            assert_eq!(
                applied(parser, before, completion, flags, mode),
                after,
                "{before:?} {completion:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-280. Technique: partition. Oracle: specification.
    ///
    /// A completed variable name whose value is a directory takes a slash for its suffix, so
    /// that completion goes on into the directory, and a space otherwise, whether the completion
    /// replaces the token or is appended to it.
    #[test]
    fn a_variable_naming_a_directory_takes_a_slash_for_its_suffix() {
        let parser = &mut TestParser::new();
        let directory = crate::tests::prelude::scratch_directory();
        let directory = directory.path().to_str().unwrap();
        let (directory_head, directory_last) = directory.split_at(directory.len() - 1);
        let token = Some(ReplacementScope::Token(WillReplaceToken::default()));
        let missing = "/missing-directory-of-the-test";
        let cases: Vec<(String, &str, Option<ReplacementScope>, String)> = vec![
            (
                "echo $X^".into(),
                directory,
                token,
                format!("echo {directory}/^"),
            ),
            (
                "echo $X^".into(),
                missing,
                token,
                format!("echo {missing} ^"),
            ),
            (
                format!("echo {directory_head}^"),
                directory_last,
                None,
                format!("echo {directory}/^"),
            ),
        ];
        for (before, completion, replaces, after) in cases {
            assert_eq!(
                applied(
                    parser,
                    &before,
                    completion,
                    variable_name(replaces),
                    (false, false)
                ),
                after,
                "{before:?} {completion:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-280. Technique: boundary. Oracle: invariant.
    ///
    /// A character is backslashed after an odd run of backslashes, a quote counts only where it
    /// is not backslashed, and the quote left open is the one no closing quote ends (the docs are
    /// silent on these helpers; the oracle is the shell's escaping rule).
    #[test]
    fn backslashes_and_open_quotes_are_read_as_the_shell_escapes_them() {
        for (text, position, backslashed) in [
            ("a\\", 2, true),
            ("a\\\\", 3, false),
            ("a\\\\\\", 4, true),
            ("abc", 3, false),
            ("ab", 5, false),
        ] {
            assert_eq!(
                is_backslashed(&WString::from_str(text), position),
                backslashed,
                "{text:?} {position}"
            );
        }
        for (text, position, quote) in [
            ("'a'", 0, Some('\'')),
            ("\"", 0, Some('"')),
            ("a\\'", 2, None),
            ("ab", 0, None),
            ("ab", 2, None),
        ] {
            assert_eq!(
                unescaped_quote(&WString::from_str(text), position),
                quote,
                "{text:?} {position}"
            );
        }
        for (text, quote) in [
            ("'abc", Some('\'')),
            ("\"x", Some('"')),
            ("'a'b", None),
            ("a\\", None),
            ("a\\'b", None),
            ("x", None),
        ] {
            assert_eq!(get_quote(&WString::from_str(text)), quote, "{text:?}");
        }
    }

    /// Verifies: REQ-SHELL-280. Technique: partition, boundary. Oracle: specification.
    ///
    /// Replacing the line at the cursor replaces only that line of a multi-line command line and
    /// puts the cursor after the replacement; a token with expansions cannot be replaced by a
    /// completion that wants escaping.
    #[test]
    fn the_line_at_the_cursor_is_replaced_and_expanding_tokens_are_kept() {
        for (text, cursor, replacement, after) in [
            ("one\ntwo\nthree", 5, "TWO", "one\nTWO^\nthree"),
            ("abc", 1, "x", "x^"),
            ("one\ntwo", 7, "2", "one\n2^"),
        ] {
            let mut cursor = cursor;
            let result = replace_line_at_cursor(
                &WString::from_str(text),
                &mut cursor,
                &WString::from_str(replacement),
            );
            assert_eq!(with_cursor(&result, cursor), after, "{text:?}");
        }
        let unescaped = CompleteFlags {
            wants_escaping: WantsEscaping::No,
            ..CompleteFlags::default()
        };
        for (token, flags, replaceable) in [
            ("foo", CompleteFlags::default(), true),
            ("$foo", CompleteFlags::default(), false),
            ("{a,b}", CompleteFlags::default(), false),
            ("a*", CompleteFlags::default(), false),
            ("(x)", CompleteFlags::default(), false),
            ("$foo", unescaped, true),
        ] {
            assert_eq!(
                reader_can_replace(&WString::from_str(token), flags),
                replaceable,
                "{token:?}"
            );
        }
    }

    /// A case of the pager's prefix: the token, the common prefix, whether the completions
    /// replace the token, whether the prefix is used, the completions, and the prefix shown.
    type PrefixCase<'a> = (&'a str, &'a str, bool, bool, &'a [Completion], String);

    /// Verifies: REQ-SHELL-280. Technique: boundary. Oracle: invariant.
    ///
    /// The pager's prefix is the token and the shared prefix, nothing where the completions
    /// replace the token without one, and a long one is cut to its last path components after an
    /// ellipsis (the docs are silent on the cut; the oracle is its bound of nine characters).
    #[test]
    fn the_pager_prefix_is_cut_to_its_last_path_components() {
        let ellipsis = '\u{2026}';
        let directory = completion(
            "/usr/share/doc/",
            ContainType::Prefix,
            CaseSensitivity::Sensitive,
            CompleteFlags::default(),
        );
        let short = completion(
            "xabcdefghi/",
            ContainType::Prefix,
            CaseSensitivity::Sensitive,
            CompleteFlags::default(),
        );
        let cases: Vec<PrefixCase<'_>> = vec![
            ("foo", "", true, false, &[], String::new()),
            ("foo", "ba", false, true, &[], "fooba".into()),
            ("fo", "fooba", true, true, &[], "fooba".into()),
            (
                "abcdefghijkl",
                "",
                false,
                false,
                &[],
                format!("{ellipsis}defghijkl"),
            ),
            (
                "/usr/share/doc",
                "",
                false,
                false,
                &[],
                format!("{ellipsis}/doc"),
            ),
            (
                "",
                "/usr/share/doc/",
                true,
                true,
                std::slice::from_ref(&directory),
                format!("{ellipsis}/doc/"),
            ),
            (
                "",
                "/usr/share/doc/",
                true,
                true,
                &[],
                format!("{ellipsis}/"),
            ),
            (
                "",
                "xabcdefghi/",
                true,
                true,
                std::slice::from_ref(&short),
                format!("{ellipsis}bcdefghi/"),
            ),
        ];
        for (token, common_prefix, will_replace_token, use_prefix, completions, expected) in cases {
            assert_eq!(
                pager_prefix(
                    WString::from_str(token),
                    &WString::from_str(common_prefix),
                    will_replace_token,
                    use_prefix,
                    completions,
                )
                .to_string(),
                expected,
                "{token:?} {common_prefix:?}"
            );
        }
    }

    /// Hands the completions `offered` (each a text and how it matches the token) of the token
    /// at the cursor of `before` (the cursor at `^`) to the reader, and gives the command line
    /// after it with `^` at the cursor, whether a completion was inserted, and whether the pager
    /// shows completions.
    fn handled(
        before: &str,
        offered: &[(&str, ContainType, CaseSensitivity)],
    ) -> (String, bool, bool) {
        let completions = offered
            .iter()
            .map(|&(text, typ, case_fold)| {
                completion(text, typ, case_fold, CompleteFlags::default())
            })
            .collect();
        with_reader(before, |reader| {
            XTVERSION.get_or_init(WString::new);
            let (text, cursor) = line_and_cursor(before);
            let token_range = get_token_extent(&text, cursor).0;
            let inserted = reader.handle_completions(token_range, completions);
            (
                with_cursor_marked(reader),
                inserted,
                !reader.pager.is_empty(),
            )
        })
    }

    /// A case of handling completions: the command line, the completions offered (each a text
    /// and how it matches the token), and the command line after them, whether one was
    /// inserted, and whether the pager shows them.
    type HandledCase = (
        &'static str,
        &'static [(&'static str, ContainType, CaseSensitivity)],
        (&'static str, bool, bool),
    );

    /// Verifies: REQ-SHELL-280. Technique: decision-table. Oracle: specification.
    ///
    /// No completion leaves the line, one is appended at the token's end with a space, several
    /// insert their common prefix and open the pager, only the best-ranked count, and a token
    /// with expansions is not replaced.
    #[test]
    fn completions_are_inserted_alone_or_by_their_common_prefix_with_the_pager() {
        use CaseSensitivity::{Insensitive, Sensitive, Smart};
        use ContainType::{Exact, Prefix, Substr};
        let cases: &[HandledCase] = &[
            ("echo foo^", &[], ("echo foo^", false, false)),
            ("echo ^", &[], ("echo ^", false, false)),
            (
                "echo foo^",
                &[("bar", Prefix, Sensitive)],
                ("echo foobar ^", true, false),
            ),
            (
                "echo fo^o",
                &[("bar", Prefix, Sensitive)],
                ("echo foobar ^", true, false),
            ),
            (
                "echo foo^",
                &[("bar", Prefix, Sensitive), ("baz", Prefix, Sensitive)],
                ("echo fooba^", false, true),
            ),
            (
                "echo foo^",
                &[("x", Prefix, Sensitive), ("y", Prefix, Sensitive)],
                ("echo foo^", false, true),
            ),
            (
                "echo foo^",
                &[("", Exact, Sensitive), ("bar", Prefix, Sensitive)],
                ("echo foo^", false, true),
            ),
            (
                "echo foo^",
                &[("bar", Prefix, Sensitive), ("xfoo", Substr, Sensitive)],
                ("echo foobar ^", true, false),
            ),
            (
                "echo FOO^",
                &[
                    ("foobar", Prefix, Insensitive),
                    ("foobaz", Prefix, Insensitive),
                ],
                ("echo fooba^", false, true),
            ),
            (
                "echo FOO^",
                &[
                    ("foobar", Prefix, Insensitive),
                    ("xyz", Prefix, Insensitive),
                ],
                ("echo FOO^", false, true),
            ),
            (
                "echo foo^",
                &[("bar", Prefix, Sensitive), ("FOOBAZ", Prefix, Smart)],
                ("echo foobar^", false, true),
            ),
            (
                "echo oo^",
                &[("foo", Substr, Sensitive), ("boo", Substr, Sensitive)],
                ("echo oo^", false, true),
            ),
            (
                "echo {a^",
                &[("{abc", Prefix, Insensitive)],
                ("echo {a^", false, false),
            ),
        ];
        for &(before, offered, (after, inserted, pager_shown)) in cases {
            assert_eq!(
                handled(before, offered),
                (after.to_owned(), inserted, pager_shown),
                "{before:?}"
            );
        }
    }

    /// Runs `command` (`complete` or `complete-and-search`) on a reader whose command line is
    /// `before` (the cursor at `^`, `{dir}` naming a new directory holding `files`), and gives
    /// the command line after it (with `{dir}` and `^`), whether the pager shows completions, and
    /// whether it shows its search field.
    fn completed(before: &str, files: &[&str], command: ReadlineCmd) -> (String, bool, bool) {
        let directory = crate::tests::prelude::scratch_directory();
        for file in files {
            std::fs::write(directory.path().join(file), b"").unwrap();
        }
        let directory = directory.path().to_str().unwrap().to_owned();
        let before = before.replace("{dir}", &directory);
        with_reader(&before, |reader| {
            XTVERSION.get_or_init(WString::new);
            reader.compute_and_apply_completions(command);
            (
                with_cursor_marked(reader).replace(&directory, "{dir}"),
                !reader.pager.is_empty(),
                reader.pager.is_search_field_shown(),
            )
        })
    }

    /// A case of `complete`: the command line, the files of its directory, the command, and the
    /// command line after it, whether the pager shows completions, and whether it shows its
    /// search field.
    type CompleteCase = (
        &'static str,
        &'static [&'static str],
        ReadlineCmd,
        (&'static str, bool, bool),
    );

    /// Verifies: REQ-SHELL-280. Technique: scenario, partition. Oracle: specification.
    ///
    /// `complete` completes a file name escaped with a space after it, drops a trailing
    /// backslash first, completes inside a command substitution, inserts the common prefix of
    /// several names and opens the pager, and `complete-and-search` shows its search field with
    /// the first name chosen.
    #[test]
    fn complete_applies_the_file_completions_of_the_token_at_the_cursor() {
        use ReadlineCmd::{Complete, CompleteAndSearch};
        let one: &[&str] = &["alpha.txt"];
        let two: &[&str] = &["alpha1", "alpha2"];
        let cases: &[CompleteCase] = &[
            (
                "cat {dir}/al^",
                one,
                Complete,
                ("cat {dir}/alpha.txt ^", false, false),
            ),
            (
                "cat {dir}/al\\^",
                one,
                Complete,
                ("cat {dir}/alpha.txt ^", false, false),
            ),
            (
                "cat {dir}/sp^",
                &["space x"],
                Complete,
                ("cat {dir}/space\\ x ^", false, false),
            ),
            (
                "echo (cat {dir}/al^)",
                one,
                Complete,
                ("echo (cat {dir}/alpha.txt ^)", false, false),
            ),
            (
                "cat {dir}/al^",
                two,
                Complete,
                ("cat {dir}/alpha^", true, false),
            ),
            (
                "cat {dir}/alpha^",
                two,
                Complete,
                ("cat {dir}/alpha^", true, false),
            ),
            (
                "cat {dir}/al^",
                two,
                CompleteAndSearch,
                ("cat {dir}/alpha1 ^", true, true),
            ),
            (
                "cat {dir}/zz^",
                one,
                Complete,
                ("cat {dir}/zz^", false, false),
            ),
        ];
        for &(before, files, command, (after, pager_shown, search_field_shown)) in cases {
            assert_eq!(
                completed(before, files, command),
                (after.to_owned(), pager_shown, search_field_shown),
                "{before:?} {files:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-280. Technique: partition. Oracle: relation.
    ///
    /// A wildcard in the token's last path component is expanded in place to the escaped names
    /// it matches, each followed by a space, and one that matches nothing leaves the line as it
    /// was (the docs are silent on wildcard completion).
    #[test]
    fn complete_expands_a_wildcard_of_the_last_path_component_in_place() {
        let cases: &[(&str, &[&str], &str)] = &[
            (
                "cat {dir}/*.txt^",
                &["a.txt", "b.txt", "c.log"],
                "cat {dir}/a.txt {dir}/b.txt ^",
            ),
            ("cat {dir}/s*^", &["s p"], "cat {dir}/s\\ p ^"),
            ("cat {dir}/*.none^", &["a.txt"], "cat {dir}/*.none^"),
            ("cat {dir}/*.t^xt", &["a.txt"], "cat {dir}/a.txt ^"),
        ];
        for &(before, files, after) in cases {
            assert_eq!(
                completed(before, files, ReadlineCmd::Complete).0,
                after,
                "{before:?}"
            );
        }
    }
}

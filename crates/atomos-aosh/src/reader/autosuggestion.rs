// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/reader.rs`; the autosuggestions split from
//! the reader, the performer's searches in functions of their own, without
//! unsafe code or `unwrap`, and tested.
//!
//! Autosuggestions: computing one from the history and from completions on a
//! background thread, keeping it across edits, and accepting it in whole or
//! in part.

use std::{
    ops::{ControlFlow, Range},
    sync::Arc,
};

use atomos_aosh_fallback::lowercase;
use atomos_aosh_wcstringutil::{
    CaseSensitivity, IsPrefix, is_prefix, string_prefixes_string,
    string_prefixes_string_case_insensitive, string_prefixes_string_maybe_case_insensitive,
};

use super::word_motion::{MoveWordDir, MoveWordStateMachine, MoveWordStyle};
use super::{
    CursorEndMode, EditableLineTag, Reader, completion::completion_apply_to_command_line,
    read_generation_count,
};
use crate::{
    complete::{CompletionRequestOptions, complete, complete_load, sort_and_prioritise},
    editable_line::{Edit, line_at_cursor, range_of_line_at_cursor},
    env::Environment,
    flog::{flog, flogf},
    highlight::autosuggest_validate_from_history,
    history::{History, HistorySearch, SearchDirection, SearchFlags, SearchType},
    operation_context::{OperationContext, get_bg_context},
    parse_util::{get_process_extent, get_process_first_token_offset, get_token_extent},
    parser::Parser,
    prelude::*,
    threads::{assert_is_background_thread, assert_is_main_thread},
};

/// Given the command line `cmdline`, the range `line_range` of it that was
/// searched, and its `autosuggestion`, returns the string that gets shown to
/// the user.
pub(super) fn combine_command_and_autosuggestion(
    cmdline: &wstr,
    line_range: Range<usize>,
    autosuggestion: &wstr,
) -> WString {
    // We want to compute the full line, containing the command line and the autosuggestion. They
    // may disagree on whether characters are uppercase or lowercase.
    let start = line_range.start;
    let pos = line_range.end;
    assert!(!autosuggestion.is_empty());
    assert!(autosuggestion.len() >= line_range.len());
    let available = autosuggestion.len() - line_range.len();
    let line = &cmdline[line_range];

    if !string_prefixes_string(line, autosuggestion) && line.len() < autosuggestion.len() {
        // We have an autosuggestion which is not a prefix of the command line, i.e. a case
        // disagreement. Decide whose case we want to use.
        assert!(string_prefixes_string_case_insensitive(
            line,
            autosuggestion
        ));
        // Here we do something funny: if the last token of the command line contains any uppercase
        // characters, we use its case. Otherwise we use the case of the autosuggestion. This
        // is an idea from fish-shell issue 335.
        let (tok, _) = get_token_extent(cmdline, cmdline.len() - 1);
        let last_token_contains_uppercase = cmdline[tok].chars().any(char::is_uppercase);
        if !last_token_contains_uppercase {
            // Use the autosuggestion's case.
            return cmdline[..start].to_owned() + autosuggestion + &cmdline[pos..];
        }
    }
    // Use the command line case for its characters, then append the remaining characters in
    // the autosuggestion.
    cmdline[..pos].to_owned()
        + &autosuggestion[autosuggestion.len() - available..]
        + &cmdline[pos..]
}

/// Keeps `autosuggestion` across `edit` of the command line `command_line_text`
/// where the edit types into the autosuggestion, so that it need not be
/// computed again (which would make it flash while the user types).
///
/// Returns whether the autosuggestion still applies; it is then updated to the
/// edited line.
pub(super) fn try_apply_edit_to_autosuggestion(
    autosuggestion: &mut Autosuggestion,
    command_line_text: &wstr,
    edit: &Edit,
) -> bool {
    if autosuggestion.is_empty() {
        return false;
    }

    // Check to see if our autosuggestion still applies; if so, don't recompute it.
    // Since the autosuggestion computation is asynchronous, this avoids "flashing" as you type into
    // the autosuggestion.
    // This is also the main mechanism by which readline commands that don't change the command line
    // text avoid recomputing the autosuggestion.
    assert!(string_prefixes_string_maybe_case_insensitive(
        autosuggestion.icase_matched_codepoints.is_some(),
        &command_line_text[autosuggestion.search_string_range.clone()],
        &autosuggestion.text
    ));
    let search_string_range = autosuggestion.search_string_range.clone();

    // This is a heuristic with false negatives but that seems fine.
    if edit.range().start < search_string_range.start || edit.range().end != search_string_range.end
    {
        return false;
    }
    // From here on, the edited range is the end of the search string.
    let replacement = &edit.replacement();
    let suggestion = autosuggestion.text.chars();
    let (replacement_continues_suggestion, matched_codepoints) = if let Some(matched_codepoints) =
        autosuggestion.icase_matched_codepoints
    {
        let unmatched_codepoints =
            lowercase(command_line_text[edit.range().clone()].chars()).count();
        let Some(unchanged_prefix) = matched_codepoints.checked_sub(unmatched_codepoints) else {
            unreachable!(
                "the edited range is the end of the search string, and the matched code \
                     points count the search string's whole lowercase mapping"
            );
        };
        let replacement_lower = || lowercase(replacement.chars());
        (
            is_prefix(
                replacement_lower(),
                lowercase(suggestion).skip(unchanged_prefix),
            ),
            Some(unchanged_prefix + replacement_lower().count()),
        )
    } else {
        // The edited range is the end of the search string, so it is no longer than it.
        let unchanged_prefix = search_string_range.len() - edit.range().len();
        (
            is_prefix(replacement.chars(), suggestion.skip(unchanged_prefix)),
            None,
        )
    };
    if replacement_continues_suggestion != Some(IsPrefix::Prefix) {
        return false;
    }
    autosuggestion.search_string_range.end = search_string_range.end
        - edit.range().len().min(search_string_range.end)
        + replacement.len();
    // A case-insensitive match now counts the code points of the edited search string.
    autosuggestion.icase_matched_codepoints = matched_codepoints;
    true
}

/// An autosuggestion: the text the shell suggests for the line being edited,
/// shown after the cursor, and what it was computed from.
#[derive(Debug, Clone, PartialEq, Default)]
pub(super) struct Autosuggestion {
    /// The text to use, as an extension/replacement of the current line.
    pub(super) text: WString,

    /// The range within the commandline that was searched.
    /// Always at least whole line.
    pub(super) search_string_range: Range<usize>,

    /// If the autosuggestion is a case insensitive (prefix) match, this indicates the number
    /// of code points we matched in the lowercase mapping of the suggestion.
    pub(super) icase_matched_codepoints: Option<usize>,

    /// Whether the autosuggestion is a whole match from history.
    pub(super) is_whole_item_from_history: bool,
}

impl Autosuggestion {
    /// Clears the autosuggestion's text, so that none is shown.
    pub(super) fn clear(&mut self) {
        self.text.clear();
    }

    /// Returns whether the autosuggestion has no text, so that there is none.
    pub(super) fn is_empty(&self) -> bool {
        self.text.is_empty()
    }
}

/// The result of an autosuggestion computation.
#[derive(Default)]
pub(super) struct AutosuggestionResult {
    /// The autosuggestion.
    autosuggestion: Autosuggestion,

    /// The command line this result is based on.
    command_line: WString,

    /// The list of completions which may need loading.
    needs_load: Vec<WString>,
}

impl std::ops::Deref for AutosuggestionResult {
    type Target = Autosuggestion;
    fn deref(&self) -> &Self::Target {
        &self.autosuggestion
    }
}

impl AutosuggestionResult {
    /// Creates the result of computing the autosuggestion `text` for the range
    /// `search_string_range` of `command_line`, with no completions to load.
    pub(super) fn new(
        command_line: WString,
        search_string_range: Range<usize>,
        text: WString,
        icase_matched_codepoints: Option<usize>,
        is_whole_item_from_history: bool,
    ) -> Self {
        Self {
            autosuggestion: Autosuggestion {
                text,
                search_string_range,
                icase_matched_codepoints,
                is_whole_item_from_history,
            },
            command_line,
            needs_load: vec![],
        }
    }

    /// The line which was searched for.
    pub(super) fn search_string(&self) -> &wstr {
        &self.command_line[self.search_string_range.clone()]
    }
}

/// Returns a function that can be invoked (potentially on a background thread) to determine the
/// autosuggestion for `command_line` with the cursor at `cursor_pos`, from `history` and from the
/// completions of `parser`'s variables as they are now.
pub(super) fn get_autosuggestion_performer(
    parser: &Parser,
    command_line: WString,
    cursor_pos: usize,
    history: Arc<History>,
) -> impl FnOnce() -> AutosuggestionResult + use<> {
    let generation_count = read_generation_count();
    let vars = parser.vars().snapshot();
    let working_directory = parser.vars().get_pwd_slash();
    move || {
        assert_is_background_thread();
        let nothing = AutosuggestionResult::default();
        let ctx = &mut get_bg_context(&vars, generation_count);
        if ctx.check_cancel() {
            return nothing;
        }

        let line_range = range_of_line_at_cursor(&command_line, cursor_pos);
        let icase_history_result = match autosuggest_from_history(
            &history,
            &command_line,
            cursor_pos,
            &line_range,
            &working_directory,
            ctx,
        ) {
            ControlFlow::Break(result) => return result,
            ControlFlow::Continue(icase_history_result) => icase_history_result,
        };

        // Maybe cancel here.
        if ctx.check_cancel() {
            return nothing;
        }

        autosuggest_from_completions(
            command_line,
            cursor_pos,
            line_range,
            icase_history_result,
            ctx,
            &vars,
        )
    }
}

/// Searches `history` for an autosuggestion for `command_line`, with the cursor at `cursor_pos`:
/// for an item the whole command line prefixes, then for an item's line the cursor's line
/// `line_range` prefixes, where that line starts the cursor's process.
///
/// Returns `ControlFlow::Break` with a case-sensitive match, which is the autosuggestion, or else
/// `ControlFlow::Continue` with the first case-insensitive match, if any, to fall back on.
fn autosuggest_from_history(
    history: &Arc<History>,
    command_line: &wstr,
    cursor_pos: usize,
    line_range: &Range<usize>,
    working_directory: &wstr,
    ctx: &mut OperationContext<'_>,
) -> ControlFlow<AutosuggestionResult, Option<AutosuggestionResult>> {
    // Only to be used if no case-sensitive suggestions are found.
    let mut icase_history_result = None;

    // Search history for a matching item unless this line is not a continuation line or quoted.
    for (search_type, range) in [
        (SearchType::Prefix, 0..command_line.len()),
        (SearchType::LinePrefix, line_range.clone()),
    ] {
        if range.is_empty() {
            continue;
        }
        let search_string = &command_line[range.clone()];
        if search_type == SearchType::LinePrefix {
            let cursor_line_has_process_start = {
                let mut tokens = vec![];
                get_process_extent(command_line, cursor_pos, Some(&mut tokens));
                range_of_line_at_cursor(
                    command_line,
                    get_process_first_token_offset(command_line, cursor_pos).unwrap_or(cursor_pos),
                ) == range
            };
            if !cursor_line_has_process_start {
                continue;
            }
        }
        let mut searcher = HistorySearch::new_with(
            history.clone(),
            search_string.to_owned(),
            search_type,
            SearchFlags {
                ignore_case: true,
                ..Default::default()
            },
            0,
        );

        while !ctx.check_cancel() && searcher.go_to_next_match(SearchDirection::Backward) {
            let item = searcher.current_item();

            let full = item.str();
            let (suggested_range, icase) = match_history_item(
                full,
                search_string,
                search_type,
                icase_history_result.is_none(),
            );
            let Some(suggested_range) = suggested_range else {
                assert!(
                    icase_history_result.is_some(),
                    "couldn't find line matching search {search_string:?} in history item {item:?} (did history search yield a bogus result?)"
                );
                continue;
            };

            if autosuggest_validate_from_history(
                full,
                suggested_range.clone(),
                item.get_required_paths(),
                working_directory,
                ctx,
            ) {
                // The command autosuggestion was handled specially, so we're done.
                let is_whole = suggested_range.len() == item.str().len();
                let result = AutosuggestionResult::new(
                    command_line.to_owned(),
                    range.clone(),
                    full[suggested_range].into(),
                    icase.then(|| searcher.canon_term().char_count()),
                    is_whole,
                );
                if icase {
                    icase_history_result = Some(result);
                } else {
                    return ControlFlow::Break(result);
                }
            }
        }
    }
    ControlFlow::Continue(icase_history_result)
}

/// Finds where the history item `full` matches `search_string` by `search_type`: the whole item
/// for a prefix search, else the item's line that the search string prefixes. A case-insensitive
/// match is looked for only where there is no case-sensitive one and `look_for_icase`.
///
/// Returns the range of `full` to suggest, if any, and whether it was matched ignoring case.
fn match_history_item(
    full: &wstr,
    search_string: &wstr,
    search_type: SearchType,
    look_for_icase: bool,
) -> (Option<Range<usize>>, bool) {
    if search_type == SearchType::Prefix {
        let mut suggested_range = full.starts_with(search_string).then_some(0..full.len());
        let mut icase = false;
        // Only check for a case-insensitive match if we haven't already found one
        if suggested_range.is_none() && look_for_icase {
            icase = true;
            suggested_range = string_prefixes_string_case_insensitive(search_string, full)
                .then_some(0..full.len());
        }

        (suggested_range, icase)
    } else {
        // The history items may have multiple lines of text.
        // Only suggest the line that actually contains the search string.
        let newlines = full
            .char_indices()
            .filter_map(|(i, c)| (c == '\n').then_some(i));
        let line_ranges = std::iter::once(0)
            .chain(newlines.clone().map(|i| i + 1))
            .zip(newlines.chain(std::iter::once(full.char_count())))
            .map(|(start, end)| start..end);

        let mut icase = false;
        let mut suggested_range = line_ranges
            .clone()
            .find(|range| full[range.clone()].starts_with(search_string));

        // Only check for a case-insensitive match if we haven't already found one
        if suggested_range.is_none() && look_for_icase {
            icase = true;
            suggested_range = line_ranges.into_iter().find(|range| {
                string_prefixes_string_case_insensitive(search_string, &full[range.clone()])
            });
        }

        (suggested_range, icase)
    }
}

/// Computes the autosuggestion for `command_line` from the completions of its line `line_range`
/// at the cursor `cursor_pos`, with `vars`. It falls back on `icase_history_result`, the
/// case-insensitive match from history, where there is no completion, or where the best one
/// ignores case.
fn autosuggest_from_completions(
    command_line: WString,
    cursor_pos: usize,
    line_range: Range<usize>,
    icase_history_result: Option<AutosuggestionResult>,
    ctx: &mut OperationContext<'_>,
    vars: &dyn Environment,
) -> AutosuggestionResult {
    let Some(last_char) = command_line[line_range.clone()].chars().next_back() else {
        // Let's make sure we aren't using the empty string.
        return AutosuggestionResult::default();
    };

    // Here we do something a little funny. If the line ends with a space, and the cursor is not
    // at the end, don't use completion autosuggestions. It ends up being pretty weird seeing
    // stuff get spammed on the right while you go back to edit a line
    let cursor_at_end =
        cursor_pos == command_line.len() || command_line.as_char_slice()[cursor_pos] == '\n';
    if !cursor_at_end && last_char.is_whitespace() {
        return AutosuggestionResult::default();
    }

    // On the other hand, if the line ends with a quote, don't go dumping stuff after the quote.
    if matches!(last_char, '\'' | '"') && cursor_at_end {
        return AutosuggestionResult::default();
    }

    // Try normal completions.
    let complete_flags = CompletionRequestOptions::Autosuggestion;
    let mut would_be_cursor = line_range.end;
    let (mut completions, needs_load) =
        complete(&command_line[..would_be_cursor], complete_flags, ctx);

    let suggestion = if completions.is_empty() {
        // If there are no completions to suggest, fall back to icase history.
        if let Some(result) = icase_history_result {
            return result;
        }
        WString::new()
    } else {
        sort_and_prioritise(&mut completions, complete_flags);
        let comp = &completions[0];

        // Prefer icase history over smartcase/icase completions.
        if let (Some(result), CaseSensitivity::Smart | CaseSensitivity::Insensitive) =
            (icase_history_result, comp.r#match.case_fold)
        {
            return result;
        }

        let full_line = completion_apply_to_command_line(
            &mut OperationContext::background_interruptible(vars),
            &comp.completion,
            comp.flags,
            &command_line,
            &mut would_be_cursor,
            /*append_only=*/ true,
            /*is_unique=*/ false,
        );
        line_at_cursor(&full_line, would_be_cursor).to_owned()
    };
    let lowercase_char_count = lowercase(command_line[line_range.clone()].chars()).count();
    let mut result = AutosuggestionResult::new(
        command_line,
        line_range,
        suggestion,
        Some(lowercase_char_count), // Normal completions are case-insensitive.
        /*is_whole_item_from_history=*/ false,
    );
    result.needs_load = needs_load;
    result
}

/// How much of the autosuggestion to accept.
#[derive(Debug, Clone, Copy)]
pub(super) enum AutosuggestionPortion {
    /// This many characters, or all of it for `usize::MAX`.
    Count(usize),
    /// The rest of the cursor's line.
    Line,
    /// One word, as a word movement in `style` counts it, up to the word's end
    /// if `to_word_end`.
    PerMoveWordStyle {
        /// What counts as a word.
        style: MoveWordStyle,
        /// Whether to accept up to the end of the word rather than to the start
        /// of the next one.
        to_word_end: bool,
    },
}

impl Reader<'_> {
    /// Returns whether the line being edited may get an autosuggestion: one is
    /// allowed and not suppressed, no history search is going on, and the
    /// command line holds a character that is not whitespace.
    pub(super) fn can_autosuggest(&self) -> bool {
        // We autosuggest if suppress_autosuggestion is not set, if we're not doing a history search,
        // and our command line contains a non-whitespace character.
        let (elt, el) = self.active_edit_line();
        self.conf.autosuggest_ok
            && !self.suppress_autosuggestion
            && self.history_search.is_at_present()
            && elt == EditableLineTag::Commandline
            && el
                .text()
                .chars()
                .any(|c| !matches!(c, ' ' | '\t' | '\r' | '\n' | '\x0B'))
    }

    /// Takes the autosuggestion `result` computed on a background thread, if it
    /// still fits the command line, after loading the completions it found.
    pub(super) fn autosuggest_completed(&mut self, result: AutosuggestionResult) {
        assert_is_main_thread();
        if result.command_line == self.in_flight_autosuggest_request {
            self.in_flight_autosuggest_request.clear();
        }
        if result.command_line != self.command_line.text() {
            // This autosuggestion is stale.
            return;
        }
        // Maybe load completions for commands discovered by this autosuggestion.
        let mut loaded_new = false;
        for to_load in &result.needs_load {
            // Loading completions runs fish script, which reaches the reader.
            if self.with_parser(|parser| complete_load(to_load, parser)) {
                flogf!(
                    complete,
                    "Autosuggest found new completions for %s, restarting",
                    to_load
                );
                loaded_new = true;
            }
        }
        if loaded_new {
            // We loaded new completions for this command.
            // Re-do our autosuggestion.
            self.update_autosuggestion();
        } else if !result.is_empty()
            && self.can_autosuggest()
            && string_prefixes_string_maybe_case_insensitive(
                result.icase_matched_codepoints.is_some(),
                result.search_string(),
                &result.text,
            )
        {
            // Autosuggestion is active and the search term has not changed, so we're good to go.
            self.autosuggestion = result.autosuggestion;
            if self.is_repaint_needed(None) {
                self.layout_and_repaint(L!("autosuggest"));
            }
        }
    }

    /// Clears the autosuggestion where there may be none, or else starts
    /// computing it on a background thread, unless the current one still
    /// applies or the computation for this command line is already running.
    pub(super) fn update_autosuggestion(&mut self) {
        // If we can't autosuggest, just clear it.
        if !self.can_autosuggest() {
            self.in_flight_autosuggest_request.clear();
            self.autosuggestion.clear();
            return;
        }

        let at_line_with_autosuggestion = self.is_at_line_with_autosuggestion();
        let (data, parser) = self.state_and_parser();
        let el = &data.command_line;
        if at_line_with_autosuggestion {
            let autosuggestion = &data.autosuggestion;
            assert!(string_prefixes_string_maybe_case_insensitive(
                autosuggestion.icase_matched_codepoints.is_some(),
                &el.text()[autosuggestion.search_string_range.clone()],
                &autosuggestion.text
            ));
            return;
        }

        // Do nothing if we've already kicked off this autosuggest request.
        if el.text() == data.in_flight_autosuggest_request {
            return;
        }
        data.in_flight_autosuggest_request = el.text().to_owned();

        // Clear the autosuggestion and kick it off in the background.
        flog!(reader_render, "Autosuggesting");
        data.autosuggestion.clear();
        let performer = get_autosuggestion_performer(
            parser,
            el.text().to_owned(),
            el.position(),
            data.history.clone(),
        );
        data.debouncers.autosuggestions.perform(performer);
    }

    /// Returns whether the cursor is at the end of the active line, as the
    /// cursor's end mode counts it.
    pub(super) fn is_at_end(&self) -> bool {
        let (_elt, el) = self.active_edit_line();
        match self.cursor_end_mode {
            CursorEndMode::Exclusive => el.position() == el.len(),
            CursorEndMode::Inclusive => el.position() + 1 >= el.len(),
        }
    }

    /// Returns whether the cursor is in the command line where the shown
    /// autosuggestion starts.
    pub(super) fn is_at_autosuggestion(&self) -> bool {
        if self.active_edit_line_tag() != EditableLineTag::Commandline {
            return false;
        }
        let autosuggestion = &self.autosuggestion;
        if autosuggestion.is_empty() {
            return false;
        }
        let el = &self.command_line;
        (match self.cursor_end_mode {
            CursorEndMode::Exclusive => el.position(),
            CursorEndMode::Inclusive => el.position() + 1,
        }) == autosuggestion.search_string_range.end
    }

    /// Returns whether the cursor is on the line, or in the lines, that the
    /// shown autosuggestion extends.
    pub(super) fn is_at_line_with_autosuggestion(&self) -> bool {
        if self.active_edit_line_tag() != EditableLineTag::Commandline {
            return false;
        }
        let autosuggestion = &self.autosuggestion;
        if autosuggestion.is_empty() {
            return false;
        }
        let el = &self.command_line;
        let search_string_range = &autosuggestion.search_string_range;
        // A single-line autosuggestion.
        range_of_line_at_cursor(el.text(), el.position()) == *search_string_range || {
            // A multi-line autosuggestion.
            search_string_range.start == 0 && el.position() <= search_string_range.end
        }
    }

    /// Accepts the `amount` of the shown autosuggestion into the command line.
    ///
    /// # Panics
    ///
    /// Panics unless the cursor is on a line with an autosuggestion.
    pub(super) fn accept_autosuggestion(&mut self, amount: AutosuggestionPortion) {
        assert!(self.is_at_line_with_autosuggestion());

        // Accepting an autosuggestion clears the pager.
        self.clear_pager();

        let autosuggestion = &self.autosuggestion;
        let autosuggestion_text = &autosuggestion.text;
        let search_string_range = autosuggestion.search_string_range.clone();
        // Accept the autosuggestion.
        let (range, replacement) = match amount {
            AutosuggestionPortion::Count(count) => {
                if count == usize::MAX {
                    (search_string_range, autosuggestion_text.clone())
                } else {
                    let pos = search_string_range.end;
                    let available = autosuggestion_text.len() - search_string_range.len();
                    let count = count.min(available);
                    if count == 0 {
                        return;
                    }
                    let start = autosuggestion_text.len() - available;
                    (
                        pos..pos,
                        autosuggestion_text[start..start + count].to_owned(),
                    )
                }
            }
            AutosuggestionPortion::Line => {
                let suggested = &autosuggestion_text[search_string_range.len()..];
                let line_end = suggested
                    .chars()
                    .position(|c| c == '\n')
                    .unwrap_or(suggested.len());
                if line_end == 0 {
                    return;
                }
                (
                    search_string_range.end..search_string_range.end,
                    suggested[..line_end].to_owned(),
                )
            }
            AutosuggestionPortion::PerMoveWordStyle { style, to_word_end } => {
                // Accept characters according to the specified style.

                let state_machine_dir = if to_word_end {
                    MoveWordDir::Left
                } else {
                    MoveWordDir::Right
                };
                let mut state = MoveWordStateMachine::new(style, state_machine_dir);
                let have = search_string_range.len();
                let mut want = have;
                while want < autosuggestion_text.len() {
                    let consumed = state.consume_char(autosuggestion_text, want);
                    if consumed {
                        want += 1;
                    } else {
                        break;
                    }
                }
                (
                    search_string_range.end..search_string_range.end,
                    autosuggestion_text[have..want].to_owned(),
                )
            }
        };
        self.replace_substring(EditableLineTag::Commandline, range, replacement);
        self.update_buff_pos(self.active_edit_line_tag(), None);
    }
}

#[cfg(test)]
mod tests {
    use std::ops::Range;

    use super::super::tests::{
        background_result, line_and_cursor, with_cursor_marked, with_reader,
    };
    use super::super::{CursorEndMode, EditableLineTag, Reader};
    use super::{
        Autosuggestion, combine_command_and_autosuggestion, get_autosuggestion_performer,
        match_history_item, try_apply_edit_to_autosuggestion,
    };
    use crate::{
        editable_line::Edit, history::SearchType, input::ReadlineCmd, prelude::*,
        tty_handoff::XTVERSION,
    };

    /// Verifies: REQ-SHELL-279. Technique: decision-table. Oracle: specification.
    ///
    /// Where the suggestion differs from the line in case only, the shown line takes the line's
    /// case if its last token has an uppercase letter, and the suggestion's otherwise.
    #[test]
    fn the_combined_line_takes_the_last_token_s_case_where_it_has_capitals() {
        assert_eq!(
            combine_command_and_autosuggestion(L!("alpha"), 0..5, L!("alphabeta")),
            L!("alphabeta")
        );

        // When the last token contains no capital letters, we use the case of the autosuggestion.
        assert_eq!(
            combine_command_and_autosuggestion(L!("alpha"), 0..5, L!("ALPHABETA")),
            L!("ALPHABETA")
        );

        // When the last token contains capital letters, we use its case.
        assert_eq!(
            combine_command_and_autosuggestion(L!("alPha"), 0..5, L!("alphabeTa")),
            L!("alPhabeTa")
        );

        // If autosuggestion is not longer than input, use the input's case.
        assert_eq!(
            combine_command_and_autosuggestion(L!("alpha"), 0..5, L!("ALPHAA")),
            L!("ALPHAA")
        );
        assert_eq!(
            combine_command_and_autosuggestion(L!("alpha"), 0..5, L!("ALPHA")),
            L!("alpha")
        );

        assert_eq!(
            combine_command_and_autosuggestion(L!("al\nbeta"), 0..2, L!("alpha")),
            L!("alpha\nbeta").to_owned()
        );
        assert_eq!(
            combine_command_and_autosuggestion(L!("alpha\nbe"), 6..8, L!("beta")),
            L!("alpha\nbeta").to_owned()
        );
        assert_eq!(
            combine_command_and_autosuggestion(L!("alpha\nbe\ngamma"), 6..8, L!("beta")),
            L!("alpha\nbeta\ngamma").to_owned()
        );
    }

    /// A whole history item's autosuggestion `text`, found by searching the
    /// range `search_string_range`, with `icase_matched_codepoints` for a
    /// case-insensitive match.
    fn suggestion(
        text: &wstr,
        search_string_range: Range<usize>,
        icase_matched_codepoints: Option<usize>,
    ) -> Autosuggestion {
        Autosuggestion {
            text: text.to_owned(),
            search_string_range,
            icase_matched_codepoints,
            is_whole_item_from_history: true,
        }
    }

    /// Applies `edit` to `command_line` with `autosuggestion` shown, and checks
    /// that the autosuggestion is kept as `expected`, or dropped for `None`; the
    /// case's `name` is in the failure's message.
    fn validate(
        name: &str,
        mut autosuggestion: Autosuggestion,
        command_line: &wstr,
        edit: &Edit,
        expected: Option<Autosuggestion>,
    ) {
        let expect_success = expected.is_some();
        assert_eq!(
            try_apply_edit_to_autosuggestion(&mut autosuggestion, command_line, edit),
            expect_success,
            "Test case '{name}' failed: incorrect result"
        );
        if let Some(expected) = expected {
            assert_eq!(
                autosuggestion, expected,
                "Test case '{name}' failed: incorrect autosuggestion state"
            );
        }
    }

    /// Verifies: REQ-SHELL-278. Technique: state-transition. Oracle: specification.
    ///
    /// An edit at the end of the searched text keeps the suggestion only where it types what
    /// the suggestion continues with, ignoring case for a case-insensitive suggestion.
    #[test]
    fn an_edit_keeps_the_autosuggestion_only_where_it_types_what_the_suggestion_continues_with() {
        validate(
            "No autosuggestion",
            Autosuggestion::default(),
            L!("echo"),
            &Edit::new(4..4, L!(" ").to_owned()),
            None,
        );

        validate(
            "Matching edit",
            suggestion(L!("echo hest"), 0..4, None),
            L!("echo"),
            &Edit::new(4..4, L!(" ").to_owned()),
            Some(suggestion(L!("echo hest"), 0..5, None)),
        );

        validate(
            "Edit before the end of the searched text",
            suggestion(L!("echo hest"), 0..4, None),
            L!("echo"),
            &Edit::new(2..2, L!("c").to_owned()),
            None,
        );

        validate(
            "Non-matching edit",
            suggestion(L!("echo hest"), 0..4, None),
            L!("echo"),
            &Edit::new(4..4, L!("f").to_owned()),
            None,
        );

        validate(
            "Case-insensitive matching edit",
            suggestion(L!("echo hest"), 0..4, Some(4)),
            L!("echo"),
            &Edit::new(4..4, L!(" H").to_owned()),
            Some(suggestion(L!("echo hest"), 0..6, Some(6))),
        );

        validate(
            "Case-insensitive matching deletion",
            suggestion(L!("Echo hest"), 0..4, Some(4)),
            L!("echo"),
            &Edit::new(3..4, L!("").to_owned()),
            Some(suggestion(L!("Echo hest"), 0..3, Some(3))),
        );

        validate(
            "Lowercase mapping is only partially matched",
            // U+0130 LATIN CAPITAL LETTER I WITH DOT ABOVE, whose lowercase mapping is two code
            // points long.
            suggestion(L!("echo \u{130}nstall"), 0..6, Some(6)),
            L!("echo i"),
            &Edit::new(6..6, L!("n").to_owned()),
            None,
        );
    }

    /// A case of matching a history item: the item, the search string, the search type, whether
    /// to look for a match ignoring case, and the range to suggest with whether case was ignored.
    type MatchCase = (
        &'static str,
        &'static str,
        SearchType,
        bool,
        (Option<Range<usize>>, bool),
    );

    /// Verifies: REQ-SHELL-278, REQ-SHELL-279. Technique: decision-table. Oracle: specification.
    ///
    /// A prefix search suggests the whole item the line starts, a line search the item's line the
    /// cursor's line starts, matching case first and ignoring it only where asked.
    #[test]
    fn a_history_item_matches_by_its_prefix_or_by_one_of_its_lines() {
        let cases: &[MatchCase] = &[
            (
                "echo hello",
                "echo",
                SearchType::Prefix,
                true,
                (Some(0..10), false),
            ),
            (
                "ECHO hello",
                "echo",
                SearchType::Prefix,
                true,
                (Some(0..10), true),
            ),
            (
                "ECHO hello",
                "echo",
                SearchType::Prefix,
                false,
                (None, false),
            ),
            (
                "ls\necho hi",
                "ech",
                SearchType::LinePrefix,
                true,
                (Some(3..10), false),
            ),
            (
                "ls\nECHO hi",
                "ech",
                SearchType::LinePrefix,
                true,
                (Some(3..10), true),
            ),
            (
                "ls\nECHO hi",
                "ech",
                SearchType::LinePrefix,
                false,
                (None, false),
            ),
            ("ls\nx", "ech", SearchType::LinePrefix, true, (None, true)),
        ];
        for &(full, search, search_type, look_for_icase, ref expected) in cases {
            assert_eq!(
                match_history_item(
                    &WString::from_str(full),
                    &WString::from_str(search),
                    search_type,
                    look_for_icase,
                ),
                *expected,
                "{full:?} {search:?}"
            );
        }
    }

    /// Empties the reader's history, adds `items` to it (oldest first), and lets the reader
    /// autosuggest; it also gives the terminal's version the empty answer the shell assumes when
    /// the terminal sends none, which the reader's painting reads.
    fn prepare(reader: &mut Reader<'_>, items: &[&str]) {
        XTVERSION.get_or_init(WString::new);
        reader.history.clear();
        for item in items {
            reader.history.add_commandline(WString::from_str(item));
        }
        reader.conf.autosuggest_ok = true;
    }

    /// Asks the reader for the autosuggestion of its command line and, where it starts a
    /// computation on its background thread, hands the result to the reader once the thread
    /// signals it, waiting `Timeout::Answer` at most.
    fn suggest(reader: &mut Reader<'_>) {
        reader.update_autosuggestion();
        if reader.in_flight_autosuggest_request.is_empty() {
            return;
        }
        let result = background_result(&mut reader.debouncers, |debouncers| {
            &mut debouncers.autosuggestions
        });
        reader.autosuggest_completed(result);
    }

    /// The autosuggestion a reader with the history `items` (oldest first) and the command line
    /// `before` (the cursor at `^`) computes on its own thread: its text, the searched range,
    /// and the code points matched ignoring case.
    fn computed(items: &[&str], before: &str) -> (String, Range<usize>, Option<usize>) {
        with_reader(before, |reader| {
            prepare(reader, items);
            let (text, cursor) = line_and_cursor(before);
            let performer =
                get_autosuggestion_performer(reader.parser(), text, cursor, reader.history.clone());
            let result = performer();
            (
                result.text.to_string(),
                result.search_string_range.clone(),
                result.icase_matched_codepoints,
            )
        })
    }

    /// A case of computing a suggestion: the history, the command line, and the suggestion's
    /// text, searched range and code points matched ignoring case.
    type SuggestionCase = (
        &'static [&'static str],
        &'static str,
        (&'static str, Range<usize>, Option<usize>),
    );

    /// Verifies: REQ-SHELL-278, REQ-SHELL-279. Technique: partition. Oracle: specification.
    ///
    /// The suggestion is the history item the line is a prefix of, else the item a later line
    /// of the command line starts, else one matching in case only, else a completion; a line
    /// ending in a quote or a blank before the cursor gets none.
    #[test]
    fn the_autosuggestion_comes_from_history_then_from_completions() {
        let cases: &[SuggestionCase] = &[
            (&["echo hello"], "ech^", ("echo hello", 0..3, None)),
            (&["echo one"], "ls\nech^", ("echo one", 3..6, None)),
            (&["echo XQZ"], "echo xq^", ("echo XQZ", 0..7, Some(7))),
            (
                &["builtin echo"],
                "BUILTI^",
                ("builtin echo", 0..6, Some(6)),
            ),
            (&[], "^", ("", 0..0, None)),
            (
                &["echo XQA", "echo XQB"],
                "echo xq^",
                ("echo XQB", 0..7, Some(7)),
            ),
            (&["nosuchcommand-xyz arg"], "nosuch^", ("", 0..6, Some(6))),
            (&["echo one"], "echo \\\nech^", ("", 7..10, Some(3))),
            (&[], "xyzzy-command-of-no-one^", ("", 0..23, Some(23))),
            (&[], "builti^", ("builtin ", 0..6, Some(6))),
            (&[], "echo 'x'^", ("", 0..0, None)),
            (&[], "echo^ ", ("", 0..0, None)),
        ];
        for (items, before, (text, range, icase)) in cases {
            assert_eq!(
                computed(items, before),
                (text.to_string(), range.clone(), *icase),
                "{items:?} {before:?}"
            );
        }
    }

    /// Runs `commands` on a reader whose history holds `items` (oldest first) and whose command
    /// line `before` (the cursor at `^`) has its autosuggestion, and gives the command line after
    /// them with `^` at the cursor, and the autosuggestion left (none once it is wholly typed).
    fn accepted(items: &[&str], before: &str, commands: &[ReadlineCmd]) -> (String, String) {
        with_reader(before, |reader| {
            prepare(reader, items);
            suggest(reader);
            for &command in commands {
                reader.handle_readline_command(command);
            }
            (
                with_cursor_marked(reader),
                reader.autosuggestion.text.to_string(),
            )
        })
    }

    /// A case of accepting a suggestion: the history, the commands, and the command line and
    /// suggestion after them.
    type AcceptCase = (
        &'static [&'static str],
        &'static [ReadlineCmd],
        (&'static str, &'static str),
    );

    /// Verifies: REQ-SHELL-278. Technique: partition. Oracle: specification.
    ///
    /// `accept-autosuggestion`, `forward-char` and `end-of-buffer` accept the whole suggestion,
    /// `end-of-line` the rest of its line, `forward-single-char` one character, `forward-word` one
    /// word (`forward-word-vi` up to the next word's start), and `suppress-autosuggestion` removes
    /// it.
    #[test]
    fn accepting_commands_take_the_whole_suggestion_or_a_part_of_it() {
        use ReadlineCmd::{
            AcceptAutosuggestion, EndOfBuffer, EndOfLine, ForwardChar, ForwardSingleChar,
            ForwardWordEmacs, ForwardWordEnd, ForwardWordVi, SuppressAutosuggestion,
        };
        let item: &[&str] = &["echo hello world"];
        let lines: &[&str] = &["echo a\necho b"];
        let cases: &[AcceptCase] = &[
            (item, &[], ("ech^", "echo hello world")),
            (item, &[AcceptAutosuggestion], ("echo hello world^", "")),
            (item, &[ForwardChar], ("echo hello world^", "")),
            (item, &[EndOfBuffer], ("echo hello world^", "")),
            (item, &[EndOfLine], ("echo hello world^", "")),
            (item, &[ForwardSingleChar], ("echo^", "echo hello world")),
            (item, &[ForwardWordEmacs], ("echo^", "echo hello world")),
            (item, &[ForwardWordEnd], ("echo^", "echo hello world")),
            (item, &[ForwardWordVi], ("echo ^", "echo hello world")),
            (
                item,
                &[ForwardWordEmacs, ForwardWordEmacs],
                ("echo hello^", "echo hello world"),
            ),
            (item, &[SuppressAutosuggestion], ("ech^", "")),
            (item, &[SuppressAutosuggestion, ForwardChar], ("ech^", "")),
            (lines, &[EndOfLine], ("echo a^", "echo a\necho b")),
            (lines, &[AcceptAutosuggestion], ("echo a\necho b^", "")),
        ];
        for &(items, commands, (after, left)) in cases {
            assert_eq!(
                accepted(items, "ech^", commands),
                (after.to_owned(), left.to_owned()),
                "{commands:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-278. Technique: boundary. Oracle: invariant.
    ///
    /// Where the line already holds the whole suggestion, accepting a character or the rest of
    /// the line accepts nothing and leaves the line as it is.
    #[test]
    fn accepting_a_fully_typed_suggestion_leaves_the_line_unchanged() {
        for command in [ReadlineCmd::ForwardSingleChar, ReadlineCmd::EndOfLine] {
            with_reader("echo^", |reader| {
                prepare(reader, &[]);
                reader.autosuggestion = Autosuggestion {
                    text: L!("echo").to_owned(),
                    search_string_range: 0..4,
                    icase_matched_codepoints: None,
                    is_whole_item_from_history: true,
                };
                assert!(reader.is_at_autosuggestion());
                reader.handle_readline_command(command);
                assert_eq!(with_cursor_marked(reader), "echo^", "{command:?}");
            });
        }
    }

    /// Verifies: REQ-SHELL-278. Technique: state-transition. Oracle: specification.
    ///
    /// Typing what the suggestion continues with keeps it, typing anything else drops it, and a
    /// line of blanks gets no suggestion.
    #[test]
    fn typing_keeps_the_suggestion_only_while_the_text_continues_it() {
        with_reader("ech^", |reader| {
            prepare(reader, &["echo hello"]);
            suggest(reader);
            assert_eq!(reader.autosuggestion.text, L!("echo hello"));
            // The same suggestion again changes nothing.
            let performer = get_autosuggestion_performer(
                reader.parser(),
                L!("ech").to_owned(),
                3,
                reader.history.clone(),
            );
            reader.autosuggest_completed(performer());
            assert_eq!(reader.autosuggestion.text, L!("echo hello"));
            reader.insert_string(EditableLineTag::Commandline, L!("o").to_owned());
            assert_eq!(reader.autosuggestion.text, L!("echo hello"));
            assert_eq!(reader.autosuggestion.search_string_range, 0..4);
            assert!(reader.is_at_line_with_autosuggestion());
            // The suggestion still applies, so asking again computes nothing.
            reader.update_autosuggestion();
            assert!(reader.in_flight_autosuggest_request.is_empty());
            reader.insert_string(EditableLineTag::Commandline, L!("x").to_owned());
            assert!(reader.autosuggestion.is_empty());
            assert!(!reader.is_at_autosuggestion());
            assert!(!reader.is_at_line_with_autosuggestion());
        });
        with_reader("  ^", |reader| {
            prepare(reader, &["echo hello"]);
            assert!(!reader.can_autosuggest());
            suggest(reader);
            assert!(reader.autosuggestion.is_empty());
        });
    }

    /// Verifies: REQ-SHELL-278. Technique: state-transition. Oracle: invariant.
    ///
    /// A suggestion computed for a line the person has since changed is given up and dropped,
    /// and asking twice for the same line starts one computation (the docs are silent on the background
    /// computation; the oracle is that a suggestion always fits the line shown).
    #[test]
    fn a_suggestion_for_a_changed_line_is_dropped() {
        with_reader("ech^", |reader| {
            prepare(reader, &["echo hello"]);
            let performer = get_autosuggestion_performer(
                reader.parser(),
                L!("ech").to_owned(),
                3,
                reader.history.clone(),
            );
            // The line changes before the computation runs, which then gives up.
            reader.insert_string(EditableLineTag::Commandline, L!("x").to_owned());
            reader.autosuggest_completed(performer());
            assert!(reader.autosuggestion.is_empty());

            reader.update_autosuggestion();
            let first = reader.in_flight_autosuggest_request.clone();
            reader.update_autosuggestion();
            assert_eq!(reader.in_flight_autosuggest_request, first);
            suggest(reader);
            assert!(reader.autosuggestion.is_empty());
        });
    }

    /// Verifies: REQ-SHELL-278. Technique: partition. Oracle: invariant.
    ///
    /// A suggestion for a command line of several lines covers every line up to the searched
    /// text's end, so that the cursor on an earlier line is on a line with the suggestion, though
    /// not at it (the docs are silent on lines; the oracle is that the suggestion covers them).
    #[test]
    fn a_suggestion_of_several_lines_extends_each_line_it_covers() {
        with_reader("echo a\nec^", |reader| {
            prepare(reader, &["echo a\necho b"]);
            suggest(reader);
            assert_eq!(reader.autosuggestion.text, L!("echo a\necho b"));
            assert_eq!(reader.autosuggestion.search_string_range, 0..9);
            assert!(reader.is_at_line_with_autosuggestion());
            reader.handle_readline_command(ReadlineCmd::BeginningOfBuffer);
            assert!(reader.is_at_line_with_autosuggestion());
            assert!(!reader.is_at_autosuggestion());
        });
    }

    /// Verifies: REQ-SHELL-278. Technique: boundary. Oracle: invariant.
    ///
    /// With the cursor ending on the last character rather than after it (`fish_cursor_end_mode`
    /// inclusive), standing on the last character counts as the end of the line and as the
    /// place of the suggestion.
    #[test]
    fn the_inclusive_cursor_end_counts_the_last_character_as_the_end() {
        with_reader("ec^h", |reader| {
            prepare(reader, &[]);
            reader.autosuggestion = Autosuggestion {
                text: L!("echo").to_owned(),
                search_string_range: 0..3,
                icase_matched_codepoints: None,
                is_whole_item_from_history: true,
            };
            assert!(!reader.is_at_end());
            assert!(!reader.is_at_autosuggestion());
            reader.cursor_end_mode = CursorEndMode::Inclusive;
            assert!(reader.is_at_end());
            assert!(reader.is_at_autosuggestion());
        });
    }
}

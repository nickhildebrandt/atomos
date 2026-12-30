// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/reader.rs`; split from the reader by
//! concern, its unwraps replaced and its tests added.
//!
//! The command line's state held by the reader: its two editable lines (the
//! command line and the pager's search field), the cursor, the kill ring's
//! use, undo and redo, and moving by words and brackets.

use std::{
    ops::Range,
    sync::{Arc, atomic::Ordering},
};

use atomos_aosh_fallback::fish_wcwidth;
use atomos_aosh_widestring::word_char::is_blank;

use super::{
    CursorEndMode, CursorSelectionMode, EditableLineTag, GENERATION, JumpDirection, JumpPrecision,
    Kill, LayoutData, ReaderConfig, ReaderData, ReadlineLoopState, TransientEdit,
    autosuggestion::{Autosuggestion, try_apply_edit_to_autosuggestion},
    commandline_get_state, commandline_state_snapshot,
    history_pager::HistoryPagerInvocation,
    history_search::ReaderHistorySearch,
};
use super::{
    iothreads::Debouncers,
    word_motion::{MoveWordDir, MoveWordStateMachine, MoveWordStyle},
};
use crate::{
    editable_line::{Edit, EditableLine},
    flog::flog,
    history::{History, SearchDirection},
    input::{CharEvent, InputData, ReadlineCmd},
    key::ViewportPosition,
    kill::{kill_add, kill_replace},
    pager::{PageRendering, Pager, SelectionMotion},
    parse_util::get_token_extent,
    prelude::*,
    screen::{CharOffset, Screen},
    threads::assert_is_main_thread,
};

impl ReaderData {
    /// Creates the state of one reader, with an empty command line, or for the top-level reader
    /// with the command line and cursor the `commandline` builtin last left in its snapshot, so
    /// that a reader started from fish script begins where that script put it.
    pub(super) fn new(
        input_data: InputData,
        history: Arc<History>,
        conf: ReaderConfig,
        is_top_level: bool,
    ) -> Box<Self> {
        let mut command_line = EditableLine::default();
        if is_top_level {
            let state = commandline_state_snapshot();
            command_line.push_edit(Edit::new(0..0, state.text.clone()), false);
            command_line.set_position(state.cursor_pos);
        }
        Box::new(Self {
            conf,
            command_line,
            command_line_transient_edit: None,
            rendered_layout: LayoutData::default(),
            autosuggestion: Autosuggestion::default(),
            saved_autosuggestion: None,
            pager: Pager::default(),
            current_page_rendering: PageRendering::default(),
            suppress_autosuggestion: false,
            reset_loop_state: false,
            first_prompt: true,
            last_flash: None,
            flash_autosuggestion: false,
            screen: Screen::default(),
            input_data,
            queued_repaint: false,
            history,
            history_search: ReaderHistorySearch::default(),
            history_pager: None,
            cursor_selection_mode: CursorSelectionMode::Exclusive,
            cursor_end_mode: CursorEndMode::Exclusive,
            selection: None,
            left_prompt_buff: WString::new(),
            mode_prompt_buff: WString::new(),
            right_prompt_buff: WString::new(),
            cycle_command_line: WString::new(),
            cycle_cursor_pos: 0,
            exit_loop_requested: false,
            did_warn_for_bg_jobs: false,
            kill_item: WString::new(),
            force_exec_prompt_and_repaint: false,
            last_jump_target: None,
            last_jump_direction: JumpDirection::Forward,
            last_jump_precision: JumpPrecision::To,
            in_flight_highlight_request: WString::new(),
            in_flight_autosuggest_request: WString::new(),
            rls: None,
            debouncers: Debouncers::new(),
        })
    }

    /// Records the terminal's current status as the one the screen last saw.
    ///
    /// We repaint our prompt if `fstat` reports the tty as having changed, but we do not react
    /// to tty changes that we initiated, because of commands or on-variable events (for example
    /// for `fish_bind_mode`); see fish-shell issue 3481. A caller that changed the tty itself
    /// saves the state here so that its own change does not cause a repaint.
    pub fn save_screen_state(&mut self) {
        self.screen.save_status();
    }

    /// Tells whether the user is moving through the pager's contents, either the completion
    /// pager's or the history pager's, so that keys go to the pager rather than the command line.
    pub(super) fn is_navigating_pager_contents(&self) -> bool {
        self.pager.is_navigating_contents() || self.history_pager.is_some()
    }

    /// Returns the editable line the tag names: the command line or the pager's search field.
    pub(super) fn edit_line(&self, elt: EditableLineTag) -> &EditableLine {
        match elt {
            EditableLineTag::Commandline => &self.command_line,
            EditableLineTag::SearchField => &self.pager.search_field_line,
        }
    }

    /// Returns the editable line the tag names, for changing it: the command line or the
    /// pager's search field.
    pub(super) fn edit_line_mut(&mut self, elt: EditableLineTag) -> &mut EditableLine {
        match elt {
            EditableLineTag::Commandline => &mut self.command_line,
            EditableLineTag::SearchField => &mut self.pager.search_field_line,
        }
    }

    /// The line that is currently being edited. Typically the command line, but may be the search
    /// field.
    pub(super) fn active_edit_line_tag(&self) -> EditableLineTag {
        if self.is_navigating_pager_contents() && self.pager.is_search_field_shown() {
            return EditableLineTag::SearchField;
        }
        EditableLineTag::Commandline
    }

    /// Returns the line currently being edited together with its tag, so that a command can
    /// both read the line and later name it to the editing functions.
    pub(super) fn active_edit_line(&self) -> (EditableLineTag, &EditableLine) {
        let elt = self.active_edit_line_tag();
        (elt, self.edit_line(elt))
    }

    /// Returns the line currently being edited, for changing it, together with its tag.
    pub(super) fn active_edit_line_mut(&mut self) -> (EditableLineTag, &mut EditableLine) {
        let elt = self.active_edit_line_tag();
        (elt, self.edit_line_mut(elt))
    }

    /// Returns the state of the running read loop, which commands consult to see what the
    /// previous command was.
    ///
    /// # Panics
    ///
    /// Panics when no read loop is running.
    pub(super) fn rls(&self) -> &ReadlineLoopState {
        let Some(rls) = self.rls.as_ref() else {
            unreachable!("the read loop's state is set for as long as the read loop runs");
        };
        rls
    }

    /// Returns the state of the running read loop, for changing it.
    ///
    /// # Panics
    ///
    /// Panics when no read loop is running.
    pub(super) fn rls_mut(&mut self) -> &mut ReadlineLoopState {
        let Some(rls) = self.rls.as_mut() else {
            unreachable!("the read loop's state is set for as long as the read loop runs");
        };
        rls
    }

    /// Does what we need to do whenever one of our lines changes: for the command line, it
    /// counts a new generation and updates the autosuggestion as asked; for the search field,
    /// it filters the pager anew.
    ///
    /// # Panics
    ///
    /// Panics when asked to restore an autosuggestion while none is saved.
    pub(super) fn command_line_changed(
        &mut self,
        elt: EditableLineTag,
        autosuggestion_update: AutosuggestionUpdate,
    ) {
        assert_is_main_thread();
        match elt {
            EditableLineTag::Commandline => {
                // Update the gen count.
                GENERATION.fetch_add(1, Ordering::Relaxed);
                let saved_autosuggestion = self.saved_autosuggestion.take();
                match autosuggestion_update {
                    AutosuggestionUpdate::Preserve => (),
                    AutosuggestionUpdate::Remove => self.autosuggestion.clear(),
                    AutosuggestionUpdate::RemoveAndSave => {
                        self.saved_autosuggestion = Some(std::mem::take(&mut self.autosuggestion));
                    }
                    AutosuggestionUpdate::Restore => {
                        let Some(saved_autosuggestion) = saved_autosuggestion else {
                            unreachable!(
                                "an autosuggestion is restored only when one is saved, as \
                                 push_edit_internal checks"
                            );
                        };
                        self.autosuggestion = saved_autosuggestion;
                        self.suppress_autosuggestion = false;
                    }
                }
            }
            EditableLineTag::SearchField => {
                if self.history_pager.is_some() {
                    self.fill_history_pager(
                        HistoryPagerInvocation::Anew,
                        Some(SelectionMotion::Next),
                        SearchDirection::Backward,
                    );
                    return;
                }
                if self.pager.is_empty() {
                    return;
                }
                self.pager.refilter_completions();
                self.pager_selection_changed();
            }
        }
    }

    /// Reflect our current data in the command line state snapshot.
    pub(super) fn update_commandline_state(&self) {
        let mut snapshot = commandline_state_snapshot();
        if snapshot.text != self.command_line.text() {
            snapshot.text = self.command_line.text().to_owned();
        }
        snapshot.cursor_pos = self.command_line.position();
        snapshot.history = Some(self.history.clone());
        snapshot.selection = self.get_selection();
        snapshot.pager_mode = !self.pager.is_empty();
        snapshot.pager_fully_disclosed = self.current_page_rendering.remaining_to_disclose == 0;
        if (snapshot.search_field.is_some() != self.pager.search_field_shown)
            || snapshot
                .search_field
                .as_ref()
                .is_some_and(|(text, position)| {
                    text != self.pager.search_field_line.text()
                        || *position != self.pager.search_field_line.position()
                })
        {
            snapshot.search_field = self.pager.search_field_shown.then(|| {
                (
                    self.pager.search_field_line.text().to_owned(),
                    self.pager.search_field_line.position(),
                )
            });
        }
        snapshot.search_mode = self.history_search.active();
    }

    /// Apply any changes from the reader snapshot. This is called after running fish script,
    /// incorporating changes from the commandline builtin.
    pub(super) fn apply_commandline_state_changes(&mut self) {
        // Only the text and cursor position may be changed.
        let state = commandline_get_state(false);
        if state.text != self.command_line.text()
            || state.cursor_pos != self.command_line.position()
        {
            // The commandline builtin changed our contents.
            self.clear_pager();
            self.set_buffer_maintaining_pager(&state.text, state.cursor_pos);
            self.reset_loop_state = true;
        } else if let Some((new_search_field, new_cursor_pos)) = state.search_field {
            if !self.pager.search_field_shown {
                return; // Not yet supported.
            }
            if new_search_field == self.pager.search_field_line.text()
                && new_cursor_pos == self.pager.search_field_line.position()
            {
                return;
            }
            self.push_edit(
                EditableLineTag::SearchField,
                Edit::new(0..self.pager.search_field_line.len(), new_search_field),
            );
            self.pager.search_field_line.set_position(new_cursor_pos);
        }
    }

    /// Updates the cursor position of the line the tag names, or with `None` only re-applies the
    /// cursor end mode and the selection to the current position. Returns `false` when the
    /// cursor end mode left the cursor where it was.
    pub(super) fn update_buff_pos(
        &mut self,
        elt: EditableLineTag,
        mut new_pos: Option<usize>,
    ) -> bool {
        let el = self.edit_line(elt);
        if self.cursor_end_mode == CursorEndMode::Inclusive {
            let mut pos = new_pos.unwrap_or(el.position());
            if !el.is_empty() && pos == el.len() {
                pos = el.len() - 1;
                if el.position() == pos {
                    return false;
                }
                new_pos = Some(pos);
            }
        }
        let old_pos = el.position();
        if let Some(pos) = new_pos {
            self.edit_line_mut(elt).set_position(pos);
        }

        if elt != EditableLineTag::Commandline {
            return true;
        }
        // When moving across lines, hold off on autosuggestions until the next insertion.
        if let Some(new_pos) = new_pos {
            let range = if new_pos <= old_pos {
                new_pos..old_pos
            } else {
                old_pos..new_pos
            };
            if self.command_line.text()[range].contains('\n') {
                self.suppress_autosuggestion = true;
            }
        }
        let buff_pos = self.command_line.position();
        let target_char = usize::from(self.cursor_selection_mode == CursorSelectionMode::Inclusive);
        let Some(selection) = self.selection.as_mut() else {
            return true;
        };
        if selection.begin <= buff_pos {
            selection.start = selection.begin;
            selection.stop = buff_pos + target_char;
        } else {
            selection.start = buff_pos;
            selection.stop = selection.begin + target_char;
        }
        true
    }

    /// Handles a left mouse click at a position of the terminal's viewport: a click into the
    /// command line moves the cursor there, and a click on a completion in the pager selects it.
    pub fn mouse_left_click(&mut self, click_position: ViewportPosition) {
        flog!(
            reader,
            "Received left mouse click at",
            format!("{:?}", click_position),
        );
        match self.screen.offset_in_cmdline_given_cursor(click_position) {
            CharOffset::Cmd(new_pos) | CharOffset::Pointer(new_pos) => {
                let (elt, _el) = self.active_edit_line();
                self.update_buff_pos(elt, Some(new_pos));
            }
            CharOffset::Pager(index) if self.pager.selected_completion_index != Some(index) => {
                self.pager.selected_completion_index = Some(index);
                self.pager_selection_changed();
            }
            CharOffset::Pager(_) | CharOffset::None => {}
        }
    }

    /// Asks for the prompts to be run again and the screen repainted, by queueing a `repaint`
    /// command once; a caller needs it when something the prompts show has changed outside the
    /// reader.
    pub fn schedule_prompt_repaint(&mut self) {
        if self.force_exec_prompt_and_repaint {
            return;
        }
        self.force_exec_prompt_and_repaint = true;
        self.input_data
            .queue_char(CharEvent::from_readline(ReadlineCmd::Repaint, vec![]));
    }
}

/// What a change of the command line does to the autosuggestion shown after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AutosuggestionUpdate {
    /// The edit agrees with the autosuggestion, which stays.
    Preserve,
    /// The autosuggestion goes.
    Remove,
    /// The autosuggestion goes, but is saved, so that deleting the text that replaced it can
    /// bring it back.
    RemoveAndSave,
    /// The saved autosuggestion comes back.
    Restore,
}

impl ReaderData {
    /// Kills the range of the line the tag names: removes it and puts it into the kill ring,
    /// as a new item when `newv` is true, or else joined to the current item as `mode` says.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the kill mode is a two-variant value that callers in other files pass by value"
    )]
    pub(super) fn kill(
        &mut self,
        elt: EditableLineTag,
        range: Range<usize>,
        mode: Kill,
        newv: bool,
    ) {
        let text = match elt {
            EditableLineTag::Commandline => &self.command_line,
            EditableLineTag::SearchField => &self.pager.search_field_line,
        }
        .text();
        let kill_item = &mut self.kill_item;
        if newv {
            *kill_item = text[range.clone()].to_owned();
            kill_add(kill_item.clone());
        } else {
            let old = kill_item.to_owned();
            match mode {
                Kill::Append => kill_item.push_utfstr(&text[range.clone()]),
                Kill::Prepend => {
                    *kill_item = text[range.clone()].to_owned();
                    kill_item.push_utfstr(&old);
                }
            }

            kill_replace(&old, kill_item.clone());
        }
        self.erase_substring(elt, range);
    }

    /// Inserts the characters of the string at the cursor of the line the tag names; the next
    /// repaint shows them with syntax highlighting and the rest.
    pub(super) fn insert_string(&mut self, elt: EditableLineTag, s: WString) {
        let history_search_active = self.history_search.active();
        let el = self.edit_line(elt);
        self.push_edit_internal(
            elt,
            Edit::new(el.position()..el.position(), s),
            /*allow_coalesce=*/ !history_search_active,
        );
        if elt == EditableLineTag::Commandline {
            self.command_line_transient_edit = None;
            self.suppress_autosuggestion = false;
        }
    }

    /// Erases the characters of the range from the line the tag names.
    pub(super) fn erase_substring(&mut self, elt: EditableLineTag, range: Range<usize>) {
        self.push_edit(elt, Edit::new(range, L!("").to_owned()));
    }

    /// Erases the whole line the tag names, as one edit that can be undone.
    pub(super) fn clear(&mut self, elt: EditableLineTag) {
        let el = self.edit_line(elt);
        if !el.is_empty() {
            self.erase_substring(elt, 0..el.len());
        }
    }

    /// Replaces the text of the range in the line the tag names by the replacement.
    pub(super) fn replace_substring(
        &mut self,
        elt: EditableLineTag,
        range: Range<usize>,
        replacement: WString,
    ) {
        self.push_edit(elt, Edit::new(range, replacement));
    }

    /// Applies the edit to the line the tag names as an undo step of its own, and updates what
    /// depends on the line.
    pub(super) fn push_edit(&mut self, elt: EditableLineTag, edit: Edit) {
        self.push_edit_internal(elt, edit, /*allow_coalesce=*/ false);
    }

    /// Inserts the character at the cursor of the line the tag names; the next repaint shows it
    /// with syntax highlighting and the rest.
    pub(super) fn insert_char(&mut self, elt: EditableLineTag, c: char) {
        self.insert_string(elt, WString::from_chars([c]));
    }

    /// Sets the string as the whole text of the line the tag names, and puts its cursor at the
    /// position.
    pub(super) fn set_command_line_and_position(
        &mut self,
        elt: EditableLineTag,
        new_str: WString,
        pos: usize,
    ) {
        self.push_edit(elt, Edit::new(0..self.edit_line(elt).len(), new_str));
        self.edit_line_mut(elt).set_position(pos);
        self.update_buff_pos(elt, Some(pos));
    }
}

impl ReaderData {
    /// Applies the edit to the line the tag names, joining it with the previous undo step where
    /// `allow_coalesce` lets it, and decides what becomes of the autosuggestion: kept when the
    /// edit agrees with it, saved when typing replaced it, and restored when deleting that text
    /// brings it back.
    pub(super) fn push_edit_internal(
        &mut self,
        elt: EditableLineTag,
        edit: Edit,
        allow_coalesce: bool,
    ) {
        let mut autosuggestion_update = AutosuggestionUpdate::Remove;
        if elt == EditableLineTag::Commandline {
            let preserves_autosuggestion = try_apply_edit_to_autosuggestion(
                &mut self.autosuggestion,
                self.command_line.text(),
                &edit,
            );

            if preserves_autosuggestion {
                autosuggestion_update = AutosuggestionUpdate::Preserve;
            } else if !self.autosuggestion.is_empty()
                && edit.range().start == self.autosuggestion.search_string_range.end
                && edit.range().is_empty()
                && !edit.replacement().is_empty()
            {
                // When inserting at the autosuggestion something that doesn't match, save it.
                autosuggestion_update = AutosuggestionUpdate::RemoveAndSave;
            } else if self
                .saved_autosuggestion
                .as_ref()
                .is_some_and(|saved_autosuggestion| {
                    self.conf.autosuggest_ok
                        && self.history_search.is_at_present()
                        && edit.replacement().is_empty()
                        && edit.range().start == saved_autosuggestion.search_string_range.end
                        && !edit.range().is_empty()
                })
            {
                autosuggestion_update = AutosuggestionUpdate::Restore;
            }
        }
        self.edit_line_mut(elt).push_edit(edit, allow_coalesce);
        self.command_line_changed(elt, autosuggestion_update);
    }

    /// Undoes the last edit of the line the tag names. Returns `false` when there was nothing to
    /// undo.
    pub(super) fn undo(&mut self, elt: EditableLineTag) -> bool {
        let ok = self.edit_line_mut(elt).undo();
        if ok {
            self.command_line_changed(elt, AutosuggestionUpdate::Remove);
        }
        ok
    }

    /// Redoes the last undone edit of the line the tag names. Returns `false` when there was
    /// nothing to redo.
    pub(super) fn redo(&mut self, elt: EditableLineTag) -> bool {
        let ok = self.edit_line_mut(elt).redo();
        if ok {
            self.command_line_changed(elt, AutosuggestionUpdate::Remove);
        }
        ok
    }

    /// Undoes the transient edit and updates the command line accordingly.
    pub(super) fn clear_transient_edit(&mut self) {
        if self.command_line_transient_edit.is_none() {
            return;
        }
        self.undo(EditableLineTag::Commandline);
        self.update_buff_pos(EditableLineTag::Commandline, None);
        self.command_line_transient_edit = None;
    }

    /// Replaces the token under the cursor of the line being edited by the new token.
    pub(super) fn replace_current_token(&mut self, new_token: WString) {
        // Find current token.
        let (elt, el) = self.active_edit_line();
        let (token_range, _) = get_token_extent(el.text(), el.position());

        self.replace_substring(elt, token_range, new_token);
    }

    /// Applies the history search to the command line.
    ///
    /// # Panics
    ///
    /// Panics when no history search is active.
    pub(super) fn update_command_line_from_history_search(&mut self) {
        assert!(self.history_search.active());
        if self.command_line_transient_edit.take() == Some(TransientEdit::HistorySearch) {
            self.undo(EditableLineTag::Commandline);
        }
        if !self.history_search.is_at_present() {
            let new_text = self.history_search.current_result().to_owned();
            if self.history_search.by_token() {
                self.replace_current_token(new_text);
            } else {
                self.replace_substring(
                    EditableLineTag::Commandline,
                    0..self.command_line.len(),
                    new_text,
                );
                if self.history_search.by_prefix()
                    && !self.history_search.search_string().is_empty()
                {
                    self.command_line
                        .set_position(self.history_search.search_string().len());
                }
            }
            self.command_line_transient_edit = Some(TransientEdit::HistorySearch);
        }
        self.update_buff_pos(EditableLineTag::Commandline, None);
    }

    /// Removes the character before the cursor of the line being edited, or the one under it
    /// when `backward` is false, together with any zero-width characters composed with it.
    pub(super) fn delete_char(&mut self, backward: bool /* = true */) {
        let (elt, el) = self.active_edit_line();

        let mut pos = el.position();
        if !backward {
            pos += 1;
        }
        let pos_end = pos;

        if el.position() == 0 && backward {
            return;
        }

        // Fake composed character sequences by continuing to delete until we delete a character of
        // width at least 1.
        loop {
            pos -= 1;
            if fish_wcwidth(el.text().char_at(pos)).is_none_or(|w| w != 0) || pos == 0 {
                break;
            }
        }
        self.suppress_autosuggestion = true;
        self.erase_substring(elt, pos..pos_end);
        self.update_buff_pos(elt, None);
    }
}

impl ReaderData {
    /// Moves the cursor of the line the tag names by one word, or erases one word. It is used by
    /// Alt-Left, Alt-Right and Ctrl-W to move or erase by blocks.
    ///
    /// The direction says which way to go; `erase` whether to erase the characters along the
    /// way or only move past them; `newv` whether the erased text starts a new kill item rather
    /// than joining the previous one; and `to_word_end` whether to stop at the end of a word
    /// rather than at its start.
    pub(super) fn move_word(
        &mut self,
        elt: EditableLineTag,
        direction: MoveWordDir,
        erase: bool,
        style: MoveWordStyle,
        newv: bool,
        to_word_end: bool,
    ) {
        let move_right = direction == MoveWordDir::Right;
        let state_machine_dir = if to_word_end {
            match direction {
                MoveWordDir::Left => MoveWordDir::Right,
                MoveWordDir::Right => MoveWordDir::Left,
            }
        } else {
            direction
        };
        let el = self.edit_line(elt);
        let boundary = if move_right { el.len() } else { 0 };

        // Return if we are already at the edge.
        if el.position() == boundary {
            return;
        }

        // When moving left, a value of 1 means the character at index 0.
        let mut state = MoveWordStateMachine::new(style, state_machine_dir);
        let start_buff_pos = el.position();

        let mut buff_pos = el.position();

        let end = if move_right {
            if to_word_end { el.len() - 1 } else { el.len() }
        } else if to_word_end {
            usize::MAX
        } else {
            0
        };

        while buff_pos != end {
            if buff_pos == el.len() && (move_right || to_word_end) {
                if !move_right && to_word_end && buff_pos != 0 {
                    buff_pos -= 1;
                } else {
                    break;
                }
            }
            let char_pos = if move_right {
                if to_word_end { buff_pos + 1 } else { buff_pos }
            } else if to_word_end {
                buff_pos
            } else {
                buff_pos.wrapping_sub(1)
            };
            let consumed = state.consume_char(el.text(), char_pos);
            if consumed {
                buff_pos = if move_right {
                    buff_pos + 1
                } else {
                    buff_pos.wrapping_sub(1)
                };
            } else {
                break;
            }
        }

        if buff_pos == usize::MAX {
            buff_pos = 0;
        }

        // If we are moving left, buff_pos - 1 is the index of the first character we do not
        // delete (possibly -1). If we are moving right, then buff_pos is that index, possibly the
        // line's length.
        if erase {
            // Don't autosuggest after a kill.
            if elt == EditableLineTag::Commandline {
                self.suppress_autosuggestion = true;
            }

            if move_right {
                self.kill(
                    elt,
                    start_buff_pos..(buff_pos + usize::from(to_word_end)),
                    Kill::Append,
                    newv,
                );
            } else {
                self.kill(
                    elt,
                    buff_pos..start_buff_pos + usize::from(to_word_end),
                    Kill::Prepend,
                    newv,
                );
            }
        } else {
            self.update_buff_pos(elt, Some(buff_pos));
        }
    }

    /// Deletes the word under the cursor of the line the tag names together with the blanks
    /// after it (or, where there are none, before it), as vi's `daw` does; on a blank, it deletes
    /// the blanks and the next word.
    pub(super) fn delete_a_word(&mut self, elt: EditableLineTag, style: MoveWordStyle, newv: bool) {
        let el = self.edit_line(elt);
        let pos = el.position();
        if pos == el.len() {
            return;
        }
        let text_slice = el.text().as_char_slice();
        let on_blank = is_blank(text_slice[pos]);

        if on_blank {
            // first move backward until non-spaces
            let mut begin_pos = 0;
            for index in (0..pos).rev() {
                if !is_blank(text_slice[index]) {
                    begin_pos = index + 1;
                    break;
                }
            }
            self.update_buff_pos(elt, Some(begin_pos));
            // then delete to next word end
            self.move_word(elt, MoveWordDir::Right, true, style, newv, true);
        } else {
            // first, move right by 1
            if pos < el.len() - 1 {
                self.update_buff_pos(elt, Some(el.position() + 1));
            }
            // then move to word start
            self.move_word(
                elt,
                MoveWordDir::Left,
                /*erase=*/ false,
                style,
                newv,
                false,
            );
            let word_start = self.edit_line(elt).position();
            self.move_word(
                elt,
                MoveWordDir::Right,
                /*erase=*/ false,
                style,
                newv,
                true,
            );

            let el = self.edit_line(elt);
            let word_end = el.position() + 1;
            let text_slice = el.text().as_char_slice();
            let len = el.len();
            let kill_range = if word_end < len && is_blank(text_slice[word_end]) {
                let mut end_pos = len;
                for (index, &c) in text_slice.iter().enumerate().skip(word_end + 1) {
                    if !is_blank(c) {
                        end_pos = index;
                        break;
                    }
                }
                word_start..end_pos
            } else if word_start > 0 && is_blank(text_slice[word_start - 1]) {
                let mut begin_pos = 0;
                for index in (0..word_start - 1).rev() {
                    if !is_blank(text_slice[index]) {
                        begin_pos = index + 1;
                        break;
                    }
                }
                begin_pos..word_end
            } else {
                word_start..word_end
            };
            self.update_buff_pos(elt, Some(word_start));
            self.kill(elt, kill_range, Kill::Append, newv);
        }
    }

    /// Deletes the word under the cursor of the line the tag names without the blanks around
    /// it, as vi's `diw` does; on a blank, it deletes only the run of blanks.
    pub(super) fn delete_inner_word(
        &mut self,
        elt: EditableLineTag,
        style: MoveWordStyle,
        newv: bool,
    ) {
        let el = self.edit_line(elt);
        let len = el.len();
        let pos = el.position();
        if pos == len {
            return;
        }
        let text_slice = el.text().as_char_slice();
        if is_blank(text_slice[pos]) {
            // Cursor is on whitespace: delete whitespace only
            let mut begin_pos = 0;
            for index in (0..pos).rev() {
                if !is_blank(text_slice[index]) {
                    begin_pos = index + 1;
                    break;
                }
            }
            let mut end_pos = len;
            for (index, &c) in text_slice.iter().enumerate().skip(pos) {
                if !is_blank(c) {
                    end_pos = index;
                    break;
                }
            }
            self.kill(elt, begin_pos..end_pos, Kill::Append, newv);
        } else {
            if el.position() != 0 {
                // first, move right by 1
                self.update_buff_pos(elt, Some(el.position() + 1));
                // then move to word start
                self.move_word(
                    elt,
                    MoveWordDir::Left,
                    /*erase=*/ false,
                    style,
                    newv,
                    false,
                );
            }
            self.move_word(
                elt,
                MoveWordDir::Right,
                /*erase=*/ true,
                style,
                newv,
                true,
            );
        }
    }

    /// Moves the cursor of the line the tag names from the bracket at `jump_from` to the bracket
    /// that matches it, onto it or, by the precision, just inside it. Returns `false` when there
    /// is no matching bracket or the cursor did not move.
    pub(super) fn jump_to_matching_bracket(
        &mut self,
        precision: JumpPrecision,
        elt: EditableLineTag,
        jump_from: usize,
        l_bracket: char,
        r_bracket: char,
    ) -> bool {
        let el = self.edit_line(elt);
        let mut closing: usize = 0;
        let mut brackets_stack = Vec::new();
        while closing < el.len() {
            if el.at(closing) == l_bracket {
                brackets_stack.push(closing);
            } else if el.at(closing) == r_bracket {
                match brackets_stack.pop() {
                    Some(opening) if jump_from == opening => {
                        return match precision {
                            JumpPrecision::Till => self.update_buff_pos(elt, Some(closing - 1)),
                            JumpPrecision::To => self.update_buff_pos(elt, Some(closing)),
                        };
                    }
                    Some(opening) if jump_from == closing => {
                        return match precision {
                            JumpPrecision::Till => self.update_buff_pos(elt, Some(opening + 1)),
                            JumpPrecision::To => self.update_buff_pos(elt, Some(opening)),
                        };
                    }
                    _ => {}
                }
            }
            closing += 1;
        }
        false
    }

    /// Jumps to the target character, as vi's `f`, `F`, `t` and `T` do, and remembers the jump
    /// so that `;` and `,` can repeat it. Returns `false` when the target was not found.
    pub(super) fn jump_and_remember_last_jump(
        &mut self,
        direction: JumpDirection,
        precision: JumpPrecision,
        elt: EditableLineTag,
        target: char,
        skip_till: bool,
    ) -> bool {
        self.last_jump_target = Some(target);
        self.last_jump_direction = direction;
        self.last_jump_precision = precision;
        self.jump(direction, precision, elt, vec![target], skip_till)
    }

    /// Moves the cursor of the line the tag names in the direction to the nearest of the target
    /// characters, onto it or, by the precision, just before it; `skip_till` steps over a target
    /// right next to the cursor so that a repeated till-jump moves on. Returns `false` when no
    /// target was found.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "callers in other files pass an owned vector of targets; taking a slice needs \
                  them changed together"
    )]
    pub(super) fn jump(
        &mut self,
        direction: JumpDirection,
        precision: JumpPrecision,
        elt: EditableLineTag,
        targets: Vec<char>,
        skip_till: bool,
    ) -> bool {
        let el = self.edit_line(elt);

        match direction {
            JumpDirection::Backward => {
                let mut tmp_pos = el.position();
                if precision == JumpPrecision::Till && skip_till && tmp_pos > 0 {
                    tmp_pos -= 1;
                }

                loop {
                    if tmp_pos == 0 {
                        return false;
                    }
                    tmp_pos -= 1;
                    if targets.iter().any(|&target| el.at(tmp_pos) == target) {
                        if precision == JumpPrecision::Till {
                            tmp_pos = std::cmp::min(el.len() - 1, tmp_pos + 1);
                        }
                        self.update_buff_pos(elt, Some(tmp_pos));
                        return true;
                    }
                }
            }
            JumpDirection::Forward => {
                let mut tmp_pos = el.position() + 1;
                if precision == JumpPrecision::Till && skip_till && tmp_pos + 1 < el.len() {
                    tmp_pos += 1;
                }

                while tmp_pos < el.len() {
                    if targets.iter().any(|&target| el.at(tmp_pos) == target) {
                        if precision == JumpPrecision::Till {
                            tmp_pos -= 1;
                        }
                        self.update_buff_pos(elt, Some(tmp_pos));
                        return true;
                    }
                    tmp_pos += 1;
                }
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! The reader's line editing support, reached directly: inserting,
    //! erasing, killing, undo and redo, the cursor's moves, the
    //! autosuggestion's fate across edits, and the command line state the
    //! `commandline` builtin reads and writes.

    use super::super::autosuggestion::Autosuggestion;
    use super::super::tests::{with_cursor_marked, with_reader};
    use super::super::{
        CursorEndMode, CursorSelectionMode, EditableLineTag, Kill, SelectionData, TransientEdit,
        commandline_state_snapshot,
    };
    use crate::kill::kill_entries;
    use crate::prelude::*;

    /// The text of the line the tag names.
    fn text_of(reader: &super::ReaderData, elt: EditableLineTag) -> String {
        reader.edit_line(elt).text().to_string()
    }

    /// Sets the command line state the `commandline` builtin keeps to an
    /// empty line, as no reader left it, so that the next reader starts from
    /// an empty line.
    fn forget_the_commandline_state() {
        let mut state = commandline_state_snapshot();
        state.text = WString::new();
        state.cursor_pos = 0;
        state.search_field = None;
    }

    mod editing {
        use super::{
            EditableLineTag, Kill, kill_entries, text_of, with_cursor_marked, with_reader,
        };
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-265. Technique: partition. Oracle: specification.
        ///
        /// Inserting text or a character puts it at the cursor and the cursor
        /// after it.
        #[test]
        fn inserting_puts_the_text_at_the_cursor_and_the_cursor_after_it() {
            let states = with_reader("ab^cd", |reader| {
                reader.insert_string(EditableLineTag::Commandline, L!("XY").to_owned());
                let after_string = with_cursor_marked(reader);
                reader.insert_char(EditableLineTag::Commandline, 'Z');
                (after_string, with_cursor_marked(reader))
            });
            assert_eq!(states, ("abXY^cd".to_owned(), "abXYZ^cd".to_owned()));
        }

        /// Verifies: REQ-SHELL-270, REQ-SHELL-272. Technique: partition. Oracle: specification.
        ///
        /// Erasing a range removes exactly its characters, replacing a range
        /// puts the replacement in their place, and setting the line replaces
        /// all of it and puts the cursor where it is told.
        #[test]
        fn erasing_and_replacing_change_only_their_range() {
            let texts = with_reader("abcdef^", |reader| {
                reader.erase_substring(EditableLineTag::Commandline, 1..3);
                let erased = text_of(reader, EditableLineTag::Commandline);
                reader.replace_substring(EditableLineTag::Commandline, 0..1, L!("Q").to_owned());
                let replaced = text_of(reader, EditableLineTag::Commandline);
                reader.set_command_line_and_position(
                    EditableLineTag::Commandline,
                    L!("xyz").to_owned(),
                    1,
                );
                (erased, replaced, with_cursor_marked(reader))
            });
            assert_eq!(
                texts,
                ("adef".to_owned(), "Qdef".to_owned(), "x^yz".to_owned())
            );
        }

        /// Verifies: REQ-SHELL-284, REQ-SHELL-266. Technique: boundary. Oracle: relation.
        ///
        /// Clearing empties the line as one edit that one undo takes back, and
        /// clearing an empty line changes nothing.
        #[test]
        fn clearing_empties_the_line_as_one_undoable_edit() {
            let states = with_reader("ab^c", |reader| {
                reader.clear(EditableLineTag::Commandline);
                let cleared = text_of(reader, EditableLineTag::Commandline);
                reader.clear(EditableLineTag::Commandline);
                let cleared_again = text_of(reader, EditableLineTag::Commandline);
                let undone = reader.undo(EditableLineTag::Commandline);
                (
                    cleared,
                    cleared_again,
                    undone,
                    text_of(reader, EditableLineTag::Commandline),
                )
            });
            assert_eq!(
                states,
                (String::new(), String::new(), true, "abc".to_owned())
            );
        }

        /// Verifies: REQ-SHELL-266. Technique: state-transition. Oracle: relation.
        ///
        /// Undoing every edit and then redoing every edit gives the line back
        /// as it was, and undo and redo each say `false` once there is
        /// nothing left to take back or apply again.
        #[test]
        fn undoing_and_redoing_every_edit_is_a_round_trip() {
            let outcome = with_reader("ab^", |reader| {
                reader.insert_string(EditableLineTag::Commandline, L!("cd").to_owned());
                reader.erase_substring(EditableLineTag::Commandline, 0..1);
                let before = text_of(reader, EditableLineTag::Commandline);
                let mut undone = 0;
                while reader.undo(EditableLineTag::Commandline) {
                    undone += 1;
                }
                let mut redone = 0;
                while reader.redo(EditableLineTag::Commandline) {
                    redone += 1;
                }
                (
                    before,
                    undone,
                    redone,
                    text_of(reader, EditableLineTag::Commandline),
                )
            });
            assert_eq!(outcome.0, "bcd");
            assert!(outcome.1 >= 2, "undid {} edits", outcome.1);
            assert_eq!(outcome.1, outcome.2);
            assert_eq!(outcome.3, "bcd");
        }

        /// Verifies: REQ-SHELL-271, REQ-SHELL-267. Technique: state-transition. Oracle: specification.
        ///
        /// A kill removes its range; a new kill puts it on the killring as an
        /// entry of its own, and a joining kill adds it to the newest entry,
        /// after it for a forward kill and before it for a backward one.
        #[test]
        fn kills_start_an_entry_or_join_the_newest() {
            let outcome = with_reader("abcdef^", |reader| {
                let mut newest = Vec::new();
                reader.kill(EditableLineTag::Commandline, 4..6, Kill::Append, true);
                newest.push(kill_entries()[0].to_string());
                reader.kill(EditableLineTag::Commandline, 2..4, Kill::Prepend, false);
                newest.push(kill_entries()[0].to_string());
                reader.kill(EditableLineTag::Commandline, 0..1, Kill::Append, false);
                newest.push(kill_entries()[0].to_string());
                (newest, text_of(reader, EditableLineTag::Commandline))
            });
            assert_eq!(
                outcome,
                (
                    vec!["ef".to_owned(), "cdef".to_owned(), "cdefa".to_owned()],
                    "b".to_owned()
                )
            );
        }

        /// Verifies: REQ-SHELL-270. Technique: boundary. Oracle: specification.
        ///
        /// Deleting backward at the start of the line deletes nothing, and
        /// deleting forward deletes the character under the cursor.
        #[test]
        fn deleting_a_character_stops_at_the_start_of_the_line() {
            let states = with_reader("^ab", |reader| {
                reader.delete_char(true);
                let backward = with_cursor_marked(reader);
                reader.delete_char(false);
                (backward, with_cursor_marked(reader))
            });
            assert_eq!(states, ("^ab".to_owned(), "^b".to_owned()));
        }

        /// Verifies: REQ-SHELL-280. Technique: partition. Oracle: specification.
        ///
        /// Replacing the current token replaces the whole argument the cursor
        /// stands in, and leaves the cursor after the new one.
        #[test]
        fn replacing_the_current_token_replaces_the_whole_argument() {
            let replaced = with_reader("echo fo^o bar", |reader| {
                reader.replace_current_token(L!("baz").to_owned());
                with_cursor_marked(reader)
            });
            assert_eq!(replaced, "echo baz^ bar");
        }
    }

    mod transient {
        use super::{EditableLineTag, TransientEdit, with_cursor_marked, with_reader};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-276. Technique: state-transition. Oracle: relation.
        ///
        /// Clearing a transient edit (the text a history search put in) takes
        /// it back and gives the text the search began with; with none, the
        /// line stays.
        #[test]
        fn clearing_a_transient_edit_gives_the_text_before_it_back() {
            let states = with_reader("ab^", |reader| {
                reader.insert_string(EditableLineTag::Commandline, L!("cd").to_owned());
                reader.command_line_transient_edit = Some(TransientEdit::HistorySearch);
                reader.clear_transient_edit();
                let cleared = (
                    with_cursor_marked(reader),
                    reader.command_line_transient_edit.is_none(),
                );
                reader.clear_transient_edit();
                (cleared, with_cursor_marked(reader))
            });
            assert_eq!(states, (("ab^".to_owned(), true), "ab^".to_owned()));
        }
    }

    mod cursor {
        use super::{
            CursorEndMode, CursorSelectionMode, EditableLineTag, SelectionData, with_cursor_marked,
            with_reader,
        };

        /// Verifies: REQ-SHELL-268. Technique: boundary. Oracle: invariant.
        ///
        /// Where the cursor stands on a character (vi's normal mode), a move to
        /// the end of the line stops on its last character, and a move that
        /// would leave it there reports that it did not move.
        #[test]
        fn an_inclusive_cursor_stops_on_the_last_character() {
            let outcome = with_reader("^abc", |reader| {
                reader.cursor_end_mode = CursorEndMode::Inclusive;
                let first = reader.update_buff_pos(EditableLineTag::Commandline, Some(3));
                let at_last = with_cursor_marked(reader);
                let second = reader.update_buff_pos(EditableLineTag::Commandline, Some(3));
                (first, at_last, second)
            });
            assert_eq!(outcome, (true, "ab^c".to_owned(), false));
            let reapplied = with_reader("abc^", |reader| {
                reader.cursor_end_mode = CursorEndMode::Inclusive;
                reader.update_buff_pos(EditableLineTag::Commandline, None);
                with_cursor_marked(reader)
            });
            assert_eq!(reapplied, "ab^c");
        }

        /// Verifies: REQ-SHELL-278. Technique: partition. Oracle: invariant.
        ///
        /// A move of the cursor across a line break holds the autosuggestion
        /// off until the next insertion; a move within the line does not.
        #[test]
        fn a_move_across_lines_holds_the_autosuggestion_off() {
            let held = |target: usize| {
                with_reader("ab\ncd^", |reader| {
                    reader.suppress_autosuggestion = false;
                    reader.update_buff_pos(EditableLineTag::Commandline, Some(target));
                    reader.suppress_autosuggestion
                })
            };
            assert!(held(0));
            assert!(!held(3));
        }

        /// Verifies: REQ-SHELL-273. Technique: state-transition. Oracle: specification.
        ///
        /// While a selection is active, every move of the cursor makes it reach
        /// from where it began to the cursor, on either side, taking in the
        /// cursor's character where the selection is inclusive.
        #[test]
        fn the_selection_follows_every_move_of_the_cursor() {
            let spans = |mode: CursorSelectionMode| {
                with_reader("ab^cdef", |reader| {
                    reader.cursor_selection_mode = mode;
                    reader.selection = Some(SelectionData {
                        begin: 2,
                        start: 2,
                        stop: 2,
                    });
                    let mut spans = Vec::new();
                    for target in [4, 0] {
                        reader.update_buff_pos(EditableLineTag::Commandline, Some(target));
                        let selection = reader.selection.unwrap();
                        spans.push((selection.start, selection.stop));
                    }
                    spans
                })
            };
            assert_eq!(spans(CursorSelectionMode::Exclusive), [(2, 4), (0, 2)]);
            assert_eq!(spans(CursorSelectionMode::Inclusive), [(2, 5), (0, 3)]);
        }
    }

    mod search_field {
        use super::{EditableLineTag, kill_entries, text_of, with_reader};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-277. Technique: partition. Oracle: specification.
        ///
        /// The pager's search field is a line of its own: edits and kills on it
        /// leave the command line, and it becomes the line being edited while
        /// the history pager shows it.
        #[test]
        fn the_search_field_is_edited_apart_from_the_command_line() {
            let outcome = with_reader("outer^", |reader| {
                reader.insert_string(EditableLineTag::SearchField, L!("xy").to_owned());
                reader
                    .edit_line_mut(EditableLineTag::SearchField)
                    .set_position(2);
                let moved = reader.update_buff_pos(EditableLineTag::SearchField, Some(1));
                reader.kill(
                    EditableLineTag::SearchField,
                    0..1,
                    super::Kill::Append,
                    true,
                );
                let killed = kill_entries()[0].to_string();
                let before_shown = reader.active_edit_line_tag();
                reader.history_pager = Some(0..1);
                reader.pager.set_search_field_shown(true);
                let while_shown = reader.active_edit_line().0;
                let mutable_tag = reader.active_edit_line_mut().0;
                reader.history_pager = None;
                (
                    moved,
                    killed,
                    text_of(reader, EditableLineTag::SearchField),
                    text_of(reader, EditableLineTag::Commandline),
                    before_shown,
                    while_shown,
                    mutable_tag,
                )
            });
            assert_eq!(
                outcome,
                (
                    true,
                    "x".to_owned(),
                    "y".to_owned(),
                    "outer".to_owned(),
                    EditableLineTag::Commandline,
                    EditableLineTag::SearchField,
                    EditableLineTag::SearchField,
                )
            );
        }
    }

    mod autosuggestion {
        use super::{Autosuggestion, EditableLineTag, with_reader};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-278. Technique: state-transition. Oracle: specification.
        ///
        /// Typing that agrees with the autosuggestion keeps it; typing that
        /// does not puts it aside, and deleting that typing again brings it
        /// back.
        #[test]
        fn the_autosuggestion_survives_agreeing_edits_and_comes_back() {
            let shown_suggestions = with_reader("ec^", |reader| {
                reader.conf.autosuggest_ok = true;
                reader.autosuggestion = Autosuggestion {
                    text: L!("echo").to_owned(),
                    search_string_range: 0..2,
                    icase_matched_codepoints: None,
                    is_whole_item_from_history: true,
                };
                let mut suggestions = Vec::new();
                reader.insert_char(EditableLineTag::Commandline, 'h');
                suggestions.push(reader.autosuggestion.text.to_string());
                reader.insert_char(EditableLineTag::Commandline, 'x');
                suggestions.push(reader.autosuggestion.text.to_string());
                reader.erase_substring(EditableLineTag::Commandline, 3..4);
                suggestions.push(reader.autosuggestion.text.to_string());
                reader.erase_substring(EditableLineTag::Commandline, 0..1);
                suggestions.push(reader.autosuggestion.text.to_string());
                suggestions
            });
            assert_eq!(shown_suggestions, ["echo", "", "echo", ""]);
        }
    }

    mod commandline_state {
        use super::{
            EditableLineTag, commandline_state_snapshot, forget_the_commandline_state,
            with_cursor_marked, with_reader,
        };
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-394. Technique: partition. Oracle: specification.
        ///
        /// The state `commandline` reads reflects the reader's command line,
        /// cursor and search field.
        #[test]
        fn the_commandline_state_reflects_the_reader() {
            let (text, cursor, search_fields) = with_reader("ab^c", |reader| {
                let mut search_fields = Vec::new();
                reader.pager.set_search_field_shown(true);
                for typed in ["", "", "q"] {
                    reader.insert_string(EditableLineTag::SearchField, WString::from_str(typed));
                    reader.update_commandline_state();
                    search_fields.push(commandline_state_snapshot().search_field.clone());
                }
                reader.pager.set_search_field_shown(false);
                reader.update_commandline_state();
                search_fields.push(commandline_state_snapshot().search_field.clone());
                let state = commandline_state_snapshot();
                let read = (state.text.to_string(), state.cursor_pos, search_fields);
                drop(state);
                forget_the_commandline_state();
                read
            });
            assert_eq!((text, cursor), ("abc".to_owned(), 2));
            assert_eq!(
                search_fields,
                [
                    Some((WString::new(), 0)),
                    Some((WString::new(), 0)),
                    Some((L!("q").to_owned(), 1)),
                    None
                ]
            );
        }

        /// Verifies: REQ-SHELL-394. Technique: decision-table. Oracle: specification.
        ///
        /// What `commandline` writes into the state reaches the reader: a new
        /// text or cursor replaces the command line, and a new search field
        /// replaces the shown search field's text; a state equal to the
        /// reader's, or a search field not shown, changes nothing.
        #[test]
        fn the_commandline_state_written_reaches_the_reader() {
            let outcome = with_reader("ab^", |reader| {
                {
                    let mut state = commandline_state_snapshot();
                    state.text = L!("xyz").to_owned();
                    state.cursor_pos = 1;
                }
                reader.apply_commandline_state_changes();
                let replaced = (with_cursor_marked(reader), reader.reset_loop_state);
                {
                    let mut state = commandline_state_snapshot();
                    state.search_field = Some((L!("q").to_owned(), 1));
                }
                reader.apply_commandline_state_changes();
                let not_shown = reader.pager.search_field_line.text().to_string();
                reader.pager.set_search_field_shown(true);
                reader.apply_commandline_state_changes();
                let search = (
                    reader.pager.search_field_line.text().to_string(),
                    reader.pager.search_field_line.position(),
                );
                reader.apply_commandline_state_changes();
                let unchanged = with_cursor_marked(reader);
                commandline_state_snapshot().search_field = None;
                reader.apply_commandline_state_changes();
                assert_eq!(with_cursor_marked(reader), unchanged);
                reader.pager.set_search_field_shown(false);
                forget_the_commandline_state();
                (replaced, not_shown, search, unchanged)
            });
            assert_eq!(
                outcome,
                (
                    ("x^yz".to_owned(), true),
                    String::new(),
                    ("q".to_owned(), 1),
                    "x^yz".to_owned()
                )
            );
        }
    }

    mod stack {
        use super::{EditableLineTag, text_of, with_reader};
        use crate::reader::fake_scoped_reader;
        use crate::tests::prelude::TestParser;

        /// Verifies: REQ-SHELL-288. Technique: state-transition. Oracle: specification.
        ///
        /// A reader started while another reads (as `read` starts one) begins
        /// with an empty command line of its own, and the outer reader keeps
        /// its line.
        #[test]
        fn a_nested_reader_starts_with_an_empty_line_of_its_own() {
            let (inner, outer) = with_reader("outer^", |reader| {
                let parser = &mut TestParser::new();
                let inner = {
                    let nested = fake_scoped_reader(parser);
                    nested.command_line.text().to_string()
                };
                (inner, text_of(reader, EditableLineTag::Commandline))
            });
            assert_eq!((inner.as_str(), outer.as_str()), ("", "outer"));
        }

        /// Verifies: REQ-SHELL-392. Technique: partition. Oracle: invariant.
        ///
        /// Recording the terminal's status as the screen's own, as a caller
        /// that changed the terminal itself does, leaves the command line.
        #[test]
        fn saving_the_screen_state_leaves_the_command_line() {
            let line = with_reader("ab^", |reader| {
                reader.save_screen_state();
                text_of(reader, EditableLineTag::Commandline)
            });
            assert_eq!(line, "ab");
        }
    }
}

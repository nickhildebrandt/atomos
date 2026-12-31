// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/reader.rs`; split from the reader by
//! concern, its items documented and its tests added.
//!
//! The completion pager's state as the reader holds it: its selection and the
//! command line it changes.

use std::ops::Range;

use super::{
    EditableLineTag, ReaderData, TransientEdit, completion::completion_apply_to_command_line,
};
use crate::{
    env::EnvStack, operation_context::OperationContext, pager::SelectionMotion, prelude::*,
    threads::assert_is_main_thread,
};

impl ReaderData {
    /// Ensures we have no pager contents: empties the completion pager, closes the history pager
    /// and clears the search field, and keeps the command line's last pager edit as a lasting
    /// one.
    pub(super) fn clear_pager(&mut self) {
        self.pager.clear();
        self.history_pager = None;
        self.clear(EditableLineTag::SearchField);
        self.command_line_transient_edit = None;
    }

    /// Returns the range of the command line the visual selection covers, cut to the command
    /// line's length, or `None` when there is no selection or it is empty.
    pub(super) fn get_selection(&self) -> Option<Range<usize>> {
        let selection = self.selection?;
        let start = std::cmp::min(selection.start, self.command_line.len());
        let end = std::cmp::min(selection.stop, self.command_line.len());
        if start == end {
            return None;
        }
        Some(start..end)
    }

    /// Tells whether the pager's selection is in its first row and column, or there is none, so
    /// that moving up from it leaves the pager.
    pub(super) fn selection_is_at_top(&self) -> bool {
        let pager = &self.pager;
        let row = pager.get_selected_row(&self.current_page_rendering);
        if row.is_some_and(|row| row != 0) {
            return false;
        }

        let col = pager.get_selected_column(&self.current_page_rendering);
        col.is_none_or(|col| col == 0)
    }
}

impl ReaderData {
    /// Does what we need to do whenever our pager selection changes: puts the selected
    /// completion into the command line in place of the previous one.
    pub(super) fn pager_selection_changed(&mut self) {
        assert_is_main_thread();

        // Update the cursor and command line.
        let mut cursor_pos = self.cycle_cursor_pos;

        if self.command_line_transient_edit.take() == Some(TransientEdit::Pager) {
            self.undo(EditableLineTag::Commandline);
        }

        if let Some(completion) = self.pager.selected_completion(&self.current_page_rendering) {
            let new_cmd_line = completion_apply_to_command_line(
                &mut OperationContext::background_interruptible(EnvStack::globals()), // To-do: include locals.
                &completion.completion,
                completion.flags,
                &self.cycle_command_line,
                &mut cursor_pos,
                false,
                /*is_unique=*/ false, // don't care
            );
            // Only update if something changed, to avoid useless edits in the undo history.
            if new_cmd_line != self.command_line.text() && new_cmd_line != self.cycle_command_line {
                self.set_buffer_maintaining_pager(&new_cmd_line, cursor_pos);
                self.command_line_transient_edit = Some(TransientEdit::Pager);
            }
        } else {
            self.update_buff_pos(EditableLineTag::Commandline, None);
        }
    }

    /// Sets the command line contents, without clearing the pager.
    pub(super) fn set_buffer_maintaining_pager(&mut self, new_cmd_line: &wstr, pos: usize) {
        self.replace_substring(
            EditableLineTag::Commandline,
            0..self.command_line.len(),
            new_cmd_line.to_owned(),
        );

        // Don't set a position past the command line length.
        self.update_buff_pos(
            EditableLineTag::Commandline,
            Some(pos.min(new_cmd_line.len())),
        );

        // Clear history search.
        self.history_search.reset();
    }

    /// Moves the pager's selection in the direction, and updates the command line when the
    /// selection changed or `force_selection_change` asks for it.
    pub(super) fn select_completion_in_direction(
        &mut self,
        dir: SelectionMotion,
        force_selection_change: bool, /* = false */
    ) {
        let selection_changed = self
            .pager
            .select_next_completion_in_direction(dir, &self.current_page_rendering);
        if force_selection_change || selection_changed {
            self.pager_selection_changed();
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_aosh_wcstringutil::StringFuzzyMatch;

    use super::super::tests::{line_and_cursor, with_cursor_marked, with_reader};
    use super::super::{EditableLineTag, Reader, ReaderData, SelectionData};
    use crate::complete::{CompleteFlags, Completion};
    use crate::pager::SelectionMotion;
    use crate::prelude::*;
    use crate::termsize::Termsize;

    /// Runs `body` on a reader whose command line is `before` (the cursor
    /// at `^`) with the pager showing `completions`, none selected, each
    /// asking for no space after it.
    fn with_pager<R>(
        before: &str,
        completions: &[&str],
        body: impl FnOnce(&mut Reader<'_>) -> R,
    ) -> R {
        with_reader(before, |reader| {
            let (line, cursor) = line_and_cursor(before);
            reader.cycle_command_line = line;
            reader.cycle_cursor_pos = cursor;
            let completions: Vec<_> = completions
                .iter()
                .map(|completion| {
                    Completion::new(
                        WString::from_str(completion),
                        WString::new(),
                        StringFuzzyMatch::exact_match(),
                        CompleteFlags::NO_SPACE,
                    )
                })
                .collect();
            reader.pager.set_term_size(&Termsize::defaults());
            reader.pager.set_completions(&completions, true);
            reader.current_page_rendering = reader.pager.render();
            body(reader)
        })
    }

    /// Moves the pager's selection in `motion` (forcing the update of the
    /// line where `force`), and renders the pager anew, as painting does.
    fn moved(reader: &mut Reader<'_>, motion: SelectionMotion, force: bool) -> String {
        reader.select_completion_in_direction(motion, force);
        let data: &mut ReaderData = reader;
        data.pager
            .update_rendering(&mut data.current_page_rendering);
        with_cursor_marked(reader)
    }

    /// Verifies: REQ-SHELL-280. Technique: state-transition. Oracle: specification.
    ///
    /// Selecting a completion appends it to the token without a space,
    /// selecting another replaces it, and deselecting gives the line back
    /// as it was before the pager.
    #[test]
    fn selected_completion_replaces_the_one_selected_before() {
        with_pager("ec^", &["ho", "hoes"], |reader| {
            assert_eq!(moved(reader, SelectionMotion::East, false), "ec^");
            assert_eq!(moved(reader, SelectionMotion::Deselect, true), "ec^");
            assert_eq!(moved(reader, SelectionMotion::Next, false), "echo^");
            assert_eq!(moved(reader, SelectionMotion::Next, false), "echoes^");
            assert_eq!(moved(reader, SelectionMotion::Prev, false), "echo^");
            assert_eq!(moved(reader, SelectionMotion::Deselect, false), "ec^");
        });
    }

    /// Verifies: REQ-SHELL-280. Technique: boundary. Oracle: invariant.
    ///
    /// Moving up leaves the pager only from its first row and column, or
    /// when nothing is selected.
    #[test]
    fn selection_is_at_the_top_only_in_the_first_cell() {
        let many: Vec<String> = (0..19).map(|number| format!("{number:02}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        with_pager("ec^", &many, |reader| {
            assert!(reader.selection_is_at_top());
            for (index, at_top) in [(0, true), (1, false), (5, false), (18, false)] {
                reader.pager.selected_completion_index = Some(index);
                let data: &mut ReaderData = reader;
                data.pager
                    .update_rendering(&mut data.current_page_rendering);
                assert_eq!(reader.selection_is_at_top(), at_top, "index {index}");
            }
        });
    }

    /// Verifies: REQ-SHELL-280. Technique: boundary. Oracle: invariant.
    ///
    /// Selecting a completion that adds nothing leaves the line as it was.
    #[test]
    fn empty_completion_leaves_the_line_alone() {
        with_pager("ec^", &[""], |reader| {
            assert_eq!(moved(reader, SelectionMotion::Next, false), "ec^");
            assert!(reader.command_line_transient_edit.is_none());
        });
    }

    /// Verifies: REQ-SHELL-273. Technique: boundary. Oracle: invariant.
    ///
    /// The selection is cut to the command line, and an empty one is no
    /// selection.
    #[test]
    fn selection_is_cut_to_the_command_line() {
        with_reader("abc^", |reader| {
            assert_eq!(reader.get_selection(), None);
            for (start, stop, expected) in [(0, 2, Some(0..2)), (1, 9, Some(1..3)), (2, 2, None)] {
                reader.selection = Some(SelectionData {
                    begin: start,
                    start,
                    stop,
                });
                assert_eq!(reader.get_selection(), expected);
            }
        });
    }

    /// Verifies: REQ-SHELL-280. Technique: state-transition. Oracle: relation.
    ///
    /// Clearing the pager empties it and its search field and keeps the
    /// selected completion in the line, so that a later selection change
    /// does not take it back.
    #[test]
    fn cleared_pager_keeps_the_chosen_completion() {
        with_pager("ec^", &["ho", "hoes"], |reader| {
            reader.pager.set_search_field_shown(true);
            reader.select_completion_in_direction(SelectionMotion::Next, false);
            reader.insert_string(EditableLineTag::SearchField, "h".into());
            reader.clear_pager();
            assert!(reader.pager.is_empty());
            assert!(reader.pager.search_field_line.text().is_empty());
            assert!(reader.history_pager.is_none());
            reader.pager_selection_changed();
            assert_eq!(with_cursor_marked(reader), "echo^");
        });
    }

    /// Verifies: REQ-SHELL-268. Technique: boundary. Oracle: invariant.
    ///
    /// Setting the line while paging keeps the pager and the cursor within
    /// the new line.
    #[test]
    fn line_set_while_paging_keeps_the_cursor_within_it() {
        with_pager("ec^", &["ho"], |reader| {
            reader.set_buffer_maintaining_pager(L!("hello"), 99);
            assert_eq!(with_cursor_marked(reader), "hello^");
            reader.set_buffer_maintaining_pager(L!("hello"), 2);
            assert_eq!(with_cursor_marked(reader), "he^llo");
            assert!(!reader.pager.is_empty());
        });
    }
}

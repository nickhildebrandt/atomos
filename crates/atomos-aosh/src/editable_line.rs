// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/editable_line.rs`; its fields kept private behind
//! accessors, its names by atomos's rules and its items documented.
//!
//! The editable command line: its text, its syntax highlighting, its cursor and the undo and redo
//! history of its edits. It is a module of its own because the reader's command line and the
//! pager's search field both are such a line, and the abbreviation tests apply edits the same way.

use std::ops::Range;

use crate::highlight::HighlightSpec;
use crate::prelude::*;

/// An edit action that can be undone.
#[derive(Debug, Clone, PartialEq)]
pub struct Edit {
    /// When undoing the edit we use this to restore the previous cursor position.
    cursor_before: usize,
    /// When redoing the edit we use this to restore the cursor position the undo started from.
    cursor_before_undo: Option<usize>,

    /// The span of text that is replaced by this edit.
    range: Range<usize>,

    /// The string that is removed by this edit.
    old: WString,
    /// The string that is added by this edit.
    replacement: WString,

    /// An `Edit` is only for contiguous changes, so to restore a group of arbitrary changes to the
    /// command line we need to have a group ID as forcibly coalescing changes is not enough.
    group_id: Option<usize>,
}

impl Edit {
    /// Create an edit that replaces the text in `range` by `replacement`, for
    /// [`EditableLine::push_edit`] to apply.
    #[must_use]
    pub fn new(range: Range<usize>, replacement: WString) -> Self {
        Self {
            cursor_before: 0,
            cursor_before_undo: None,
            range,
            old: WString::new(),
            replacement,
            group_id: None,
        }
    }

    /// The span of the text this edit replaces.
    #[must_use]
    pub fn range(&self) -> &Range<usize> {
        &self.range
    }

    /// The text this edit puts in place of its range.
    #[must_use]
    pub fn replacement(&self) -> &wstr {
        &self.replacement
    }
}

/// Modify a string and its syntax highlighting according to the given edit.
/// Currently exposed for testing only.
///
/// # Panics
///
/// Panics when the edit's range is not within `target` or `colours`.
pub fn apply_edit(target: &mut WString, colours: &mut Vec<HighlightSpec>, edit: &Edit) {
    let range = &edit.range;
    target.replace_range(range.clone(), &edit.replacement);

    // Now do the same to highlighting.
    let last_colour = edit
        .range
        .start
        .checked_sub(1)
        .map_or_else(HighlightSpec::default, |index| colours[index]);
    colours.splice(
        range.clone(),
        std::iter::repeat_n(last_colour, edit.replacement.len()),
    );
}

/// The history of all edits to some command line.
#[derive(Debug, Clone, Default)]
pub struct UndoHistory {
    /// The stack of edits that can be undone or redone atomically.
    edits: Vec<Edit>,

    /// The position in the undo stack that corresponds to the current
    /// state of the input line.
    /// Invariants:
    /// - `edits_applied - 1` is the index of the next edit to undo.
    /// - `edits_applied` is the index of the next edit to redo.
    ///
    /// For example, if nothing was undone, `edits_applied` is `edits.len()`.
    /// If every single edit was undone, `edits_applied` is 0.
    edits_applied: usize,

    /// Whether we allow the next edit to be grouped together with the
    /// last one.
    may_coalesce: bool,

    /// Whether to be more aggressive in coalescing edits. Ideally, it would be "force coalesce"
    /// with guaranteed atomicity but as an `Edit` is strictly for contiguous changes, that
    /// guarantee can't be made at this time.
    try_coalesce: bool,
}

impl UndoHistory {
    /// Empty the history.
    pub fn clear(&mut self) {
        self.edits.clear();
        self.edits_applied = 0;
        self.may_coalesce = false;
    }
}

/// Helper class for storing a command line.
#[derive(Debug, Clone, Default)]
pub struct EditableLine {
    /// The command line.
    text: WString,
    /// Syntax highlighting.
    colours: Vec<HighlightSpec>,
    /// The current position of the cursor in the command line.
    position: usize,
    /// The cursor position the next edit records as its position before the edit, in place of
    /// the current one; the reader sets it before it moves the cursor on its own (to the end of
    /// an accepted line), so that undoing the next edit returns the cursor to where it was.
    pending_position: Option<usize>,

    /// The history of all edits.
    undo_history: UndoHistory,
    /// The nesting level for atomic edits, so that recursive invocations of `begin_edit_group()`
    /// are not ended by one `end_edit_group()` call.
    edit_group_level: Option<usize>,
    /// Monotonically increasing edit group, ignored when `edit_group_level` is `None`. Allowed to
    /// wrap.
    edit_group_id: usize,
}

impl EditableLine {
    /// Return the text of the line.
    #[must_use]
    pub fn text(&self) -> &wstr {
        &self.text
    }

    /// Return the syntax highlighting of the line, one entry per character.
    #[must_use]
    pub fn colours(&self) -> &[HighlightSpec] {
        &self.colours
    }

    /// Replace the syntax highlighting of the line, once a highlighting pass has computed it.
    ///
    /// # Panics
    ///
    /// Panics when `colours` does not have one entry per character of the line.
    pub fn set_colours(&mut self, colours: Vec<HighlightSpec>) {
        assert_eq!(colours.len(), self.len());
        self.colours = colours;
    }

    /// Return the position of the cursor, as an index into the text.
    #[must_use]
    pub fn position(&self) -> usize {
        self.position
    }

    /// Move the cursor to `position`.
    ///
    /// # Panics
    ///
    /// Panics when `position` is past the end of the text.
    pub fn set_position(&mut self, position: usize) {
        assert!(position <= self.len());
        self.position = position;
    }

    /// Records the cursor's current position as the one the next edit
    /// restores on undo: the reader calls it before it moves the cursor on its
    /// own (to the end of an accepted line), so that undoing the next edit
    /// returns the cursor to where the person left it.
    pub fn keep_position_for_next_edit(&mut self) {
        self.pending_position = Some(self.position);
    }

    /// Return the length of the text, in characters.
    #[must_use]
    pub fn len(&self) -> usize {
        self.text.len()
    }

    /// Return whether the text is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Return the character at `index` of the text.
    ///
    /// # Panics
    ///
    /// Panics when `index` is not within the text.
    #[must_use]
    pub fn at(&self, index: usize) -> char {
        self.text.char_at(index)
    }

    /// Return the number of the line (counted from 0) that `offset` of the text lies on, so that
    /// the reader can place the cursor on a multi-line command line.
    ///
    /// # Panics
    ///
    /// Panics when `offset` is past the end of the text.
    #[must_use]
    pub fn offset_to_line(&self, offset: usize) -> usize {
        self.text[0..offset].chars().filter(|&c| c == '\n').count()
    }

    /// Modify the command line according to `edit`. Most modifications to the
    /// text should pass through this function.
    ///
    /// # Panics
    ///
    /// Panics when the edit's range is not within the text.
    pub fn push_edit(&mut self, mut edit: Edit, allow_coalesce: bool) {
        let range = &edit.range;
        let is_insertion = range.is_empty();
        // Coalescing insertion does not create a new undo entry but adds to the last insertion.
        if allow_coalesce && is_insertion && self.want_to_coalesce_insertion_of(&edit.replacement) {
            assert_eq!(range.start, self.position());
            let Some(last_edit) = self.undo_history.edits.last_mut() else {
                unreachable!("an insertion is only coalesced into an earlier edit that exists");
            };
            last_edit.replacement.push_utfstr(&edit.replacement);
            apply_edit(&mut self.text, &mut self.colours, &edit);
            self.set_position(self.position() + edit.replacement.len());

            assert!(self.undo_history.may_coalesce);
            return;
        }

        if range.is_empty() && edit.replacement.is_empty() {
            return; // nop
        }

        // Assign a new group ID or propagate the old one if we're in a logical grouping of edits
        if self.edit_group_level.is_some() {
            edit.group_id = Some(self.edit_group_id);
        }

        if self.undo_history.edits_applied != self.undo_history.edits.len() {
            // After undoing some edits, the user is making a new edit;
            // we are about to create a new edit branch.
            // Discard all edits that were undone because we only support
            // linear undo/redo, they will be unreachable.
            self.undo_history
                .edits
                .truncate(self.undo_history.edits_applied);
        }
        edit.cursor_before = self.pending_position.take().unwrap_or(self.position());
        edit.old = self.text[range.clone()].to_owned();
        apply_edit(&mut self.text, &mut self.colours, &edit);
        self.set_position(cursor_position_after_edit(&edit));
        assert_eq!(
            self.undo_history.edits_applied,
            self.undo_history.edits.len()
        );
        self.undo_history.may_coalesce =
            is_insertion && (self.undo_history.try_coalesce || edit.replacement.len() == 1);
        self.undo_history.edits_applied += 1;
        self.undo_history.edits.push(edit);
    }

    /// Undo the most recent edit that was not yet undone. Returns true on success.
    pub fn undo(&mut self) -> bool {
        let mut did_undo = false;
        let mut last_group_id = None;
        let position_before_undo = self.position();
        let end = self.undo_history.edits_applied;
        while self.undo_history.edits_applied != 0 {
            let edit = &self.undo_history.edits[self.undo_history.edits_applied - 1];
            if did_undo
                && edit
                    .group_id
                    .is_none_or(|group_id| Some(group_id) != last_group_id)
            {
                // We've restored all the edits in this logical undo group
                break;
            }
            last_group_id = edit.group_id;
            self.undo_history.edits_applied -= 1;
            let range = &edit.range;
            let mut inverse = Edit::new(
                range.start..range.start + edit.replacement.len(),
                L!("").to_owned(),
            );
            inverse.replacement = edit.old.clone();
            let old_position = edit.cursor_before;
            apply_edit(&mut self.text, &mut self.colours, &inverse);
            self.set_position(old_position);
            did_undo = true;
        }
        if did_undo {
            let edit = &mut self.undo_history.edits[end - 1];
            edit.cursor_before_undo = Some(position_before_undo);
        }

        self.end_edit_group();
        self.undo_history.may_coalesce = false;
        did_undo
    }

    /// Redo the most recent undo. Returns true on success.
    pub fn redo(&mut self) -> bool {
        let mut did_redo = false;

        let mut last_group_id = None;
        while let Some(edit) = self.undo_history.edits.get(self.undo_history.edits_applied) {
            if did_redo
                && edit
                    .group_id
                    .is_none_or(|group_id| Some(group_id) != last_group_id)
            {
                // We've restored all the edits in this logical undo group
                break;
            }
            last_group_id = edit.group_id;
            self.undo_history.edits_applied += 1;
            apply_edit(&mut self.text, &mut self.colours, edit);
            if let Some(position) = edit.cursor_before_undo {
                self.set_position(position);
            }
            did_redo = true;
        }

        self.end_edit_group();
        did_redo
    }

    /// Start a logical grouping of command line edits that should be undone/redone together.
    pub fn begin_edit_group(&mut self) {
        if self.edit_group_level.is_some() {
            return;
        }
        self.edit_group_level = Some(1);
        // Indicate that the next change must trigger the creation of a new history item
        self.undo_history.may_coalesce = false;
        // Indicate that future changes should be coalesced into the same edit if possible.
        self.undo_history.try_coalesce = true;
        // Assign a logical edit group ID to future edits in this group
        self.edit_group_id += 1;
    }

    /// End a logical grouping of command line edits that should be undone/redone together.
    pub fn end_edit_group(&mut self) {
        match self.edit_group_level.as_mut() {
            Some(edit_group_level) => {
                *edit_group_level -= 1;
                if *edit_group_level > 0 {
                    return;
                }
            }
            None => {
                // Prevent unbalanced end_edit_group() calls from breaking everything.
                return;
            }
        }

        self.edit_group_level = None;
        self.undo_history.try_coalesce = false;
        self.undo_history.may_coalesce = false;
    }

    /// Whether we want to append this string to the previous edit.
    fn want_to_coalesce_insertion_of(&self, s: &wstr) -> bool {
        // The previous edit must support coalescing.
        if !self.undo_history.may_coalesce {
            return false;
        }
        // Only consolidate single character inserts.
        if s.len() != 1 {
            return false;
        }
        // Make an undo group after every space.
        if s.as_char_slice()[0] == ' ' && !self.undo_history.try_coalesce {
            return false;
        }
        let Some(last_edit) = self.undo_history.edits.last() else {
            unreachable!("may_coalesce is only set after an edit is pushed, and undo clears it");
        };
        // Don't add to the last edit if it deleted something.
        if !last_edit.range.is_empty() {
            return false;
        }
        // Must not have moved the cursor!
        if cursor_position_after_edit(last_edit) != self.position() {
            return false;
        }
        true
    }
}

/// Returns the number of characters left of the cursor that are removed by the
/// deletion in the given edit.
fn chars_deleted_left_of_cursor(edit: &Edit) -> usize {
    if edit.cursor_before > edit.range.start {
        return std::cmp::min(edit.range.len(), edit.cursor_before - edit.range.start);
    }
    0
}

/// Compute the position of the cursor after the given edit.
fn cursor_position_after_edit(edit: &Edit) -> usize {
    let cursor = edit.cursor_before + edit.replacement.len();
    let removed = chars_deleted_left_of_cursor(edit);
    cursor.saturating_sub(removed)
}

/// Return the range of the line of `buffer` that `cursor` lies on, without its newline, so that
/// a caller can replace or search just that line of a multi-line command line.
///
/// # Panics
///
/// Panics when `cursor` is past the end of `buffer`.
#[must_use]
pub fn range_of_line_at_cursor(buffer: &wstr, cursor: usize) -> Range<usize> {
    let start = buffer[0..cursor]
        .as_char_slice()
        .iter()
        .rposition(|&c| c == '\n')
        .map_or(0, |newline| newline + 1);
    let mut end = buffer[cursor..]
        .as_char_slice()
        .iter()
        .position(|&c| c == '\n')
        .map_or(buffer.len(), |offset| cursor + offset);
    // Remove any trailing newline
    if end != start && buffer.char_at(end - 1) == '\n' {
        end -= 1;
    }
    start..end
}

/// Return the line of `buffer` that `cursor` lies on, without its newline, so that a caller can
/// work on one line of a multi-line command line.
///
/// # Panics
///
/// Panics when `cursor` is past the end of `buffer`.
#[must_use]
pub fn line_at_cursor(buffer: &wstr, cursor: usize) -> &wstr {
    &buffer[range_of_line_at_cursor(buffer, cursor)]
}

#[cfg(test)]
mod tests {
    use super::{Edit, EditableLine};
    use crate::prelude::*;

    /// Type `text` at the cursor of `line` one character at a time, as the reader inserts typed
    /// keys, each insertion allowed to join the previous one.
    fn type_text(line: &mut EditableLine, text: &str) {
        for character in text.chars() {
            let position = line.position();
            line.push_edit(
                Edit::new(position..position, WString::from_chars([character])),
                true,
            );
        }
    }

    /// The line's text with `^` where its cursor stands.
    fn with_cursor_marked(line: &EditableLine) -> String {
        let mut text: Vec<char> = line.text().chars().collect();
        text.insert(line.position(), '^');
        text.into_iter().collect()
    }

    mod undo {
        use super::super::{Edit, EditableLine};
        use super::{type_text, with_cursor_marked};
        use crate::prelude::*;

        /// One step of an undo scenario: an edit to make, or an undo or a redo to run.
        #[derive(Clone, Copy)]
        enum Step {
            /// Type the text one character at a time.
            Type(&'static str),
            /// Insert the text at the cursor as one edit (a paste).
            Paste(&'static str),
            /// Replace the range by the text, with joining forbidden.
            Replace(usize, usize, &'static str),
            /// Move the cursor.
            Move(usize),
            /// Undo, expecting the result.
            Undo(bool),
            /// Redo, expecting the result.
            Redo(bool),
            /// Assert the line with `^` at the cursor.
            Shows(&'static str),
        }

        /// Run `steps` on an empty line, asserting each `Undo`, `Redo` and `Shows` step.
        fn run(name: &str, steps: &[Step]) {
            let mut line = EditableLine::default();
            for (number, &step) in steps.iter().enumerate() {
                match step {
                    Step::Type(text) => type_text(&mut line, text),
                    Step::Paste(text) => {
                        let position = line.position();
                        line.push_edit(
                            Edit::new(position..position, WString::from_str(text)),
                            true,
                        );
                    }
                    Step::Replace(start, end, text) => {
                        line.push_edit(Edit::new(start..end, WString::from_str(text)), false);
                    }
                    Step::Move(position) => line.set_position(position),
                    Step::Undo(expected) => {
                        assert_eq!(line.undo(), expected, "{name}: step {number} (undo)");
                    }
                    Step::Redo(expected) => {
                        assert_eq!(line.redo(), expected, "{name}: step {number} (redo)");
                    }
                    Step::Shows(expected) => {
                        assert_eq!(with_cursor_marked(&line), expected, "{name}: step {number}");
                    }
                }
            }
        }

        /// Verifies: REQ-SHELL-266. Technique: state-transition. Oracle: specification.
        ///
        /// `undo` restores the line and the cursor as they stood before each edit (a replacement
        /// right of, left of and around the cursor), and `redo` applies the edit again.
        #[test]
        fn undo_and_redo_restore_the_text_and_cursor_around_each_edit() {
            let mut line = EditableLine::default();

            let insert = |line: &EditableLine| line.position()..line.position();

            assert!(!line.undo()); // nothing to undo
            assert!(line.text().is_empty());
            assert_eq!(line.position(), 0);
            line.push_edit(Edit::new(0..0, L!("a b c").to_owned()), true);
            assert_eq!(line.text(), L!("a b c").to_owned());
            assert_eq!(line.position(), 5);
            line.set_position(2);
            line.push_edit(Edit::new(2..3, L!("B").to_owned()), true); // replacement right of cursor
            assert_eq!(line.text(), L!("a B c").to_owned());
            line.undo();
            assert_eq!(line.text(), L!("a b c").to_owned());
            assert_eq!(line.position(), 2);
            line.redo();
            assert_eq!(line.text(), L!("a B c").to_owned());
            assert_eq!(line.position(), 3);

            assert!(!line.redo()); // nothing to redo

            line.push_edit(Edit::new(0..2, L!("").to_owned()), true); // deletion left of cursor
            assert_eq!(line.text(), L!("B c").to_owned());
            assert_eq!(line.position(), 1);
            line.undo();
            assert_eq!(line.text(), L!("a B c").to_owned());
            assert_eq!(line.position(), 3);
            line.redo();
            assert_eq!(line.text(), L!("B c").to_owned());
            assert_eq!(line.position(), 1);

            line.push_edit(Edit::new(0..line.len(), L!("a b c").to_owned()), true); // replacement left and right of cursor
            assert_eq!(line.text(), L!("a b c").to_owned());
            assert_eq!(line.position(), 5);

            // Undo coalesced edits
            line.push_edit(Edit::new(0..line.len(), L!("").to_owned()), false);
            line.push_edit(Edit::new(insert(&line), L!("a").to_owned()), true);
            line.push_edit(Edit::new(insert(&line), L!("b").to_owned()), true);
            line.push_edit(Edit::new(insert(&line), L!("c").to_owned()), true);
            line.push_edit(Edit::new(insert(&line), L!(" ").to_owned()), true);
            line.undo();
            line.undo();
            line.redo();
            assert_eq!(line.text(), L!("abc").to_owned());
            // This removes the space insertion from the history, but does not coalesce with the first edit.
            line.push_edit(Edit::new(insert(&line), L!("d").to_owned()), true);
            line.push_edit(Edit::new(insert(&line), L!("e").to_owned()), true);
            assert_eq!(line.text(), L!("abcde").to_owned());
            line.undo();
            assert_eq!(line.text(), L!("abc").to_owned());
        }

        /// Verifies: REQ-SHELL-266. Technique: state-transition. Oracle: specification.
        ///
        /// Two edit groups are two undo steps: an undo reverts only the edits of the last group.
        #[test]
        fn an_undo_reverts_only_the_last_edit_group() {
            let mut line = EditableLine::default();
            line.begin_edit_group();
            line.push_edit(Edit::new(0..0, L!("a").to_owned()), true);
            line.end_edit_group();
            line.begin_edit_group();
            line.push_edit(Edit::new(1..1, L!("b").to_owned()), true);
            line.end_edit_group();
            line.undo();
            assert_eq!(line.text(), "a");
        }

        /// Verifies: REQ-SHELL-266. Technique: state-transition, partition. Oracle: specification.
        ///
        /// A run of single characters typed without a space or a cursor move is one undo step;
        /// a space, a move, a paste, a deletion or an undo between them starts a new one.
        #[test]
        fn a_run_of_typed_characters_is_undone_as_one_step() {
            use Step::{Move, Paste, Redo, Replace, Shows, Type, Undo};
            let scenarios: &[(&str, &[Step])] = &[
                (
                    "one run",
                    &[
                        Type("abc"),
                        Shows("abc^"),
                        Undo(true),
                        Shows("^"),
                        Undo(false),
                    ],
                ),
                (
                    // The docs are silent on whether the space goes with the run before or
                    // after it; this asserts only the runs on either side.
                    "a space between runs",
                    &[
                        Type("ab cd"),
                        Undo(true),
                        Shows("ab^"),
                        Undo(true),
                        Shows("^"),
                    ],
                ),
                (
                    "a move between runs",
                    &[
                        Type("ab"),
                        Move(1),
                        Type("xy"),
                        Shows("axy^b"),
                        Undo(true),
                        Shows("a^b"),
                        Undo(true),
                        Shows("^"),
                    ],
                ),
                (
                    "a paste is a step of its own",
                    &[
                        Paste("ab"),
                        Type("c"),
                        Undo(true),
                        Shows("ab^"),
                        Undo(true),
                        Shows("^"),
                    ],
                ),
                (
                    "a typed character after a paste",
                    &[
                        Type("a"),
                        Paste("bc"),
                        Undo(true),
                        Shows("a^"),
                        Redo(true),
                        Shows("abc^"),
                    ],
                ),
                (
                    "a deletion between runs",
                    &[
                        Type("ab"),
                        Replace(1, 2, ""),
                        Type("c"),
                        Shows("ac^"),
                        Undo(true),
                        Shows("a^"),
                        Undo(true),
                        Shows("ab^"),
                        Undo(true),
                        Shows("^"),
                    ],
                ),
                (
                    "an undo between runs",
                    &[
                        Type("ab"),
                        Undo(true),
                        Redo(true),
                        Type("c"),
                        Shows("abc^"),
                        Undo(true),
                        Shows("ab^"),
                    ],
                ),
            ];
            for &(name, steps) in scenarios {
                run(name, steps);
            }
        }

        /// Verifies: REQ-SHELL-266. Technique: state-transition. Oracle: specification.
        ///
        /// An edit after an undo starts a new branch: the undone edit cannot be redone any more,
        /// and undoing the new edit gives back the line the undo left.
        #[test]
        fn an_edit_after_an_undo_discards_the_undone_edits() {
            use Step::{Redo, Replace, Shows, Type, Undo};
            run(
                "new branch",
                &[
                    Type("ab"),
                    Replace(0, 2, "xyz"),
                    Undo(true),
                    Shows("ab^"),
                    Type("c"),
                    Shows("abc^"),
                    Redo(false),
                    Undo(true),
                    Shows("ab^"),
                    Undo(true),
                    Shows("^"),
                    Undo(false),
                    Redo(true),
                    Shows("ab^"),
                ],
            );
        }

        /// Verifies: REQ-SHELL-266. Technique: boundary. Oracle: invariant.
        ///
        /// An edit that neither removes nor adds text records no undo step, joined or not.
        #[test]
        fn an_empty_edit_records_no_undo_step() {
            let mut line = EditableLine::default();
            line.push_edit(Edit::new(0..0, WString::new()), false);
            assert!(!line.undo());
            type_text(&mut line, "a");
            line.push_edit(Edit::new(1..1, WString::new()), true);
            assert_eq!(with_cursor_marked(&line), "a^");
            assert!(line.undo());
            assert_eq!(with_cursor_marked(&line), "^");
            assert!(!line.undo());
        }

        /// Verifies: REQ-SHELL-266. Technique: state-transition. Oracle: specification.
        ///
        /// When the reader keeps the cursor's place before moving it on its own, undoing the next
        /// edit puts the cursor back at the kept place, not where the reader moved it.
        #[test]
        fn undo_returns_the_cursor_to_the_place_kept_before_the_edit() {
            let mut line = EditableLine::default();
            type_text(&mut line, "abc");
            line.set_position(1);
            line.keep_position_for_next_edit();
            line.set_position(3);
            line.push_edit(Edit::new(0..3, L!("xyz").to_owned()), false);
            assert_eq!(line.text(), L!("xyz"));
            assert!(line.undo());
            assert_eq!(with_cursor_marked(&line), "a^bc");
            // The kept place serves one edit only.
            line.set_position(3);
            line.push_edit(Edit::new(3..3, L!("d").to_owned()), false);
            assert!(line.undo());
            assert_eq!(with_cursor_marked(&line), "abc^");
        }

        /// Verifies: REQ-SHELL-266. Technique: state-transition. Oracle: specification.
        ///
        /// The edits of one group are undone and redone together, wherever they are in the line;
        /// within a group spaces and pastes join the typed run, and `redo` puts the cursor back
        /// where the undo found it.
        #[test]
        fn an_edit_group_is_undone_and_redone_as_one_step() {
            let mut line = EditableLine::default();
            type_text(&mut line, "mid");
            line.end_edit_group(); // an end without a begin changes nothing
            line.begin_edit_group();
            line.begin_edit_group(); // a begin within a group stays in the group
            type_text(&mut line, " x");
            line.push_edit(Edit::new(0..1, L!("M").to_owned()), false);
            type_text(&mut line, " y");
            let position = line.position();
            line.push_edit(Edit::new(position..position, L!("ab").to_owned()), true);
            type_text(&mut line, "c");
            line.end_edit_group();
            line.end_edit_group();
            assert_eq!(with_cursor_marked(&line), "Mid x yabc^");
            line.set_position(2);
            assert!(line.undo());
            assert_eq!(with_cursor_marked(&line), "mid^");
            assert!(line.redo());
            assert_eq!(with_cursor_marked(&line), "Mi^d x yabc");
            assert!(line.undo());
            assert_eq!(with_cursor_marked(&line), "mid^");
            assert!(line.undo());
            assert_eq!(with_cursor_marked(&line), "^");
        }

        /// Verifies: REQ-SHELL-266. Technique: boundary. Oracle: invariant.
        ///
        /// Clearing the undo history leaves the line as it is and leaves nothing to undo or
        /// redo, and the next typed character starts a new step.
        #[test]
        fn a_cleared_undo_history_has_nothing_to_undo() {
            let mut line = EditableLine::default();
            type_text(&mut line, "ab");
            line.undo_history.clear();
            assert!(!line.undo());
            assert!(!line.redo());
            assert_eq!(with_cursor_marked(&line), "ab^");
            type_text(&mut line, "c");
            assert!(line.undo());
            assert_eq!(with_cursor_marked(&line), "ab^");
        }
    }

    mod text {
        use super::super::{Edit, EditableLine, apply_edit};
        use crate::highlight::{HighlightRole, HighlightSpec};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-268. Technique: partition, boundary. Oracle: specification.
        ///
        /// The line reports its text, length, characters and cursor, and the line (counted from
        /// 0) each offset of a multi-line text lies on.
        #[test]
        fn a_line_reports_its_text_characters_and_line_numbers() {
            let mut line = EditableLine::default();
            assert!(line.is_empty());
            assert_eq!(line.len(), 0);
            assert_eq!(line.offset_to_line(0), 0);
            line.push_edit(Edit::new(0..0, L!("ab\ncd\n\ne").to_owned()), false);
            assert!(!line.is_empty());
            assert_eq!(line.len(), 8);
            assert_eq!(line.at(0), 'a');
            assert_eq!(line.at(2), '\n');
            assert_eq!(line.at(7), 'e');
            // (offset, line number)
            for (offset, expected) in [(0, 0), (2, 0), (3, 1), (5, 1), (6, 2), (7, 3), (8, 3)] {
                assert_eq!(line.offset_to_line(offset), expected, "offset {offset}");
            }
            line.set_position(3);
            assert_eq!(line.position(), 3);
            line.set_position(8);
            assert_eq!(line.position(), 8);
        }

        /// Verifies: REQ-SHELL-266. Technique: partition. Oracle: specification.
        ///
        /// An edit replaces its range by its text and reports both; new text takes the colour
        /// of the character left of it (the default at the start), and an undo restores the
        /// text with one colour per character.
        #[test]
        fn an_edit_carries_the_colour_left_of_it_into_the_new_text() {
            let command = HighlightSpec::with_fg(HighlightRole::Command);
            let param = HighlightSpec::with_fg(HighlightRole::Param);
            let plain = HighlightSpec::default();

            let edit = Edit::new(1..2, L!("xy").to_owned());
            assert_eq!(edit.range(), &(1..2));
            assert_eq!(edit.replacement(), L!("xy"));

            let mut text = L!("abc").to_owned();
            let mut colours = vec![command, param, param];
            apply_edit(&mut text, &mut colours, &edit);
            assert_eq!(text, L!("axyc"));
            assert_eq!(colours, [command, command, command, param]);

            apply_edit(
                &mut text,
                &mut colours,
                &Edit::new(0..0, L!("_").to_owned()),
            );
            assert_eq!(text, L!("_axyc"));
            assert_eq!(colours, [plain, command, command, command, param]);

            let mut line = EditableLine::default();
            line.push_edit(Edit::new(0..0, L!("ab").to_owned()), false);
            assert_eq!(line.colours(), [plain, plain]);
            line.set_colours(vec![command, param]);
            assert_eq!(line.colours(), [command, param]);
            line.push_edit(Edit::new(2..2, L!("c").to_owned()), false);
            assert_eq!(line.colours(), [command, param, param]);
            line.push_edit(Edit::new(0..1, WString::new()), false);
            assert_eq!(line.colours(), [param, param]);
            assert!(line.undo());
            assert_eq!(line.text(), L!("abc"));
            assert_eq!(line.colours().len(), 3);
        }
    }

    mod lines {
        use super::super::{line_at_cursor, range_of_line_at_cursor};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-268. Technique: partition, boundary. Oracle: specification.
        ///
        /// The line a cursor lies on runs from after the newline before it to the newline after
        /// it, without that newline; on a newline the cursor belongs to the line the newline
        /// ends, and an empty line between two newlines is an empty range.
        #[test]
        fn the_line_at_the_cursor_spans_from_newline_to_newline() {
            let buffer = L!("ab\ncd\n\nef");
            // (cursor, range, line)
            let cases = [
                (0, 0..2, "ab"),
                (1, 0..2, "ab"),
                (2, 0..2, "ab"),
                (3, 3..5, "cd"),
                (5, 3..5, "cd"),
                (6, 6..6, ""),
                (7, 7..9, "ef"),
                (9, 7..9, "ef"),
            ];
            for (cursor, range, expected) in cases {
                assert_eq!(
                    range_of_line_at_cursor(buffer, cursor),
                    range,
                    "cursor {cursor}"
                );
                assert_eq!(line_at_cursor(buffer, cursor), expected, "cursor {cursor}");
            }
            assert_eq!(range_of_line_at_cursor(L!(""), 0), 0..0);
            assert_eq!(range_of_line_at_cursor(L!("a\n"), 2), 2..2);
            assert_eq!(line_at_cursor(L!("a\n"), 2), "");
        }
    }
}

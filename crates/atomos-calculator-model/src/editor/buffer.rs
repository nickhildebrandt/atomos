// SPDX-License-Identifier: GPL-3.0-or-later

//! The display's characters and the marks in them: the part of
//! `GtkTextBuffer` that lib/math-equation.vala's `MathEquation` relied on.
//!
//! Upstream's equation was a `GtkSource.Buffer`, and its positions were
//! `GtkTextMark`s, which move as text is inserted and deleted around them: a
//! mark of left gravity stays before text inserted at it, one of right
//! gravity goes after it, and a mark inside deleted text ends at the
//! deletion's start. The cursor and the selection's other end are marks of
//! right gravity; the answer's span is a start mark of right gravity and an
//! end mark of left gravity (`set_number`, :858-859), so that text inserted
//! at either end stays outside the span; a few operations hold a mark of
//! their own while they edit (`insert_between`, `insert_nth_root`,
//! `insert_exponent`). Every position is counted in characters, Unicode
//! scalar values, as `GtkTextIter`'s offsets are.

use std::ops::Range;

/// A temporary mark: an operation's own position while it edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Mark(usize);

/// The characters, the cursor, the selection and the answer's span.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Buffer {
    /// The display's text.
    characters: Vec<char>,
    /// The cursor: GTK's `insert` mark.
    cursor: usize,
    /// The selection's other end: GTK's `selection_bound` mark.
    bound: usize,
    /// The answer's start and end marks, where the display shows one.
    answer: Option<(usize, usize)>,
    /// The temporary marks, each its offset and whether its gravity is
    /// left.
    marks: Vec<(usize, bool)>,
}

impl Buffer {
    /// The text.
    pub(super) fn text(&self) -> String {
        self.characters.iter().collect()
    }

    /// The characters.
    pub(super) fn characters(&self) -> &[char] {
        &self.characters
    }

    /// The character at an offset, where there is one.
    pub(super) fn character(&self, offset: usize) -> Option<char> {
        self.characters.get(offset).copied()
    }

    /// How many characters there are (`get_char_count`).
    pub(super) fn length(&self) -> usize {
        self.characters.len()
    }

    /// The cursor's offset.
    pub(super) fn cursor(&self) -> usize {
        self.cursor
    }

    /// The selection's bounds in order; both the cursor where nothing is
    /// selected (`get_selection_bounds`).
    pub(super) fn selection(&self) -> (usize, usize) {
        (self.cursor.min(self.bound), self.cursor.max(self.bound))
    }

    /// Whether characters are selected (`has_selection`).
    pub(super) fn has_selection(&self) -> bool {
        self.cursor != self.bound
    }

    /// Places the cursor and the selection's other end, each clamped to
    /// the text (`select_range`, `place_cursor`).
    pub(super) fn select(&mut self, cursor: usize, bound: usize) {
        self.cursor = cursor.min(self.length());
        self.bound = bound.min(self.length());
    }

    /// The answer's span, its start and end offsets.
    pub(super) fn answer(&self) -> Option<(usize, usize)> {
        self.answer
    }

    /// Marks the answer's span, clamped to the text; `None` removes the
    /// marks (`clear_ans`), and so does a span of no characters, which no
    /// written answer is.
    pub(super) fn set_answer(&mut self, answer: Option<(usize, usize)>) {
        let length = self.length();
        self.answer = answer
            .map(|(start, end)| (start.min(length), end.min(length)))
            .filter(|(start, end)| start < end);
    }

    /// Creates a temporary mark at an offset (`create_mark`).
    pub(super) fn create_mark(&mut self, offset: usize, left_gravity: bool) -> Mark {
        self.marks.push((offset.min(self.length()), left_gravity));
        Mark(self.marks.len() - 1)
    }

    /// Where a temporary mark is now.
    pub(super) fn mark(&self, mark: Mark) -> usize {
        self.marks.get(mark.0).map_or(0, |(offset, _)| *offset)
    }

    /// Deletes the temporary marks from this one on (`delete_mark`): marks
    /// are deleted in the reverse order of their creation.
    pub(super) fn delete_mark(&mut self, mark: Mark) {
        self.marks.truncate(mark.0);
    }

    /// Inserts characters at an offset, moving every mark at or after it
    /// by its gravity (the default `insert_text` handler).
    pub(super) fn insert(&mut self, offset: usize, text: &[char]) {
        let offset = offset.min(self.length());
        let count = text.len();
        self.characters.splice(offset..offset, text.iter().copied());
        let moved = |position: usize, left_gravity: bool| {
            if position > offset || (position == offset && !left_gravity) {
                position + count
            } else {
                position
            }
        };
        self.cursor = moved(self.cursor, false);
        self.bound = moved(self.bound, false);
        self.answer = self
            .answer
            .map(|(start, end)| (moved(start, false), moved(end, true)));
        for (position, left_gravity) in &mut self.marks {
            *position = moved(*position, *left_gravity);
        }
    }

    /// Deletes characters, moving every mark inside them to their start
    /// and every mark after them back (the default `delete_range`
    /// handler).
    pub(super) fn delete(&mut self, range: Range<usize>) {
        let start = range.start.min(self.length());
        let end = range.end.clamp(start, self.length());
        self.characters.drain(start..end);
        let moved = |position: usize| {
            if position >= end {
                position - (end - start)
            } else {
                position.min(start)
            }
        };
        self.cursor = moved(self.cursor);
        self.bound = moved(self.bound);
        self.answer = self
            .answer
            .map(|(answer_start, answer_end)| (moved(answer_start), moved(answer_end)));
        for (position, _) in &mut self.marks {
            *position = moved(*position);
        }
    }
}

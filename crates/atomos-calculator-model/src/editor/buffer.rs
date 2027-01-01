// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/math-equation.vala`; ported to Rust, the buffer's marks
//! without GTK.
//!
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

/// One edit of a [`Buffer::rewrite`]: at an offset of the text as it was,
/// the character there deleted or not, and one character inserted in its
/// place or none -- what grouping digits asks, a separator at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Splice {
    /// Where, in the text before the rewrite.
    offset: usize,
    /// Whether the character at the offset is deleted.
    deletes: bool,
    /// The character inserted there, after the deletion.
    inserted: Option<char>,
}

impl Splice {
    /// A character inserted before the character at `offset`.
    pub(super) fn insertion(offset: usize, character: char) -> Self {
        Self {
            offset,
            deletes: false,
            inserted: Some(character),
        }
    }

    /// The character at `offset` deleted, and `replacement` inserted in its
    /// place where there is one.
    pub(super) fn replacement(offset: usize, replacement: Option<char>) -> Self {
        Self {
            offset,
            deletes: true,
            inserted: replacement,
        }
    }
}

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

    /// Makes edits of the text in one pass: `splices`, in the order of
    /// their offsets and none inside another, each a deletion followed by
    /// an insertion at the same place. The text is copied once; every mark
    /// ends where the edits made one after the other with [`Buffer::delete`]
    /// and [`Buffer::insert`] would leave it.
    pub(super) fn rewrite(&mut self, splices: &[Splice]) {
        if splices.is_empty() {
            return;
        }
        let inserted = splices
            .iter()
            .filter(|splice| splice.inserted.is_some())
            .count();
        let mut characters = Vec::with_capacity(self.characters.len() + inserted);
        let mut copied = 0;
        for splice in splices {
            let offset = splice.offset.clamp(copied, self.characters.len());
            characters.extend_from_slice(&self.characters[copied..offset]);
            characters.extend(splice.inserted);
            copied = (offset + usize::from(splice.deletes)).min(self.characters.len());
        }
        characters.extend_from_slice(&self.characters[copied..]);
        self.characters = characters;
        let moved =
            |position: usize, left_gravity: bool| rewritten(position, left_gravity, splices);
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

/// Where a mark at `position` of the given gravity ends after `splices`:
/// each splice's deletion moves a mark after the character it deletes back
/// by one, and one at it stays; its insertion moves a mark after it, and
/// one at it of right gravity, forward -- as [`Buffer::delete`] and
/// [`Buffer::insert`] do.
fn rewritten(mut position: usize, left_gravity: bool, splices: &[Splice]) -> usize {
    let mut added = 0;
    let mut deleted = 0;
    for splice in splices {
        let offset = splice.offset + added - deleted;
        if splice.deletes && position > offset {
            position -= 1;
        }
        let count = usize::from(splice.inserted.is_some());
        if position > offset || (position == offset && !left_gravity) {
            position += count;
        }
        added += count;
        deleted += usize::from(splice.deletes);
    }
    position
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Buffer, Splice};

    /// A buffer of `text` with its cursor, selection bound, answer and two
    /// temporary marks, one of each gravity, at the offsets given.
    fn marked(text: &str, offsets: [usize; 5]) -> Buffer {
        let mut buffer = Buffer::default();
        let characters: Vec<char> = text.chars().collect();
        buffer.insert(0, &characters);
        buffer.select(offsets[0], offsets[1]);
        let (start, end) = (offsets[2].min(offsets[3]), offsets[2].max(offsets[3]));
        buffer.set_answer(Some((start, end)));
        buffer.create_mark(offsets[4], true);
        buffer.create_mark(offsets[4], false);
        buffer
    }

    /// The splices of offsets in order, none inside another: at each chosen
    /// offset, a deletion of one character or none, and an insertion or
    /// none.
    fn splices(length: usize, chosen: &[(usize, bool, Option<char>)]) -> Vec<Splice> {
        let mut splices = Vec::new();
        let mut free = 0;
        let mut offsets: Vec<_> = chosen
            .iter()
            .map(|&(offset, ..)| offset % (length + 1))
            .collect();
        offsets.sort_unstable();
        for (offset, &(_, deletes, inserted)) in offsets.into_iter().zip(chosen) {
            if offset < free {
                continue;
            }
            let deletes = deletes && offset < length;
            if !deletes && inserted.is_none() {
                continue;
            }
            splices.push(Splice {
                offset,
                deletes,
                inserted,
            });
            free = offset + 1;
        }
        splices
    }

    /// The specification of a rewrite: each splice made with
    /// [`Buffer::delete`] and [`Buffer::insert`], in order, at its offset
    /// moved by the splices before it.
    fn one_after_the_other(mut buffer: Buffer, splices: &[Splice]) -> Buffer {
        let (mut added, mut deleted) = (0, 0);
        for splice in splices {
            let offset = splice.offset + added - deleted;
            if splice.deletes {
                buffer.delete(offset..offset + 1);
                deleted += 1;
            }
            if let Some(character) = splice.inserted {
                buffer.insert(offset, &[character]);
                added += 1;
            }
        }
        buffer
    }

    #[test]
    fn a_rewrite_moves_every_mark_as_its_splices_one_after_the_other() {
        // Requirement: a rewrite in one pass leaves the text and every mark
        // as the same edits one at a time (Buffer::rewrite). Technique:
        // partition of the marks by where they stand against each splice --
        // before it, at it, after it, of either gravity -- on one text.
        // Oracle: the splices made one after the other with delete and
        // insert.
        let splices = [
            Splice::replacement(1, None),
            Splice::insertion(3, ','),
            Splice::replacement(6, Some('.')),
        ];
        for offsets in [
            [0, 7, 0, 7, 0],
            [1, 2, 1, 4, 1],
            [3, 5, 2, 6, 3],
            [6, 4, 5, 7, 5],
        ] {
            let mut buffer = marked("1,2345,6", offsets);
            let expected = one_after_the_other(buffer.clone(), &splices);
            buffer.rewrite(&splices);
            assert_eq!(buffer, expected, "the marks at {offsets:?}");
        }
        let mut buffer = marked("1,2345,6", [7, 7, 0, 7, 7]);
        buffer.rewrite(&splices);
        assert_eq!(buffer.text(), "12,345.6");
        assert_eq!(buffer.cursor(), 7);
        assert_eq!(buffer.answer(), Some((0, 6)));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement: a rewrite in one pass leaves the text and every mark
        /// as the same edits made one at a time leave them. Technique:
        /// differential property over texts, marks of both gravities and
        /// sets of splices. Oracle: `delete` and `insert`, which model
        /// `GtkTextBuffer`'s marks (their module's documentation), made in
        /// order, each at its offset moved by the edits before it.
        #[test]
        fn a_rewrite_is_its_splices_made_one_after_the_other(
            text in "[0-9,]{0,24}",
            offsets in proptest::array::uniform5(0usize..26),
            chosen in proptest::collection::vec((0usize..26, any::<bool>(), proptest::option::of(proptest::char::range(',', '.'))), 0..8),
        ) {
            let length = text.chars().count();
            let splices = splices(length, &chosen);
            let mut rewritten = marked(&text, offsets);
            rewritten.rewrite(&splices);
            let sequential = one_after_the_other(marked(&text, offsets), &splices);
            prop_assert_eq!(rewritten, sequential);
        }
    }

    #[test]
    fn a_rewrite_of_no_splices_changes_nothing() {
        // Requirement: a rewrite makes exactly its splices. Technique:
        // boundary value, the empty set of splices. Oracle: the buffer as it
        // was.
        let mut buffer = marked("1,234", [1, 1, 0, 5, 2]);
        let before = buffer.clone();
        buffer.rewrite(&[]);
        assert_eq!(buffer, before);
    }
}

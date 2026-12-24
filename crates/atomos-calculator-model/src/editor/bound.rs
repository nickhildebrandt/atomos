// SPDX-License-Identifier: GPL-3.0-or-later

//! The bound on what the display takes in: no edit brought in from
//! outside -- typing, a drop, a paste, a button, the command line -- leaves
//! an expression longer than an evaluation reads.
//!
//! Upstream bounded nothing, and the port bounded a paste alone, by the
//! length of the pasted text: a drop and typing went unbounded, and a paste
//! was let in however long the display already was. Here every way in asks
//! [`Editor::admits`] first, with the same bound an evaluation keeps,
//! [`Limits::interactive`]'s `input_characters`, counted as the evaluation
//! counts: in the characters of [`Editor::equation`], where a digit
//! group's separator is no character and a shown answer is its name.
//! A refused edit changes nothing and says "Expression is too long", the
//! evaluation's own message.
//!
//! Two edits bring nothing in and are never refused, and the evaluation
//! bounds what they leave: a deletion, which may turn a shown answer --
//! written with up to `output_digits` digits -- into plain text, and a new
//! base, which writes the number typed in it, up to 3.4 times as many
//! digits in binary as in decimal. An expression they make too long is
//! refused by the evaluation, with the same message.
//!
//! The length is weighed before the edit, so that nothing has to be taken
//! back: what stays of the expression, and what is put in. Where the
//! weighing cannot know how the edit's characters will read -- a separator
//! beside the edit that may no longer stand between two digits, a pasted
//! separator, an answer the edit turns into plain text -- it counts the
//! character, so that the bound is never passed. Text typed or pasted among
//! numbers and operators is counted exactly, but for upstream's rewrites of
//! two signs into one (`\u{d7}\u{d7}` is `^`, `>>` is `\u{226b}`), counted
//! as typed, and a digit that begins a new equation after a result,
//! counted beside the answer it replaces.

use std::ops::Range;

use super::Editor;
use crate::budget::Limits;
use crate::text::{self, Text};

/// An edit as the bound weighs it.
#[derive(Debug, Clone)]
pub(super) struct Growth {
    /// The characters the edit removes.
    pub(super) removed: Range<usize>,
    /// The two places characters are put in: the removed range's start and
    /// end, or a selection's two ends.
    pub(super) ends: (usize, usize),
    /// How many characters the edit puts in.
    pub(super) inserted: usize,
    /// Whether the edit turns the shown answer into plain text.
    pub(super) answer_made_plain: bool,
}

impl Editor {
    /// Whether an edit may be made: the expression it leaves is no longer
    /// than an evaluation reads. A refused edit puts "Expression is too
    /// long" on the status line, as a refused store says its failure, and
    /// takes no snapshot. An edit that puts nothing in is always made.
    pub(super) fn admits(&mut self, growth: &Growth) -> bool {
        if growth.inserted == 0
            || self.length_after(growth) <= Limits::interactive().input_characters
        {
            return true;
        }
        self.state.record.status = Some(Text::of(text::EXPRESSION_TOO_LONG));
        false
    }

    /// The weighing of an edit that replaces `removed` by `inserted`
    /// characters at its start, as [`Editor::replace_text`] and
    /// [`Editor::insert`] edit: the answer becomes plain text where the
    /// edit removes any of it, or puts characters at its start or inside
    /// it (`insert_text`, `delete_range`) -- the start too where the
    /// removed characters end at it, since the deletion moves the answer
    /// to the place of the insertion.
    pub(super) fn replacement(&self, removed: Range<usize>, inserted: usize) -> Growth {
        let answer_made_plain = self
            .buffer
            .answer()
            .is_some_and(|(start, end)| removed.start < end && removed.end >= start);
        Growth {
            ends: (removed.start, removed.end),
            removed,
            inserted,
            answer_made_plain,
        }
    }

    /// The weighing of an edit that puts `inserted` characters around the
    /// selection, as [`Editor::insert_between`] edits: at its two ends, the
    /// answer's marks moved and never made plain text.
    pub(super) fn around_selection(&self, inserted: usize) -> Growth {
        let (start, end) = self.buffer.selection();
        Growth {
            removed: start..start,
            ends: (start, end),
            inserted,
            answer_made_plain: false,
        }
    }

    /// The weighing of a logarithm put around the selection
    /// ([`Editor::insert_logarithm`]): its brackets around it, then `log`
    /// before them, which makes the answer plain text where the selection
    /// starts inside it.
    pub(super) fn logarithm_around_selection(&self) -> Growth {
        let (selected, _) = self.buffer.selection();
        Growth {
            answer_made_plain: self
                .buffer
                .answer()
                .is_some_and(|(start, end)| start < selected && selected < end),
            ..self.around_selection("()log".len())
        }
    }

    /// The most characters the expression can have once `growth` is made:
    /// each character that stays and reads as one, what is put in, and the
    /// separators beside the edit, which may then read as characters.
    fn length_after(&self, growth: &Growth) -> usize {
        let characters = self.buffer.characters();
        let answer = self.buffer.answer();
        let in_answer =
            |offset: usize| answer.is_some_and(|(start, end)| offset >= start && offset < end);
        let separator = self.serialiser.group_separator();
        let (first, second) = growth.ends;
        let beside_edit = |offset: usize| {
            offset + 1 == first || offset == first || offset + 1 == second || offset == second
        };
        let mut length = growth.inserted;
        if answer.is_some() && !growth.answer_made_plain {
            length += super::history::ANSWER_NAME.chars().count();
        }
        for (offset, &character) in characters.iter().enumerate() {
            if growth.removed.contains(&offset) {
                continue;
            }
            if in_answer(offset) {
                length += usize::from(growth.answer_made_plain);
                continue;
            }
            let read_past = character == separator
                && !beside_edit(offset)
                && offset > 0
                && !in_answer(offset - 1)
                && self.is_digit(characters[offset - 1])
                && characters
                    .get(offset + 1)
                    .is_some_and(|next| !in_answer(offset + 1) && self.is_digit(*next));
            length += usize::from(!read_past);
        }
        length
    }
}

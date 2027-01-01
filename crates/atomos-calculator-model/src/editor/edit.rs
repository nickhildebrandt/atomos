// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/math-equation.vala`; ported to Rust, the two overrides the
//! one way the operations change the text.
//!
//! The edits every operation is made of: lib/math-equation.vala's
//! overrides of `insert_text` and `delete_range`, `set_text`, `set`,
//! `set_number`, `set_number_as_input`, `store`, `copy` and `paste`.
//!
//! Upstream's buffer did its bookkeeping in its two overrides: before a
//! typed insertion or a deletion it took a snapshot, a digit typed at the
//! end of a shown answer began a new equation, an edit inside the answer's
//! span or at its start made it plain text, and every edit regrouped the
//! digits (:1686-1763). Here those two are the one way the operations change
//! the text, and [`Editor::replace_text`] is the way the program's view
//! does: what a person types into it, the keys that delete, a drop.

use std::ops::Range;

use super::{Editor, HistoryEntry, Presentation, Step};
use crate::budget::{Budget, Limits};
use crate::equation::Effect;
use crate::error::Error;
use crate::form::{Form, Shown};
use crate::number::Number;
use crate::serialiser::Format;
use crate::text::{self, Text};

impl Editor {
    /// Runs an operation as one command: the first of nested operations
    /// begins a new step of the history (upstream's idle callback that
    /// cleared `in_delete`, :1742), and the bound judges it once it is made
    /// (the editor's bound): one that leaves the expression too long is
    /// taken back whole.
    pub(super) fn command<R>(&mut self, body: impl FnOnce(&mut Self) -> R) -> R {
        self.run(true, body)
    }

    /// Runs a change of a setting as one command, which the bound does not
    /// judge (the editor's bound).
    pub(super) fn setting<R>(&mut self, body: impl FnOnce(&mut Self) -> R) -> R {
        self.run(false, body)
    }

    /// Runs an operation, the first of nested ones as a command, judged
    /// where `judged` says; the nested ones are part of it.
    fn run<R>(&mut self, judged: bool, body: impl FnOnce(&mut Self) -> R) -> R {
        if self.step.depth > 0 {
            self.step.depth += 1;
            let result = body(self);
            self.step.depth -= 1;
            return result;
        }
        self.step = Step {
            depth: 1,
            ..Step::default()
        };
        let checkpoint = judged.then(|| self.checkpoint());
        let result = body(self);
        self.step.depth = 0;
        if let Some(checkpoint) = checkpoint {
            self.judge(checkpoint);
        }
        result
    }

    /// Inserts characters at an offset as upstream's `insert_text`
    /// override did: a snapshot first, unless a deletion of this command
    /// took it; a digit or a radix typed at the end of a shown answer
    /// clears it first; an insertion inside the answer or at its start
    /// makes the answer plain text; the digits are regrouped after.
    pub(super) fn insert_text(&mut self, offset: usize, text: &[char]) {
        let Some(&first) = text.first() else {
            return;
        };
        if self.flags.reformatting {
            self.buffer.insert(offset, text);
            return;
        }
        if !self.step.after_delete {
            self.push_undo_stack();
        }
        let mut location = offset;
        let starts_number = self.is_digit(first) || first == self.serialiser.radix;
        if starts_number && self.is_result() && self.buffer.cursor() >= self.buffer.length() {
            self.set_text("");
            self.buffer.set_answer(None);
            location = self.buffer.length();
        }
        if let Some((start, end)) = self.buffer.answer()
            && ((location > start && location < end) || location == start)
        {
            self.buffer.set_answer(None);
        }
        self.buffer.insert(location, text);
        self.reformat_separators();
    }

    /// Deletes characters as upstream's `delete_range` override did: a
    /// snapshot first, the answer plain text if any of it is deleted, the
    /// digits regrouped after. Nothing happens for no characters.
    pub(super) fn delete_range(&mut self, start: usize, end: usize) {
        let length = self.buffer.length();
        let (start, end) = (start.min(end).min(length), start.max(end).min(length));
        if start == end {
            return;
        }
        if self.flags.reformatting {
            self.buffer.delete(start..end);
            return;
        }
        self.push_undo_stack();
        self.step.after_delete = true;
        if let Some((answer_start, answer_end)) = self.buffer.answer()
            && start < answer_end
            && end > answer_start
        {
            self.buffer.set_answer(None);
        }
        self.buffer.delete(start..end);
        self.reformat_separators();
    }

    /// Replaces the whole text (`gtk_text_buffer_set_text`): a deletion of
    /// everything, then an insertion at the start.
    pub(super) fn set_text(&mut self, text: &str) {
        self.delete_range(0, self.buffer.length());
        let characters: Vec<char> = text.chars().collect();
        self.insert_text(0, &characters);
    }

    /// Deletes the selection, if there is one (`delete_selection`).
    pub(super) fn delete_selection(&mut self) {
        if self.buffer.has_selection() {
            let (start, end) = self.buffer.selection();
            self.delete_range(start, end);
        }
    }

    /// The program's view edited the text: `range` was deleted and `text`
    /// inserted at its start, one step of the history. Typing, the keys that
    /// delete, a cut and a drop come this way, through upstream's
    /// overrides; the buttons and the keys upstream handled itself call the
    /// operations of their own. An edit that would leave an expression
    /// longer than an evaluation reads is refused whole (the editor's
    /// bound).
    pub fn replace_text(&mut self, range: Range<usize>, text: &str) {
        if self.refuses_outright(text) {
            return;
        }
        let characters: Vec<char> = text.chars().collect();
        let (start, end) = (range.start.min(range.end), range.start.max(range.end));
        self.command(|editor| {
            editor.delete_range(start, end);
            editor.insert_text(start, &characters);
        });
    }

    /// Places the cursor and the selection's other end, which the program's
    /// view moved (`select_range`); offsets beyond the text are its end.
    pub fn select(&mut self, cursor: usize, bound: usize) {
        self.buffer.select(cursor, bound);
    }

    /// Places the cursor, selecting nothing (`place_cursor`).
    pub fn place_cursor(&mut self, offset: usize) {
        self.buffer.select(offset, offset);
    }

    /// Shows a text, without an answer in it (`set`): an equation from the
    /// command line or the history view (`display_selected`). A text longer
    /// than an evaluation reads is refused (the editor's bound).
    pub fn set(&mut self, text: &str) {
        if self.refuses_outright(text) {
            return;
        }
        self.command(|editor| {
            editor.set_text(text);
            editor.buffer.set_answer(None);
        });
    }

    /// Shows a number as the answer, not as a solve's (`set_number` with
    /// `history` false): a financial result, a toggled bit, a value masked
    /// to the word size.
    pub fn set_number(&mut self, value: &Number) {
        self.command(|editor| {
            let (shown, failure) = editor.shown(value, Form::Decimal);
            editor.show_number(&shown, failure, value.clone(), None, None);
        });
    }

    /// Shows a solve's answer in its representation base (`set_number` with
    /// `history` true), in the form the solve asks for -- the decimal every
    /// result starts in, whatever the last was shown in, but for a call of
    /// a function about another form -- and says what the history view
    /// adds.
    pub(crate) fn set_result(
        &mut self,
        value: Number,
        representation_base: u32,
        form: Form,
    ) -> HistoryEntry {
        self.command(|editor| {
            let base = editor.settings.base;
            editor.serialiser.representation_base = representation_base;
            let (shown, failure) = editor.shown(&value, form);
            editor.solves = editor.solves.wrapping_add(1);
            let entry = HistoryEntry {
                equation: editor.display().replace("\\cdot", "\u{d7}"),
                answer: value.clone(),
                base,
                representation_base,
                form: shown.form,
                solve: editor.solves,
            };
            let answer_base = (representation_base != base).then_some(representation_base);
            editor.show_number(&shown, failure, value, Some(entry.solve), answer_base);
            entry
        })
    }

    /// Shows a written number as the answer: the whole text its span, its
    /// form and its marker the answer's, the value the answer, the
    /// serialiser back in the settings' base, and a failure to write it on
    /// the status line.
    fn show_number(
        &mut self,
        shown: &Shown,
        failure: Option<Error>,
        value: Number,
        solve: Option<u64>,
        answer_base: Option<u32>,
    ) {
        self.set_text(&shown.text);
        // The serialiser grouped the answer's digits itself: its text
        // stands, where the regrouping of typed text would read the comma
        // between a continued fraction's terms, `[3; 7, 16]`, as a group
        // separator out of place and delete it.
        let written: Vec<char> = shown.text.chars().collect();
        if self.buffer.characters() != written.as_slice() {
            let saved = self.flags;
            self.flags.undo_operation = true;
            self.flags.reformatting = true;
            self.delete_range(0, self.buffer.length());
            self.insert_text(0, &written);
            self.flags.undo_operation = saved.undo_operation;
            self.flags.reformatting = saved.reformatting;
        }
        self.presentation = Presentation::of(shown);
        self.state.record.answer = value;
        self.state.record.solve = solve;
        self.state.record.answer_base = answer_base;
        self.buffer.set_answer(Some((0, self.buffer.length())));
        self.serialiser.representation_base = self.settings.base;
        if let Some(error) = failure {
            self.state.record.status = Some(error.text);
        }
    }

    /// Shows a number as typed input, in the fixed format without trailing
    /// zeroes, so that it can be edited on (`set_number_as_input`).
    pub fn set_number_as_input(&mut self, value: &Number) {
        self.command(|editor| {
            let format = editor.serialiser.format;
            let show_zeroes = editor.serialiser.show_zeroes;
            editor.serialiser.format = Format::Fixed;
            editor.serialiser.show_zeroes = false;
            let (written, _) = editor.written(value);
            editor.set_text(&written);
            editor.serialiser.format = format;
            editor.serialiser.show_zeroes = show_zeroes;
        });
    }

    /// The assignment that stores the display's number in a variable
    /// (`store`), which the program applies; "No sane value to store" on
    /// the status line where the display holds no number.
    pub fn store(&mut self, name: &str) -> Option<Effect> {
        if let Some(value) = self.number() {
            return Some(Effect::Assignment {
                name: name.to_owned(),
                value,
            });
        }
        self.state.record.status = Some(Text::of(text::NO_SANE_VALUE));
        None
    }

    /// The text to copy (`copy`): the selection, or all of it, without the
    /// digits' group separators -- a separator between two digits alone, as
    /// the equation is read, so that the comma between a continued
    /// fraction's terms, `[1; 1, 3]`, stays where the separator is a comma.
    #[must_use]
    pub fn copy_text(&self) -> String {
        let (start, end) = if self.buffer.has_selection() {
            self.buffer.selection()
        } else {
            (0, self.buffer.length())
        };
        let separator = self.serialiser.group_separator();
        let characters = self.buffer.characters();
        let digit = |offset: Option<usize>| {
            offset
                .and_then(|offset| characters.get(offset))
                .is_some_and(|neighbour| self.is_digit(*neighbour))
        };
        (start..end)
            .filter(|&index| {
                characters[index] != separator
                    || !digit(index.checked_sub(1))
                    || !digit(Some(index + 1))
            })
            .map(|index| characters[index])
            .collect()
    }

    /// Inserts pasted text (`on_paste`), each line break a space; as
    /// [`Editor::insert`], a paste that would leave an expression longer
    /// than an evaluation reads is refused.
    pub fn paste(&mut self, text: &str) {
        self.insert(&text.replace('\n', " "));
    }

    /// Repeats an operation on the answer `=` was pressed on
    /// (`repeat_last_operation`): redo shows the answer again, and the
    /// operator and its operand, written, are inserted after it, one
    /// command with the redo as upstream's was.
    pub(crate) fn repeat_operation(&mut self, operation: &str) {
        self.command(|editor| {
            editor.redo();
            editor.insert(operation);
        });
    }

    /// Sets the status line's message.
    pub(crate) fn set_status(&mut self, status: Option<Text>) {
        self.state.record.status = status;
    }

    /// Says whether a solve runs, which keeps the status through edits.
    pub(crate) fn set_solving(&mut self, solving: bool) {
        self.solving = solving;
    }

    /// Whether a solve made the answer the display shows (`is_real_ans`).
    pub(crate) fn is_real_answer(&self) -> bool {
        self.state.record.solve.is_some()
    }

    /// The solve whose answer the display shows as its result, by its
    /// number among the editor's solves ([`HistoryEntry::solve`]); none
    /// where the display shows no result a solve made.
    #[must_use]
    pub fn shown_solve(&self) -> Option<u64> {
        self.state.record.solve.filter(|_| self.is_result())
    }

    /// A number as the serialiser writes it; zero where it cannot, as
    /// upstream's `to_string` answered.
    pub(crate) fn write(&self, value: &Number) -> String {
        self.written(value).0
    }

    /// A number as the serialiser writes it, and the failure where it
    /// cannot, with zero written instead (`to_string` and its `error`).
    pub(super) fn written(&self, value: &Number) -> (String, Option<Error>) {
        let (shown, failure) = self.shown(value, Form::Decimal);
        (shown.text, failure)
    }

    /// A number as the serialiser shows it in a form, and the failure where
    /// it cannot, with zero shown instead, exactly.
    pub(super) fn shown(&self, value: &Number, form: Form) -> (Shown, Option<Error>) {
        let mut budget = Budget::new(Limits::interactive());
        match self.serialiser.show(value, form, &mut budget) {
            Ok(shown) => (shown, None),
            Err(error) => (
                Shown {
                    text: self.serialiser.zero(),
                    form: Form::Decimal,
                    approximate: false,
                },
                Some(error),
            ),
        }
    }
}

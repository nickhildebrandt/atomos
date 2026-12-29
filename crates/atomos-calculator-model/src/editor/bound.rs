// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The bound on what the display holds: no edit leaves an expression longer
//! than an evaluation reads.
//!
//! Upstream bounded nothing. Here every command of the editor -- typing, a
//! drop, a deletion and a cut from the view, a paste, a button, the command
//! line, a number put in from the history or a conversion, an answer shown,
//! undo and redo -- is judged once it is made, in one place, [`Editor::command`]:
//! by the characters of [`Editor::equation`], as the evaluation counts them
//! ([`Limits::interactive`]'s `input_characters`), where a digit group's
//! separator between two digits is no character and a shown answer is its
//! name. A command that leaves the expression longer than the bound and
//! longer than it was is taken back whole -- the text, the cursor and the
//! selection, the answer, the number mode, the undo and redo history -- and
//! says "Expression is too long", the evaluation's own message. Nothing is
//! cut: a paste is taken whole or not at all.
//!
//! The expression is judged as it is, not weighed before: what an edit
//! leaves depends on the regrouping of the digits around it, which the
//! edit's own steps change -- a replacement is a deletion and an insertion,
//! each regrouped, and the regrouping after the deletion may put back the
//! very separator deleted, which the insertion then leaves outside a number,
//! where it is a character. A judgement of the finished equation knows what
//! a weighing would have to foresee.
//!
//! One verdict is given before the edit, the same the judgement would
//! give: a text from outside -- typed, dropped, pasted, set, a number put
//! in -- whose characters other than digit group separators are more than
//! both the bound and the expression now, is refused before it is taken in
//! ([`Editor::refuses_outright`]). Each of those characters stays one
//! character of the equation wherever it lands, so that the expression it
//! would leave is longer than both; refused unmade, a clipboard of megabytes
//! costs one count of its characters, not an edit taken back.
//!
//! A change of a setting is not judged ([`Editor::setting`]): refusing it
//! would leave the display written by another setting than the one chosen,
//! and no judged command changes one, so that a checkpoint holds none. A
//! new base may lengthen the expression: it writes the number typed in it
//! in the new base (in binary, in the fixed format, at most one digit more
//! than the precision has bits, 65,536 at the highest), and the digit
//! groups' separators of the old base that no longer stand between two
//! digits of the new one -- between hexadecimal letters made decimal --
//! become characters. The evaluation refuses what it leaves too long, with
//! the same message, and every edit after it may shorten the expression
//! but not lengthen it.
//!
//! The bound guards the display and its editing, nothing beyond: the
//! evaluation counts the same characters itself before it reads them
//! ([`crate::budget::Budget::check_input`]), the parser's depth has bounds
//! of its own (`nesting`, `call_depth` and `depth` of [`Limits`]), and a
//! worksheet's file a size of its own.

use super::buffer::Buffer;
use super::format::equation_characters;
use super::history::Snapshot;
use super::{Editor, NumberMode};
use crate::budget::Limits;
use crate::text::{self, Text};

/// What a command may change, as it stood before the command: what a
/// refused command is taken back to. Undo and redo keep savepoints of their
/// own, set with it.
#[derive(Debug)]
pub(super) struct Checkpoint {
    /// The text, the cursor, the selection and the answer's span.
    buffer: Buffer,
    /// What the digit buttons wrote.
    number_mode: NumberMode,
    /// Whether a minus would have been a superscript minus.
    can_super_minus: bool,
    /// The answer, the status and the history's top.
    state: Snapshot,
    /// Whether `state` was the undo history's top.
    linked: bool,
    /// The characters the last solve's error was about.
    error: Option<(usize, usize)>,
}

impl Editor {
    /// Takes the checkpoint a command is judged against, and sets the
    /// history's savepoints.
    pub(super) fn checkpoint(&mut self) -> Checkpoint {
        self.undo.save();
        self.redo.save();
        Checkpoint {
            buffer: self.buffer.clone(),
            number_mode: self.number_mode,
            can_super_minus: self.can_super_minus,
            state: self.state.clone(),
            linked: self.linked,
            error: self.error,
        }
    }

    /// Judges a command made since `checkpoint`: it stands where the
    /// expression it leaves is within the bound, or no longer than before,
    /// which is read only past the bound; else everything is taken back to
    /// the checkpoint, and the status line says "Expression is too long".
    pub(super) fn judge(&mut self, checkpoint: Checkpoint) {
        let length = self.equation_length();
        if length <= Limits::interactive().input_characters
            || length <= equation_characters(&checkpoint.buffer, &self.serialiser).count()
        {
            self.undo.commit();
            self.redo.commit();
            return;
        }
        self.undo.roll_back();
        self.redo.roll_back();
        self.buffer = checkpoint.buffer;
        self.number_mode = checkpoint.number_mode;
        self.can_super_minus = checkpoint.can_super_minus;
        self.state = checkpoint.state;
        self.linked = checkpoint.linked;
        self.error = checkpoint.error;
        self.state.record.status = Some(Text::of(text::EXPRESSION_TOO_LONG));
    }

    /// Whether `text` is refused before it is taken in: its characters
    /// other than digit group separators are more than the bound and than
    /// the expression now, which the judgement would refuse wherever the text
    /// landed. A refused text says "Expression is too long" and changes
    /// nothing else.
    pub(super) fn refuses_outright(&mut self, text: &str) -> bool {
        let characters = text
            .chars()
            .filter(|character| !self.serialiser.is_separator(*character))
            .count();
        if characters <= Limits::interactive().input_characters
            || characters <= self.equation_length()
        {
            return false;
        }
        self.state.record.status = Some(Text::of(text::EXPRESSION_TOO_LONG));
        true
    }
}

#[cfg(test)]
mod tests {
    use crate::budget::Limits;
    use crate::editor::Editor;
    use crate::equation::Settings;
    use crate::serialiser::{Format, Serialiser};
    use crate::text::{self, Text};

    /// The bound on an expression's characters, the evaluation's.
    const BOUND: usize = Limits::interactive().input_characters;

    /// An empty display that groups digits in threes with a comma.
    fn grouping_editor() -> Editor {
        let mut serialiser = Serialiser::new(Format::Automatic, 10, 9);
        serialiser.separator = ',';
        serialiser.show_separators = true;
        Editor::new(Settings::default(), serialiser)
    }

    #[test]
    fn a_text_is_refused_outright_beyond_the_bound_and_the_expression_alone() {
        // Requirement: a text is refused before it is taken in exactly where
        // its characters but digit group separators are more than the bound
        // and than the expression now, and the refusal changes nothing but
        // the status line (the editor's bound). Technique: boundary values
        // -- the bound, one past it, one past it in characters of which one
        // is a separator, and a display already past the bound with a text
        // as long as it and one longer. Oracle: the count, the buffer and
        // the history as they were.
        let mut editor = grouping_editor();
        editor.insert("12");
        assert!(!editor.refuses_outright(&"3".repeat(BOUND)));
        assert_eq!(editor.status(), None);
        let buffer = editor.buffer.clone();
        assert!(editor.refuses_outright(&"3".repeat(BOUND + 1)));
        assert_eq!(editor.status(), Some(&Text::of(text::EXPRESSION_TOO_LONG)));
        assert_eq!(editor.buffer, buffer);
        assert!(editor.has_undo() && !editor.has_redo());
        assert!(!editor.refuses_outright(&format!("{},3", "3".repeat(BOUND - 1))));
        let mut past = Editor::new(
            Settings::default(),
            Serialiser::new(Format::Automatic, 10, 9),
        );
        past.buffer.insert(0, &vec!['1'; BOUND + 10]);
        assert!(!past.refuses_outright(&"3".repeat(BOUND + 10)));
        assert_eq!(past.status(), None);
        assert!(past.refuses_outright(&"3".repeat(BOUND + 11)));
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! Undo and redo: lib/math-equation.vala's `MathEquationState`,
//! `get_current_state`, `push_undo_stack`, `undo`, `redo` and
//! `apply_state`.
//!
//! A snapshot is the text, the answer's span and the form and marker it
//! shows the answer with, the cursor, the number mode and a [`Record`]: the answer, whether a solve made it, and the status.
//! Upstream's `state` was the snapshot last pushed -- the very object on the
//! undo stack's top -- so that the answer a solve then set, and the status,
//! went into that snapshot too, until an undo or a redo made `state` another
//! object (:467, :562, :583). The [`super::Editor`] keeps that shape: its
//! `state` is the top while it is `linked`, and undo hands back the answer of
//! the snapshot beneath, which is the answer as it stood before the change
//! undone (:568-569).

use super::{Editor, NumberMode, Presentation};
use crate::number::Number;
use crate::text::{self, Text};

/// What the answer's span is in an equation (`ANS_STRING`): the name of the
/// last answer, and a space.
pub(super) const ANSWER_NAME: &str = "_ ";

/// The part of a snapshot that follows the live state while the snapshot is
/// the history's top.
#[derive(Debug, Clone)]
pub(super) struct Record {
    /// The last answer.
    pub(super) answer: Number,
    /// The base the answer is written in where an expression converted it
    /// to another than the settings' (`x in hex`).
    pub(super) answer_base: Option<u32>,
    /// The solve that made the answer, if one did (upstream's
    /// `is_real_ans`, so that `=` on it returns to its equation): its
    /// number among the editor's solves, by which the program finds the
    /// calculation the display shows (Q-601).
    pub(super) solve: Option<u64>,
    /// The status line's message.
    pub(super) status: Option<Text>,
}

/// The display as it stood (`MathEquationState`).
#[derive(Debug, Clone)]
pub(super) struct Snapshot {
    /// The text.
    pub(super) expression: String,
    /// The answer's span.
    pub(super) answer: Option<(usize, usize)>,
    /// The cursor.
    pub(super) cursor: usize,
    /// What the digit buttons wrote.
    pub(super) number_mode: NumberMode,
    /// Whether a minus would have been a superscript minus.
    pub(super) can_super_minus: bool,
    /// How the answer's span showed the answer.
    pub(super) presentation: Presentation,
    /// The answer and the status.
    pub(super) record: Record,
}

impl Snapshot {
    /// The state of an empty display whose answer is `answer`.
    pub(super) fn initial(answer: Number) -> Self {
        Self {
            expression: String::new(),
            answer: None,
            cursor: 0,
            number_mode: NumberMode::Normal,
            can_super_minus: false,
            presentation: Presentation::default(),
            record: Record {
                answer,
                answer_base: None,
                solve: None,
                status: None,
            },
        }
    }
}

impl Editor {
    /// Returns to the snapshot before the last change (`undo`); "No undo
    /// history" where there is none.
    pub fn undo(&mut self) {
        self.command(Self::undo_command);
    }

    /// Returns to the snapshot the last undo left (`redo`); "No redo
    /// history" where there is none.
    pub fn redo(&mut self) {
        self.command(Self::redo_command);
    }

    /// The snapshot of the display now, with the live record
    /// (`get_current_state`).
    pub(super) fn current(&self) -> Snapshot {
        Snapshot {
            expression: self.display(),
            answer: self.buffer.answer(),
            cursor: self.buffer.cursor(),
            number_mode: self.number_mode,
            can_super_minus: self.can_super_minus,
            presentation: self.presentation,
            record: self.state.record.clone(),
        }
    }

    /// Takes a snapshot before a change (`push_undo_stack`): once per
    /// command, never while the history is applied or the text
    /// reformatted. The status is cleared unless a solve runs, redo is
    /// forgotten, and the new snapshot becomes the live state.
    pub(super) fn push_undo_stack(&mut self) {
        if self.flags.undo_operation || self.step.pushed {
            return;
        }
        if !self.solving {
            self.state.record.status = None;
        }
        self.redo.clear();
        let snapshot = self.current();
        let previous = std::mem::replace(&mut self.state, snapshot);
        if self.linked {
            self.undo.push(previous);
        }
        self.linked = true;
        self.step.pushed = true;
        self.error = None;
    }

    /// Undo's body: the snapshot on top becomes the state, the display now
    /// goes to redo, and the state takes the answer of the snapshot
    /// beneath before it is applied.
    fn undo_command(&mut self) {
        if self.linked {
            self.linked = false;
        } else if let Some(snapshot) = self.undo.pop() {
            self.state = snapshot;
        } else {
            self.state.record.status = Some(Text::of(text::NO_UNDO_HISTORY));
            return;
        }
        let current = self.current();
        self.redo.push(current);
        if let Some(beneath) = self.undo.last() {
            self.state.record.answer = beneath.record.answer.clone();
        }
        self.apply_state();
    }

    /// Redo's body: the snapshot on redo's top becomes the state, the
    /// display now goes to undo, and the state is applied.
    fn redo_command(&mut self) {
        let Some(snapshot) = self.redo.pop() else {
            self.state.record.status = Some(Text::of(text::NO_REDO_HISTORY));
            return;
        };
        // An undo unlinked the state and only a new snapshot links it
        // again, which forgets redo: here the state is no snapshot of the
        // history, and upstream dropped it too.
        self.state = snapshot;
        let current = self.current();
        self.undo.push(current);
        self.apply_state();
    }

    /// Shows the state (`apply_state`): its text, its cursor, its answer's
    /// span, its number mode, without taking a snapshot.
    fn apply_state(&mut self) {
        let saved = std::mem::replace(&mut self.flags.undo_operation, true);
        let expression = self.state.expression.clone();
        self.set_text(&expression);
        let cursor = self.state.cursor;
        self.buffer.select(cursor, cursor);
        self.buffer.set_answer(self.state.answer);
        self.set_number_mode(self.state.number_mode);
        self.can_super_minus = self.state.can_super_minus;
        self.presentation = self.state.presentation;
        self.error = None;
        self.flags.undo_operation = saved;
    }
}

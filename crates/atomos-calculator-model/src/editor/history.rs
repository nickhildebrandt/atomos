// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/math-equation.vala`; ported to Rust, each stack taken back
//! to a savepoint where a command is refused.
//!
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
//!
//! Undo and redo are each a [`Stack`] that can be taken back to a savepoint:
//! a command the bound refuses ([`super::bound`]) leaves both as they were,
//! without copying either.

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

/// A stack whose changes since a savepoint can be taken back: the items
/// beneath the savepoint that a change removed are kept until the change
/// is committed, so that taking it back costs what the change removed, not
/// the stack's depth.
#[derive(Debug, Clone)]
pub(super) struct Stack<T> {
    /// The items, the top last.
    items: Vec<T>,
    /// What a rollback needs, while a savepoint is set.
    savepoint: Option<Savepoint<T>>,
}

/// The stack as it stood at its savepoint: its first `kept` items are
/// untouched since, and `removed` holds the items above them that were
/// removed, the last removed first.
#[derive(Debug, Clone)]
struct Savepoint<T> {
    /// How many items from the bottom no change has removed.
    kept: usize,
    /// The items of the savepoint above `kept`, removed since: the one
    /// directly above `kept` last.
    removed: Vec<T>,
}

impl<T> Default for Stack<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            savepoint: None,
        }
    }
}

impl<T: Clone> Stack<T> {
    /// Puts an item on top.
    pub(super) fn push(&mut self, item: T) {
        self.items.push(item);
    }

    /// Takes the top item; one the savepoint holds is kept, a copy, for a
    /// rollback.
    pub(super) fn pop(&mut self) -> Option<T> {
        let item = self.items.pop()?;
        if let Some(savepoint) = &mut self.savepoint
            && self.items.len() < savepoint.kept
        {
            savepoint.kept -= 1;
            savepoint.removed.push(item.clone());
        }
        Some(item)
    }

    /// Removes every item; those the savepoint holds are kept, moved, for
    /// a rollback.
    pub(super) fn clear(&mut self) {
        if let Some(savepoint) = &mut self.savepoint {
            self.items.truncate(savepoint.kept);
            savepoint.removed.extend(self.items.drain(..).rev());
            savepoint.kept = 0;
        } else {
            self.items.clear();
        }
    }

    /// The top item.
    pub(super) fn last(&self) -> Option<&T> {
        self.items.last()
    }

    /// Whether there is no item.
    pub(super) fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Sets a savepoint, in place of any set before.
    pub(super) fn save(&mut self) {
        self.savepoint = Some(Savepoint {
            kept: self.items.len(),
            removed: Vec::new(),
        });
    }

    /// Keeps the changes since the savepoint, and lets the savepoint go.
    pub(super) fn commit(&mut self) {
        self.savepoint = None;
    }

    /// Takes the stack back to its savepoint, and lets the savepoint go;
    /// nothing changes where none is set.
    pub(super) fn roll_back(&mut self) {
        if let Some(savepoint) = self.savepoint.take() {
            self.items.truncate(savepoint.kept);
            self.items.extend(savepoint.removed.into_iter().rev());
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

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::Stack;

    /// A change of a stack: a push of a value, a pop, or a clear.
    #[derive(Debug, Clone, Copy)]
    enum Change {
        /// A value pushed.
        Push(u8),
        /// The top popped.
        Pop,
        /// Every item removed.
        Clear,
    }

    /// The changes made in order, what each pop answered said.
    fn changed(stack: &mut Stack<u8>, changes: &[Change]) -> Vec<Option<u8>> {
        let mut popped = Vec::new();
        for change in changes {
            match *change {
                Change::Push(value) => stack.push(value),
                Change::Pop => popped.push(stack.pop()),
                Change::Clear => stack.clear(),
            }
        }
        popped
    }

    /// The changes a property draws, pushes as often as pops and clears.
    fn changes() -> impl Strategy<Value = Vec<Change>> {
        proptest::collection::vec(
            prop_oneof![
                3 => any::<u8>().prop_map(Change::Push),
                2 => Just(Change::Pop),
                1 => Just(Change::Clear),
            ],
            0..24,
        )
    }

    #[test]
    fn a_rollback_restores_what_pops_and_a_clear_removed_beneath_the_savepoint() {
        // Requirement: a refused command leaves undo and redo as they were
        // (the editor's bound). Technique: partition of the changes by where
        // they reach -- above the savepoint, through it by pops, through it
        // by a clear. Oracle: the stack's items at the savepoint.
        let mut stack = Stack::default();
        changed(
            &mut stack,
            &[Change::Push(1), Change::Push(2), Change::Push(3)],
        );
        stack.save();
        let popped = changed(
            &mut stack,
            &[Change::Push(4), Change::Pop, Change::Pop, Change::Pop],
        );
        assert_eq!(popped, [Some(4), Some(3), Some(2)]);
        changed(
            &mut stack,
            &[Change::Push(5), Change::Clear, Change::Push(6)],
        );
        assert_eq!(stack.items, [6]);
        stack.roll_back();
        assert_eq!(stack.items, [1, 2, 3]);
        assert!(stack.savepoint.is_none());
    }

    #[test]
    fn a_commit_keeps_the_changes_and_a_rollback_without_a_savepoint_changes_nothing() {
        // Requirement: an admitted command keeps what it changed in the
        // history. Technique: boundary values -- a commit, then a rollback
        // with no savepoint set. Oracle: the items after the changes.
        let mut stack = Stack::default();
        changed(&mut stack, &[Change::Push(1), Change::Push(2)]);
        stack.save();
        changed(&mut stack, &[Change::Clear, Change::Push(7)]);
        stack.commit();
        stack.roll_back();
        assert_eq!(stack.items, [7]);
        assert_eq!(stack.last(), Some(&7));
        stack.clear();
        assert!(stack.is_empty());
        assert_eq!(stack.pop(), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement: a rollback takes a stack back to its savepoint
        /// whatever was changed since, and changes made under a savepoint
        /// answer as they would without one. Technique: differential
        /// property over stacks and sequences of pushes, pops and clears.
        /// Oracle: a copy of the items made at the savepoint, and the same
        /// changes made to a stack without a savepoint.
        #[test]
        fn a_rollback_is_the_stack_at_its_savepoint(
            before in changes(),
            after in changes(),
        ) {
            let mut stack = Stack::default();
            changed(&mut stack, &before);
            let saved = stack.items.clone();
            let mut unsaved = stack.clone();
            stack.save();
            let popped = changed(&mut stack, &after);
            prop_assert_eq!(&popped, &changed(&mut unsaved, &after));
            prop_assert_eq!(&stack.items, &unsaved.items);
            stack.roll_back();
            prop_assert_eq!(stack.items, saved);
        }
    }
}

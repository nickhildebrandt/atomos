// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Undo and redo over whole edits.
//!
//! An edit is a few hundred bytes, so each step keeps the whole state:
//! undo is a step back through them, never the inverse of a command, and
//! the history and the document cannot disagree (the owner's earlier
//! editor moved its command even where an undo failed). A thousand steps
//! cost under a megabyte; past them the oldest is forgotten.

use crate::edit::Edit;

/// The most states a history keeps.
pub const MOST_STATES: usize = 1000;

/// The states an edit went through, and where it is among them.
#[derive(Debug, Clone, PartialEq)]
pub struct History {
    states: Vec<Edit>,
    current: usize,
}

impl History {
    /// A history that starts at `edit`.
    #[must_use]
    pub fn new(edit: Edit) -> Self {
        Self {
            states: vec![edit],
            current: 0,
        }
    }

    /// The edit as it stands.
    #[must_use]
    pub fn current(&self) -> &Edit {
        &self.states[self.current]
    }

    /// `edit` as the next state: what could be redone is forgotten. An
    /// edit equal to the current one is no step.
    pub fn record(&mut self, edit: Edit) {
        if edit == *self.current() {
            return;
        }
        self.states.truncate(self.current + 1);
        self.states.push(edit);
        if self.states.len() > MOST_STATES {
            self.states.remove(0);
        }
        self.current = self.states.len() - 1;
    }

    /// Whether there is a state to go back to.
    #[must_use]
    pub fn can_undo(&self) -> bool {
        self.current > 0
    }

    /// Whether there is a state to go forward to.
    #[must_use]
    pub fn can_redo(&self) -> bool {
        self.current + 1 < self.states.len()
    }

    /// One step back; `None` at the first state.
    pub fn undo(&mut self) -> Option<&Edit> {
        self.can_undo().then(|| {
            self.current -= 1;
            &self.states[self.current]
        })
    }

    /// One step forward; `None` at the last state.
    pub fn redo(&mut self) -> Option<&Edit> {
        self.can_redo().then(|| {
            self.current += 1;
            &self.states[self.current]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{History, MOST_STATES};
    use crate::edit::Edit;

    fn exposed(stops: f32) -> Edit {
        let mut edit = Edit::default();
        edit.adjustments.light.exposure = stops;
        edit
    }

    #[test]
    fn undo_and_redo_walk_the_states() {
        let mut history = History::new(Edit::default());
        assert!(!history.can_undo());
        assert_eq!(history.undo(), None);
        history.record(exposed(1.0));
        history.record(exposed(1.0));
        history.record(exposed(2.0));
        assert_eq!(history.undo(), Some(&exposed(1.0)));
        assert_eq!(history.redo(), Some(&exposed(2.0)));
        assert_eq!(history.redo(), None);
        history.undo();
        history.record(exposed(3.0));
        assert!(!history.can_redo());
        assert_eq!(history.current(), &exposed(3.0));
    }

    #[test]
    fn the_oldest_state_is_forgotten_past_the_limit() {
        let mut history = History::new(Edit::default());
        for step in 0..=u16::try_from(MOST_STATES).expect("a thousand") {
            history.record(exposed(f32::from(step) / 1000.0 + 0.0005));
        }
        let mut steps = 0;
        while history.undo().is_some() {
            steps += 1;
        }
        assert_eq!(steps, MOST_STATES - 1);
        assert_ne!(history.current(), &Edit::default());
    }
}

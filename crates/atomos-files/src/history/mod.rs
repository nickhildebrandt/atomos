// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-file-undo-manager.c`; ported to Rust as
//! the view model of the model's history.
//!
//! What Files did, to be undone and redone: one history for every window
//! of the application, as GNOME Files keeps one undo manager
//! (`src/nautilus-file-undo-manager.c`). The `ViewModel` of the model's
//! [`atomos_files_model::undo::History`] (the rulebook, R4.2): whether an
//! undo or a redo is offered is a property the windows' actions follow.

mod imp;

use adw::subclass::prelude::*;
use atomos_files_model::undo::{Kept, Record};

glib::wrapper! {
    /// The application's undo and redo.
    pub struct History(ObjectSubclass<imp::History>);
}

impl Default for History {
    fn default() -> Self {
        Self::new()
    }
}

impl History {
    /// An empty history.
    #[must_use]
    pub fn new() -> Self {
        glib::Object::new()
    }

    /// Keeps `record` as the next to undo; what could be redone is gone.
    pub fn record(&self, record: Record) {
        self.imp().records.borrow_mut().record(record);
        self.offered();
    }

    /// The record to undo, taken out while its undo runs.
    #[must_use]
    pub fn take_undo(&self) -> Option<Record> {
        let record = self.imp().records.borrow_mut().take_undo();
        self.set_busy(record.is_some());
        self.offered();
        record
    }

    /// The record to redo, taken out while its redo runs.
    #[must_use]
    pub fn take_redo(&self) -> Option<Record> {
        let record = self.imp().records.borrow_mut().take_redo();
        self.set_busy(record.is_some());
        self.offered();
        record
    }

    /// An undo ended: the record that redoes it, or what the history keeps
    /// of it where it stopped short -- the record that redoes what it did,
    /// and what a cancel left to undo.
    pub fn undone(&self, ended: Result<Record, Kept>) {
        {
            let mut records = self.imp().records.borrow_mut();
            match ended {
                Ok(redo) => records.undone(redo),
                Err(kept) => records.stopped(kept),
            }
        }
        self.set_busy(false);
        self.offered();
    }

    /// A redo ended: the record that undoes it again, or what the history
    /// keeps of it where it stopped short -- the record that undoes what it
    /// did, and what a cancel left to redo.
    pub fn redone(&self, ended: Result<Record, Kept>) {
        {
            let mut records = self.imp().records.borrow_mut();
            match ended {
                Ok(undo) => records.redone(undo),
                Err(kept) => records.stopped(kept),
            }
        }
        self.set_busy(false);
        self.offered();
    }

    /// Forgets the undo of what was put in the trash, now that the trash
    /// is empty.
    pub fn trash_emptied(&self) {
        self.imp().records.borrow_mut().trash_emptied();
        self.offered();
    }

    /// Says whether an undo and a redo are offered.
    fn offered(&self) {
        let records = self.imp().records.borrow();
        let busy = self.busy();
        let (undoable, redoable) = (records.undoable().is_some(), records.redoable().is_some());
        drop(records);
        self.set_can_undo(undoable && !busy);
        self.set_can_redo(redoable && !busy);
    }
}

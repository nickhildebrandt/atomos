// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `vocalis`: `src/window.ts`; ported to Rust, each deletion pending under a number of
//! its own.
//!
//! The deletions an undo may still take back (upstream's toasts and their
//! `win.undo`, `src/window.ts`).
//!
//! A deleted recording leaves the list at once and its file stays until
//! its toast is dismissed; the toast's Undo puts it back. Upstream had one
//! undo handler, the last toast's, and told toasts apart by their titles,
//! so that after two deletions the first toast's Undo restored the second
//! recording, and two recordings of one name were one toast (#97). Here
//! every deletion is pending under a number of its own, which its toast's
//! Undo names, and [`Deletions::drain`] hands over every one still pending
//! when the window closes, so that none is left undone (#119).

/// The pending deletions of things `T`, each under its own number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deletions<T> {
    /// The number the next deletion gets.
    next: u64,
    /// The pending deletions, oldest first.
    pending: Vec<(u64, T)>,
}

impl<T> Default for Deletions<T> {
    fn default() -> Self {
        Self {
            next: 0,
            pending: Vec::new(),
        }
    }
}

impl<T> Deletions<T> {
    /// No pending deletions.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes `item`'s deletion pending, and returns its number.
    pub fn defer(&mut self, item: T) -> u64 {
        let number = self.next;
        self.next = self.next.wrapping_add(1);
        self.pending.push((number, item));
        number
    }

    /// Takes deletion `number` back: what is to be put back, if it is
    /// still pending.
    pub fn undo(&mut self, number: u64) -> Option<T> {
        self.take(number)
    }

    /// Makes deletion `number` final: what is to be deleted now, if it is
    /// still pending.
    pub fn confirm(&mut self, number: u64) -> Option<T> {
        self.take(number)
    }

    /// Every deletion still pending, oldest first, made final.
    pub fn drain(&mut self) -> Vec<T> {
        self.pending.drain(..).map(|(_, item)| item).collect()
    }

    /// The things whose deletion is pending, oldest first.
    pub fn pending(&self) -> impl Iterator<Item = &T> {
        self.pending.iter().map(|(_, item)| item)
    }

    /// How many are pending.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Whether none is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Takes deletion `number` out of the pending ones.
    fn take(&mut self, number: u64) -> Option<T> {
        let index = self
            .pending
            .iter()
            .position(|(pending, _)| *pending == number)?;
        Some(self.pending.remove(index).1)
    }
}

// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What a client has the server or the compositor keep, counted against a
//! bound (desktop-quality ST-7, rules R22.33): the one counter every such
//! count is kept by, [`Ledger`], and the descriptors a client has the
//! server keep, the first it counts ([`Descriptors`]).
//!
//! **A ledger** counts what each holder -- a client, or whoever its units
//! are counted for -- holds of one resource, against one bound. A unit is
//! held only as a [`Charge`], made by the ledger alone where the holder
//! stays within the bound, which counts its units while it lives --
//! resized with what it counts ([`Charge::resize`]), or one fixed unit, a
//! [`Ticket`] ([`Ledger::take`]), which is no larger than its holder's name
//! and the ledger's -- and gives them back as it goes: a count is never
//! raised or lowered apart from the thing it counts, and so can never drift
//! from it. The compositor counts in ledgers
//! of its own the bytes a client has it keep and the objects of each kind
//! a client may hold at most so many of (`atomos_wayland::retained`,
//! `atomos_wayland::quota`).
//!
//! **The descriptors.** A client hands the server a descriptor beside a
//! message's bytes. Until a request takes it, it waits in the client's
//! connection; a request may then have it kept -- a `wl_shm` pool keeps its
//! file for as long as the pool or a buffer of it lives, a DMA-BUF plane
//! its buffer. Each is a slot of the server's table of descriptors, which
//! one limit bounds for every client together; a client that had
//! descriptors kept without end -- by requests, or by sending them beside
//! messages that take none -- would fill it, and another client's next
//! descriptor would arrive closed.
//!
//! So both are counted in one [`Descriptors`] of the display: one ledger a
//! client for the one resource, which a client cannot double by mixing the
//! two ways. A descriptor is held only as a [`Kept`], which counts it while
//! it lives and gives its place back when it is closed or handed on
//! ([`Kept::release`]). The bound is judged in one place, as a descriptor
//! comes ([`Descriptors::admit`]), and nowhere else is a descriptor
//! counted: a request hands its handler the very [`Kept`] it was admitted
//! as, the count going with it, so a handler keeps what it was handed and
//! can keep nothing more.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::ClientId;
use crate::bounds::DESCRIPTORS;
use crate::state::locked;

/// How many units of one resource each holder has kept, against one bound:
/// a holder counted from its first charge until its last is given back. A
/// clone is the same ledger.
#[derive(Debug, Clone)]
pub struct Ledger<K = ClientId> {
    book: Arc<Book<K>>,
}

/// A ledger's count of each holder, and its bound.
#[derive(Debug)]
struct Book<K> {
    held: Mutex<BTreeMap<K, usize>>,
    bound: usize,
}

impl<K: Ord + Clone> Ledger<K> {
    /// Nothing held yet, each holder bounded to `bound` units.
    #[must_use]
    pub fn new(bound: usize) -> Self {
        Self {
            book: Arc::new(Book {
                held: Mutex::new(BTreeMap::new()),
                bound,
            }),
        }
    }

    /// The units each holder may keep.
    #[must_use]
    pub fn bound(&self) -> usize {
        self.book.bound
    }

    /// How many units `holder` keeps.
    #[must_use]
    pub fn held(&self, holder: &K) -> usize {
        locked(&self.book.held).get(holder).copied().unwrap_or(0)
    }

    /// `units` kept for `holder` and counted, where they keep it within the
    /// bound; none where they would take it past, and nothing is counted.
    #[must_use]
    pub fn charge(&self, holder: &K, units: usize) -> Option<Charge<K>> {
        let mut charge = Charge {
            book: Arc::clone(&self.book),
            holder: holder.clone(),
            units: 0,
        };
        charge.resize(units).then_some(charge)
    }

    /// One unit kept for `holder` and counted -- one object of a kind,
    /// say --, where it keeps fewer than the bound; none where it keeps
    /// that many.
    #[must_use]
    pub fn take(&self, holder: &K) -> Option<Ticket<K>> {
        let mut held = locked(&self.book.held);
        let count = held.entry(holder.clone()).or_default();
        if *count >= self.book.bound {
            if *count == 0 {
                held.remove(holder);
            }
            return None;
        }
        *count += 1;
        Some(Charge {
            book: Arc::clone(&self.book),
            holder: holder.clone(),
            units: One,
        })
    }
}

/// How many units a [`Charge`] counts: a number it may be resized to, or
/// [`One`], fixed, which a charge holds in no room of its own.
pub trait Units {
    /// The units counted.
    fn count(&self) -> usize;
}

impl Units for usize {
    fn count(&self) -> usize {
        *self
    }
}

/// One unit, fixed: a [`Ticket`]'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct One;

impl Units for One {
    fn count(&self) -> usize {
        1
    }
}

/// Units one thing of a holder's keeps, counted against its ledger's bound
/// while the charge lives, and given back as it goes; the holder forgotten
/// with its last.
#[derive(Debug)]
pub struct Charge<K: Ord = ClientId, U: Units = usize> {
    book: Arc<Book<K>>,
    holder: K,
    units: U,
}

/// One object of a counted kind, or one descriptor: a charge of [`One`].
pub type Ticket<K = ClientId> = Charge<K, One>;

impl<K: Ord, U: Units> Charge<K, U> {
    /// The units charged.
    #[must_use]
    pub fn units(&self) -> usize {
        self.units.count()
    }
}

impl<K: Ord + Clone> Charge<K> {
    /// What is charged keeps `units` from now on: counted, where they keep
    /// its holder within the bound; where they would take it past, the
    /// charge stays as it was and `false` is answered. Fewer units are
    /// always taken.
    #[must_use]
    pub fn resize(&mut self, units: usize) -> bool {
        let mut held = locked(&self.book.held);
        let count = held.entry(self.holder.clone()).or_default();
        // Its holder's count holds this charge's units, unless the count
        // went missing: then it counts this charge alone.
        let others = count.saturating_sub(self.units);
        if units > self.units && others.saturating_add(units) > self.book.bound {
            if *count == 0 {
                held.remove(&self.holder);
            }
            return false;
        }
        *count = others + units;
        if *count == 0 {
            held.remove(&self.holder);
        }
        self.units = units;
        true
    }
}

impl<K: Ord, U: Units> Drop for Charge<K, U> {
    fn drop(&mut self) {
        let units = self.units.count();
        let mut held = locked(&self.book.held);
        // Its holder's count is there, with this charge's units in it.
        let left = held.get_mut(&self.holder).map(|count| {
            *count = count.saturating_sub(units);
            *count
        });
        if left == Some(0) {
            held.remove(&self.holder);
        }
    }
}

/// How many descriptors each client has the server keep, against
/// [`DESCRIPTORS`]: a client counted from its first until its last is
/// closed.
#[derive(Debug, Clone)]
pub struct Descriptors {
    ledger: Ledger,
}

impl Default for Descriptors {
    fn default() -> Self {
        Self {
            ledger: Ledger::new(DESCRIPTORS),
        }
    }
}

impl Descriptors {
    /// No descriptor kept yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many descriptors `client` has the server keep.
    #[must_use]
    pub fn held(&self, client: &ClientId) -> usize {
        self.ledger.held(client)
    }

    /// `descriptor`, sent by `client`, counted while it waits for a
    /// request, where the client has fewer than [`DESCRIPTORS`] counted;
    /// none where it has that many, and the descriptor is closed as it goes.
    #[must_use]
    pub fn admit<T>(&self, client: &ClientId, descriptor: T) -> Option<Kept<T>> {
        let counted = self.ledger.take(client)?;
        Some(Kept {
            descriptor,
            counted,
        })
    }
}

/// A descriptor a client has the server keep, counted against its
/// client's [`DESCRIPTORS`] while it lives: closed first, then given back.
#[derive(Debug)]
pub struct Kept<T> {
    descriptor: T,
    counted: Ticket,
}

impl<T> Kept<T> {
    /// The descriptor.
    #[must_use]
    pub const fn get(&self) -> &T {
        &self.descriptor
    }

    /// The descriptor made `made`, counted as it was: a file of it, say,
    /// kept as long as the descriptor.
    pub fn map<U>(self, made: impl FnOnce(T) -> U) -> Kept<U> {
        let Self {
            descriptor,
            counted,
        } = self;
        Kept {
            descriptor: made(descriptor),
            counted,
        }
    }

    /// The descriptor, no longer counted: handed on to another, which
    /// counts it where it keeps it.
    #[must_use]
    pub fn release(self) -> T {
        let Self {
            descriptor,
            counted,
        } = self;
        drop(counted);
        descriptor
    }
}

#[cfg(test)]
mod tests;

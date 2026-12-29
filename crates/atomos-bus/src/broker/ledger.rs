// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The bus's descriptors, counted as they come and go (decision 0240,
//! amended 2026-12-26): by the connection that holds them, by its user and
//! for the whole bus, each count kept as the descriptors are taken and let
//! go, never by walking what the bus holds.
//!
//! **What a connection holds:** its socket and its process's pidfd, the
//! descriptors that came from it that no message took yet ([`Held`] in its
//! [`super::Peer`]), and the descriptors of the frames it sent while any
//! outbox holds them -- one [`Held`] shared by every frame a broadcast
//! makes, so that each descriptor is counted once, and let go of when the
//! last outbox has written it, after its sender left too. A reply's and
//! the bus's own frames carry descriptors it holds already, a connection's
//! pidfd, and are counted with it.
//!
//! **Where each count is asked:**
//!
//! - **a connection is accepted** only where its user's fair share of what
//!   the users share -- the bus's descriptors less
//!   [`super::RESERVED_DESCRIPTORS`] -- admits its socket, its pidfd and one
//!   read of it besides ([`Ledger::admits`]): the share by user is asked
//!   there alone;
//! - **a connection is read** only where what it holds itself admits one
//!   read more within [`CONNECTION_DESCRIPTORS`], and the bus's whole
//!   count one read more within what the users share
//!   ([`Ledger::admits_read`]): no receiver that leaves another user's
//!   frames unwritten stops that user's other connections, and the bus
//!   never reads past its limit, where the kernel would drop what a sender
//!   passes (`MSG_CTRUNC`).

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;

use atomos_syscall::net::MAX_DESCRIPTORS;

use super::principal::share;

/// A count of descriptors, kept by whoever holds them.
pub(super) type Count = Rc<Cell<usize>>;

/// The most descriptors one connection may hold of its own -- those that
/// came from it that no message took yet and those of its frames that
/// wait in outboxes -- and still be read: two messages' worth, so that a
/// message whose descriptors came in one read is always read whole, and a
/// sender whose frames wait waits with them.
pub const CONNECTION_DESCRIPTORS: usize = 2 * MAX_DESCRIPTORS;

/// Descriptors held, counted in each of its counts for as long as they
/// are: dropped, they are let go of there.
#[derive(Debug)]
pub(super) struct Held {
    count: usize,
    counts: Vec<Count>,
}

impl Held {
    /// `count` descriptors held, counted in each of `counts`.
    pub(super) fn new(count: usize, counts: Vec<Count>) -> Self {
        for each in &counts {
            each.set(each.get() + count);
        }
        Self { count, counts }
    }

    /// `count` more held.
    pub(super) fn more(&mut self, count: usize) {
        self.count += count;
        for each in &self.counts {
            each.set(each.get() + count);
        }
    }

    /// `count` let go of.
    pub(super) fn fewer(&mut self, count: usize) {
        self.count -= count;
        for each in &self.counts {
            each.set(each.get() - count);
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let count = self.count;
        self.fewer(count);
    }
}

/// A user's part of the ledger.
#[derive(Debug, Default)]
struct User {
    /// How many connections it holds.
    connections: usize,
    /// How many descriptors its connections hold, and their frames.
    held: Count,
}

/// The descriptors the bus's users share, and who holds them.
#[derive(Debug)]
pub(super) struct Ledger {
    /// What the users share: what the bus may hold, less
    /// [`super::RESERVED_DESCRIPTORS`].
    capacity: usize,
    /// What the users hold, all told.
    total: Count,
    /// Each user that holds a connection or a descriptor.
    users: BTreeMap<u32, User>,
}

impl Ledger {
    /// A ledger of `capacity` descriptors to share.
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            total: Count::default(),
            users: BTreeMap::new(),
        }
    }

    /// What the users share.
    pub(super) const fn capacity(&self) -> usize {
        self.capacity
    }

    /// What the users hold, all told.
    pub(super) fn total(&self) -> usize {
        self.total.get()
    }

    /// What `user` holds.
    pub(super) fn of(&self, user: u32) -> usize {
        self.users.get(&user).map_or(0, |held| held.held.get())
    }

    /// How many connections `user` holds.
    pub(super) fn connections(&self, user: u32) -> usize {
        self.users.get(&user).map_or(0, |held| held.connections)
    }

    /// Whether `user`'s fair share admits `claim` more: of what the users
    /// share, at most what the others leave of it divided among the users
    /// holding and one to come ([`share`]).
    pub(super) fn admits(&self, user: u32, claim: usize) -> bool {
        let held = self.of(user);
        let holding = self
            .users
            .iter()
            .filter(|(each, part)| **each == user || part.held.get() > 0)
            .count();
        let members = holding + usize::from(!self.users.contains_key(&user));
        held + claim <= share(self.capacity, self.total() - held, members)
    }

    /// Whether a connection holding `own` descriptors of its own may be
    /// read: it admits one read more within [`CONNECTION_DESCRIPTORS`], and
    /// the bus one read more within what the users share.
    pub(super) fn admits_read(&self, own: usize) -> bool {
        own + MAX_DESCRIPTORS <= CONNECTION_DESCRIPTORS
            && self.total() + MAX_DESCRIPTORS <= self.capacity
    }

    /// A connection of `user` accepted, holding `count` descriptors: what
    /// it holds, counted for its user and the bus.
    pub(super) fn joined(&mut self, user: u32, count: usize) -> Held {
        self.users
            .retain(|each, part| *each == user || part.connections > 0 || part.held.get() > 0);
        let part = self.users.entry(user).or_default();
        part.connections += 1;
        Held::new(count, self.counts(user))
    }

    /// A connection of `user` gone. Its user's part stays while its frames
    /// hold descriptors.
    pub(super) fn left(&mut self, user: u32) {
        self.users.entry(user).and_modify(|part| {
            part.connections -= 1;
        });
    }

    /// The counts a descriptor of `user`'s is counted in: its user's and
    /// the bus's.
    pub(super) fn counts(&mut self, user: u32) -> Vec<Count> {
        let part = self.users.entry(user).or_default();
        vec![Rc::clone(&part.held), Rc::clone(&self.total)]
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall::net::MAX_DESCRIPTORS;

    use super::{CONNECTION_DESCRIPTORS, Count, Held, Ledger};

    /// Requirement: a count is kept as descriptors are held and let go of,
    /// in every count it is in, until the last holder lets go. Technique:
    /// state transition. Oracle: the counts.
    #[test]
    fn held_descriptors_are_counted_until_let_go_of() {
        let (first, second) = (Count::default(), Count::default());
        let mut held = Held::new(3, vec![first.clone(), second.clone()]);
        held.more(2);
        held.fewer(1);
        assert_eq!((first.get(), second.get()), (4, 4));
        let shared = std::rc::Rc::new(Held::new(5, vec![first.clone()]));
        let copy = std::rc::Rc::clone(&shared);
        drop(shared);
        assert_eq!(first.get(), 9);
        drop(copy);
        drop(held);
        assert_eq!((first.get(), second.get()), (0, 0));
    }

    /// Requirement: a user's share is what the others leave of what the
    /// users share among those holding and one to come; a connection is
    /// read only while it and the bus admit a read; a user's part stays
    /// while its frames hold descriptors after its last connection left.
    /// Technique: boundary -- the share at its last descriptor, the
    /// connection's bound at its last read. Oracle: decision 0240's rule.
    #[test]
    fn a_user_is_admitted_within_its_share_and_a_connection_read_within_its_own() {
        let mut ledger = Ledger::new(100);
        assert!(ledger.admits(1, 50));
        assert!(!ledger.admits(1, 51));
        let first = ledger.joined(1, 40);
        assert_eq!(
            (ledger.of(1), ledger.connections(1), ledger.total()),
            (40, 1, 40)
        );
        // Another user: a third of what the first left.
        assert!(ledger.admits(2, 20));
        assert!(!ledger.admits(2, 21));
        // The first's own: half of what nobody else holds, as it holds.
        assert!(ledger.admits(1, 10));
        assert!(!ledger.admits(1, 11));
        // Its frames outlive it.
        let sent = Held::new(5, ledger.counts(1));
        drop(first);
        ledger.left(1);
        assert_eq!((ledger.of(1), ledger.connections(1)), (5, 0));
        let _second = ledger.joined(2, 1);
        assert_eq!(ledger.of(1), 5);
        drop(sent);
        let _third = ledger.joined(3, 1);
        assert!(!ledger.users.contains_key(&1));
        assert_eq!(ledger.capacity(), 100);
        // A connection's own bound, and the bus's.
        let ledger = Ledger::new(10 * MAX_DESCRIPTORS);
        assert!(ledger.admits_read(CONNECTION_DESCRIPTORS - MAX_DESCRIPTORS));
        assert!(!ledger.admits_read(CONNECTION_DESCRIPTORS - MAX_DESCRIPTORS + 1));
        let mut ledger = Ledger::new(MAX_DESCRIPTORS + 1);
        let held = ledger.joined(1, 1);
        assert!(ledger.admits_read(0));
        drop(held);
        let _held = ledger.joined(1, 2);
        assert!(!ledger.admits_read(0));
    }
}

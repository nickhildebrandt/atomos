// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The bus's descriptors, counted as they come and go, and charged so that
//! no place -- a unit, or a connection of no unit -- can stop another
//! place's connections from being read, of its own user or another's
//! (decision 0240, amended 2026-12-26, 2026-12-28 and 2026-12-29). Each
//! count is kept as the descriptors are taken and let go of, never by
//! walking what the bus holds.
//!
//! **The property:** whatever a unit does, as sender or as receiver, every
//! other unit -- of its own user or another's -- can always have one more
//! message with its descriptors read: any of its connections where none of
//! them holds descriptors waiting, and its holder (below), so that a
//! message whose descriptors came in one read is always read whole. A
//! connection of no unit is a place of its own ([`Place::Alone`]), and so
//! is a connection whose unit is not yet settled.
//!
//! **What is charged to a user** ([`Ledger::of`]):
//!
//! - **its connections' sockets and pidfds;**
//! - **a reserve, [`CONNECTION_DESCRIPTORS`], for each of its places that
//!   holds a connection:** room for the descriptors waiting in one of the
//!   place's connections -- the *holder*, the first to take descriptors
//!   while its place has none, until nothing waits in it or it leaves; then
//!   the next to take descriptors, which brings what waited in it from the
//!   pool into the reserve -- that no other place can take, as nothing but
//!   the holder's own reads fills it. A holder that never finishes stalls
//!   its own place alone;
//! - **its part of the pool,** what the users share beyond every
//!   connection's socket and pidfd and every reserve: the descriptors
//!   waiting in its connections that are not their place's holder, those of
//!   frames queued for any of its connections -- charged to the receiving
//!   connection's principal once queued, a broadcast's once for each
//!   connection it is queued for, by whose doing they are, their sender's
//!   user -- and those of its messages that wait for a name's start. The
//!   pool is shared out by the one walk of the one rule
//!   ([`super::outbox::Level::share`], [`super::principal`]): among the
//!   users holding of it, then within a user among its places, then within
//!   a place evenly among its connections, and within a connection's part
//!   among those whose doing it holds, its own user among them.
//!
//! **Where each is asked:**
//!
//! - **a connection is accepted** as a place of its own -- its unit is
//!   settled only after ([`Ledger::identified`]) -- only where its user's
//!   sockets, pidfds and reserves, with its own and its reserve, stay
//!   within its user's share of what the users share, among the users
//!   holding connections and one to come ([`Ledger::within_share`]), and
//!   where what is charged to every user leaves room for them
//!   ([`Ledger::admits_connection`]): no user takes every reserve, and the
//!   next connection beyond is refused with its journal line. Once its unit
//!   is settled, a connection of a unit that holds a reserve already lets
//!   its own go;
//! - **a connection is read** only where what it holds waiting admits one
//!   read more within [`CONNECTION_DESCRIPTORS`], and where it is its
//!   place's holder, or none of its place's connections holds descriptors,
//!   or its part of the pool admits one read more by its own doing
//!   ([`Ledger::admits_read`]);
//! - **a frame with descriptors is queued** only where its receiver's part
//!   of the pool admits them for its sender's user ([`Ledger::admits`]);
//!   beyond it, it is refused as a frame beyond its sender's share of the
//!   outbox is.
//!
//! A process's pidfd the bus lends in an answer is counted with its
//! connection, as long as that lives, and charged to the caller besides
//! while an outbox holds it: one lent beyond its connection's end is
//! charged still, though no longer counted in what the bus holds.
//!
//! So what is charged never exceeds what the users share, and what the bus
//! holds never exceeds what is charged: the bus never reads past its limit,
//! where the kernel drops what a sender passes (`MSG_CTRUNC`), and a
//! place's reserve is always free for its holder's next read.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;

use atomos_syscall::net::MAX_DESCRIPTORS;

use super::PeerId;
use super::outbox::{Holding, Level};
use super::principal::{Place, Principal, share};

/// A count of descriptors, kept by whoever holds them.
pub(super) type Count = Rc<Cell<usize>>;

/// The most descriptors one connection may hold waiting -- those that came
/// from it that no message took yet -- and still be read, and the reserve
/// each place that holds a connection keeps for its holder: two messages'
/// worth, so that a message whose descriptors came in one read is always
/// read whole, even where the read that brings its last bytes brings the
/// next message's descriptors too.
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

    /// How many are held.
    pub(super) const fn count(&self) -> usize {
        self.count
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

/// A place's reserve: how many connections it holds, and which of them
/// holds descriptors waiting in it.
#[derive(Debug, Default)]
struct Reserve {
    /// How many connections the place holds.
    connections: usize,
    /// The connection whose waiting descriptors the reserve holds.
    holder: Option<PeerId>,
}

/// A user's part of the ledger, beyond the pool.
#[derive(Debug, Default)]
struct User {
    /// How many connections it holds.
    connections: usize,
    /// Its connections' sockets and pidfds.
    sockets: Count,
    /// Each of its places that holds a connection, each keeping a reserve.
    places: BTreeMap<Place, Reserve>,
}

impl User {
    /// Its sockets, pidfds and reserves.
    fn reserved(&self) -> usize {
        self.sockets.get() + self.places.len() * CONNECTION_DESCRIPTORS
    }
}

/// What a connection holds of the pool, by the user whose doing it is.
type Actors = Level<u32, Count, Count>;

/// What a place's connections hold of the pool.
type Members = Level<PeerId, Actors, Count>;

/// What a user's places hold of the pool.
type Places = Level<Place, Members, Count>;

/// What the users hold of the pool: by user, place, connection and whose
/// doing it is.
type Pool = Level<u32, Places, Count>;

/// The descriptors the bus's users share, and what is charged to each.
#[derive(Debug)]
pub(super) struct Ledger {
    /// What the users share: what the bus may hold, less
    /// [`super::RESERVED_DESCRIPTORS`].
    capacity: usize,
    /// What the bus holds, each descriptor once.
    total: Count,
    /// Every connection's socket and pidfd.
    sockets: Count,
    /// How many places hold a connection, each keeping a reserve.
    reserving: usize,
    /// Each user that holds a connection.
    users: BTreeMap<u32, User>,
    /// What the users hold of the pool.
    pool: Pool,
}

impl Ledger {
    /// A ledger of `capacity` descriptors to share.
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            total: Count::default(),
            sockets: Count::default(),
            reserving: 0,
            users: BTreeMap::new(),
            pool: Pool::default(),
        }
    }

    /// What the users share.
    pub(super) const fn capacity(&self) -> usize {
        self.capacity
    }

    /// What the bus holds, each descriptor once.
    pub(super) fn total(&self) -> usize {
        self.total.get()
    }

    /// The count of what the bus holds, each descriptor once, for a
    /// frame's descriptors: they are charged to each receiver besides.
    pub(super) fn counted(&self) -> Vec<Count> {
        vec![Rc::clone(&self.total)]
    }

    /// What is charged to every user: every socket and pidfd, every
    /// reserve and the pool's parts.
    pub(super) fn charged(&self) -> usize {
        self.reserved() + self.pool.total.get()
    }

    /// What every socket and pidfd and every reserve take.
    fn reserved(&self) -> usize {
        self.sockets.get() + self.reserving * CONNECTION_DESCRIPTORS
    }

    /// What is charged to `user`: its sockets and pidfds, a reserve for
    /// each of its places that holds a connection, and its part of the
    /// pool.
    pub(super) fn of(&self, user: u32) -> usize {
        self.users.get(&user).map_or(0, User::reserved)
            + self
                .pool
                .members
                .get(&user)
                .map_or(0, |part| part.total.get())
    }

    /// How many connections `user` holds.
    pub(super) fn connections(&self, user: u32) -> usize {
        self.users.get(&user).map_or(0, |part| part.connections)
    }

    /// How many places of `user`'s hold a connection, each keeping a
    /// reserve.
    pub(super) fn places(&self, user: u32) -> usize {
        self.users.get(&user).map_or(0, |part| part.places.len())
    }

    /// What a connection taking `taken` descriptors adds to what is charged
    /// as it is accepted: those, and its reserve, a place of its own until
    /// its unit is settled.
    pub(super) const fn joining(taken: usize) -> usize {
        taken + CONNECTION_DESCRIPTORS
    }

    /// The share of what the users share that `user`'s sockets, pidfds and
    /// reserves may take, a connection's added: of the room, what the other
    /// users' take leaves, shared among the users holding connections and
    /// one to come ([`share`]).
    pub(super) fn share_of(&self, user: u32) -> usize {
        let own = self.users.get(&user).map_or(0, User::reserved);
        let holding = self
            .users
            .iter()
            .filter(|(each, part)| **each != user && part.connections > 0)
            .count();
        share(self.capacity, self.reserved() - own, holding + 1)
    }

    /// What `user`'s sockets, pidfds and reserves take now.
    pub(super) fn reserved_of(&self, user: u32) -> usize {
        self.users.get(&user).map_or(0, User::reserved)
    }

    /// Whether a connection of `user` taking `taken` descriptors, and its
    /// reserve ([`Ledger::joining`]), stays within its user's share
    /// ([`Ledger::share_of`]): no user takes every reserve.
    pub(super) fn within_share(&self, user: u32, taken: usize) -> bool {
        self.reserved_of(user) + Self::joining(taken) <= self.share_of(user)
    }

    /// Whether what is charged leaves room for a connection taking `taken`
    /// descriptors and its reserve ([`Ledger::joining`]).
    pub(super) fn admits_connection(&self, taken: usize) -> bool {
        self.charged() + Self::joining(taken) <= self.capacity
    }

    /// Whether `claim` more of the pool may be charged to `account`'s
    /// connection by `actor`'s doing: of the pool -- what the users share
    /// less every socket and pidfd and every reserve -- `account`'s user's
    /// share among the users holding of it and one to come, of that its
    /// place's among the user's places holding of it and one to come, of
    /// that the connection's, divided evenly among the place's, and of that
    /// `actor`'s among those whose doing the connection holds and one to
    /// come -- each level asked ([`Level::share`]).
    pub(super) fn admits(&self, account: &Principal, actor: u32, claim: usize) -> bool {
        let room = self.capacity.saturating_sub(self.reserved());
        let (of_user, user) = self.pool.share(&account.user, room, false);
        let (of_place, place) = Level::share_in(user, &account.place, of_user, false);
        let (of_connection, connection) =
            Level::share_in(place, &account.connection, of_place, true);
        let (of_actor, by) = Level::share_in(connection, &actor, of_connection, false);
        user.map_or(0, Holding::<usize>::held) + claim <= of_user
            && place.map_or(0, Holding::<usize>::held) + claim <= of_place
            && connection.map_or(0, Holding::<usize>::held) + claim <= of_connection
            && by.map_or(0, Holding::held) + claim <= of_actor
    }

    /// The counts a claim on the pool admitted ([`Ledger::admits`]) is
    /// charged in: `account`'s connection's part by `actor`'s doing, and
    /// the totals of its connection, place, user and the pool. Those along
    /// the way that hold nothing any more are let go of.
    pub(super) fn charge(&mut self, account: &Principal, actor: u32) -> Vec<Count> {
        let pool = &mut self.pool;
        pool.members
            .retain(|each, part| *each == account.user || part.total.get() > 0);
        let user = pool.members.entry(account.user).or_default();
        user.members
            .retain(|each, part| *each == account.place || part.total.get() > 0);
        let place = user.members.entry(account.place.clone()).or_default();
        place
            .members
            .retain(|each, part| *each == account.connection || part.total.get() > 0);
        let connection = place.members.entry(account.connection).or_default();
        connection
            .members
            .retain(|each, count| *each == actor || count.get() > 0);
        let by = connection.members.entry(actor).or_default();
        vec![
            Rc::clone(by),
            Rc::clone(&connection.total),
            Rc::clone(&place.total),
            Rc::clone(&user.total),
            Rc::clone(&pool.total),
        ]
    }

    /// The reserve of `principal`'s place, where the place holds a
    /// connection.
    fn reserve(&self, principal: &Principal) -> Option<&Reserve> {
        self.users
            .get(&principal.user)
            .and_then(|part| part.places.get(&principal.place))
    }

    /// Whether `principal`'s connection, holding `waiting` descriptors that
    /// no message took yet, may be read: one read more within
    /// [`CONNECTION_DESCRIPTORS`], and within its place's reserve where it
    /// is its place's holder or none of its place's connections is, else
    /// within its part of the pool by its own doing.
    pub(super) fn admits_read(&self, principal: &Principal, waiting: usize) -> bool {
        waiting + MAX_DESCRIPTORS <= CONNECTION_DESCRIPTORS
            && match self.reserve(principal).and_then(|reserve| reserve.holder) {
                Some(holder) if holder != principal.connection => {
                    self.admits(principal, principal.user, MAX_DESCRIPTORS)
                }
                _ => true,
            }
    }

    /// The counts the descriptors waiting in `principal`'s connection are
    /// counted in, now that descriptors came to it: what the bus holds,
    /// and, where another connection of its place is its place's holder,
    /// its part of the pool by its own doing. Where none is, it is the
    /// holder from now on.
    pub(super) fn waiting(&mut self, principal: &Principal) -> Vec<Count> {
        let holder = self
            .users
            .get_mut(&principal.user)
            .and_then(|part| part.places.get_mut(&principal.place))
            .map(|reserve| *reserve.holder.get_or_insert(principal.connection));
        if holder.is_none_or(|holder| holder == principal.connection) {
            self.counted()
        } else {
            let mut counts = self.charge(principal, principal.user);
            counts.push(Rc::clone(&self.total));
            counts
        }
    }

    /// `principal`'s connection left holding `waiting` descriptors that no
    /// message took yet: where none and it is its place's holder, its place
    /// has none from now on.
    pub(super) fn settled(&mut self, principal: &Principal, waiting: usize) {
        if let Some(reserve) = self
            .users
            .get_mut(&principal.user)
            .and_then(|part| part.places.get_mut(&principal.place))
            && waiting == 0
            && reserve.holder == Some(principal.connection)
        {
            reserve.holder = None;
        }
    }

    /// A connection of `principal` accepted, holding `count` descriptors,
    /// a place of its own until its unit is settled: those counted for its
    /// user and the bus, and its place's reserve kept. Users that hold
    /// nothing any more are let go of.
    pub(super) fn joined(&mut self, principal: &Principal, count: usize) -> Held {
        self.users
            .retain(|each, part| *each == principal.user || part.connections > 0);
        let part = self.users.entry(principal.user).or_default();
        part.connections += 1;
        let reserve = part.places.entry(principal.place.clone()).or_default();
        if reserve.connections == 0 {
            self.reserving += 1;
        }
        reserve.connections += 1;
        let counts = vec![
            Rc::clone(&part.sockets),
            Rc::clone(&self.sockets),
            Rc::clone(&self.total),
        ];
        Held::new(count, counts)
    }

    /// `principal`'s connection, a place of its own until now, settled as
    /// of `place`: it moves there, and its own reserve is let go of where
    /// `place` holds one already. What waits in it is to be counted anew
    /// ([`Ledger::waiting`]): it is `place`'s holder where `place` has
    /// none.
    pub(super) fn identified(&mut self, principal: &Principal, place: &Place) {
        let Some(part) = self.users.get_mut(&principal.user) else {
            return;
        };
        if *place == principal.place || part.places.remove(&principal.place).is_none() {
            return;
        }
        let reserve = part.places.entry(place.clone()).or_default();
        if reserve.connections > 0 {
            self.reserving -= 1;
        }
        reserve.connections += 1;
    }

    /// `principal`'s connection gone: no longer its place's holder, and its
    /// place's reserve let go of where it was its last. Its part of the
    /// pool stays while it holds descriptors.
    pub(super) fn left(&mut self, principal: &Principal) {
        let reserving = &mut self.reserving;
        self.users.entry(principal.user).and_modify(|part| {
            part.connections -= 1;
            let emptied = part
                .places
                .get_mut(&principal.place)
                .is_some_and(|reserve| {
                    reserve.connections -= 1;
                    if reserve.holder == Some(principal.connection) {
                        reserve.holder = None;
                    }
                    reserve.connections == 0
                });
            if emptied {
                part.places.remove(&principal.place);
                *reserving -= 1;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::rc::Rc;

    use atomos_syscall::net::MAX_DESCRIPTORS;
    use proptest::prelude::*;

    use super::{CONNECTION_DESCRIPTORS, Count, Held, Ledger};
    use crate::broker::PeerId;
    use crate::broker::principal::{Place, Principal};

    /// The principal of connection `peer` of `user`, in `unit` where one
    /// is named, else a place of its own.
    fn principal(user: u32, unit: Option<&str>, peer: u64) -> Principal {
        let connection = PeerId::new(peer);
        Principal {
            user,
            place: Place::of(unit.map(Rc::from).as_ref(), connection),
            connection,
        }
    }

    /// Requirement: a count is kept as descriptors are held and let go of,
    /// in every count it is in, until the last holder lets go. Technique:
    /// state transition. Oracle: the counts.
    #[test]
    fn held_descriptors_are_counted_until_let_go_of() {
        let (first, second) = (Count::default(), Count::default());
        let mut held = Held::new(3, vec![first.clone(), second.clone()]);
        held.more(2);
        held.fewer(1);
        assert_eq!((first.get(), second.get(), held.count()), (4, 4, 4));
        let shared = Rc::new(Held::new(5, vec![first.clone()]));
        let copy = Rc::clone(&shared);
        drop(shared);
        assert_eq!(first.get(), 9);
        drop(copy);
        drop(held);
        assert_eq!((first.get(), second.get()), (0, 0));
    }

    /// Verifies: REQ-BUS-114. Technique: boundary -- each share and the room at
    /// its last descriptor. Oracle: the rule, worked by hand.
    ///
    /// A connection is accepted as a place of its own, its socket, pidfd and
    /// reserve within its user's share of what the users share --
    /// `dbus-broker`'s rule among the users holding connections and one to
    /// come, over their sockets, pidfds and reserves -- and within the room
    /// what is charged leaves; settled as of a unit that holds a reserve
    /// already, it lets its own go, and its user may admit more; a place's
    /// reserve is let go of with its last connection (decision 0240, amended
    /// 2026-12-29).
    #[test]
    fn a_place_is_admitted_within_its_user_s_share_and_the_room() {
        let reserve = CONNECTION_DESCRIPTORS;
        let mut ledger = Ledger::new(3052);
        assert_eq!(Ledger::joining(2), reserve + 2);
        // A lone user: half of the room.
        assert_eq!(ledger.share_of(1), 1526);
        let first = principal(1, None, 1);
        let first_socket = ledger.joined(&first, 2);
        ledger.identified(&first, &principal(1, Some("app"), 1).place);
        assert_eq!((ledger.of(1), ledger.places(1)), (reserve + 2, 1));
        // A second, settled as of the same unit: its reserve let go.
        assert!(ledger.within_share(1, 2));
        let second = principal(1, None, 2);
        let second_socket = ledger.joined(&second, 2);
        assert_eq!(ledger.reserved_of(1), 2 * reserve + 4);
        ledger.identified(&second, &principal(1, Some("app"), 2).place);
        assert_eq!(ledger.reserved_of(1), reserve + 4);
        assert_eq!(ledger.charged(), reserve + 4);
        // A third, of no unit: a place of its own, 1 018 of the 1 526.
        let third = principal(1, None, 3);
        let third_socket = ledger.joined(&third, 2);
        ledger.identified(&third, &third.place);
        assert_eq!((ledger.reserved_of(1), ledger.places(1)), (1018, 2));
        // A fourth taking 2 fills the share to its last descriptor, 1 526;
        // one taking 3 passes it, though the room holds it.
        assert!(ledger.within_share(1, 2));
        assert!(!ledger.within_share(1, 3));
        assert!(ledger.admits_connection(3));
        // Another user: a third of what the first leaves, 678 -- its last
        // descriptor a connection taking 172.
        assert_eq!(ledger.share_of(2), (3052 - 1018) / 3);
        assert!(ledger.within_share(2, 172));
        assert!(!ledger.within_share(2, 173));
        let other = principal(2, None, 4);
        let _other = ledger.joined(&other, 2);
        assert!(!ledger.within_share(2, 0));
        // A third user: a quarter of what both leave, 381.
        assert_eq!(ledger.share_of(3), (3052 - 1018 - 508) / 4);
        assert!(!ledger.within_share(3, 2));
        // A place's reserve let go of with its last connection; the unit's
        // stays while one of its connections does.
        drop(first_socket);
        ledger.left(&principal(1, Some("app"), 1));
        assert_eq!((ledger.reserved_of(1), ledger.places(1)), (1016, 2));
        drop(second_socket);
        ledger.left(&principal(1, Some("app"), 2));
        drop(third_socket);
        ledger.left(&third);
        assert_eq!((ledger.of(1), ledger.connections(1)), (0, 0));
        assert_eq!(ledger.charged(), reserve + 2);
        assert_eq!(ledger.capacity(), 3052);
    }

    /// Verifies: REQ-BUS-114. Technique: boundary -- the room at its last
    /// descriptor. Oracle: the rule, worked by hand.
    ///
    /// The room bounds what the users' parts of the pool leave: a connection
    /// whose user's share admits it is refused where what is charged leaves no
    /// room for its socket, pidfd and reserve (decision 0240, amended
    /// 2026-12-29).
    #[test]
    fn the_room_bounds_a_connection_its_user_s_share_admits() {
        let mut ledger = Ledger::new(2100);
        let reader = principal(1, None, 1);
        let _reader = ledger.joined(&reader, 2);
        // What the pool holds counts against the room, not a user's share.
        // Charged by hand, past what `admits` grants one user of the pool
        // (half of it): the room's bound alone is looked at, in a state
        // the broker reaches only with users enough to fill the pool.
        let pooled = Held::new(1086, ledger.charge(&reader, 2));
        assert_eq!(ledger.charged(), 1594);
        assert_eq!(ledger.share_of(2), (2100 - 508) / 3);
        assert!(ledger.within_share(2, 2));
        // The room's last descriptor: a reserve and nothing besides.
        assert!(ledger.admits_connection(0));
        assert!(!ledger.admits_connection(1));
        assert!(!ledger.admits_connection(2));
        drop(pooled);
        assert!(ledger.admits_connection(2));
    }

    /// Verifies: REQ-BUS-114. Technique: state transition -- holder taken,
    /// settled, gone. Oracle: the rule.
    ///
    /// A place's holder is read within its place's reserve, whatever the pool
    /// holds; another connection of its place within its part of the pool; a
    /// connection of another place -- of the same user -- within its own
    /// place's reserve, so that a holder that never finishes stalls its own
    /// place alone; a connection never past [`CONNECTION_DESCRIPTORS`] waiting
    /// (decision 0240, amended 2026-12-29).
    #[test]
    fn a_holder_stalls_its_own_place_alone() {
        let (one, two) = (principal(1, Some("a"), 1), principal(1, Some("a"), 2));
        let other_unit = principal(1, Some("b"), 3);
        let alone = principal(1, None, 4);
        // Room for the two units' and the lone connection's reserves and
        // sockets, and a pool of nothing.
        let mut ledger = Ledger::new(3 * CONNECTION_DESCRIPTORS + 4);
        let _sockets = [
            ledger.joined(&one, 1),
            ledger.joined(&two, 1),
            ledger.joined(&other_unit, 1),
            ledger.joined(&alone, 1),
        ];
        assert_eq!(ledger.charged(), ledger.capacity());
        // Nothing waits: any connection of the place is read.
        assert!(ledger.admits_read(&one, 0));
        assert!(ledger.admits_read(&two, 0));
        // The first to take descriptors holds its place's reserve, and
        // never finishes.
        let waiting = Held::new(MAX_DESCRIPTORS, ledger.waiting(&one));
        assert_eq!(ledger.charged(), ledger.capacity());
        assert!(ledger.admits_read(&one, MAX_DESCRIPTORS));
        assert!(!ledger.admits_read(&one, MAX_DESCRIPTORS + 1));
        // Its place's other connection: within a pool of nothing, not read.
        assert!(!ledger.admits_read(&two, 0));
        // The user's other unit and its connection of no unit: read, each
        // its own place's holder.
        assert!(ledger.admits_read(&other_unit, 0));
        let _theirs = Held::new(MAX_DESCRIPTORS, ledger.waiting(&other_unit));
        assert!(ledger.admits_read(&other_unit, MAX_DESCRIPTORS));
        let _its = Held::new(MAX_DESCRIPTORS, ledger.waiting(&alone));
        assert!(ledger.admits_read(&alone, MAX_DESCRIPTORS));
        assert_eq!(ledger.total(), 4 + 3 * MAX_DESCRIPTORS);
        // Still waiting: still the holder.
        ledger.settled(&one, MAX_DESCRIPTORS);
        assert!(!ledger.admits_read(&two, 0));
        drop(waiting);
        ledger.settled(&two, 0);
        assert!(!ledger.admits_read(&two, 0));
        ledger.settled(&one, 0);
        assert!(ledger.admits_read(&two, 0));
        // Gone, the holder is none.
        let _held = Held::new(1, ledger.waiting(&two));
        assert!(!ledger.admits_read(&one, 0));
        ledger.left(&two);
        assert!(ledger.admits_read(&one, 0));
        // A connection of no place: read where nothing waits.
        assert!(ledger.admits_read(&principal(7, None, 9), 0));
    }

    /// Verifies: REQ-BUS-113, REQ-BUS-114. Technique: boundary -- each share at
    /// its last descriptor. Oracle: decision 0240's formula, worked by hand.
    ///
    /// The pool -- what the users share less every socket and pidfd and every
    /// reserve -- is shared by `dbus-broker`'s rule among the users holding of
    /// it, then among a user's places, evenly among a place's connections, and
    /// by `dbus-broker`'s rule among those whose doing a connection's part
    /// holds, each level asked; a connection that is not its place's holder
    /// takes its waiting descriptors there, and gives them back as it becomes
    /// the holder (decision 0240, amended 2026-12-29).
    #[test]
    fn the_pool_is_shared_by_user_place_connection_and_whose_doing() {
        let reserve = CONNECTION_DESCRIPTORS;
        let (one, two) = (principal(1, Some("a"), 1), principal(1, Some("a"), 2));
        let three = principal(1, Some("b"), 3);
        let four = principal(2, Some("c"), 4);
        let mut ledger = Ledger::new(3 * reserve + 4 + 1200);
        let _sockets = [one.clone(), two.clone(), three.clone(), four.clone()]
            .map(|each| ledger.joined(&each, 1));
        // A lone user: half of the pool; a lone place: half of that; its
        // lone connection all of that; a lone sender half of it.
        assert!(ledger.admits(&one, 2, 150));
        assert!(!ledger.admits(&one, 2, 151));
        let from_two = Held::new(150, ledger.charge(&one, 2));
        assert_eq!(ledger.of(1), 3 + 2 * reserve + 150);
        // A second sender to the same connection: a third of what the first
        // left of the connection's 300.
        assert!(ledger.admits(&one, 3, 50));
        assert!(!ledger.admits(&one, 3, 51));
        // The first sender has its share already.
        assert!(!ledger.admits(&one, 2, 1));
        // The place's other connection: half of what the first left of the
        // place's 300, and a lone sender half of that.
        assert!(ledger.admits(&two, 2, 37));
        assert!(!ledger.admits(&two, 2, 38));
        // The user's other place: a third of what the first left of the
        // user's 600.
        assert!(ledger.admits(&three, 1, 75));
        assert!(!ledger.admits(&three, 1, 76));
        // Another user: a third of what the first left of the pool.
        assert!(ledger.admits(&four, 1, 87));
        assert!(!ledger.admits(&four, 1, 88));
        // A connection that is not its place's holder: its waiting
        // descriptors in its own part by its own doing.
        let _holder = Held::new(1, ledger.waiting(&three));
        let five = principal(1, Some("b"), 5);
        let _socket = ledger.joined(&five, 1);
        let waiting = ledger.waiting(&five);
        assert_eq!(waiting.len(), 6);
        let pooled = Held::new(10, waiting);
        assert_eq!(ledger.of(1), 4 + 2 * reserve + 150 + 10);
        // As it becomes the holder, counted in the reserve alone.
        ledger.left(&three);
        assert_eq!(ledger.waiting(&five).len(), 1);
        drop(pooled);
        drop(from_two);
        assert_eq!(ledger.charged(), 5 + 3 * reserve);
        // Those along the way that hold nothing any more are let go of.
        let _from_three = Held::new(1, ledger.charge(&one, 3));
        assert_eq!(ledger.pool.members.len(), 1);
        assert_eq!(ledger.pool.members[&1].members.len(), 1);
        assert_eq!(ledger.pool.members[&1].members[&one.place].members.len(), 1);
        assert_eq!(
            ledger.pool.members[&1].members[&one.place].members[&one.connection]
                .members
                .len(),
            1
        );
        // A pool smaller than nothing shares out nothing.
        assert!(!Ledger::new(1).admits(&one, 1, 1));
    }

    /// Verifies: REQ-BUS-114. Technique: state transition. Oracle: the counts;
    /// the rule.
    ///
    /// A connection settled as of a unit moves to it from its own place: its
    /// own reserve let go of where the unit holds one, kept as the unit's where
    /// it holds none; what waited in it held in the unit's reserve where the
    /// unit has no holder, in the pool where another holds it; settled as of no
    /// unit, it stays a place of its own (decision 0240, amended 2026-12-29).
    #[test]
    fn a_connection_settled_as_of_a_unit_moves_to_it() {
        let reserve = CONNECTION_DESCRIPTORS;
        let mut ledger = Ledger::new(10 * reserve);
        let unit = |peer| principal(1, Some("app"), peer);
        // The first of the unit, holding descriptors from its
        // authentication: the unit's holder, its reserve the unit's.
        let first = principal(1, None, 1);
        let _first = ledger.joined(&first, 2);
        let mut early = Held::new(5, ledger.waiting(&first));
        ledger.identified(&first, &unit(1).place);
        early = Held::new(early.count(), ledger.waiting(&unit(1)));
        assert_eq!(ledger.places(1), 1);
        assert_eq!(ledger.charged(), 2 + reserve);
        // A second, holding descriptors too, the unit's holder another:
        // its own reserve let go of, what waits in it in the pool.
        let second = principal(1, None, 2);
        let _second = ledger.joined(&second, 2);
        let mut waits = Held::new(7, ledger.waiting(&second));
        assert_eq!(ledger.charged(), 4 + 2 * reserve);
        ledger.identified(&second, &unit(2).place);
        waits = Held::new(waits.count(), ledger.waiting(&unit(2)));
        assert_eq!(ledger.charged(), 4 + reserve + 7);
        assert_eq!(ledger.total(), 4 + 12);
        drop(waits);
        // Settled as of no unit: a place of its own still.
        let third = principal(1, None, 3);
        let _third = ledger.joined(&third, 2);
        ledger.identified(&third, &third.place);
        assert_eq!(ledger.places(1), 2);
        // A connection the ledger does not hold moves nowhere.
        ledger.identified(&principal(9, None, 9), &unit(9).place);
        ledger.identified(&principal(1, None, 8), &unit(8).place);
        assert_eq!(ledger.places(1), 2);
        drop(early);
        assert_eq!(ledger.charged(), 6 + 2 * reserve);
    }

    /// Verifies: REQ-BUS-114. Technique: boundary -- the share at its last
    /// place. Oracle: the count, worked by hand: 1 048 318 / 2 / 508, and n
    /// users while 1 016 n <= 1 048 318.
    ///
    /// The most places the bus admits, its users sharing what a broker of
    /// [`crate::program::DESCRIPTORS`] may hold less its own: one user's
    /// places, each a connection, until its share -- half the room -- is full,
    /// 1 031; and as many users of one place each, each within its share of
    /// what the others leave (decision 0240, amended 2026-12-29; measurement
    /// 0171, addendum 2026-12-29: a desktop's session bus held 90 places, its
    /// system bus 82).
    #[test]
    fn a_system_bus_admits_1031_places_of_a_user_and_as_many_users() {
        let shared = usize::try_from(crate::program::DESCRIPTORS).expect("small")
            - crate::broker::RESERVED_DESCRIPTORS;
        assert_eq!(shared, 1_048_318);
        let mut ledger = Ledger::new(shared);
        let mut held = Vec::new();
        let mut peer = 0;
        while ledger.within_share(1000, 2) && ledger.admits_connection(2) {
            peer += 1;
            held.push(ledger.joined(&principal(1000, None, peer), 2));
        }
        assert_eq!(ledger.places(1000), 1031);
        assert!(ledger.admits_connection(2));
        let mut ledger = Ledger::new(shared);
        let mut user = 0;
        while ledger.within_share(user, 2) && ledger.admits_connection(2) {
            peer += 1;
            held.push(ledger.joined(&principal(user, None, peer), 2));
            user += 1;
        }
        assert_eq!(user, 1031);
        assert!(ledger.admits_connection(2));
    }

    /// One step of the model: a connection joined, settled as of a unit,
    /// gone, read, its message taken, a frame queued for one from another,
    /// or written.
    #[derive(Debug, Clone)]
    enum Step {
        Join(u32),
        Identify(usize, Option<u8>),
        Leave(usize),
        Read(usize, usize),
        Take(usize, usize),
        Queue(usize, usize, usize),
        Write(usize),
    }

    /// A connection of the model: its principal, whether its unit is
    /// settled, its socket, what waits in it, and whether that is in the
    /// pool by the model's own reckoning -- it was read while another of
    /// its place's connections was the holder.
    struct Connection {
        principal: Principal,
        settled: bool,
        _socket: Held,
        waiting: Held,
        pooled: bool,
    }

    /// What the model's users' sockets, pidfds and reserves take, by user.
    fn reservations(connections: &[Connection]) -> BTreeMap<u32, usize> {
        let mut places: BTreeSet<(u32, Place)> = BTreeSet::new();
        let mut taken: BTreeMap<u32, usize> = BTreeMap::new();
        for each in connections {
            *taken.entry(each.principal.user).or_default() += 2;
            if places.insert((each.principal.user, each.principal.place.clone())) {
                *taken.entry(each.principal.user).or_default() += CONNECTION_DESCRIPTORS;
            }
        }
        taken
    }

    /// What the model holds, each descriptor once -- every connection's
    /// socket and pidfd, what waits in it, and each frame's descriptors --
    /// and what it charges: every socket and pidfd, a reserve for each
    /// place with a connection, what waits in the pool, and each frame's
    /// descriptors for its receiver.
    fn reckoned(connections: &[Connection], frames: &[(PeerId, Held, Held)]) -> (usize, usize) {
        let sockets = 2 * connections.len();
        let waiting: usize = connections.iter().map(|each| each.waiting.count()).sum();
        let pooled: usize = connections
            .iter()
            .filter(|each| each.pooled)
            .map(|each| each.waiting.count())
            .sum();
        let queued: usize = frames.iter().map(|(_, once, _)| once.count()).sum();
        let reserved: usize = reservations(connections).values().sum();
        (sockets + waiting + queued, reserved + pooled + queued)
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            (0..4_u32).prop_map(Step::Join),
            // Most connections settled as of a unit, so that a unit's
            // connections share its reserve and its part of the pool.
            (any::<usize>(), proptest::option::weighted(0.75, 0..3_u8))
                .prop_map(|(at, unit)| Step::Identify(at, unit)),
            any::<usize>().prop_map(Step::Leave),
            (any::<usize>(), 0..=MAX_DESCRIPTORS).prop_map(|(at, count)| Step::Read(at, count)),
            (any::<usize>(), 0..=MAX_DESCRIPTORS).prop_map(|(at, count)| Step::Take(at, count)),
            (any::<usize>(), any::<usize>(), 1..=MAX_DESCRIPTORS)
                .prop_map(|(from, to, count)| Step::Queue(from, to, count)),
            any::<usize>().prop_map(Step::Write),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BUS-113, REQ-BUS-114. Technique: model -- random
        /// users, units, connections settled as of a unit or of none, reads,
        /// messages taken, frames queued from one to another and written, the
        /// ledger asked as the broker asks it. Oracle: the property; the
        /// model's own count of what it holds and of what it charges (2 for
        /// each connection, a reserve for each place with one, what waits in
        /// the pool, each frame's descriptors), its own share of each user by
        /// decision 0240's formula, and its own holder of each place, kept by
        /// decision 0240's rule.
        ///
        /// Whatever any unit does, as sender or as receiver, a connection is
        /// admitted exactly where its user's share and the room hold it, what
        /// is charged never exceeds what the users share, what the bus holds
        /// never exceeds what is charged, and every place's holder -- or every
        /// connection of a place none of whose connections holds descriptors
        /// waiting -- may be read one read more, of its own user's units as of
        /// another's (decision 0240, amended 2026-12-29).
        #[test]
        fn every_other_unit_can_always_have_one_more_message_read(
            capacity in 0..8 * CONNECTION_DESCRIPTORS,
            steps in proptest::collection::vec(step(), 1..120),
        ) {
            modelled(capacity, &steps)?;
        }
    }

    /// The model run over `steps` on a bus whose users share `capacity`:
    /// each step the ledger asked as the broker asks it, and after each the
    /// property held (`every_other_unit_can_always_have_one_more_message_read`).
    #[expect(
        clippy::too_many_lines,
        reason = "one model: each step and the property after it"
    )]
    fn modelled(capacity: usize, steps: &[Step]) -> Result<(), TestCaseError> {
        let mut ledger = Ledger::new(capacity);
        let mut connections: Vec<Connection> = Vec::new();
        let mut frames: Vec<(PeerId, Held, Held)> = Vec::new();
        let mut holders: BTreeMap<(u32, Place), PeerId> = BTreeMap::new();
        let mut next = 0_u64;
        for step in steps.iter().cloned() {
            match step {
                Step::Join(user) => {
                    let (_, charged) = reckoned(&connections, &frames);
                    let taken = reservations(&connections);
                    let own = taken.get(&user).copied().unwrap_or(0);
                    let others: usize = taken.values().sum::<usize>() - own;
                    let holding = taken.keys().filter(|each| **each != user).count();
                    let share = capacity.saturating_sub(others) / (holding + 2);
                    let needed = 2 + CONNECTION_DESCRIPTORS;
                    let admitted = own + needed <= share && charged + needed <= capacity;
                    prop_assert_eq!(
                        ledger.within_share(user, 2) && ledger.admits_connection(2),
                        admitted
                    );
                    if admitted {
                        next += 1;
                        let principal = principal(user, None, next);
                        connections.push(Connection {
                            _socket: ledger.joined(&principal, 2),
                            principal,
                            settled: false,
                            waiting: Held::new(0, Vec::new()),
                            pooled: false,
                        });
                    }
                }
                Step::Identify(at, unit) if !connections.is_empty() => {
                    let at = at % connections.len();
                    if !connections[at].settled {
                        let before = connections[at].principal.clone();
                        let after = principal(
                            before.user,
                            unit.map(|unit| format!("unit-{unit}")).as_deref(),
                            before.connection.get(),
                        );
                        holders.remove(&(before.user, before.place.clone()));
                        ledger.identified(&before, &after.place);
                        let connection = &mut connections[at];
                        connection.principal = after.clone();
                        connection.settled = true;
                        if connection.waiting.count() > 0 {
                            let holder = *holders
                                .entry((after.user, after.place.clone()))
                                .or_insert(after.connection);
                            connection.waiting =
                                Held::new(connection.waiting.count(), ledger.waiting(&after));
                            connection.pooled = holder != after.connection;
                        }
                    }
                }
                Step::Leave(at) if !connections.is_empty() => {
                    let gone = connections.remove(at % connections.len());
                    let key = (gone.principal.user, gone.principal.place.clone());
                    frames.retain(|(to, _, _)| *to != gone.principal.connection);
                    if holders.get(&key) == Some(&gone.principal.connection) {
                        holders.remove(&key);
                    }
                    ledger.left(&gone.principal);
                }
                Step::Read(at, count) if !connections.is_empty() => {
                    let at = at % connections.len();
                    let principal = connections[at].principal.clone();
                    if ledger.admits_read(&principal, connections[at].waiting.count()) && count > 0
                    {
                        let holder = *holders
                            .entry((principal.user, principal.place.clone()))
                            .or_insert(principal.connection);
                        let counts = ledger.waiting(&principal);
                        let connection = &mut connections[at];
                        connection.waiting = Held::new(connection.waiting.count(), counts);
                        connection.waiting.more(count);
                        connection.pooled = holder != principal.connection;
                    }
                }
                Step::Take(at, count) if !connections.is_empty() => {
                    let at = at % connections.len();
                    let connection = &mut connections[at];
                    let taken = count.min(connection.waiting.count());
                    connection.waiting.fewer(taken);
                    let key = (
                        connection.principal.user,
                        connection.principal.place.clone(),
                    );
                    if connection.waiting.count() == 0
                        && holders.get(&key) == Some(&connection.principal.connection)
                    {
                        holders.remove(&key);
                    }
                    ledger.settled(&connection.principal, connection.waiting.count());
                }
                Step::Queue(from, to, count) if !connections.is_empty() => {
                    let from = connections[from % connections.len()].principal.user;
                    let receiver = connections[to % connections.len()].principal.clone();
                    if ledger.admits(&receiver, from, count) {
                        let once = Held::new(count, ledger.counted());
                        let charged = Held::new(count, ledger.charge(&receiver, from));
                        frames.push((receiver.connection, once, charged));
                    }
                }
                Step::Write(at) if !frames.is_empty() => {
                    frames.remove(at % frames.len());
                }
                _ => {}
            }
            let (total, charged) = reckoned(&connections, &frames);
            prop_assert_eq!((ledger.total(), ledger.charged()), (total, charged));
            prop_assert!(charged <= capacity);
            prop_assert!(total <= charged);
            for connection in &connections {
                let principal = &connection.principal;
                let key = (principal.user, principal.place.clone());
                let holder = holders.get(&key).copied();
                prop_assert_eq!(
                    ledger.users[&principal.user].places[&principal.place].holder,
                    holder
                );
                let read = ledger.admits_read(principal, connection.waiting.count());
                let within = connection.waiting.count() + MAX_DESCRIPTORS <= CONNECTION_DESCRIPTORS;
                // Never past its own bound; and the holder, or any
                // connection of a place with none, always within it.
                prop_assert!(!read || within);
                if within && holder.is_none_or(|holder| holder == principal.connection) {
                    prop_assert!(read);
                }
                let waiting: usize = connections
                    .iter()
                    .filter(|each| {
                        each.principal.user == principal.user
                            && each.principal.place == principal.place
                    })
                    .map(|each| each.waiting.count())
                    .sum();
                if waiting == 0 {
                    prop_assert!(read);
                }
            }
        }
        Ok(())
    }

    /// Verifies: REQ-BUS-113, REQ-BUS-114. Technique: model -- one run
    /// of the model's steps chosen so that every kind of holding is
    /// reached. Oracle: the model, as above.
    ///
    /// The model's path that random steps reach least, run every time: a
    /// unit's two connections, its holder's descriptors in its reserve and
    /// its sibling's in the pool, a frame queued and written, the holder
    /// gone and the sibling's taken (decision 0240, amended 2026-12-29).
    #[test]
    fn a_unit_s_sibling_reads_into_the_pool_while_its_holder_holds_the_reserve() {
        let steps = [
            Step::Join(1),
            Step::Join(1),
            Step::Join(2),
            Step::Identify(0, Some(0)),
            Step::Identify(1, Some(0)),
            Step::Identify(2, None),
            Step::Read(0, 10),
            Step::Read(1, 10),
            Step::Queue(2, 0, 5),
            Step::Write(0),
            Step::Leave(0),
            Step::Take(0, 10),
        ];
        modelled(8 * CONNECTION_DESCRIPTORS - 1, &steps).expect("the model holds");
    }
}

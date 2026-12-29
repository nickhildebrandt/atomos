// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The bus's descriptors, counted as they come and go, and charged so that
//! no user can stop another user's connections from being read (decision
//! 0240, amended 2026-12-26 and 2026-12-28). Each count is kept as the
//! descriptors are taken and let go of, never by walking what the bus
//! holds.
//!
//! **The property:** whatever a user does, as sender or as receiver, every
//! other user can always have one more message with its descriptors read --
//! any of its connections where none of them holds descriptors waiting, and
//! its holder (below), so that a message whose descriptors came in one read
//! is always read whole.
//!
//! **What is charged to a user** ([`Ledger::of`]):
//!
//! - **its connections' sockets and pidfds;**
//! - **a reserve, [`CONNECTION_DESCRIPTORS`],** for as long as it holds a
//!   connection: room for the descriptors waiting in one of its connections
//!   -- the *holder*, the first to take descriptors while its user has
//!   none, until nothing waits in it or it leaves; then the next to take
//!   descriptors, which brings what waited in it from the pool into the
//!   reserve -- that no other user can take, as nothing but the holder's own
//!   reads fills it;
//! - **its part of the pool,** what the users share beyond every
//!   connection's socket and pidfd and every reserve: the descriptors
//!   waiting in its other connections, those of frames queued for any of
//!   its connections -- charged to it as their receiver once queued, a
//!   broadcast's once for each connection it is queued for, by whose doing
//!   they are, their sender's user -- and those of its messages that wait for a name's start. A
//!   receiver's part is shared out by the one rule ([`share`]): among the
//!   users holding of the pool, then within a user among those whose doing
//!   it holds, itself among them.
//!
//! **Where each is asked:**
//!
//! - **a connection is accepted** only where what is charged to every user
//!   leaves room for its socket and pidfd, and, for its user's first
//!   connection, for its user's reserve ([`Ledger::admits_connection`]):
//!   so many users fit as the room holds reserves, and the next is refused
//!   with its journal line;
//! - **a connection is read** only where what it holds waiting admits one
//!   read more within [`CONNECTION_DESCRIPTORS`], and where it is its user's
//!   holder, or none of its user's connections holds descriptors, or its
//!   user's part of the pool admits one read more ([`Ledger::admits_read`]);
//! - **a frame with descriptors is queued** only where its receiver's part
//!   of the pool admits them for its sender's user ([`Ledger::admits`]);
//!   beyond it, it is refused as a frame beyond its sender's share of the
//!   outbox is.
//!
//! A process's pidfd the bus lends in an answer is counted with its
//! connection, as long as that lives, and charged to the caller's user
//! besides while an outbox holds it: one lent beyond its connection's end
//! is charged still, though no longer counted in what the bus holds.
//!
//! So what is charged never exceeds what the users share, and what the bus
//! holds never exceeds what is charged: the bus never reads past its limit,
//! where the kernel drops what a sender passes (`MSG_CTRUNC`), and a
//! user's reserve is always free for its holder's next read.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;

use atomos_syscall::net::MAX_DESCRIPTORS;

use super::PeerId;
use super::principal::share;

/// A count of descriptors, kept by whoever holds them.
pub(super) type Count = Rc<Cell<usize>>;

/// The most descriptors one connection may hold waiting -- those that came
/// from it that no message took yet -- and still be read, and the reserve
/// each user that holds a connection keeps for its holder: two messages'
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

/// A user's part of the ledger.
#[derive(Debug, Default)]
struct User {
    /// How many connections it holds.
    connections: usize,
    /// Its connections' sockets and pidfds.
    sockets: Count,
    /// The connection whose waiting descriptors its reserve holds.
    holder: Option<PeerId>,
    /// What it holds of the pool, all told.
    pooled: Count,
    /// What it holds of the pool, by the user whose doing it is.
    by: BTreeMap<u32, Count>,
}

impl User {
    /// What it holds of the pool by `actor`'s doing.
    fn by(&self, actor: u32) -> usize {
        self.by.get(&actor).map_or(0, |count| count.get())
    }
}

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
    /// How many users hold a connection, each keeping a reserve.
    reserving: usize,
    /// What the users hold of the pool, all told.
    pooled: Count,
    /// Each user that holds a connection or a part of the pool.
    users: BTreeMap<u32, User>,
}

impl Ledger {
    /// A ledger of `capacity` descriptors to share.
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            total: Count::default(),
            sockets: Count::default(),
            reserving: 0,
            pooled: Count::default(),
            users: BTreeMap::new(),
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
        self.reserved() + self.pooled.get()
    }

    /// What every socket and pidfd and every reserve take.
    fn reserved(&self) -> usize {
        self.sockets.get() + self.reserving * CONNECTION_DESCRIPTORS
    }

    /// What is charged to `user`: its sockets and pidfds, its reserve
    /// while it holds a connection, and its part of the pool.
    pub(super) fn of(&self, user: u32) -> usize {
        self.users.get(&user).map_or(0, |part| {
            part.sockets.get()
                + usize::from(part.connections > 0) * CONNECTION_DESCRIPTORS
                + part.pooled.get()
        })
    }

    /// How many connections `user` holds.
    pub(super) fn connections(&self, user: u32) -> usize {
        self.users.get(&user).map_or(0, |part| part.connections)
    }

    /// What a connection of `user` taking `taken` descriptors would add to
    /// what is charged: those, and its user's reserve where it is its
    /// user's first.
    pub(super) fn joining(&self, user: u32, taken: usize) -> usize {
        taken + usize::from(self.connections(user) == 0) * CONNECTION_DESCRIPTORS
    }

    /// Whether what is charged leaves room for a connection of `user`
    /// taking `taken` descriptors ([`Ledger::joining`]).
    pub(super) fn admits_connection(&self, user: u32, taken: usize) -> bool {
        self.charged() + self.joining(user, taken) <= self.capacity
    }

    /// Whether `claim` more of the pool may be charged to `account` by
    /// `actor`'s doing: of the pool -- what the users share less every
    /// socket and pidfd and every reserve -- `account`'s share among the
    /// users holding of it and one to come, and of that `actor`'s share
    /// among those whose doing `account` holds and one to come
    /// ([`share`]).
    pub(super) fn admits(&self, account: u32, actor: u32, claim: usize) -> bool {
        let room = self.capacity.saturating_sub(self.reserved());
        let part = self.users.get(&account);
        let held = part.map_or(0, |part| part.pooled.get());
        let holding = self
            .users
            .iter()
            .filter(|(each, part)| **each == account || part.pooled.get() > 0)
            .count()
            + usize::from(part.is_none());
        let of_account = share(room, self.pooled.get() - held, holding);
        let by = part.map_or(0, |part| part.by(actor));
        let acting = part.map_or(1, |part| {
            part.by
                .iter()
                .filter(|(each, count)| **each == actor || count.get() > 0)
                .count()
                + usize::from(!part.by.contains_key(&actor))
        });
        let of_actor = share(of_account, held - by, acting);
        held + claim <= of_account && by + claim <= of_actor
    }

    /// The counts a claim on the pool admitted ([`Ledger::admits`]) is
    /// charged in: `account`'s part, by `actor`'s doing, and the pool's.
    /// Those whose doing `account` holds nothing of any more are let go
    /// of.
    pub(super) fn charge(&mut self, account: u32, actor: u32) -> Vec<Count> {
        let part = self.users.entry(account).or_default();
        part.by
            .retain(|each, count| *each == actor || count.get() > 0);
        let by = part.by.entry(actor).or_default();
        vec![
            Rc::clone(&part.pooled),
            Rc::clone(by),
            Rc::clone(&self.pooled),
        ]
    }

    /// Whether `peer`, a connection of `user` holding `waiting` descriptors
    /// that no message took yet, may be read: one read more within
    /// [`CONNECTION_DESCRIPTORS`], and within its user's reserve where it
    /// is its user's holder or none of its user's connections is, else
    /// within its user's part of the pool.
    pub(super) fn admits_read(&self, user: u32, peer: PeerId, waiting: usize) -> bool {
        waiting + MAX_DESCRIPTORS <= CONNECTION_DESCRIPTORS
            && match self.users.get(&user).and_then(|part| part.holder) {
                Some(holder) if holder != peer => self.admits(user, user, MAX_DESCRIPTORS),
                _ => true,
            }
    }

    /// The counts the descriptors waiting in `peer`, a connection of
    /// `user`, are counted in, now that descriptors came to it: what the
    /// bus holds, and, where another connection of its user is its user's
    /// holder, its user's part of the pool by its own doing. Where none
    /// is, `peer` is the holder from now on.
    pub(super) fn waiting(&mut self, user: u32, peer: PeerId) -> Vec<Count> {
        let part = self.users.entry(user).or_default();
        let holder = *part.holder.get_or_insert(peer);
        if holder == peer {
            self.counted()
        } else {
            let mut counts = self.charge(user, user);
            counts.push(Rc::clone(&self.total));
            counts
        }
    }

    /// `peer`, a connection of `user`, left holding `waiting` descriptors
    /// that no message took yet: where none and it is its user's holder,
    /// its user has none from now on.
    pub(super) fn settled(&mut self, user: u32, peer: PeerId, waiting: usize) {
        if let Some(part) = self.users.get_mut(&user)
            && waiting == 0
            && part.holder == Some(peer)
        {
            part.holder = None;
        }
    }

    /// A connection of `user` accepted, holding `count` descriptors: those
    /// counted for its user and the bus, and its user's reserve kept where
    /// it is its first. Users that hold nothing any more are let go of.
    pub(super) fn joined(&mut self, user: u32, count: usize) -> Held {
        self.users
            .retain(|each, part| *each == user || part.connections > 0 || part.pooled.get() > 0);
        let part = self.users.entry(user).or_default();
        if part.connections == 0 {
            self.reserving += 1;
        }
        part.connections += 1;
        let counts = vec![
            Rc::clone(&part.sockets),
            Rc::clone(&self.sockets),
            Rc::clone(&self.total),
        ];
        Held::new(count, counts)
    }

    /// `peer`, a connection of `user`, gone: no longer its user's holder,
    /// and its user's reserve let go of where it was its last. Its user's
    /// part stays while its part of the pool holds descriptors.
    pub(super) fn left(&mut self, user: u32, peer: PeerId) {
        let reserving = &mut self.reserving;
        self.users.entry(user).and_modify(|part| {
            part.connections -= 1;
            if part.holder == Some(peer) {
                part.holder = None;
            }
            if part.connections == 0 {
                *reserving -= 1;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall::net::MAX_DESCRIPTORS;
    use proptest::prelude::*;

    use super::{CONNECTION_DESCRIPTORS, Count, Held, Ledger};
    use crate::broker::PeerId;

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
        let shared = std::rc::Rc::new(Held::new(5, vec![first.clone()]));
        let copy = std::rc::Rc::clone(&shared);
        drop(shared);
        assert_eq!(first.get(), 9);
        drop(copy);
        drop(held);
        assert_eq!((first.get(), second.get()), (0, 0));
    }

    /// Requirement: a connection is accepted only where what is charged
    /// leaves room for its socket and pidfd, and its user's reserve where it
    /// is its user's first; the reserve is let go of with its user's last
    /// connection, and a user's part stays while the pool holds of it
    /// (decision 0240, amended 2026-12-28). Technique: boundary -- the
    /// room at its last descriptor. Oracle: the rule, worked by hand.
    #[test]
    fn a_user_is_admitted_where_the_room_holds_its_reserve() {
        let reserve = CONNECTION_DESCRIPTORS;
        let mut ledger = Ledger::new(2 * (reserve + 2) + 1);
        assert_eq!(ledger.joining(1, 2), reserve + 2);
        assert!(ledger.admits_connection(1, 2));
        let first = ledger.joined(1, 2);
        assert_eq!(
            (ledger.of(1), ledger.charged(), ledger.total()),
            (reserve + 2, reserve + 2, 2)
        );
        // A second of the same user: its socket and pidfd alone.
        assert_eq!(ledger.joining(1, 2), 2);
        let second = ledger.joined(1, 2);
        assert_eq!((ledger.of(1), ledger.connections(1)), (reserve + 4, 2));
        // Another user: its reserve and its one, the room's last; then not
        // one more.
        assert!(ledger.admits_connection(2, 1));
        let other = ledger.joined(2, 1);
        assert_eq!(ledger.charged(), 2 * reserve + 5);
        assert!(!ledger.admits_connection(3, 1));
        assert!(!ledger.admits_connection(2, 1));
        assert!(ledger.admits_connection(2, 0));
        // Gone: the first user's reserve with its last connection.
        drop(first);
        ledger.left(1, PeerId::new(1));
        assert_eq!(ledger.of(1), reserve + 2);
        drop(second);
        ledger.left(1, PeerId::new(2));
        assert_eq!((ledger.of(1), ledger.charged()), (0, reserve + 1));
        // A part the pool holds outlives the user's connections.
        let pooled = Held::new(3, ledger.charge(1, 2));
        let _third = ledger.joined(3, 1);
        assert_eq!(ledger.of(1), 3);
        assert!(ledger.users.contains_key(&1));
        drop(pooled);
        let _fourth = ledger.joined(3, 1);
        assert!(!ledger.users.contains_key(&1));
        drop(other);
        assert_eq!(ledger.capacity(), 2 * (reserve + 2) + 1);
    }

    /// Requirement: the connection of a user that holds descriptors
    /// waiting, and any of its user's where none does, is read within its
    /// user's reserve, whatever the pool holds; another of its user's
    /// within its user's part of the pool; a connection never past
    /// [`CONNECTION_DESCRIPTORS`] waiting (decision 0240, amended
    /// 2026-12-28). Technique: state transition -- holder taken, settled,
    /// gone. Oracle: the rule.
    #[test]
    fn the_holder_is_read_within_its_user_s_reserve_and_the_others_within_the_pool() {
        let (one, two) = (PeerId::new(1), PeerId::new(2));
        // Room for two users' reserves and sockets, and a pool of nothing.
        let mut ledger = Ledger::new(2 * CONNECTION_DESCRIPTORS + 3);
        let _sockets = [
            ledger.joined(1, 1),
            ledger.joined(1, 1),
            ledger.joined(9, 1),
        ];
        // Nothing waits: any connection of the user is read.
        assert!(ledger.admits_read(1, one, 0));
        assert!(ledger.admits_read(1, two, 0));
        // The first to take descriptors holds the reserve.
        let waiting = Held::new(MAX_DESCRIPTORS, ledger.waiting(1, one));
        assert_eq!(ledger.charged(), 2 * CONNECTION_DESCRIPTORS + 3);
        assert_eq!(ledger.total(), 3 + MAX_DESCRIPTORS);
        assert!(ledger.admits_read(1, one, MAX_DESCRIPTORS));
        assert!(!ledger.admits_read(1, one, MAX_DESCRIPTORS + 1));
        // Another of its connections: within a pool of nothing, not read.
        assert!(!ledger.admits_read(1, two, 0));
        // Still waiting: still the holder.
        ledger.settled(1, one, MAX_DESCRIPTORS);
        assert!(!ledger.admits_read(1, two, 0));
        drop(waiting);
        ledger.settled(1, two, 0);
        assert!(!ledger.admits_read(1, two, 0));
        ledger.settled(1, one, 0);
        assert!(ledger.admits_read(1, two, 0));
        // Gone, the holder is none.
        let _held = Held::new(1, ledger.waiting(1, two));
        assert!(!ledger.admits_read(1, one, 0));
        ledger.left(1, two);
        assert!(ledger.admits_read(1, one, 0));
        // A user with no part: read where nothing waits.
        assert!(ledger.admits_read(7, one, 0));
    }

    /// Requirement: the pool -- what the users share less every socket
    /// and pidfd and every reserve -- is shared by `dbus-broker`'s rule
    /// among the users holding of it, and each user's part among those
    /// whose doing it holds, itself among them; a connection that is not
    /// its user's holder takes its waiting descriptors there, and gives
    /// them back as it becomes the holder (decision 0240, amended
    /// 2026-12-28). Technique: boundary -- each share at its last
    /// descriptor. Oracle: decision 0240's formula, worked by hand.
    #[test]
    fn the_pool_is_shared_by_user_then_by_whose_doing() {
        let reserve = CONNECTION_DESCRIPTORS;
        let mut ledger = Ledger::new(2 * reserve + 3 + 1200);
        let _sockets = [
            ledger.joined(1, 1),
            ledger.joined(2, 1),
            ledger.joined(2, 1),
        ];
        // A lone user: half of the pool; a lone sender: half of that.
        assert!(ledger.admits(1, 2, 300));
        assert!(!ledger.admits(1, 2, 301));
        let from_two = Held::new(300, ledger.charge(1, 2));
        assert_eq!(
            (ledger.of(1), ledger.charged()),
            (reserve + 1 + 300, 2 * reserve + 3 + 300)
        );
        // A second sender to the same user: a third of what the first left
        // of the user's half.
        assert!(ledger.admits(1, 3, 100));
        assert!(!ledger.admits(1, 3, 101));
        // The first sender has its share already.
        assert!(!ledger.admits(1, 2, 1));
        // Another user: a third of what the first user left of the pool.
        assert!(ledger.admits(2, 1, 150));
        assert!(!ledger.admits(2, 1, 151));
        // A connection that is not its user's holder: its waiting
        // descriptors in its user's part by its own doing.
        let _holder = Held::new(1, ledger.waiting(2, PeerId::new(5)));
        let waiting = ledger.waiting(2, PeerId::new(6));
        assert_eq!(waiting.len(), 4);
        let pooled = Held::new(10, waiting);
        assert_eq!(ledger.of(2), reserve + 2 + 10);
        // As it becomes the holder, counted in the reserve alone.
        ledger.left(2, PeerId::new(5));
        assert_eq!(ledger.waiting(2, PeerId::new(6)).len(), 1);
        drop(pooled);
        drop(from_two);
        assert_eq!(ledger.charged(), 2 * reserve + 3);
        // Those whose doing a user holds nothing of any more are let go of.
        let _from_three = Held::new(1, ledger.charge(1, 3));
        assert_eq!(ledger.users[&1].by.len(), 1);
        // A pool smaller than nothing shares out nothing.
        assert!(!Ledger::new(1).admits(1, 1, 1));
    }

    /// One step of the model: a connection joined, gone, read, its
    /// message taken, a frame queued for one from another, or written.
    #[derive(Debug, Clone)]
    enum Step {
        Join(u32),
        Leave(usize),
        Read(usize, usize),
        Take(usize, usize),
        Queue(usize, usize, usize),
        Write(usize),
    }

    /// A connection of the model: its user, number, socket, what waits in
    /// it, and whether that is in its user's part of the pool by the
    /// model's own reckoning -- it was read while another of its user's
    /// connections was the holder.
    struct Connection {
        user: u32,
        peer: PeerId,
        _socket: Held,
        waiting: Held,
        pooled: bool,
    }

    /// What the model holds, each descriptor once -- every connection's
    /// socket and pidfd, what waits in it, and each frame's descriptors --
    /// and what it charges: every socket and pidfd, a reserve for each
    /// user with a connection, what waits in the pool, and each frame's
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
        let users = connections
            .iter()
            .map(|each| each.user)
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        (
            sockets + waiting + queued,
            sockets + users * CONNECTION_DESCRIPTORS + pooled + queued,
        )
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            (0..4_u32).prop_map(Step::Join),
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

        /// Requirement: whatever any user does, as sender or as receiver,
        /// what is charged never exceeds what the users share, what the
        /// bus holds never exceeds what is charged, and every user's
        /// holder -- or every connection of a user none of whose
        /// connections holds descriptors waiting -- may be read one read
        /// more (decision 0240, amended 2026-12-28). Technique: model --
        /// random users, connections, reads, messages taken, frames queued
        /// from one user to another and written, the ledger asked as the
        /// broker asks it. Oracle: the property; the model's own count of
        /// what it holds and of what it charges (2 for each connection, a
        /// reserve for each user with one, what waits in the pool, each
        /// frame's descriptors), and its own holder of each user, kept by
        /// decision 0240's rule.
        #[test]
        fn every_other_user_can_always_have_one_more_message_read(
            capacity in 0..8 * CONNECTION_DESCRIPTORS,
            steps in proptest::collection::vec(step(), 1..120),
        ) {
            let mut ledger = Ledger::new(capacity);
            let mut connections: Vec<Connection> = Vec::new();
            let mut frames: Vec<(PeerId, Held, Held)> = Vec::new();
            let mut holders: std::collections::BTreeMap<u32, PeerId> =
                std::collections::BTreeMap::new();
            let mut next = 0_u64;
            for step in steps {
                match step {
                    Step::Join(user) => {
                        let (_, charged) = reckoned(&connections, &frames);
                        let first = connections.iter().all(|each| each.user != user);
                        let needed = 2 + usize::from(first) * CONNECTION_DESCRIPTORS;
                        prop_assert_eq!(
                            ledger.admits_connection(user, 2),
                            charged + needed <= capacity
                        );
                        if charged + needed <= capacity {
                            next += 1;
                            connections.push(Connection {
                                user,
                                peer: PeerId::new(next),
                                _socket: ledger.joined(user, 2),
                                waiting: Held::new(0, Vec::new()),
                                pooled: false,
                            });
                        }
                    }
                    Step::Leave(at) if !connections.is_empty() => {
                        let gone = connections.remove(at % connections.len());
                        frames.retain(|(to, _, _)| *to != gone.peer);
                        if holders.get(&gone.user) == Some(&gone.peer) {
                            holders.remove(&gone.user);
                        }
                        ledger.left(gone.user, gone.peer);
                    }
                    Step::Read(at, count) if !connections.is_empty() => {
                        let at = at % connections.len();
                        let (user, peer) = (connections[at].user, connections[at].peer);
                        if ledger.admits_read(user, peer, connections[at].waiting.count())
                            && count > 0
                        {
                            let holder = *holders.entry(user).or_insert(peer);
                            let counts = ledger.waiting(user, peer);
                            let connection = &mut connections[at];
                            connection.waiting = Held::new(connection.waiting.count(), counts);
                            connection.waiting.more(count);
                            connection.pooled = holder != peer;
                        }
                    }
                    Step::Take(at, count) if !connections.is_empty() => {
                        let at = at % connections.len();
                        let connection = &mut connections[at];
                        let taken = count.min(connection.waiting.count());
                        connection.waiting.fewer(taken);
                        if connection.waiting.count() == 0
                            && holders.get(&connection.user) == Some(&connection.peer)
                        {
                            holders.remove(&connection.user);
                        }
                        ledger.settled(
                            connection.user,
                            connection.peer,
                            connection.waiting.count(),
                        );
                    }
                    Step::Queue(from, to, count) if !connections.is_empty() => {
                        let from = connections[from % connections.len()].user;
                        let receiver = &connections[to % connections.len()];
                        if ledger.admits(receiver.user, from, count) {
                            let once = Held::new(count, ledger.counted());
                            let charged = Held::new(count, ledger.charge(receiver.user, from));
                            frames.push((receiver.peer, once, charged));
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
                    let (user, peer) = (connection.user, connection.peer);
                    let holder = holders.get(&user).copied();
                    prop_assert_eq!(ledger.users[&user].holder, holder);
                    let read = ledger.admits_read(user, peer, connection.waiting.count());
                    let within = connection.waiting.count() + MAX_DESCRIPTORS
                        <= CONNECTION_DESCRIPTORS;
                    // Never past its own bound; and the holder, or any
                    // connection of a user with none, always within it.
                    prop_assert!(!read || within);
                    if within && holder.is_none_or(|holder| holder == peer) {
                        prop_assert!(read);
                    }
                    let waiting: usize = connections
                        .iter()
                        .filter(|each| each.user == user)
                        .map(|each| each.waiting.count())
                        .sum();
                    if waiting == 0 {
                        prop_assert!(read);
                    }
                }
            }
        }
    }
}

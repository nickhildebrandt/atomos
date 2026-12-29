// SPDX-License-Identifier: Apache-2.0

//! Follows `dbus-broker`: `src/bus/user.c`; its fair share of a receiver's budget read and
//! rewritten, no line translated, the three charges and the share by principal atomos's own.
//!
//! What waits to be written to a connection, and who each frame is charged
//! to (decision 0240).
//!
//! **Three charges, each with its own bound.** A frame in a connection's
//! outbox is charged to one of three:
//!
//! - **its sender** ([`Charge::Sender`]): a call, a signal or a monitor's
//!   copy of another connection's message -- what the receiver did not ask
//!   for by a call of its own. The senders' budget is shared out by
//!   principal ([`super::principal`]): among the users whose connections
//!   hold frames in it, then among the units within a user -- each
//!   connection of no unit a place of its own --, then among the
//!   connections within a unit -- among users and among a user's units by
//!   `dbus-broker`'s fair share, with `n` members holding, the asker
//!   counted in, a member holding at most what the others leave of its
//!   level's room divided by `n + 1`; among a unit's connections evenly,
//!   by `n`. A lone sender holds a quarter of the budget, half of its
//!   user's level and half of its unit's; one user's many connections
//!   together hold no more than one user's share, and no number of users,
//!   units or connections takes it all. Beyond its share a sender is refused: its
//!   call answered `LimitsExceeded`, its signal not delivered to this
//!   receiver. No sender ends a receiver;
//! - **the receiver, for its calls** ([`Charge::Asked`]): replies to its own
//!   calls, held to the budget. A reply beyond it is answered in its place
//!   by the bus's `LimitsExceeded`, so that the call is answered and the
//!   caller never ended for what its callee chose to send;
//! - **the bus** ([`Charge::Bus`]): the bus's own answers and signals and
//!   authentication's lines, held to the budget as a hard ceiling. They are
//!   small, and a connection that leaves a budget of them unread is ended.
//!
//! Where nothing of a charge waits, a frame of it is taken whatever its
//! length, so that a message as long as a message may be still reaches a
//! reader that drains.
//!
//! **A reader is ended for its own stillness, never for another's sending.**
//! An outbox over its budget whose connection takes nothing of it for
//! [`super::Limits::stall`] ends that connection ([`Outbox::progress`]).

use std::collections::{BTreeMap, VecDeque};
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::time::{Duration, Instant};

use super::ledger::Held;
use super::principal::{Place, Principal, divided, share};
use super::{Limits, PeerId};

/// One message or one authentication line written to a connection: its
/// bytes and the descriptors that go with its first, shared among the
/// connections a broadcast goes to. Each descriptor is shared, never
/// copied: one the bus keeps -- a connection's pidfd, which
/// `GetConnectionCredentials` hands out -- stays open in the frame until
/// the write that hands it over, and the copy is the kernel's, made in
/// the receiver; the broker's filter refuses the `fcntl` a copy of its own
/// would take (decision 0139).
#[derive(Debug, Clone)]
pub(super) struct Frame {
    bytes: Rc<[u8]>,
    fds: Rc<[Rc<OwnedFd>]>,
    /// How its descriptors are counted ([`super::ledger`]); none where it
    /// carries none, or before a frame the bus made is queued.
    held: Option<Rc<Counting>>,
}

/// How a frame's descriptors are counted: one record, so that a frame
/// costs its outbox no more for being counted.
#[derive(Debug)]
struct Counting {
    /// The user of the connection its descriptors came from, whose doing
    /// they are; none for a frame the bus made.
    sender: Option<u32>,
    /// Counted once in what the bus holds while any outbox holds the
    /// frame, where they came from a connection: shared by every copy.
    once: Option<Rc<Held>>,
    /// Charged to the receiver whose outbox holds this copy, while it does.
    _charged: Option<Held>,
}

impl Frame {
    /// The frame of `bytes` and `fds`.
    pub(super) fn new(bytes: Vec<u8>, fds: Vec<Rc<OwnedFd>>) -> Self {
        Self {
            bytes: Rc::from(bytes),
            fds: Rc::from(fds),
            held: None,
        }
    }

    /// The same frame, its descriptors come from a connection of `sender`,
    /// counted once as `once` says.
    pub(super) fn carried(mut self, once: Held, sender: u32) -> Self {
        self.held = Some(Rc::new(Counting {
            sender: Some(sender),
            once: Some(Rc::new(once)),
            _charged: None,
        }));
        self
    }

    /// This frame's copy for one receiver, its descriptors charged as
    /// `charged` says to the receiver whose outbox is to hold it.
    pub(super) fn charged(mut self, charged: Held) -> Self {
        let held = self.held.take();
        self.held = Some(Rc::new(Counting {
            sender: held.as_ref().and_then(|held| held.sender),
            once: held.and_then(|held| held.once.clone()),
            _charged: Some(charged),
        }));
        self
    }

    /// The user whose doing its descriptors are, where they came from a
    /// connection.
    pub(super) fn sender(&self) -> Option<u32> {
        self.held.as_ref().and_then(|held| held.sender)
    }

    /// How many descriptors go with it.
    pub(super) fn fd_count(&self) -> usize {
        self.fds.len()
    }

    /// What it costs an outbox.
    pub(super) fn cost(&self) -> Cost {
        Cost::of(self.bytes.len(), self.fds.len())
    }
}

/// Who a frame is charged to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Charge {
    /// The connection that sent it, which the receiver did not call, as
    /// the principal it acts for.
    Sender(Principal),
    /// The receiver: a reply to its own call.
    Asked,
    /// The bus: its own answers, signals and lines.
    Bus,
}

/// What a frame costs its outbox besides its bytes: its place in the queue,
/// so that a budget of bytes bounds a flood of the smallest frames too.
pub const FRAME_COST: usize = size_of::<(Frame, Charge)>();

/// Bytes, each frame with [`FRAME_COST`], and descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Cost {
    bytes: usize,
    fds: usize,
}

impl Cost {
    /// What a frame of `length` bytes and `fds` descriptors costs.
    pub(super) const fn of(length: usize, fds: usize) -> Self {
        Self {
            bytes: length + FRAME_COST,
            fds,
        }
    }

    /// This and `other`.
    const fn add(self, other: Self) -> Self {
        Self {
            bytes: self.bytes + other.bytes,
            fds: self.fds + other.fds,
        }
    }

    /// This without `other`, of which it holds all.
    const fn sub(self, other: Self) -> Self {
        Self {
            bytes: self.bytes - other.bytes,
            fds: self.fds - other.fds,
        }
    }

    /// Its descriptors.
    pub(super) const fn fds(self) -> usize {
        self.fds
    }

    /// Whether this is within `limits`' budget.
    const fn within(self, limits: &Limits) -> bool {
        self.bytes <= limits.outbox_bytes && self.fds <= limits.outbox_fds
    }

    /// Whether it is nothing.
    const fn is_empty(self) -> bool {
        self.bytes == 0 && self.fds == 0
    }

    /// The budget `limits` give an outbox's senders, each of its charges.
    pub(super) const fn budget(limits: &Limits) -> Self {
        Self {
            bytes: limits.outbox_bytes,
            fds: limits.outbox_fds,
        }
    }

    /// The most a member of a level whose room is this may hold, where
    /// `others` hold the rest of the level's and `members` hold of it, the
    /// asker counted in, bytes and descriptors each: a principal's
    /// [`share`], or, `evenly`, a unit's connection's [`divided`] part.
    const fn ceiling(self, others: Self, members: usize, evenly: bool) -> Self {
        if evenly {
            Self {
                bytes: divided(self.bytes, others.bytes, members),
                fds: divided(self.fds, others.fds, members),
            }
        } else {
            Self {
                bytes: share(self.bytes, others.bytes, members),
                fds: share(self.fds, others.fds, members),
            }
        }
    }

    /// Whether this is at most `bound`, bytes and descriptors each.
    const fn at_most(self, bound: Self) -> bool {
        self.bytes <= bound.bytes && self.fds <= bound.fds
    }
}

/// What a share is measured in: an outbox's bytes and descriptors
/// ([`Cost`]), or how many things wait in a queue (`usize`).
pub(super) trait Measure: Copy + Default {
    /// This and `other`.
    fn plus(self, other: Self) -> Self;
    /// This without `other`, of which it holds all.
    fn minus(self, other: Self) -> Self;
    /// Whether it is nothing.
    fn none(self) -> bool;
    /// Whether this is at most `bound`.
    fn within_bound(self, bound: Self) -> bool;
    /// The most a member of a level whose room is this may hold, where
    /// `others` hold the rest of the level's and `members` hold of it, the
    /// asker counted in: a principal's [`share`], or, `evenly`, a place's
    /// connection's [`divided`] part.
    fn part(self, others: Self, members: usize, evenly: bool) -> Self;
}

impl Measure for Cost {
    fn plus(self, other: Self) -> Self {
        self.add(other)
    }

    fn minus(self, other: Self) -> Self {
        self.sub(other)
    }

    fn none(self) -> bool {
        self.is_empty()
    }

    fn within_bound(self, bound: Self) -> bool {
        self.at_most(bound)
    }

    fn part(self, others: Self, members: usize, evenly: bool) -> Self {
        self.ceiling(others, members, evenly)
    }
}

impl Measure for usize {
    fn plus(self, other: Self) -> Self {
        self + other
    }

    fn minus(self, other: Self) -> Self {
        self - other
    }

    fn none(self) -> bool {
        self == 0
    }

    fn within_bound(self, bound: Self) -> bool {
        self <= bound
    }

    fn part(self, others: Self, members: usize, evenly: bool) -> Self {
        if evenly {
            divided(self, others, members)
        } else {
            share(self, others, members)
        }
    }
}

/// What a level of the principals' holdings holds: its total, and each
/// member's own -- a plain measure kept by hand, as an outbox's senders'
/// ([`Shares`]), or a count kept as descriptors are taken and let go of,
/// as the bus's descriptors' pool ([`super::ledger`]): one walk of the
/// one rule for both ([`Level::share`]).
#[derive(Debug)]
pub(super) struct Level<K, M, T> {
    /// What the level holds, all told.
    pub(super) total: T,
    /// Each member's own.
    pub(super) members: BTreeMap<K, M>,
}

impl<K, M, T: Default> Default for Level<K, M, T> {
    fn default() -> Self {
        Self {
            total: T::default(),
            members: BTreeMap::new(),
        }
    }
}

/// What a member of a level holds in all, measured in `C`: a
/// connection's own, the total of a level below, or a count of
/// descriptors.
pub(super) trait Holding<C> {
    /// Its total.
    fn held(&self) -> C;
}

impl<C: Measure> Holding<C> for C {
    fn held(&self) -> C {
        *self
    }
}

impl Holding<usize> for super::ledger::Count {
    fn held(&self) -> usize {
        self.get()
    }
}

impl<K, M, T: Holding<C>, C> Holding<C> for Level<K, M, T> {
    fn held(&self) -> C {
        self.total.held()
    }
}

impl<K: Ord, M, T> Level<K, M, T> {
    /// The most `key`'s member may hold once its claim is added, of this
    /// level's `room` -- divided `evenly` among a place's connections, else
    /// shared with room for one to come; and its own member, where it has
    /// one. The members are those holding anything, the asker counted in:
    /// a member whose count fell to nothing holds no share -- the bus's
    /// pool's counts fall as frames are taken, outside its ledger, and
    /// stay until its next charge on their way lets them go; an outbox's
    /// senders are let go of as they fall to nothing. One pass over the
    /// level's members: at most a user's places, for a connection that is
    /// not its place's holder ([`super::ledger::Ledger::admits_read`]).
    pub(super) fn share<C: Measure>(&self, key: &K, room: C, evenly: bool) -> (C, Option<&M>)
    where
        M: Holding<C>,
        T: Holding<C>,
    {
        let member = self.members.get(key);
        let held = member.map_or_else(C::default, Holding::<C>::held);
        let others = self
            .members
            .iter()
            .filter(|(each, member)| *each != key && !Holding::<C>::held(*member).none())
            .count();
        let total = Holding::<C>::held(&self.total);
        (room.part(total.minus(held), others + 1, evenly), member)
    }

    /// [`Level::share`] of `level`, where there is one; where there is
    /// none, nothing is held there, and `key`'s member is its only one.
    pub(super) fn share_in<'a, C: Measure>(
        level: Option<&'a Self>,
        key: &K,
        room: C,
        evenly: bool,
    ) -> (C, Option<&'a M>)
    where
        M: Holding<C>,
        T: Holding<C>,
    {
        level.map_or_else(
            || (room.part(C::default(), 1, evenly), None),
            |level| level.share(key, room, evenly),
        )
    }
}

/// The principals' holdings, by user, place and connection.
type Users<C> = Level<u32, Level<Place, Level<PeerId, C, C>, C>, C>;

/// What principals hold of a room shared by user, then by place within a
/// user, then by connection within a place ([`super::principal`]),
/// measured in `C`: an outbox's senders' budget, in bytes and
/// descriptors, and a name's queue of what waits for its start, in things
/// waiting, and the budget what one principal has waiting for starts is
/// held to ([`super::activation`]) -- each by the one rule.
#[derive(Debug, Default)]
pub(super) struct Shares<C> {
    users: Users<C>,
}

impl<C: Measure> Shares<C> {
    /// What all of them hold.
    pub(super) const fn total(&self) -> C {
        self.users.total
    }

    /// Whether `principal`'s connection may add `cost` to what it holds of
    /// `room`: whether its user, its place and the connection itself each
    /// hold, with it, no more than its share at its level -- each level
    /// asked, as one that holds more than its share already, others having
    /// come since, is held to it before anything below it.
    pub(super) fn admit(&self, principal: &Principal, cost: C, room: C) -> bool {
        let (of_user, user) = self.users.share(&principal.user, room, false);
        let empty = Level::default();
        let user = user.unwrap_or(&empty);
        let (of_place, place) = user.share(&principal.place, of_user, false);
        let empty = Level::default();
        let place = place.unwrap_or(&empty);
        let (of_connection, held) = place.share(&principal.connection, of_place, true);
        user.total.plus(cost).within_bound(of_user)
            && place.total.plus(cost).within_bound(of_place)
            && held
                .copied()
                .unwrap_or_default()
                .plus(cost)
                .within_bound(of_connection)
    }

    /// `cost` held by `principal`'s connection, at every level.
    pub(super) fn hold(&mut self, principal: &Principal, cost: C) {
        let user = self.users.members.entry(principal.user).or_default();
        let place = user.members.entry(principal.place.clone()).or_default();
        let held = place.members.entry(principal.connection).or_default();
        *held = held.plus(cost);
        place.total = place.total.plus(cost);
        user.total = user.total.plus(cost);
        self.users.total = self.users.total.plus(cost);
    }

    /// `cost` of what `principal`'s connection holds let go of. Each level a
    /// member left holding nothing loses it, so that only those holding
    /// count.
    pub(super) fn release(&mut self, principal: &Principal, cost: C) {
        // Every level holds what was held: each is found.
        let users = &mut self.users;
        users.total = users.total.minus(cost);
        let user = users.members.entry(principal.user).or_default();
        user.total = user.total.minus(cost);
        let place = user.members.entry(principal.place.clone()).or_default();
        place.total = place.total.minus(cost);
        let held = place.members.entry(principal.connection).or_default();
        *held = held.minus(cost);
        if held.none() {
            place.members.remove(&principal.connection);
        }
        if place.members.is_empty() {
            user.members.remove(&principal.place);
        }
        if user.members.is_empty() {
            users.members.remove(&principal.user);
        }
    }
}

/// What waits to be written to a connection, in order, and who it is
/// charged to.
#[derive(Debug, Default)]
pub struct Outbox {
    frames: VecDeque<(Frame, Charge)>,
    /// How much of the first frame is written already.
    sent: usize,
    /// What the senders hold, by user, unit and connection.
    senders: Shares<Cost>,
    /// What the replies to its calls hold.
    asked: Cost,
    /// What the bus's own frames hold.
    bus: Cost,
    /// Whether a byte was written since the bus last looked.
    progressed: bool,
    /// Since when the bus has seen it over its budget and taking nothing.
    behind_since: Option<Instant>,
}

/// The next bytes to write to a connection, and the descriptors that go
/// with them: those of a frame of which nothing is written yet.
#[derive(Debug, Clone, Copy)]
pub struct Chunk<'a> {
    /// The bytes.
    pub bytes: &'a [u8],
    /// The descriptors, each shared with whoever else holds it.
    pub fds: &'a [Rc<OwnedFd>],
}

/// What becomes of an outbox the bus looks at for progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Progress {
    /// Within its budget, or taking what waits: nothing to wait for.
    Fine,
    /// Over its budget and taking nothing, for this long yet before its
    /// connection is ended.
    Behind(Duration),
    /// Over its budget and taking nothing for as long as the bus waits.
    Stalled,
}

impl Outbox {
    /// The next bytes to write, or `None` where nothing waits.
    #[must_use]
    pub fn chunk(&self) -> Option<Chunk<'_>> {
        self.frames.front().map(|(frame, _)| Chunk {
            bytes: &frame.bytes[self.sent..],
            fds: if self.sent == 0 { &frame.fds } else { &[] },
        })
    }

    /// `count` bytes of the next written, the descriptors with them.
    pub fn written(&mut self, count: usize) {
        let Some((frame, _)) = self.frames.front() else {
            return;
        };
        let whole = self.sent + count >= frame.bytes.len();
        self.progressed |= count > 0;
        self.sent += count;
        if whole && let Some((frame, charge)) = self.frames.pop_front() {
            self.release(frame.cost(), charge);
            self.sent = 0;
        }
    }

    /// Whether nothing waits.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// What the frames waiting cost, in bytes: their own, each with its
    /// place in the queue.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.total().bytes
    }

    /// How many descriptors wait.
    #[must_use]
    pub fn fds(&self) -> usize {
        self.total().fds
    }

    /// How many frames wait.
    #[must_use]
    pub fn frames(&self) -> usize {
        self.frames.len()
    }

    /// What all of it costs.
    const fn total(&self) -> Cost {
        self.senders.total().add(self.asked).add(self.bus)
    }

    /// Whether a frame costing `cost`, charged to `charge`, fits within
    /// `limits`: a sender's within its connection's share, a reply or the
    /// bus's within the budget -- each where nothing of its charge waits,
    /// too.
    pub(super) fn takes(&self, cost: Cost, charge: &Charge, limits: &Limits) -> bool {
        match charge {
            Charge::Sender(principal) => {
                self.senders.total().is_empty()
                    || self.senders.admit(principal, cost, Cost::budget(limits))
            }
            Charge::Asked => self.asked.is_empty() || self.asked.add(cost).within(limits),
            Charge::Bus => self.bus.is_empty() || self.bus.add(cost).within(limits),
        }
    }

    /// `frame` to be written after what waits, charged to `charge`.
    pub(super) fn push(&mut self, frame: Frame, charge: &Charge) {
        let cost = frame.cost();
        match charge {
            Charge::Sender(principal) => self.senders.hold(principal, cost),
            Charge::Asked => self.asked = self.asked.add(cost),
            Charge::Bus => self.bus = self.bus.add(cost),
        }
        self.frames.push_back((frame, charge.clone()));
    }

    /// `cost` of `charge` let go of: its frame written. Each level a member
    /// left holding nothing loses it, so that only those holding count.
    fn release(&mut self, cost: Cost, charge: Charge) {
        match charge {
            Charge::Sender(principal) => self.senders.release(&principal, cost),
            Charge::Asked => self.asked = self.asked.sub(cost),
            Charge::Bus => self.bus = self.bus.sub(cost),
        }
    }

    /// The bus's look at it at `now`: over its budget, whether its
    /// connection took anything since the last look, and for how long
    /// it took nothing, against `limits`' patience.
    pub(super) fn progress(&mut self, now: Instant, limits: &Limits) -> Progress {
        let progressed = std::mem::take(&mut self.progressed);
        if self.total().within(limits) {
            self.behind_since = None;
            return Progress::Fine;
        }
        let since = match self.behind_since {
            Some(since) if !progressed => since,
            _ => *self.behind_since.insert(now),
        };
        let left = limits
            .stall
            .saturating_sub(now.saturating_duration_since(since));
        if left.is_zero() {
            Progress::Stalled
        } else {
            Progress::Behind(left)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::rc::Rc;
    use std::time::{Duration, Instant};

    use proptest::prelude::*;

    use super::{Charge, Cost, FRAME_COST, Frame, Outbox, Progress};
    use crate::broker::principal::{Place, Principal};
    use crate::broker::{Limits, PeerId};

    /// A budget of 1 000 bytes and four descriptors, waiting 10 s.
    const LIMITS: Limits = Limits {
        outbox_bytes: 1000,
        outbox_fds: 4,
        match_rules: 1,
        pending_replies: 1,
        names: 1,
        stall: Duration::from_secs(10),
        connections: 1,
        longest_message: 1 << 20,
    };

    /// A frame of `length` bytes.
    fn frame(length: usize) -> Frame {
        Frame::new(vec![0; length], Vec::new())
    }

    /// The connection `number` of `user` in `unit`, as a sender.
    fn of(user: u32, unit: Option<&str>, number: u64) -> Charge {
        let connection = PeerId::new(number);
        Charge::Sender(Principal {
            user,
            place: Place::of(unit.map(Rc::from).as_ref(), connection),
            connection,
        })
    }

    /// The sender `number`, a connection of a user and a unit of its own.
    fn sender(number: u64) -> Charge {
        let user = u32::try_from(number).expect("small");
        of(user, Some("own.service"), number)
    }

    /// `charge`'s frames of `length` bytes pushed while the outbox takes
    /// them: how many.
    fn filled(outbox: &mut Outbox, charge: &Charge, length: usize) -> usize {
        let mut count = 0;
        while outbox.takes(frame(length).cost(), charge, &LIMITS) {
            outbox.push(frame(length), charge);
            count += 1;
        }
        count
    }

    /// Requirement: a lone sender holds a quarter of the senders' budget,
    /// half of its user's level and half of its unit's, its connection the
    /// whole of its unit's (decision 0240, amended 2026-12-26; research
    /// §4.4); where nothing of the senders' waits, its first frame is taken
    /// whatever it costs. Technique: boundary -- the share at its last
    /// byte. Oracle: the hierarchy's rule, `1000 / 2 / 2`.
    #[test]
    fn a_lone_sender_holds_half_of_its_user_s_and_unit_s_levels() {
        let mut outbox = Outbox::default();
        let first = sender(1);
        // The first frame is taken however long: nothing of the senders'
        // waits.
        outbox.push(frame(0), &first);
        // Then up to 1000 / 2 = 500 for the user, 250 for its unit and so
        // its connection, the frame of nought counted in.
        let rest = 250 - 2 * FRAME_COST;
        assert!(outbox.takes(Cost::of(rest, 0), &first, &LIMITS));
        assert!(!outbox.takes(Cost::of(rest + 1, 0), &first, &LIMITS));
        // Descriptors alike: 4 / 4, one beside the first frame.
        assert!(outbox.takes(Cost::of(0, 1), &first, &LIMITS));
        assert!(!outbox.takes(Cost::of(0, 2), &first, &LIMITS));
    }

    /// Requirement: one user's many connections together hold no more than
    /// one user's share of a receiver's senders' budget, whatever their
    /// number, and leave a second user its own (research §4.4; the breaker
    /// of the row's "one user's many connections together fill a
    /// receiver's senders' budget": shares by connection gave 200
    /// connections all but the whole budget). Technique: boundary on the
    /// number of connections, 1 and 200. Oracle: the hierarchy's rule --
    /// a user holds at most half of what the other users leave.
    #[test]
    fn one_user_s_many_connections_together_hold_one_user_s_share() {
        for connections in [1_u64, 200] {
            let mut outbox = Outbox::default();
            outbox.push(frame(0), &of(1000, Some("flood.service"), 1));
            for number in 1..=connections {
                filled(&mut outbox, &of(1000, Some("flood.service"), number), 1);
            }
            let flood = outbox.senders.users.members[&1000].total;
            assert!(2 * flood.bytes <= LIMITS.outbox_bytes, "{flood:?}");
            // A second user still has a share: a third of what the first
            // left, a lone connection's quarter of it.
            let second = of(1001, Some("shell.service"), 9999);
            assert!(
                filled(&mut outbox, &second, 1) > 0,
                "{connections} connections"
            );
        }
    }

    /// Requirement: within one user, a unit's flood leaves another unit of
    /// the same user a share -- the level that tells a person's flooding
    /// app from its shell (research §4.4: "per-uid quotas cannot keep a
    /// flooding app away from the shell") -- and a connection of no unit
    /// is a place of its own, so that one of them flooding leaves another
    /// of the same user its share (the review of block busquotas, finding
    /// 1). Technique: partition -- another unit, no unit. Oracle: the
    /// hierarchy's rule.
    #[test]
    fn within_a_user_each_unit_and_each_connection_of_none_has_a_share() {
        let mut outbox = Outbox::default();
        outbox.push(frame(0), &of(1000, Some("app.service"), 1));
        for number in 1..=50 {
            filled(&mut outbox, &of(1000, Some("app.service"), number), 1);
        }
        let app = outbox.senders.users.members[&1000].members
            [&Place::Unit(Rc::from("app.service"))]
            .total;
        // The app holds at most half of its lone user's half.
        assert!(4 * app.bytes <= LIMITS.outbox_bytes, "{app:?}");
        assert!(filled(&mut outbox, &of(1000, Some("shell.service"), 99), 1) > 0);
        // Connections of no unit: each a place of its own.
        let mut outbox = Outbox::default();
        for number in 100..110 {
            outbox.push(frame(1), &of(1000, None, number));
        }
        let user = &outbox.senders.users.members[&1000];
        assert_eq!(user.members.len(), 10);
        assert!(user.members.contains_key(&Place::Alone(PeerId::new(100))));
        // One of them flooding a reader leaves another its share.
        let mut outbox = Outbox::default();
        outbox.push(frame(0), &of(1000, None, 1));
        let flooded = filled(&mut outbox, &of(1000, None, 1), 1);
        assert!(flooded > 0);
        assert!(filled(&mut outbox, &of(1000, None, 2), 1) > 0);
    }

    #[test]
    fn no_number_of_senders_takes_the_whole_budget() {
        let mut outbox = Outbox::default();
        let small = frame(10);
        for number in 1..1000 {
            while outbox.takes(small.cost(), &sender(number), &LIMITS) {
                outbox.push(small.clone(), &sender(number));
            }
        }
        assert!(outbox.senders.users.total.bytes <= LIMITS.outbox_bytes);
        // The receiver's replies and the bus's frames are not the senders'.
        assert!(outbox.takes(small.cost(), &Charge::Asked, &LIMITS));
        assert!(outbox.takes(small.cost(), &Charge::Bus, &LIMITS));
    }

    #[test]
    fn where_nothing_of_a_charge_waits_any_one_frame_is_taken() {
        let mut outbox = Outbox::default();
        let huge = frame(5000);
        for charge in [sender(1), Charge::Asked, Charge::Bus] {
            assert!(outbox.takes(huge.cost(), &charge, &LIMITS));
            outbox.push(huge.clone(), &charge);
            assert!(!outbox.takes(Cost::of(0, 0), &charge, &LIMITS));
        }
        assert!(!outbox.takes(Cost::of(0, 0), &sender(2), &LIMITS));
        assert_eq!(outbox.bytes(), 3 * (5000 + FRAME_COST));
        assert_eq!(outbox.frames(), 3);
    }

    /// Requirement: a frame written lets go of its charge at every level,
    /// and a member left holding nothing no longer counts among its
    /// level's (decision 0240). Technique: state transition -- pushed,
    /// half written, written. Oracle: the outbox's own counts, nought.
    #[test]
    fn a_frame_written_lets_go_of_its_charge() {
        let mut outbox = Outbox::default();
        outbox.push(frame(100), &sender(1));
        outbox.push(frame(10), &Charge::Asked);
        outbox.written(60);
        assert_eq!(outbox.senders.users.members.len(), 1);
        assert_eq!(outbox.fds(), 0);
        outbox.written(40);
        assert!(outbox.senders.users.total.is_empty());
        assert!(outbox.senders.users.members.is_empty());
        outbox.written(10);
        assert!(outbox.is_empty());
        assert_eq!(outbox.bytes(), 0);
        // Nothing waits: nothing is written.
        outbox.written(5);
        assert_eq!(outbox.fds(), 0);
        assert_eq!(outbox.fds(), 0);
    }

    #[test]
    fn a_reader_over_its_budget_is_stalled_only_when_it_takes_nothing_for_its_patience() {
        let second = Duration::from_secs(1);
        let mut outbox = Outbox::default();
        let start = Instant::now();
        assert_eq!(outbox.progress(start, &LIMITS), Progress::Fine);
        outbox.push(frame(3000), &Charge::Asked);
        outbox.push(frame(10), &Charge::Bus);
        assert_eq!(
            outbox.progress(start, &LIMITS),
            Progress::Behind(LIMITS.stall)
        );
        assert_eq!(
            outbox.progress(start + 6 * second, &LIMITS),
            Progress::Behind(4 * second)
        );
        // A byte taken starts the wait anew.
        outbox.written(1);
        assert_eq!(
            outbox.progress(start + 9 * second, &LIMITS),
            Progress::Behind(LIMITS.stall)
        );
        assert_eq!(
            outbox.progress(start + 9 * second + LIMITS.stall, &LIMITS),
            Progress::Stalled
        );
        // Drained to within its budget: fine again.
        outbox.written(2999);
        assert_eq!(
            outbox.progress(start + 30 * second, &LIMITS),
            Progress::Fine
        );
    }

    /// The connections the property test's senders send from: twelve, of
    /// three users, each with two units and connections of none.
    fn principal(connection: u8) -> Principal {
        let units = [Some("a.service"), Some("b.service"), None];
        let peer = PeerId::new(u64::from(connection));
        Principal {
            user: u32::from(connection % 3),
            place: Place::of(
                units[usize::from(connection / 3 % 3)]
                    .map(Rc::from)
                    .as_ref(),
                peer,
            ),
            connection: peer,
        }
    }

    /// One step of the property test.
    #[derive(Debug, Clone)]
    enum Step {
        /// A frame of `length` bytes and `fds` descriptors offered by the
        /// connection `from`.
        Offer { from: u8, length: usize, fds: usize },
        /// `count` bytes of the outbox written.
        Write { count: usize },
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            3 => (0_u8..12, 0_usize..300, 0_usize..3)
                .prop_map(|(from, length, fds)| Step::Offer { from, length, fds }),
            1 => (1_usize..400).prop_map(|count| Step::Write { count }),
        ]
    }

    /// The brute-force model's verdict on a claim of `cost` by `claimant`,
    /// from every waiting frame and who sent it, by the rule of each level
    /// written out: at each level, with `n` members holding of it, the
    /// claimant counted in, `p * (held + cost) <= room - others`, the room
    /// of the level below being `(room - others) / p` -- `p` being `n + 1`
    /// among users and among a user's units, `n` among a unit's
    /// connections.
    fn model_takes(
        waiting: &[(Principal, Cost)],
        claimant: &Principal,
        cost: Cost,
        limits: &Limits,
    ) -> bool {
        if waiting.is_empty() {
            return true;
        }
        let keys: [&dyn Fn(&Principal) -> bool; 3] = [
            &|p: &Principal| p.user == claimant.user,
            &|p: &Principal| p.user == claimant.user && p.place == claimant.place,
            &|p: &Principal| p.connection == claimant.connection,
        ];
        let within: [&dyn Fn(&Principal) -> bool; 3] = [
            &|_: &Principal| true,
            &|p: &Principal| p.user == claimant.user,
            &|p: &Principal| p.user == claimant.user && p.place == claimant.place,
        ];
        let identity: [&dyn Fn(&Principal) -> String; 3] = [
            &|p: &Principal| p.user.to_string(),
            &|p: &Principal| format!("{:?}", p.place),
            &|p: &Principal| p.connection.get().to_string(),
        ];
        let mut room = (limits.outbox_bytes, limits.outbox_fds);
        for level in 0..3 {
            let in_level: Vec<&(Principal, Cost)> = waiting
                .iter()
                .filter(|(principal, _)| within[level](principal))
                .collect();
            let mut members: BTreeSet<String> = in_level
                .iter()
                .map(|(principal, _)| identity[level](principal))
                .collect();
            members.insert(identity[level](claimant));
            let n = members.len();
            let held = in_level
                .iter()
                .filter(|(principal, _)| keys[level](principal))
                .fold((0, 0), |sum, (_, c)| (sum.0 + c.bytes, sum.1 + c.fds));
            let total = in_level
                .iter()
                .fold((0, 0), |sum, (_, c)| (sum.0 + c.bytes, sum.1 + c.fds));
            let free = (
                room.0.saturating_sub(total.0 - held.0),
                room.1.saturating_sub(total.1 - held.1),
            );
            // Room for one to come among users and among a user's units;
            // a unit's connections divide its share evenly.
            let parts = if level == 2 { n } else { n + 1 };
            if parts * (held.0 + cost.bytes) > free.0 || parts * (held.1 + cost.fds) > free.1 {
                return false;
            }
            room = (free.0 / parts, free.1 / parts);
        }
        true
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: no run of senders and writes gives one user more
        /// than its share of a receiver's senders' budget, whatever the
        /// number of its connections: the outbox takes a frame exactly when
        /// the hierarchy's rule, user, then unit, then connection, admits
        /// it, and so a user holds at most half of what the other users
        /// leave (research §4.4; decision 0240, amended 2026-12-26).
        /// Technique: property, against a brute-force model. Oracle: the
        /// rule of each level written out over every waiting frame.
        #[test]
        fn the_outbox_shares_out_as_the_hierarchy_s_rule_says(
            steps in proptest::collection::vec(step(), 1..120)
        ) {
            let mut outbox = Outbox::default();
            let mut waiting: Vec<(Principal, Cost)> = Vec::new();
            let mut written = 0;
            for step in steps {
                match step {
                    Step::Offer { from, length, fds } => {
                        let claimant = principal(from);
                        let null = || Rc::new(std::os::fd::OwnedFd::from(
                            std::fs::File::open("/dev/null").expect("null")));
                        let made = Frame::new(vec![0; length], (0..fds).map(|_| null()).collect());
                        let charge = Charge::Sender(claimant.clone());
                        let verdict = outbox.takes(made.cost(), &charge, &LIMITS);
                        prop_assert_eq!(
                            verdict,
                            model_takes(&waiting, &claimant, made.cost(), &LIMITS)
                        );
                        if verdict {
                            let others: usize = waiting
                                .iter()
                                .filter(|(p, _)| p.user != claimant.user)
                                .map(|(_, c)| c.bytes)
                                .sum();
                            let users: BTreeSet<u32> = waiting
                                .iter()
                                .map(|(p, _)| p.user)
                                .chain([claimant.user])
                                .collect();
                            let mine: usize = waiting
                                .iter()
                                .filter(|(p, _)| p.user == claimant.user)
                                .map(|(_, c)| c.bytes)
                                .sum::<usize>() + made.cost().bytes;
                            if !waiting.is_empty() {
                                prop_assert!(
                                    (users.len() + 1) * mine <= LIMITS.outbox_bytes - others.min(LIMITS.outbox_bytes)
                                );
                            }
                            waiting.push((claimant, made.cost()));
                            outbox.push(made, &charge);
                        }
                    }
                    Step::Write { count } => {
                        let mut left = count;
                        while left > 0 && let Some(chunk) = outbox.chunk() {
                            let taken = chunk.bytes.len().min(left);
                            let whole = taken == chunk.bytes.len();
                            outbox.written(taken);
                            written += taken;
                            left -= taken;
                            if whole {
                                waiting.remove(0);
                            }
                        }
                    }
                }
                let held: usize = waiting.iter().map(|(_, c)| c.bytes).sum();
                prop_assert_eq!(outbox.senders.users.total.bytes, held);
            }
            prop_assert!(written <= 120 * 400);
        }
    }
}

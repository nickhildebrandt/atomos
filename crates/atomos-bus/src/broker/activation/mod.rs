// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A name's activation: what waits for an activatable name that has no
//! owner ("Message Bus Starting Services (Activation)" of the D-Bus
//! Specification 0.43; decision 0228, amended 2026-12-26).
//!
//! A message to an activatable name nobody owns, and a `StartServiceByName`
//! of it, wait in the name's queue, and the name is asked to be started
//! ([`Activations::asked`]) -- once a queue, and never while an earlier
//! start of it is unanswered; whoever drives the broker starts it (on the
//! person's bus, the launcher by `StartUnit` on the system's manager) and
//! answers each start it was asked, started ([`Activations::answered`]) or
//! failed ([`Activations::failed`]), so that no more starts are in flight
//! than there are names. Each waiting thing then ends exactly one way:
//!
//! - **delivered**, the name owned: every message goes on to its owner in
//!   the order it came, each request is answered
//!   `DBUS_START_REPLY_SUCCESS` ([`Activations::owned`]);
//! - **refused**, the start asked for it failed or did not end in time:
//!   every call and request is answered with the one error that says why
//!   ([`Activations::failed`], [`Activations::expire`]);
//! - **dropped**, its sender gone: nobody waits for it
//!   ([`Activations::gone`]).
//!
//! A queue that begins while an earlier start of its name is in flight --
//! the name taken and given up meanwhile -- is asked once that start is
//! answered; a failure of that earlier start is not its own.
//!
//! **How long a start may take**: [`PATIENCE`], `dbus-daemon`'s
//! `service_start_timeout` of its session bus (`session.conf`), past which
//! it answers `TimedOut` as the bus does. A unit whose start job ended
//! `done` and that never takes its name -- one that ended at once, one that
//! serves another name -- is told so by it; `dbus-broker` has no bound,
//! and such a queue would wait as long as the bus runs.
//!
//! **Bounded per name and per principal** (CONTRIBUTING §12, "Everything
//! has a rate limit"; decision 0240, amended 2026-12-26): what waits counts
//! to the principal whose connection sent it ([`Principal`]: its user, its
//! unit or, of no unit, the connection alone, and the connection), and so
//! does the start it has asked -- a service started on demand is the
//! asker's doing, as a frame in an outbox is its sender's. Both bounds are
//! the one rule a receiver's outbox is shared by ([`Shares`]), level by
//! level -- among the users, then the places within the asker's user, then
//! the connections within its place:
//!
//! - **a name's queue** of [`QUEUED`] things, so that no user, however
//!   many connections it opens, and no app of a person's takes a name's
//!   whole queue and keeps another's call from its start: a lone sender a
//!   quarter of it;
//! - **what a principal has waiting, over every name,** of a connection's
//!   outbox budget ([`Limits::outbox_bytes`], [`Limits::outbox_fds`]): what
//!   waits is held as it would be held in its callee's outbox, the moment
//!   the callee comes -- a lone sender a quarter of it, as there.
//!
//! Past either, the sender is refused `LimitsExceeded`, as `dbus-broker`
//! refuses a message over its quota. The descriptors a waiting message
//! carries are held once in the bus's count, and charged to its sender's
//! user by its own doing, as long as it waits ([`Waiting::Message`]'s
//! `held`, decision 0240's ledger): beyond that user's part of what the
//! users share, the message is refused `LimitsExceeded`.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use atomos_dbus::message::Message;

use super::ledger::Held;
use super::outbox::{Cost, Shares};
use super::principal::Principal;
use super::{Limits, PeerId};

/// How long a name's start may take before what waits for it is refused
/// `TimedOut`: 120 s, `dbus-daemon`'s `service_start_timeout` of its
/// session bus, which it sets for programs that start slowly on a cold
/// cache.
pub const PATIENCE: Duration = Duration::from_secs(120);

/// How many messages and requests may wait for one name, shared among its
/// senders' principals (the broker's `Shares`): as many calls as one connection may
/// wait for replies to ([`Limits::PENDING_REPLIES`], 1 024), so that a
/// name's queue holds no more than one connection may ask; an app started
/// by a file action is asked one call, the most measured waiting for any
/// name.
pub const QUEUED: usize = Limits::PENDING_REPLIES;

/// What the bus answers a request whose name was started: the
/// specification's `DBUS_START_REPLY_SUCCESS`.
pub(super) const STARTED: u32 = 1;

/// What waits for a name.
#[derive(Debug)]
pub(super) enum Waiting {
    /// A message to it, from `sender`, costing `cost`.
    Message {
        /// Who sent it.
        sender: Principal,
        /// The message, its sender stitched in.
        message: Message,
        /// What it holds of the sender's budget.
        cost: Cost,
        /// Its descriptors, held once in the bus's count and charged to its
        /// sender's user while it waits; none where it carries none.
        held: Option<Held>,
    },
    /// A `StartServiceByName` of it, from `sender`, answered by `reply`
    /// where it waits for an answer.
    Request {
        /// Who asked.
        sender: Principal,
        /// The call's serial.
        serial: NonZeroU32,
        /// Its reply, but for the value, where it waits for one.
        reply: Option<Message>,
    },
}

impl Waiting {
    /// Who it is from.
    #[must_use]
    pub(super) const fn sender(&self) -> &Principal {
        match self {
            Self::Message { sender, .. } | Self::Request { sender, .. } => sender,
        }
    }

    /// What it holds of its sender's budget: a request a frame's count.
    #[must_use]
    pub(super) const fn cost(&self) -> Cost {
        match self {
            Self::Message { cost, .. } => *cost,
            Self::Request { .. } => Cost::of(0, 0),
        }
    }
}

/// Why something cannot wait for a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Full {
    /// The sender holds its share of the name's queue.
    Name,
    /// The sender's waiting would pass its budget.
    Sender,
}

impl Full {
    /// The error's text for `name`.
    #[must_use]
    pub(super) fn text(&self, name: &str) -> String {
        match self {
            Self::Name => format!(
                "the sender has its share of the {QUEUED} messages and requests that may wait \
                 for {name} to be started waiting already"
            ),
            Self::Sender => format!(
                "what the sender has waiting for names to be started, {name} among them, holds \
                 as much as a connection's outbox may"
            ),
        }
    }
}

/// One name's queue.
#[derive(Debug, Default)]
struct Queue {
    /// What waits, in the order it came.
    waiting: Vec<Waiting>,
    /// How many of it each principal has waiting.
    by_sender: Shares<usize>,
    /// When its start is past [`PATIENCE`]: set by the first look at the
    /// clock after it began ([`Activations::expire`]).
    deadline: Option<Instant>,
    /// Whether its name was asked to be started for it.
    asked: bool,
}

impl Queue {
    /// `sender`'s things taken out of it: what it held of the queue given
    /// back, and what they were, in order.
    fn take_from(&mut self, sender: PeerId) -> Vec<Waiting> {
        let (taken, kept) = std::mem::take(&mut self.waiting)
            .into_iter()
            .partition(|waiting: &Waiting| waiting.sender().connection == sender);
        self.waiting = kept;
        for each in &taken {
            self.by_sender.release(each.sender(), 1);
        }
        taken
    }
}

/// Every name's queue.
#[derive(Debug)]
pub(super) struct Activations {
    queues: BTreeMap<String, Queue>,
    /// The names asked to be started whose start is not answered yet.
    in_flight: BTreeSet<String>,
    /// What each principal has waiting, over every name.
    held: Shares<Cost>,
    /// The most that may wait for one name: [`QUEUED`] in the broker.
    queued: usize,
}

impl Activations {
    /// No name waited for; at most `queued` may wait for one.
    #[must_use]
    pub(super) fn new(queued: usize) -> Self {
        Self {
            queues: BTreeMap::new(),
            in_flight: BTreeSet::new(),
            held: Shares::default(),
            queued,
        }
    }

    /// `waiting` put in `name`'s queue within its bounds under `limits`.
    ///
    /// # Errors
    ///
    /// [`Full`] where a bound refuses it, and `waiting` handed back.
    pub(super) fn wait(
        &mut self,
        name: &str,
        waiting: Waiting,
        limits: &Limits,
    ) -> Result<(), Box<(Full, Waiting)>> {
        let sender = waiting.sender().clone();
        let cost = waiting.cost();
        if !self.held.admit(&sender, cost, Cost::budget(limits)) {
            return Err(Box::new((Full::Sender, waiting)));
        }
        let empty = Queue::default();
        if !self
            .queues
            .get(name)
            .unwrap_or(&empty)
            .by_sender
            .admit(&sender, 1, self.queued)
        {
            return Err(Box::new((Full::Name, waiting)));
        }
        self.held.hold(&sender, cost);
        let queue = self.queues.entry(name.to_owned()).or_default();
        queue.by_sender.hold(&sender, 1);
        queue.waiting.push(waiting);
        Ok(())
    }

    /// Whether `name` is being started: something waits for it.
    #[must_use]
    pub(super) fn is_starting(&self, name: &str) -> bool {
        self.queues.contains_key(name)
    }

    /// The names to be started now, in the order of their names: each
    /// whose queue was not asked for, and no earlier start of which is in
    /// flight.
    pub(super) fn asked(&mut self) -> Vec<String> {
        let mut asked = Vec::new();
        for (name, queue) in &mut self.queues {
            if !queue.asked && !self.in_flight.contains(name) {
                queue.asked = true;
                self.in_flight.insert(name.clone());
                asked.push(name.clone());
            }
        }
        asked
    }

    /// `name`'s start answered as started: its queue, where one waits,
    /// waits on for the name to be taken.
    pub(super) fn answered(&mut self, name: &str) {
        self.in_flight.remove(name);
    }

    /// `name` owned: what waited for it, in order, to be delivered.
    pub(super) fn owned(&mut self, name: &str) -> Vec<Waiting> {
        self.ended(name)
    }

    /// `name`'s start answered as failed: what waited for it, in order, to
    /// be refused -- nothing where its queue began after that start, to be
    /// asked for now.
    pub(super) fn failed(&mut self, name: &str) -> Vec<Waiting> {
        self.in_flight.remove(name);
        if self.queues.get(name).is_some_and(|queue| queue.asked) {
            self.ended(name)
        } else {
            Vec::new()
        }
    }

    /// `name`'s queue ended, and what it held.
    fn ended(&mut self, name: &str) -> Vec<Waiting> {
        let waiting = self
            .queues
            .remove(name)
            .map_or_else(Vec::new, |queue| queue.waiting);
        for each in &waiting {
            self.release(each);
        }
        waiting
    }

    /// What `waiting` held of its principal's budget given back: a
    /// principal holds what each of its things waiting costs, together
    /// ([`Activations::wait`]), and is forgotten with its last.
    fn release(&mut self, waiting: &Waiting) {
        self.held.release(waiting.sender(), waiting.cost());
    }

    /// `peer` gone: what it had waiting dropped, nobody waiting for it --
    /// its descriptors let go with it; a queue left empty stays where its
    /// start was asked, under way, and ends where it was not.
    pub(super) fn gone(&mut self, peer: PeerId) {
        let mut dropped = Vec::new();
        for queue in self.queues.values_mut() {
            dropped.extend(queue.take_from(peer));
        }
        for each in &dropped {
            self.release(each);
        }
        self.queues
            .retain(|_, queue| queue.asked || !queue.waiting.is_empty());
    }

    /// The queues looked at, at `now`: each that began since given its
    /// deadline, and each past it ended -- the names, each with what
    /// waited for it, to be refused. How long until the next is past its
    /// deadline, where one waits.
    pub(super) fn expire(
        &mut self,
        now: Instant,
    ) -> (Vec<(String, Vec<Waiting>)>, Option<Duration>) {
        let mut next: Option<Duration> = None;
        let mut past = Vec::new();
        for (name, queue) in &mut self.queues {
            let deadline = *queue.deadline.get_or_insert_with(|| now + PATIENCE);
            match deadline
                .checked_duration_since(now)
                .filter(|left| !left.is_zero())
            {
                Some(left) => next = Some(next.map_or(left, |next| next.min(left))),
                None => past.push(name.clone()),
            }
        }
        let ended = past
            .into_iter()
            .map(|name| {
                let waiting = self.ended(&name);
                (name, waiting)
            })
            .collect();
        (ended, next)
    }
}

#[cfg(test)]
mod tests;

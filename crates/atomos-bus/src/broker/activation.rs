// SPDX-License-Identifier: Apache-2.0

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
//! **How long a start may take**: [`PATIENCE`], `dbus-daemon` 1.16's
//! `service_start_timeout` of its session bus (`session.conf`), past which
//! it answers `TimedOut` as the bus does. A unit whose start job ended
//! `done` and that never takes its name -- one that ended at once, one that
//! serves another name -- is told so by it; `dbus-broker` 37 has no bound,
//! and such a queue would wait as long as the bus runs.
//!
//! **Bounded per name and per sender** (CONTRIBUTING §12, "Everything has
//! a rate limit"): a name's queue of [`QUEUED`] is shared among the senders
//! waiting in it by the rule a receiver's outbox is shared by
//! ([`share`]) -- a lone sender half, each further one a share of what the
//! others left, so that no sender takes a name's whole queue and keeps
//! another app's call from its start -- and what one sender has waiting,
//! over every name, is held to a connection's outbox budget
//! ([`Limits::outbox_bytes`], [`Limits::outbox_fds`]): what it waits for is
//! held as it would be held in its callee's outbox, the moment the callee
//! comes. Past either, the sender is refused `LimitsExceeded`, as
//! `dbus-broker` refuses a message over its quota. The senders are told
//! apart by their connection until 07-busquotas' principals key both.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use atomos_dbus::message::Message;

use super::outbox::{Cost, share};
use super::{Limits, PeerId};

/// How long a name's start may take before what waits for it is refused
/// `TimedOut`: 120 s, `dbus-daemon` 1.16's `service_start_timeout` of its
/// session bus, which it sets for programs that start slowly on a cold
/// cache.
pub const PATIENCE: Duration = Duration::from_secs(120);

/// How many messages and requests may wait for one name, shared among its
/// senders (the outbox's `share`): as many calls as one connection may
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
        sender: PeerId,
        /// The message, its sender stitched in.
        message: Message,
        /// What it holds of the sender's budget.
        cost: Cost,
    },
    /// A `StartServiceByName` of it, from `sender`, answered by `reply`
    /// where it waits for an answer.
    Request {
        /// Who asked.
        sender: PeerId,
        /// The call's serial.
        serial: NonZeroU32,
        /// Its reply, but for the value, where it waits for one.
        reply: Option<Message>,
    },
}

impl Waiting {
    /// Who it is from.
    #[must_use]
    pub(super) const fn sender(&self) -> PeerId {
        match self {
            Self::Message { sender, .. } | Self::Request { sender, .. } => *sender,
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
    /// How many of it each sender has waiting.
    by_sender: BTreeMap<PeerId, usize>,
    /// When its start is past [`PATIENCE`]: set by the first look at the
    /// clock after it began ([`Activations::expire`]).
    deadline: Option<Instant>,
    /// Whether its name was asked to be started for it.
    asked: bool,
}

impl Queue {
    /// Whether `sender` may add one more within its share of `room`: what
    /// the other senders hold left, shared among the senders, it counted
    /// in, and one to come ([`share`]).
    fn admits(&self, sender: PeerId, room: usize) -> bool {
        let mine = self.by_sender.get(&sender).copied().unwrap_or_default();
        let members = self.by_sender.len() + usize::from(mine == 0);
        mine < share(room, self.waiting.len().saturating_sub(mine), members)
    }
}

/// Every name's queue.
#[derive(Debug)]
pub(super) struct Activations {
    queues: BTreeMap<String, Queue>,
    /// The names asked to be started whose start is not answered yet.
    in_flight: BTreeSet<String>,
    /// What each sender has waiting, over every name.
    held: BTreeMap<PeerId, Cost>,
    /// The most that may wait for one name: [`QUEUED`] in the broker.
    queued: usize,
}

impl Activations {
    /// No name waited for; at most `queued` may wait for one.
    #[must_use]
    pub(super) const fn new(queued: usize) -> Self {
        Self {
            queues: BTreeMap::new(),
            in_flight: BTreeSet::new(),
            held: BTreeMap::new(),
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
        let sender = waiting.sender();
        let held = self
            .held
            .get(&sender)
            .copied()
            .unwrap_or_default()
            .add(waiting.cost());
        if !held.within(limits) {
            return Err(Box::new((Full::Sender, waiting)));
        }
        let empty = Queue::default();
        if !self
            .queues
            .get(name)
            .unwrap_or(&empty)
            .admits(sender, self.queued)
        {
            return Err(Box::new((Full::Name, waiting)));
        }
        self.held.insert(sender, held);
        let queue = self.queues.entry(name.to_owned()).or_default();
        *queue.by_sender.entry(sender).or_default() += 1;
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

    /// What `waiting` held of its sender's budget given back: a sender
    /// holds what each of its messages waiting costs, together
    /// ([`Activations::wait`]), and is forgotten with its last.
    fn release(&mut self, waiting: &Waiting) {
        let sender = waiting.sender();
        let held = self
            .held
            .remove(&sender)
            .unwrap_or_default()
            .sub(waiting.cost());
        if !held.is_empty() {
            self.held.insert(sender, held);
        }
    }

    /// `peer` gone: what it had waiting dropped, nobody waiting for it; a
    /// queue left empty stays where its start was asked, under way, and
    /// ends where it was not.
    pub(super) fn gone(&mut self, peer: PeerId) {
        self.held.remove(&peer);
        for queue in self.queues.values_mut() {
            queue.waiting.retain(|waiting| waiting.sender() != peer);
            queue.by_sender.remove(&peer);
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
mod tests {
    use std::collections::BTreeMap;
    use std::num::NonZeroU32;
    use std::time::{Duration, Instant};

    use atomos_dbus::message::Message;
    use proptest::prelude::*;

    use super::{Activations, Full, PATIENCE, QUEUED, Waiting};
    use crate::broker::outbox::Cost;
    use crate::broker::{FRAME_COST, Limits, PeerId};

    /// A call numbered `number` -- its member says it -- from `sender`,
    /// costing `bytes`.
    fn call(sender: u64, number: u32, bytes: usize) -> Waiting {
        let message = Message::method_call("/x", &format!("M{number}"))
            .and_then(|call| call.with_destination("org.example.A"))
            .expect("a call");
        Waiting::Message {
            sender: PeerId::new(sender),
            message,
            cost: Cost::of(bytes, 0),
        }
    }

    /// The number of what waits: the call's, or the request's serial.
    fn serial(waiting: &Waiting) -> u32 {
        match waiting {
            Waiting::Message { message, .. } => message
                .member()
                .and_then(|member| member.strip_prefix('M')?.parse().ok())
                .unwrap_or_default(),
            Waiting::Request { serial, .. } => serial.get(),
        }
    }

    /// Requirement: a name is asked to be started once a queue, never
    /// while an earlier start of it is unanswered, and its owner is handed
    /// what waited in the order it came (the D-Bus Specification's
    /// activation; decision 0228, amended 2026-12-26). Technique: state
    /// transition, unowned to starting to owned, starting again while the
    /// first start is in flight, and that start answered. Oracle: the
    /// specification, and the controller's bound on starts in flight.
    #[test]
    fn a_name_is_asked_once_and_its_owner_handed_what_waited_in_order() {
        let mut activations = Activations::new(QUEUED);
        let limits = Limits::session();
        for serial in 1..=3 {
            assert!(
                activations
                    .wait("org.example.A", call(1, serial, 10), &limits)
                    .is_ok()
            );
        }
        assert!(activations.is_starting("org.example.A"));
        assert_eq!(activations.asked(), ["org.example.A"]);
        assert!(activations.asked().is_empty(), "asked once");
        let owned: Vec<u32> = activations
            .owned("org.example.A")
            .iter()
            .map(serial)
            .collect();
        assert_eq!(owned, [1, 2, 3]);
        assert!(!activations.is_starting("org.example.A"));
        assert!(activations.owned("org.example.A").is_empty());
        // Waited for again while the first start is unanswered: asked once
        // it is, and that start's failure is not this queue's.
        activations
            .wait("org.example.A", call(1, 4, 10), &limits)
            .expect("waits");
        assert!(activations.asked().is_empty(), "one start in flight");
        assert!(activations.failed("org.example.A").is_empty());
        assert_eq!(activations.asked(), ["org.example.A"]);
        // Answered started: the queue waits on for the name's owner.
        activations.answered("org.example.A");
        assert!(activations.is_starting("org.example.A"));
        assert_eq!(activations.asked(), Vec::<String>::new());
        assert_eq!(activations.owned("org.example.A").len(), 1);
    }

    /// `count` calls of `sender` put in `name`'s queue, each taken.
    fn fill(activations: &mut Activations, name: &str, sender: u64, count: usize) {
        let limits = Limits::session();
        for number in 0..count {
            let number = u32::try_from(number).expect("a number");
            activations
                .wait(name, call(sender, number, 1), &limits)
                .expect("within its share");
        }
    }

    /// Requirement: a name's queue is shared among its senders, so that no
    /// sender takes it whole and keeps another app's call from the name's
    /// start, and a sender's waiting over every name is bounded
    /// (CONTRIBUTING §12; the brief sessionactivation, item 2; the review
    /// of 2026-12-26, finding 2). Technique: boundary value analysis, at
    /// each share and one past it. Oracle: `dbus-broker`'s
    /// `user_charge_check`, `(n + 1) * (h + 1) - h <= left`, worked by hand
    /// for [`QUEUED`]; the connection's outbox budget.
    #[test]
    fn a_name_s_queue_is_shared_among_its_senders_and_a_sender_s_waiting_bounded() {
        let mut activations = Activations::new(QUEUED);
        let limits = Limits::session();
        let past = |activations: &mut Activations, name: &str, sender: u64| {
            activations
                .wait(name, call(sender, 9999, 1), &Limits::session())
                .map_err(|refused| refused.0)
        };
        // A lone sender: half of the queue, 2 * 512 - 0 <= 1 024.
        fill(&mut activations, "org.example.A", 1, 512);
        assert_eq!(past(&mut activations, "org.example.A", 1), Err(Full::Name));
        // A second: a third of what the first left, 3 * 170 <= 512.
        fill(&mut activations, "org.example.A", 2, 170);
        assert_eq!(past(&mut activations, "org.example.A", 2), Err(Full::Name));
        // A third: a quarter of what both left, 4 * 85 <= 342; the first
        // still at its share's end.
        fill(&mut activations, "org.example.A", 3, 85);
        assert_eq!(past(&mut activations, "org.example.A", 3), Err(Full::Name));
        assert_eq!(past(&mut activations, "org.example.A", 1), Err(Full::Name));
        // Another name is a queue of its own.
        assert_eq!(past(&mut activations, "org.example.B", 1), Ok(()));
        // A sender gone gives its share back to the others.
        activations.gone(PeerId::new(1));
        fill(&mut activations, "org.example.A", 2, 1);
        // A sender's budget, over every name: a request takes a frame's
        // count, and the last byte of the budget is the bound.
        let mut activations = Activations::new(QUEUED);
        let room = limits.outbox_bytes - 2 * FRAME_COST;
        activations
            .wait("org.example.A", call(1, 1, room), &limits)
            .expect("the budget less a request");
        activations
            .wait(
                "org.example.B",
                Waiting::Request {
                    sender: PeerId::new(1),
                    serial: NonZeroU32::MIN,
                    reply: None,
                },
                &limits,
            )
            .expect("a request in the last of it");
        assert_eq!(
            activations
                .wait("org.example.C", call(1, 2, 1), &limits)
                .map_err(|refused| refused.0),
            Err(Full::Sender)
        );
        assert_eq!(
            activations
                .wait("org.example.C", call(2, 2, 1), &limits)
                .map_err(|refused| refused.0),
            Ok(()),
            "another sender has a budget of its own"
        );
        // What ended gives its budget back.
        assert_eq!(activations.owned("org.example.A").len(), 1);
        activations
            .wait("org.example.C", call(1, 3, room), &limits)
            .expect("the budget given back");
        assert!(
            Full::Name
                .text("o.A")
                .starts_with("the sender has its share of the 1024 messages")
        );
        assert!(Full::Sender.text("o.A").contains("o.A among them"));
    }

    /// Requirement: a start that does not end in [`PATIENCE`] is refused,
    /// counted from the first look at the clock after it began (dbus-daemon
    /// 1.16's `service_start_timeout`). Technique: boundary value analysis
    /// on the deadline. Oracle: [`PATIENCE`].
    #[test]
    fn a_start_past_its_patience_ends_and_one_within_it_waits() {
        let mut activations = Activations::new(QUEUED);
        let limits = Limits::session();
        activations
            .wait("org.example.A", call(1, 1, 1), &limits)
            .expect("waits");
        let now = Instant::now();
        let (ended, next) = activations.expire(now);
        assert!(ended.is_empty());
        assert_eq!(next, Some(PATIENCE));
        let (ended, next) =
            activations.expire(now + PATIENCE.saturating_sub(Duration::from_millis(1)));
        assert!(ended.is_empty());
        assert_eq!(next, Some(Duration::from_millis(1)));
        let (ended, next) = activations.expire(now + PATIENCE);
        assert_eq!(next, None);
        let [(name, waiting)] = &ended[..] else {
            panic!("one name past its patience: {ended:?}")
        };
        assert_eq!((name.as_str(), waiting.len()), ("org.example.A", 1));
        assert!(!activations.is_starting("org.example.A"));
    }

    /// One step of the property's state machine.
    #[derive(Debug, Clone)]
    enum Step {
        Wait { name: u8, sender: u8, request: bool },
        Asked,
        Answered(u8),
        Owned(u8),
        Failed(u8),
        Gone(u8),
        Expire(u8),
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            4 => (0..3_u8, 0..3_u8, any::<bool>())
                .prop_map(|(name, sender, request)| Step::Wait { name, sender, request }),
            1 => Just(Step::Asked),
            1 => (0..3_u8).prop_map(Step::Answered),
            1 => (0..3_u8).prop_map(Step::Owned),
            1 => (0..3_u8).prop_map(Step::Failed),
            1 => (0..3_u8).prop_map(Step::Gone),
            1 => (0..200_u8).prop_map(Step::Expire),
        ]
    }

    /// The names the property waits for.
    const NAMES: [&str; 3] = ["org.example.A", "org.example.B", "org.example.C"];

    /// The property's bound on one name's queue: small, for each sender's
    /// share of it to be reached.
    const SMALL_QUEUE: usize = 8;

    /// A waiting thing of the model: its name and sender, and how it
    /// ended.
    #[derive(Debug)]
    struct Modelled {
        name: u8,
        sender: u8,
        cost: Cost,
        end: Option<&'static str>,
    }

    /// The model of every queue and start, against which the property
    /// judges the queues.
    #[derive(Debug, Default)]
    struct Model {
        waiting: BTreeMap<u32, Modelled>,
        /// Each name whose queue is open, and whether it was asked for.
        queues: BTreeMap<u8, bool>,
        in_flight: std::collections::BTreeSet<u8>,
    }

    impl Model {
        /// The numbers of what waits for `name`, in order.
        fn open(&self, name: u8) -> Vec<u32> {
            self.waiting
                .iter()
                .filter(|(_, each)| each.name == name && each.end.is_none())
                .map(|(number, _)| *number)
                .collect()
        }

        /// `waiting`, ended `how`, is all that waited for `name`, in order:
        /// marked, and the queue closed.
        fn ended(
            &mut self,
            name: u8,
            waiting: &[Waiting],
            how: &'static str,
        ) -> Result<(), TestCaseError> {
            let numbers: Vec<u32> = waiting.iter().map(serial).collect();
            prop_assert_eq!(
                &numbers,
                &self.open(name),
                "all of {} in order",
                NAMES[usize::from(name)]
            );
            for number in numbers {
                if let Some(each) = self.waiting.get_mut(&number) {
                    each.end = Some(how);
                }
            }
            self.queues.remove(&name);
            Ok(())
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: every message and request that waits for a name is
        /// delivered once to that name's owner, or refused once, or dropped
        /// with its sender -- never two of these, never lost, and in the
        /// order it came; a name is asked once a queue and never while its
        /// start is in flight; each bound refuses exactly what passes it
        /// (decision 0228, amended 2026-12-26). Technique: property, a state
        /// machine over unowned, asked, answered, owned and failed, senders
        /// leaving and the clock, with bounds small enough to be reached.
        /// Oracle: a model of the queues, the starts in flight and each
        /// sender's budget.
        #[test]
        fn every_waiting_thing_ends_exactly_once_in_order(steps in proptest::collection::vec(step(), 0..80)) {
            let mut activations = Activations::new(SMALL_QUEUE);
            // Room for three calls of a byte, or more requests.
            let limits = Limits { outbox_bytes: 3 * (1 + FRAME_COST), ..Limits::session() };
            let start = Instant::now();
            let mut model = Model::default();
            let mut next = 1_u32;
            for step in steps {
                match step {
                    Step::Wait { name, sender, request } => {
                        let waiting = if request {
                            Waiting::Request {
                                sender: PeerId::new(u64::from(sender)),
                                serial: NonZeroU32::new(next).expect("from one"),
                                reply: None,
                            }
                        } else {
                            call(u64::from(sender), next, 1)
                        };
                        let cost = waiting.cost();
                        let held = model
                            .waiting
                            .values()
                            .filter(|each| each.sender == sender && each.end.is_none())
                            .fold(cost, |held, each| held.add(each.cost));
                        // The name's queue, shared as `dbus-broker` shares:
                        // `(n + 1) * (h + 1) - h <= left`.
                        let open = model.open(name);
                        let mut held_by: BTreeMap<u8, usize> = BTreeMap::new();
                        for each in open.iter().filter_map(|number| model.waiting.get(number)) {
                            *held_by.entry(each.sender).or_default() += 1;
                        }
                        let mine = held_by.get(&sender).copied().unwrap_or_default();
                        let members = held_by.len() + usize::from(mine == 0);
                        let fair = (members + 1) * (mine + 1) - mine
                            <= SMALL_QUEUE - open.len();
                        let expected = if !held.within(&limits) {
                            Err(Full::Sender)
                        } else if !fair {
                            Err(Full::Name)
                        } else {
                            Ok(())
                        };
                        let came = activations
                            .wait(NAMES[usize::from(name)], waiting, &limits)
                            .map_err(|refused| refused.0);
                        prop_assert_eq!(&came, &expected);
                        if came.is_ok() {
                            model.waiting.insert(next, Modelled { name, sender, cost, end: None });
                            model.queues.entry(name).or_insert(false);
                        }
                        next += 1;
                    }
                    Step::Asked => {
                        let expected: Vec<&str> = model
                            .queues
                            .iter()
                            .filter(|(name, asked)| !**asked && !model.in_flight.contains(*name))
                            .map(|(name, _)| NAMES[usize::from(*name)])
                            .collect();
                        prop_assert_eq!(activations.asked(), expected);
                        for (name, asked) in &mut model.queues {
                            if !*asked && model.in_flight.insert(*name) {
                                *asked = true;
                            }
                        }
                    }
                    Step::Answered(name) => {
                        activations.answered(NAMES[usize::from(name)]);
                        model.in_flight.remove(&name);
                    }
                    Step::Owned(name) => {
                        let waiting = activations.owned(NAMES[usize::from(name)]);
                        model.ended(name, &waiting, "delivered")?;
                    }
                    Step::Failed(name) => {
                        let waiting = activations.failed(NAMES[usize::from(name)]);
                        model.in_flight.remove(&name);
                        if model.queues.get(&name) == Some(&true) {
                            model.ended(name, &waiting, "refused")?;
                        } else {
                            prop_assert!(waiting.is_empty(), "a start not its queue's ends nothing");
                        }
                    }
                    Step::Gone(sender) => {
                        activations.gone(PeerId::new(u64::from(sender)));
                        for each in model.waiting.values_mut() {
                            if each.sender == sender && each.end.is_none() {
                                each.end = Some("dropped");
                            }
                        }
                        let open: Vec<u8> = model.queues.keys().copied().collect();
                        for name in open {
                            if model.queues.get(&name) == Some(&false) && model.open(name).is_empty() {
                                model.queues.remove(&name);
                            }
                        }
                    }
                    Step::Expire(seconds) => {
                        let (past, _) = activations.expire(start + Duration::from_secs(u64::from(seconds)));
                        for (name, waiting) in past {
                            let index = NAMES.iter().position(|each| *each == name).expect("a name of the model");
                            model.ended(u8::try_from(index).expect("three names"), &waiting, "refused")?;
                        }
                    }
                }
                for (index, name) in NAMES.into_iter().enumerate() {
                    let index = u8::try_from(index).expect("three names");
                    prop_assert_eq!(activations.is_starting(name), model.queues.contains_key(&index));
                }
            }
            for (index, name) in NAMES.into_iter().enumerate() {
                let waiting = activations.owned(name);
                model.ended(u8::try_from(index).expect("three names"), &waiting, "delivered")?;
            }
            prop_assert!(model.waiting.values().all(|each| each.end.is_some()), "every one ended: {:?}", model.waiting);
        }
    }
}

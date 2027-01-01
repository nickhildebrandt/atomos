// SPDX-License-Identifier: Apache-2.0

//! The tests of what waits for a start: the queue and its shares on
//! their own, then the broker driven without a socket.

#![cfg(test)]

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use atomos_dbus::message::Message;
use proptest::prelude::*;

use super::{Activations, Full, PATIENCE, QUEUED, Waiting};
use crate::broker::outbox::{Cost, Measure};
use crate::broker::principal::{Place, Principal};
use crate::broker::{FRAME_COST, Limits, PeerId};

/// The connection numbered `connection`, of `user` and no unit: a place
/// of its own.
fn of(user: u32, connection: u64) -> Principal {
    Principal {
        user,
        place: Place::Alone(PeerId::new(connection)),
        connection: PeerId::new(connection),
    }
}

/// A call numbered `number` -- its member says it -- from `sender`,
/// costing `bytes`.
fn call(sender: &Principal, number: u32, bytes: usize) -> Waiting {
    let message = Message::method_call("/x", &format!("M{number}"))
        .and_then(|call| call.with_destination("org.example.A"))
        .expect("a call");
    Waiting::Message {
        sender: sender.clone(),
        message,
        cost: Cost::of(bytes, 0),
        held: None,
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
                .wait("org.example.A", call(&of(1, 1), serial, 10), &limits)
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
        .wait("org.example.A", call(&of(1, 1), 4, 10), &limits)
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

/// Calls of `sender` put in `name`'s queue until one is refused: how
/// many were taken, and that the one past them was refused for the
/// name's share.
fn filled(activations: &mut Activations, name: &str, sender: &Principal) -> usize {
    let limits = Limits::session();
    let mut taken = 0;
    loop {
        let number = u32::try_from(taken).expect("a number");
        match activations.wait(name, call(sender, number, 1), &limits) {
            Ok(()) => taken += 1,
            Err(refused) => {
                assert_eq!(refused.0, Full::Name);
                return taken;
            }
        }
    }
}

/// Requirement: what waits for a name's start counts to the principal
/// that sent it -- its user, its place within the user, its connection
/// --, so that no user, however many connections it opens, takes a
/// name's whole queue and keeps another user's call from the name's
/// start; and what a principal has waiting over every name is held to
/// its share of a connection's outbox budget (CONTRIBUTING §12; the
/// brief sessionactivation, item 2; decision 0240, amended 2026-12-26;
/// the coordinator, 2026-12-27). Technique: boundary value analysis,
/// each share filled to its last and one past it, one user's ten
/// connections against a second user's one. Oracle: decision 0240's
/// rule per level, worked by hand for [`QUEUED`] -- a lone sender
/// `1024 / 2 / 2 = 256`; the second user `(1024 - 462) / 3 / 2 = 93`.
#[test]
fn what_waits_for_a_start_counts_to_the_principal_that_sent_it() {
    let mut activations = Activations::new(QUEUED);
    let limits = Limits::session();
    // A lone sender: half the queue for its user, half of that for its
    // place, all of that for the connection.
    assert_eq!(filled(&mut activations, "org.example.A", &of(1, 1)), 256);
    // Nine more connections of the same user, each a place of its own:
    // each a share of what its user may hold, the user never past its
    // half.
    let more: Vec<usize> = (2..=10)
        .map(|connection| filled(&mut activations, "org.example.A", &of(1, connection)))
        .collect();
    assert_eq!(more, [85, 42, 25, 17, 12, 9, 7, 5, 4]);
    assert_eq!(256 + more.iter().sum::<usize>(), 462);
    // A second user still has its share of what the first left.
    assert_eq!(filled(&mut activations, "org.example.A", &of(2, 20)), 93);
    // Another name is a queue of its own.
    activations
        .wait("org.example.B", call(&of(1, 1), 1, 1), &limits)
        .expect("a queue of its own");
    // A sender gone gives its share back to the others.
    activations.gone(PeerId::new(1));
    assert_eq!(filled(&mut activations, "org.example.A", &of(2, 20)), 43);
    // A principal's budget, over every name: a lone one a quarter of a
    // connection's outbox budget, a request a frame's count, and the
    // last byte of it the bound.
    let mut activations = Activations::new(QUEUED);
    let room = limits.outbox_bytes / 4 - 2 * FRAME_COST;
    activations
        .wait("org.example.A", call(&of(1, 1), 1, room), &limits)
        .expect("the budget less a request");
    activations
        .wait(
            "org.example.B",
            Waiting::Request {
                sender: of(1, 1),
                serial: NonZeroU32::MIN,
                reply: None,
            },
            &limits,
        )
        .expect("a request in the last of it");
    assert_eq!(
        activations
            .wait("org.example.C", call(&of(1, 1), 2, 1), &limits)
            .map_err(|refused| refused.0),
        Err(Full::Sender)
    );
    assert_eq!(
        activations
            .wait("org.example.C", call(&of(2, 2), 2, 1), &limits)
            .map_err(|refused| refused.0),
        Ok(()),
        "another user has a share of its own"
    );
    // What ended gives its budget back.
    assert_eq!(activations.owned("org.example.A").len(), 1);
    assert_eq!(activations.owned("org.example.C").len(), 1);
    activations
        .wait("org.example.C", call(&of(1, 1), 3, room), &limits)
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
        .wait("org.example.A", call(&of(1, 1), 1, 1), &limits)
        .expect("waits");
    let now = Instant::now();
    let (ended, next) = activations.expire(now);
    assert!(ended.is_empty());
    assert_eq!(next, Some(PATIENCE));
    let (ended, next) = activations.expire(now + PATIENCE.saturating_sub(Duration::from_millis(1)));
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

/// The principal of the property's sender `sender`: the first two of
/// one user, the third of another, each of no unit.
fn sender_of(sender: u8) -> Principal {
    of(if sender < 2 { 1 } else { 2 }, u64::from(sender))
}

/// Whether `claimant` may add `cost` to what `held` holds of `room`,
/// worked from the list itself: at each level -- users, the places
/// within the claimant's user, the connections within its place --
/// the members holding anything and the claimant, what the others
/// hold, and the most it may hold (decision 0240, amended 2026-12-26).
fn ruled<C: Measure + std::fmt::Debug>(
    held: &[(Principal, C)],
    claimant: &Principal,
    cost: C,
    room: C,
) -> bool {
    let total = |pick: &dyn Fn(&Principal) -> bool| {
        held.iter()
            .filter(|(each, _)| pick(each))
            .fold(C::default(), |sum, (_, cost)| sum.plus(*cost))
    };
    let members = |pick: &dyn Fn(&Principal) -> bool, key: &dyn Fn(&Principal) -> String| {
        let mut keys: Vec<String> = held
            .iter()
            .filter(|(each, cost)| pick(each) && !cost.none())
            .map(|(each, _)| key(each))
            .collect();
        keys.push(key(claimant));
        keys.sort();
        keys.dedup();
        keys.len()
    };
    let all = total(&|_| true);
    let user = total(&|each| each.user == claimant.user);
    let place = total(&|each| each.user == claimant.user && each.place == claimant.place);
    let own = total(&|each| each.connection == claimant.connection);
    let of_user = room.part(
        all.minus(user),
        members(&|_| true, &|each| each.user.to_string()),
        false,
    );
    let of_place = of_user.part(
        user.minus(place),
        members(&|each| each.user == claimant.user, &|each| {
            format!("{:?}", each.place)
        }),
        false,
    );
    let of_own = of_place.part(
        place.minus(own),
        members(
            &|each| each.user == claimant.user && each.place == claimant.place,
            &|each| format!("{:?}", each.connection),
        ),
        true,
    );
    user.plus(cost).within_bound(of_user)
        && place.plus(cost).within_bound(of_place)
        && own.plus(cost).within_bound(of_own)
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
        // Room for three calls of a byte, or more requests, for a lone
        // principal: a quarter of the budget.
        let limits = Limits { outbox_bytes: 4 * 3 * (1 + FRAME_COST), ..Limits::session() };
        let start = Instant::now();
        let mut model = Model::default();
        let mut next = 1_u32;
        for step in steps {
            match step {
                Step::Wait { name, sender, request } => {
                    let waiting = if request {
                        Waiting::Request {
                            sender: sender_of(sender),
                            serial: NonZeroU32::new(next).expect("from one"),
                            reply: None,
                        }
                    } else {
                        call(&sender_of(sender), next, 1)
                    };
                    let cost = waiting.cost();
                    let principal = sender_of(sender);
                    // What each principal has waiting over every name,
                    // and what waits for this name, each by the rule
                    // of decision 0240 worked level by level.
                    let open_everywhere: Vec<(Principal, Cost)> = model
                        .waiting
                        .values()
                        .filter(|each| each.end.is_none())
                        .map(|each| (sender_of(each.sender), each.cost))
                        .collect();
                    let open_here: Vec<(Principal, usize)> = model
                        .open(name)
                        .iter()
                        .filter_map(|number| model.waiting.get(number))
                        .map(|each| (sender_of(each.sender), 1))
                        .collect();
                    let expected = if !ruled(&open_everywhere, &principal, cost, Cost::budget(&limits)) {
                        Err(Full::Sender)
                    } else if !ruled(&open_here, &principal, 1, SMALL_QUEUE) {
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

mod driven {
    //! The broker's activation driven without a socket: what waits for an
    //! activatable name nobody owns, its start answered, failed or past its
    //! patience, and what may not start a name (decision 0228, amended
    //! 2026-12-26).

    use std::num::NonZeroU32;
    use std::time::{Duration, Instant};

    use atomos_dbus::message::{Flags, Kind, Message};
    use atomos_dbus::names::ErrorName;
    use atomos_dbus::specified::{self, BUS, MONITORING};
    use atomos_dbus::value::Value;
    use atomos_namespace::{ReverseDomainName, Standard};

    use crate::broker::tests::{
        Bus, asking_with_fds, bus_call, bus_call_of, call_to, call_with_fds, error, first_text,
        member, number, signal, texts,
    };
    use crate::broker::{FRAME_COST, Failed, Limits, Monitoring, PeerId};

    /// `name` as systemd's answer to a start carries it: read off the
    /// wire, as the launcher reads it, to be relayed.
    fn from_systemd(name: ReverseDomainName) -> ErrorName {
        let answer = Message::error_to(":1.1", NonZeroU32::MIN, name, "refused").expect("an error");
        Message::read(&answer.encode(NonZeroU32::MIN).expect("written"))
            .expect("read")
            .error_name()
            .cloned()
            .expect("its name")
    }

    /// A bus that may start `org.example.Started`, `org.example.Other`
    /// and `org.example.Slow`.
    fn activating() -> Bus {
        let mut bus = Bus::new(Monitoring::Permitted);
        let mut options = bus.broker.options().clone();
        options.activatable = [
            "org.example.Started",
            "org.example.Other",
            "org.example.Slow",
        ]
        .map(str::to_owned)
        .into();
        bus.broker.configure(options);
        bus
    }

    /// Requirement: a message to an activatable name nobody owns waits for
    /// its owner, the name asked to be started once, and the owner is handed
    /// what waited in order, before its `RequestName` is answered, as
    /// `dbus-broker` hands it (the D-Bus Specification's activation;
    /// decision 0228, amended 2026-12-26). Technique: state transition,
    /// unowned to starting to owned. Oracle: the specification; `StartServiceByName`'s
    /// `DBUS_START_REPLY_SUCCESS` (1) and `ALREADY_RUNNING` (2).
    #[test]
    fn what_waits_for_an_activatable_name_goes_to_its_owner_in_order() {
        let mut bus = activating();
        let asker = bus.join(1000);
        let starter = bus.join(1001);
        let service = bus.join(1002);
        assert_eq!(
            texts(&bus.ask(asker, "ListActivatableNames", Vec::new())),
            [
                BUS.word(),
                "org.example.Other",
                "org.example.Slow",
                "org.example.Started"
            ]
        );
        let first = bus
            .send(asker, call_to("org.example.Started", "First"))
            .expect("sent");
        let second = bus
            .send(asker, call_to("org.example.Started", "Second"))
            .expect("sent");
        let requested = bus
            .send(
                starter,
                bus_call(
                    "StartServiceByName",
                    vec!["org.example.Started".into(), Value::Uint32(0)],
                ),
            )
            .expect("sent");
        // A request that asks no answer waits as well, and is answered by
        // none.
        bus.send(
            starter,
            bus_call(
                "StartServiceByName",
                vec!["org.example.Started".into(), Value::Uint32(0)],
            )
            .with_flags(Flags::NO_REPLY_EXPECTED),
        )
        .expect("sent");
        assert!(
            bus.take(asker).is_empty() && bus.take(starter).is_empty(),
            "they wait"
        );
        assert_eq!(bus.broker.activations_asked(), ["org.example.Started"]);
        assert!(bus.broker.activations_asked().is_empty(), "asked once");
        bus.send(
            service,
            bus_call(
                "RequestName",
                vec!["org.example.Started".into(), Value::Uint32(0)],
            ),
        )
        .expect("sent");
        let arrived: Vec<(String, Option<NonZeroU32>)> = bus
            .take(service)
            .iter()
            .map(|message| (member(message), message.serial()))
            .collect();
        assert_eq!(arrived[0].0, "NameAcquired");
        assert_eq!(
            arrived[1..3],
            [
                ("First".to_owned(), Some(first)),
                ("Second".to_owned(), Some(second)),
            ]
        );
        assert_eq!(arrived.len(), 4, "the request's answer last: {arrived:?}");
        let answers = bus.take(starter);
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].reply_serial(), Some(requested));
        assert_eq!(number(&answers[0]), 1);
        // Owned now: a request is answered at once, a call goes straight.
        assert_eq!(
            number(&bus.ask(
                starter,
                "StartServiceByName",
                vec!["org.example.Started".into(), Value::Uint32(7)]
            )),
            2
        );
        // A request without its flags is no request.
        assert_eq!(
            error(&bus.ask(
                starter,
                "StartServiceByName",
                vec!["org.example.Started".into()]
            )),
            "org.freedesktop.DBus.Error.InvalidArgs"
        );
        bus.send(asker, call_to("org.example.Started", "Third"))
            .expect("sent");
        assert_eq!(member(&bus.take(service)[0]), "Third");
        assert_eq!(bus.broker.activations_asked(), Vec::<String>::new());
    }

    /// Requirement: a start that failed answers every call and request that
    /// waited with the one error that says why, a signal answered by
    /// nothing, each seen by a monitor; and what a sender that left had
    /// waiting goes to nobody (decision 0228, amended 2026-12-26).
    /// Technique: state transition, starting to failed. Oracle: the error
    /// the launcher names.
    #[test]
    fn a_start_that_fails_answers_what_waited_with_why() {
        let mut bus = activating();
        let asker = bus.join(1000);
        let leaver = bus.join(1001);
        let monitor = bus.join(1000);
        bus.send(
            monitor,
            bus_call_of(
                MONITORING,
                "BecomeMonitor",
                vec![
                    Value::Array(
                        atomos_dbus::value::Array::new(
                            atomos_dbus::signature::Type::String,
                            Vec::new(),
                        )
                        .expect("rules"),
                    ),
                    Value::Uint32(0),
                ],
            ),
        )
        .expect("sent");
        bus.take(monitor);
        let serial = bus
            .send(asker, call_to("org.example.Other", "Get"))
            .expect("sent");
        let said = bus
            .send(
                asker,
                signal("Said", Vec::new())
                    .with_destination("org.example.Other")
                    .expect("a signal"),
            )
            .expect("sent");
        bus.send(
            asker,
            bus_call(
                "StartServiceByName",
                vec!["org.example.Other".into(), Value::Uint32(0)],
            )
            .with_flags(Flags::NO_REPLY_EXPECTED),
        )
        .expect("sent");
        bus.send(leaver, call_to("org.example.Other", "Get"))
            .expect("sent");
        bus.broker.hang_up(leaver);
        assert_eq!(bus.broker.activations_asked(), ["org.example.Other"]);
        bus.take(monitor);
        bus.broker.activation_failed(
            "org.example.Other",
            &Failed::Relayed(from_systemd(ReverseDomainName::standard(
                Standard::FreeDesktop,
                "org.freedesktop.systemd1.NoSuchUnit",
            ))),
            "Unit other@1000.service not found.",
        );
        // A monitor sees what waited -- the call, with the error it is
        // answered with, and the signal answered by nothing -- as it sees
        // what is refused at once.
        let seen = bus.take(monitor);
        assert_eq!(
            seen.iter()
                .map(|message| (message.kind(), message.serial(), message.reply_serial()))
                .collect::<Vec<_>>()[..],
            [
                (Kind::MethodCall, Some(serial), None),
                (Kind::Error, seen[1].serial(), Some(serial)),
                (Kind::Signal, Some(said), None),
            ],
            "{seen:?}"
        );
        let refused = bus.take(asker);
        assert_eq!(
            refused.len(),
            1,
            "one answer, to the call alone: {refused:?}"
        );
        assert_eq!(refused[0].reply_serial(), Some(serial));
        assert_eq!(error(&refused[0]), "org.freedesktop.systemd1.NoSuchUnit");
        assert_eq!(
            first_text(&refused[0]),
            "Unit other@1000.service not found."
        );
        // A failure of a name nothing waits for is passed over.
        bus.broker.activation_failed(
            "org.example.Other",
            &Failed::Coined(specified::SPAWN_FAILED),
            "x",
        );
        assert!(bus.take(asker).is_empty());
    }

    /// Requirement: a start that takes longer than its patience answers
    /// every request that waited `TimedOut` (decision 0228, amended
    /// 2026-12-26). Technique: boundary value analysis on the deadline.
    /// Oracle: `dbus-daemon` 1.16's `service_start_timeout` and its
    /// `TimedOut`.
    #[test]
    fn a_start_that_takes_too_long_answers_what_waited_timed_out() {
        let mut bus = activating();
        let asker = bus.join(1000);
        let requested = bus
            .send(
                asker,
                bus_call(
                    "StartServiceByName",
                    vec!["org.example.Slow".into(), Value::Uint32(0)],
                ),
            )
            .expect("sent");
        assert_eq!(bus.broker.activations_asked(), ["org.example.Slow"]);
        let now = Instant::now();
        assert_eq!(
            bus.broker.expire(now),
            Some(crate::broker::ACTIVATION_PATIENCE)
        );
        assert_eq!(
            bus.broker.expire(
                now + crate::broker::ACTIVATION_PATIENCE.saturating_sub(Duration::from_millis(1))
            ),
            Some(Duration::from_millis(1))
        );
        assert!(bus.take(asker).is_empty());
        assert_eq!(
            bus.broker.expire(now + crate::broker::ACTIVATION_PATIENCE),
            None
        );
        let timed_out = bus.take(asker);
        assert_eq!(timed_out[0].reply_serial(), Some(requested));
        assert_eq!(error(&timed_out[0]), "org.freedesktop.DBus.Error.TimedOut");
        assert_eq!(
            first_text(&timed_out[0]),
            "the name org.example.Slow was not taken within 120 s of its start"
        );
    }

    /// Requirement: a message that asks that nothing be started, a name the
    /// bus may not start, and the activation environment are answered as
    /// both references answer them, but the environment, which no caller
    /// changes (decision 0228, amended 2026-12-26). Technique:
    /// equivalence partitioning. Oracle: `dbus-daemon` 1.16 and
    /// `dbus-broker` 37 (`NameHasNoOwner` for `NO_AUTO_START`,
    /// `ServiceUnknown` for a name no service file names).
    #[test]
    fn what_may_not_start_a_name_is_refused_as_the_references_refuse_it() {
        let mut bus = activating();
        let asker = bus.join(1000);
        for name in ["org.example.Started", "org.example.Unlisted"] {
            bus.send(asker, call_to(name, "Get").with_flags(Flags::NO_AUTO_START))
                .expect("sent");
            assert_eq!(
                error(&bus.take(asker)[0]),
                "org.freedesktop.DBus.Error.NameHasNoOwner",
                "{name}"
            );
        }
        assert_eq!(bus.broker.activations_asked(), Vec::<String>::new());
        let unknown = bus.ask(
            asker,
            "StartServiceByName",
            vec!["org.example.Unlisted".into(), Value::Uint32(0)],
        );
        assert_eq!(error(&unknown), "org.freedesktop.DBus.Error.ServiceUnknown");
        assert_eq!(
            first_text(&unknown),
            "the name \"org.example.Unlisted\" is not activatable: no service file of the bus names it"
        );
        let environment = bus.ask(
            asker,
            "UpdateActivationEnvironment",
            vec![Value::Array(
                atomos_dbus::value::Array::dictionary(
                    atomos_dbus::signature::Type::String,
                    atomos_dbus::signature::Type::String,
                    vec![("PATH".into(), "/tmp".into())],
                )
                .expect("a dictionary"),
            )],
        );
        assert_eq!(
            error(&environment),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
        assert_eq!(bus.broker.refused().len(), 1, "said in the journal");
    }

    /// Requirement: nothing starts the accessibility bus -- no image
    /// carries `org.a11y.Bus`'s service file --, and an ask for its
    /// address, while nobody owns the name, is refused at once and quietly:
    /// answered `ServiceUnknown` in the round it came, never waited for, no
    /// start asked, nothing said in the journal (the owner, 2026-12-26,
    /// relayed by the coordinator: atomos's own interface library comes
    /// without accessibility services). No program of a session asks it:
    /// GTK and Chromium ask whoever owns the name and trust the answer, so
    /// every unit of a session is started with `GTK_A11Y=none` and
    /// `ACCESSIBILITY_ENABLED=0` (accessbusclosed, attack-r62-1,
    /// 2027-01-01); the name kept from every connection is 06-buslauncher's.
    /// Technique: scenario, GTK's ask as it makes it (`GetAddress`, and a
    /// start of the name). Oracle: `dbus-daemon` 1.16's `ServiceUnknown`
    /// for a name no service file names.
    #[test]
    fn an_ask_for_the_accessibility_bus_is_refused_at_once_and_quietly() {
        let mut bus = activating();
        let asker = bus.join(1000);
        let serial = bus
            .send(asker, call_to("org.a11y.Bus", "GetAddress"))
            .expect("sent");
        let answered = bus.take(asker);
        assert_eq!(answered.len(), 1, "answered in the round it came");
        assert_eq!(answered[0].reply_serial(), Some(serial));
        assert_eq!(
            error(&answered[0]),
            "org.freedesktop.DBus.Error.ServiceUnknown"
        );
        let started = bus.ask(
            asker,
            "StartServiceByName",
            vec!["org.a11y.Bus".into(), Value::Uint32(0)],
        );
        assert_eq!(error(&started), "org.freedesktop.DBus.Error.ServiceUnknown");
        assert_eq!(bus.broker.activations_asked(), Vec::<String>::new());
        assert_eq!(bus.broker.refused(), Vec::new(), "nothing said");
    }

    /// Requirement: what waits for names is bounded per name and per
    /// principal, refused `LimitsExceeded` past either, and no connection
    /// takes a name's whole queue: another's call still waits for the
    /// name's start (CONTRIBUTING §12; the brief sessionactivation, item 2;
    /// the review of 2026-12-26, finding 2; decision 0240, amended
    /// 2026-12-26). Technique: boundary value analysis. Oracle: a lone
    /// sender's quarter of `ACTIVATION_QUEUED` -- half for its user, half
    /// of that for its place --, as `dbus-broker`'s `user_charge_check`
    /// shares at each level, and its quarter of an outbox budget.
    #[test]
    fn what_waits_for_a_name_is_bounded_and_refused_past_its_bound() {
        let mut bus = activating();
        let asker = bus.join(1000);
        let other = bus.join(1001);
        for _ in 0..crate::broker::ACTIVATION_QUEUED / 4 {
            bus.send(asker, call_to("org.example.Started", "Get"))
                .expect("sent");
        }
        assert!(bus.take(asker).is_empty());
        bus.send(asker, call_to("org.example.Started", "Get"))
            .expect("sent");
        let refused = bus.take(asker);
        assert_eq!(
            error(&refused[0]),
            "org.freedesktop.DBus.Error.LimitsExceeded"
        );
        assert!(
            first_text(&refused[0]).starts_with("the sender has its share of the 1024 messages")
        );
        let request = bus.ask(
            asker,
            "StartServiceByName",
            vec!["org.example.Started".into(), Value::Uint32(0)],
        );
        assert_eq!(error(&request), "org.freedesktop.DBus.Error.LimitsExceeded");
        // Another connection's call still waits for the name's start.
        bus.send(other, call_to("org.example.Started", "Get"))
            .expect("sent");
        assert!(bus.take(other).is_empty(), "it waits");
        // A principal's waiting, over every name, is held to its share of
        // an outbox budget, a lone one a quarter: two calls fit it, and a
        // third, half as long again, does not.
        let long = |name: &str| {
            call_to(name, "Get")
                .with_body(vec!["x".repeat(150).into()])
                .expect("a call")
        };
        let length = long("org.example.A")
            .with_sender(":1.1")
            .and_then(|call| call.encode(NonZeroU32::MIN))
            .expect("written")
            .len();
        let mut bus = Bus::limited(
            Monitoring::Refused,
            Limits {
                outbox_bytes: 4 * (2 * (length + FRAME_COST) + length / 2),
                ..Limits::default()
            },
        );
        let mut options = bus.broker.options().clone();
        options.activatable = ["org.example.A", "org.example.B"].map(str::to_owned).into();
        bus.broker.configure(options);
        let asker = bus.join(1000);
        assert_eq!(asker.unique_name(), ":1.1");
        bus.send(asker, long("org.example.A")).expect("sent");
        bus.send(asker, long("org.example.B")).expect("sent");
        assert!(bus.take(asker).is_empty(), "two within the budget");
        bus.send(asker, long("org.example.A")).expect("sent");
        let refused = bus.take(asker);
        assert_eq!(
            error(&refused[0]),
            "org.freedesktop.DBus.Error.LimitsExceeded"
        );
        assert!(first_text(&refused[0]).contains("org.example.A among them"));
    }

    /// Requirement: a start the system's manager or polkit refuses
    /// `AccessDenied` is passed on to what waited, and is not recorded as
    /// the bus's own refusal of the caller -- the one refused was the
    /// launcher (decision 0228, amended 2026-12-26; the review of
    /// 2026-12-26, finding 5). Technique: equivalence partitioning, the
    /// error the bus records its own refusals by. Oracle: the broker's
    /// record of what it refused (`Broker::refused`), which the program
    /// writes to the journal as the bus's.
    #[test]
    fn a_start_refused_access_is_passed_on_and_not_recorded_as_the_bus_s() {
        let mut bus = activating();
        let asker = bus.join(1000);
        let serial = bus
            .send(asker, call_to("org.example.Other", "Get"))
            .expect("sent");
        assert_eq!(bus.broker.activations_asked(), ["org.example.Other"]);
        bus.broker.activation_failed(
            "org.example.Other",
            &Failed::Relayed(from_systemd(specified::ACCESS_DENIED)),
            "Interactive authentication required.",
        );
        let refused = bus.take(asker);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert_eq!(refused[0].reply_serial(), Some(serial));
        assert_eq!(
            error(&refused[0]),
            "org.freedesktop.DBus.Error.AccessDenied"
        );
        assert_eq!(bus.broker.refused(), Vec::new(), "not the bus's refusal");
    }

    /// Requirement: a message that waits for a start holds its descriptors
    /// in its sender's part of the pool, by its own user's doing: beyond
    /// it, the message is refused `LimitsExceeded`, saying why (decision
    /// 0240, amended 2026-12-28 and 2026-12-29). Technique: boundary -- the
    /// part at its last descriptor and one past it. Oracle: the share's
    /// rule, worked by hand; the answer's text.
    #[test]
    fn a_waiting_message_s_descriptors_beyond_its_sender_s_part_are_refused() {
        atomos_testkit::descriptors::room_for(400);
        // Two places' reserves and sockets, and a pool of 1 600: the
        // passer's user's share 800, its place's 400, its connection's the
        // place's whole, its own user's doing 200 of it -- 190 of which
        // another unit of its user's sent it and it has not read.
        let reserve = crate::broker::CONNECTION_DESCRIPTORS;
        let mut bus = Bus::sharing(2 * reserve + 2 + 1600);
        let mut options = bus.broker.options().clone();
        options.activatable = ["org.example.Started".to_owned()].into();
        bus.broker.configure(options);
        let passer = bus.join(1000);
        let filler = bus.join_in(1000, "filler.service");
        let (call, fds) = call_with_fds(&passer.unique_name(), "Fill", 190, 0);
        bus.broker.receive(filler, &call, fds).expect("sent");
        bus.send(passer, asking_with_fds("org.example.Started", "Fd", 10))
            .expect("sent");
        // It waits: the passer's outbox holds the frame it was sent alone.
        assert_eq!(
            bus.broker
                .outbox_of(passer)
                .map(crate::broker::Outbox::frames),
            Some(1)
        );
        bus.send(passer, asking_with_fds("org.example.Started", "Fd", 1))
            .expect("sent");
        let refused = bus.take(passer);
        assert_eq!(member(&refused[0]), "Fill");
        assert_eq!(
            error(&refused[1]),
            "org.freedesktop.DBus.Error.LimitsExceeded"
        );
        assert_eq!(
            first_text(&refused[1]),
            "the sender's user holds its share of the descriptors the bus's users share: its \
             connections' messages wait to be read or written"
        );
    }

    /// Requirement: what waits for a name's start counts to the principal
    /// that sent it, as a frame in an outbox counts to its sender: one
    /// user's ten connections take no more of a name's queue than their
    /// user's share, and leave another user's calls theirs; the
    /// descriptors a waiting call carries are held once and charged to its
    /// sender's user while it waits or until its sender leaves, and to its
    /// owner's user while the frame it becomes waits in the owner's outbox,
    /// until that frame is written (decision 0240, amended 2026-12-26 and
    /// 2026-12-28; the coordinator, 2026-12-27). Technique: boundary value analysis --
    /// each connection filled to its last call and one past it -- and
    /// state transition, waiting to delivered to written, and waiting to
    /// its sender gone. Oracle: decision 0240's rule per level, worked by
    /// hand: 256 calls for the first connection alone, 462 for the ten
    /// together, 93 for the second user's one; the bus's counts.
    #[test]
    fn what_waits_for_a_start_counts_to_the_principal_that_sent_it() {
        let mut bus = activating();
        let flooders: Vec<PeerId> = (0..10).map(|_| bus.join(1000)).collect();
        let mut waiting = Vec::new();
        for flooder in flooders {
            let mut taken = 0_usize;
            loop {
                bus.send(flooder, call_to("org.example.Started", "Get"))
                    .expect("sent");
                if let [refusal] = &bus.take(flooder)[..] {
                    assert_eq!(error(refusal), "org.freedesktop.DBus.Error.LimitsExceeded");
                    break;
                }
                taken += 1;
            }
            waiting.push(taken);
        }
        assert_eq!(waiting, [256, 85, 42, 25, 17, 12, 9, 7, 5, 4]);
        assert_eq!(waiting.iter().sum::<usize>(), 462, "below the user's half");
        let other = bus.join(1001);
        for _ in 0..93 {
            bus.send(other, call_to("org.example.Started", "Get"))
                .expect("sent");
        }
        assert!(bus.take(other).is_empty(), "the second user's share waits");
        bus.send(other, call_to("org.example.Started", "Get"))
            .expect("sent");
        assert_eq!(
            error(&bus.take(other)[0]),
            "org.freedesktop.DBus.Error.LimitsExceeded"
        );
        // Descriptors, waiting for another name: held once, and charged to
        // their sender's user while they wait.
        let passer = bus.join(1002);
        let counted = |bus: &Bus| {
            (
                bus.broker.descriptors_of(1002),
                bus.broker.descriptors_of(1003),
                bus.broker.descriptors_held(),
            )
        };
        let (own, _, all) = counted(&bus);
        let (bytes, fds) = call_with_fds("org.example.Other", "Fd", 2, 0);
        bus.broker.receive(passer, &bytes, fds).expect("waits");
        assert!(bus.take(passer).is_empty(), "it waits");
        assert_eq!(counted(&bus), (own + 2, 0, all + 2));
        // Its owner comes: handed on, charged to the owner's user once in
        // its outbox, and let go once written.
        let service = bus.join(1003);
        let (owner, all) = (bus.broker.descriptors_of(1003), all + 1);
        bus.send(
            service,
            bus_call(
                "RequestName",
                vec!["org.example.Other".into(), Value::Uint32(0)],
            ),
        )
        .expect("sent");
        assert_eq!(counted(&bus), (own, owner + 2, all + 2));
        let handed = bus.take(service);
        assert!(
            handed.iter().any(|message| member(message) == "Fd"),
            "{handed:?}"
        );
        assert_eq!(counted(&bus), (own, owner, all));
        // A sender that leaves lets go of what it had waiting.
        let (bytes, fds) = call_with_fds("org.example.Slow", "Fd", 2, 0);
        bus.broker.receive(passer, &bytes, fds).expect("waits");
        assert_eq!(counted(&bus), (own + 2, owner, all + 2));
        bus.broker.hang_up(passer);
        assert_eq!(counted(&bus), (0, owner, all - 1));
    }
}

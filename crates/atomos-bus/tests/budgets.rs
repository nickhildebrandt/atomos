// SPDX-License-Identifier: Apache-2.0

//! Each connection's budget (decision 0240): its outbox, match rules,
//! pending replies and owned names, each with a breaker -- a connection
//! that goes over and what it is answered, a sender beyond its share of a
//! receiver's outbox, a reply with no room, and a reader that does not
//! drain and its end -- and a property that no run of messages grows what
//! a connection holds past its budget. The breakers of QA's findings that
//! an outbox grew without bound and match rules had no cap, and of the
//! review's that one connection could end another by filling its outbox.

mod common;

use std::os::fd::{AsRawFd as _, OwnedFd};
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_bus::broker::{
    Credentials, Ending, FRAME_COST, LONGEST_MATCH_RULE, Limits, PeerId, Usage,
};
use atomos_bus_policy::{Ownership, Unlisted};
use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::MONITORING;
use atomos_dbus::value::{Array, Value};
use proptest::prelude::{prop_assert, proptest};
use proptest::sample::select;

use common::driven::{Driven, bus_call, call_to, error, member, number, signal};

/// Budgets small enough for a test to reach.
const SMALL: Limits = Limits {
    outbox_bytes: 4096,
    outbox_fds: 2,
    match_rules: 3,
    pending_replies: 2,
    names: 2,
    stall: Duration::from_secs(10),
    connections: 256,
    longest_message: 1 << 20,
};

/// What a call beyond its sender's share is refused with.
const SHARE: &str = "the sender's share of the destination's outbox is full: the destination has not \
                     read what the sender sent it";

/// A bus that permits every name, each connection held to `limits`.
fn bus(limits: Limits) -> Driven {
    Driven::new(
        Ownership {
            unlisted: Unlisted::Permitted,
            ..Ownership::default()
        },
        limits,
    )
}

/// A body of `size` bytes of text.
fn text(size: usize) -> Vec<Value> {
    vec!["x".repeat(size).as_str().into()]
}

/// `count` descriptors of `/dev/null`.
fn nulls(count: usize) -> Vec<OwnedFd> {
    (0..count)
        .map(|_| std::fs::File::open("/dev/null").expect("null").into())
        .collect()
}

/// The longest frame the property test's connections are sent: a call of
/// 2 100 bytes of text, its header and its place in the queue.
const LONGEST_FRAME: usize = 3 * 700 + 512 + FRAME_COST;

/// Whether `usage` is within `limits`: an outbox's senders, the replies to
/// its calls and the bus's own messages each hold at most the budget, or
/// one frame where that is longer.
fn within(usage: Usage, limits: &Limits) -> bool {
    usage.outbox_bytes <= 3 * limits.outbox_bytes.max(LONGEST_FRAME)
        && usage.outbox_fds <= 3 * limits.outbox_fds
        && usage.match_rules <= limits.match_rules
        && usage.pending_replies <= limits.pending_replies
        && usage.names <= limits.names
}

/// The `AddMatch` of `rule` by `peer`: the bus's answer.
fn add_match(bus: &mut Driven, peer: PeerId, rule: &str) -> Message {
    bus.ask(peer, "AddMatch", vec![rule.into()])
}

/// The bus's own answers sent to `peer`, unread, until one more would take
/// them over `limits`' budget: then the bus's next message to it of as
/// many bytes or more ends it. What an answer costs, the answer.
fn brim(bus: &mut Driven, peer: PeerId, limits: &Limits) -> usize {
    let before = bus.usage(peer).outbox_bytes;
    bus.send(peer, bus_call("GetId", Vec::new())).expect("sent");
    let cost = bus.usage(peer).outbox_bytes - before;
    while bus.usage(peer).outbox_bytes + cost <= limits.outbox_bytes {
        bus.send(peer, bus_call("GetId", Vec::new())).expect("sent");
    }
    cost
}

/// Requirement: a connection's pidfd that `GetConnectionCredentials`
/// hands out is shared with the answer, never copied -- the broker's
/// filter refuses the `fcntl` a copy takes (decision 0139) --, counted in
/// the asker's outbox as any descriptor is, and open until the write hands
/// it over, after the connection it names is gone. Technique: state
/// transition -- asked, the connection gone, then read. Oracle: the usage
/// the bus says, and proc(5)'s `/proc/self/fdinfo`, whose `Pid` names the
/// process a pidfd refers to.
#[test]
fn a_shared_process_descriptor_counts_as_one_and_outlives_its_connection() {
    let mut bus = bus(SMALL);
    let own = atomos_syscall::process::pidfd_open(
        atomos_syscall::process::getpid().expect("ours"),
        atomos_syscall::process::PidfdFlags::empty(),
    )
    .expect("a pidfd");
    let named = bus.open_as(Credentials {
        uid: 1000,
        gids: vec![1000],
        pid: None,
        pidfd: Some(Rc::new(own)),
    });
    let named = bus.hello(named);
    let asker = bus.join(1001);
    bus.send(
        asker,
        bus_call("GetConnectionCredentials", vec![named.unique_name().into()]),
    )
    .expect("asked");
    assert_eq!(bus.usage(asker).outbox_fds, 1);
    bus.broker.hang_up(named);
    let answers = bus.take(asker);
    let answer = answers.last().expect("answered");
    assert_eq!(answer.fds().len(), 1, "{answers:?}");
    let info =
        std::fs::read_to_string(format!("/proc/self/fdinfo/{}", answer.fds()[0].as_raw_fd()))
            .expect("its information");
    let pid = format!("Pid:\t{}", std::process::id());
    assert!(info.lines().any(|line| line == pid), "{info}");
}

#[test]
fn a_sender_beyond_its_share_of_a_stalled_reader_is_not_delivered_and_ends_nobody() {
    let mut bus = bus(SMALL);
    let sender = bus.join(1000);
    let stalled = bus.join(1000);
    let reader = bus.join(1000);
    for peer in [stalled, reader] {
        assert_eq!(
            add_match(&mut bus, peer, "member='Changed'").kind(),
            Kind::MethodReturn
        );
    }
    // Signals of a kilobyte each: the stalled reader's outbox takes the
    // first, the sender's share of it then full; the reader gets them all.
    for round in 0..8_u32 {
        bus.send(sender, signal("Changed", text(1000)))
            .expect("sent");
        assert_eq!(bus.take(reader).len(), 1, "round {round}");
    }
    assert_eq!(bus.usage(stalled).outbox_frames, 1);
    // Another connection of the same user, of no unit and so a place of
    // its own, may send it less -- a share of what the first left of its
    // user's part, room kept for one to come: no number of senders takes
    // it all (decision 0240, amended 2026-12-26).
    let other = bus.join(1000);
    bus.send(other, signal("Changed", text(50))).expect("sent");
    assert_eq!(bus.usage(stalled).outbox_frames, 2);
    bus.send(other, signal("Changed", text(50))).expect("sent");
    assert_eq!(bus.usage(stalled).outbox_frames, 2);
    assert!(bus.usage(stalled).outbox_bytes <= SMALL.outbox_bytes);
    assert_eq!(bus.ended(), Vec::new());
    assert!(bus.broker.is_connected(stalled));
    assert_eq!(bus.take(stalled).len(), 2);
    assert_eq!(bus.take(reader).len(), 2);
    assert_eq!(bus.usage(stalled), bus.usage(reader));
}

/// Requirement: one user's many connections together hold one user's
/// share of a reader's senders' budget: 200 connections of one user,
/// flooding a reader of another that reads nothing, end no reader and do
/// not starve a third user's calls to it (decision 0240, amended
/// 2026-12-26; research §4.4). The breaker of the row's "one user's many
/// connections together fill a receiver's senders' budget": with shares by
/// connection, the 200 took all but a 201st's sliver of it, and the third
/// user's call was refused. Technique: boundary on the number of
/// connections, 200. Oracle: the hierarchy's rule -- a user holds at most
/// half of a reader's senders' budget while it holds alone.
#[test]
fn two_hundred_connections_of_one_user_end_no_reader_and_starve_no_other_user() {
    let mut bus = bus(SMALL);
    let reader = bus.join(1002);
    assert_eq!(
        add_match(&mut bus, reader, "member='Flood'").kind(),
        Kind::MethodReturn
    );
    let flooders: Vec<PeerId> = (0..200).map(|_| bus.join(1000)).collect();
    for flooder in &flooders {
        for _ in 0..2 {
            bus.send(*flooder, signal("Flood", text(100)))
                .expect("sent");
        }
    }
    // The flood holds one user's share: half the budget at most.
    let flooded = bus.usage(reader).outbox_bytes;
    assert!(2 * flooded <= SMALL.outbox_bytes, "{flooded}");
    // A third user's call is taken, beside the flood.
    let shell = bus.join(1001);
    bus.send(shell, call_to(&reader.unique_name(), "Ask", text(100)))
        .expect("sent");
    assert!(bus.take(shell).is_empty(), "the call is refused");
    assert_eq!(bus.ended(), Vec::new());
    let arrived = bus.take(reader);
    assert_eq!(member(arrived.last().expect("the call")), "Ask");
    assert!(arrived.len() > 1);
}

#[test]
fn a_call_beyond_its_sender_s_share_is_refused_and_owes_nothing() {
    // Room for every call to wait, so that only the outbox refuses.
    let mut bus = bus(Limits {
        pending_replies: 16,
        ..SMALL
    });
    let asker = bus.join(1000);
    let callee = bus.join(1000);
    let destination = callee.unique_name();
    let mut refused = 0;
    let mut cost = 0;
    for _ in 0..6 {
        let serial = bus
            .send(asker, call_to(&destination, "Big", text(300)))
            .expect("sent");
        for answer in bus.take(asker) {
            assert_eq!(error(&answer), "org.freedesktop.DBus.Error.LimitsExceeded");
            assert_eq!(answer.body().expect("a body")[0].string(), Some(SHARE));
            assert_eq!(answer.reply_serial(), Some(serial));
            refused += 1;
        }
        // What one call costs the callee's outbox: the first's, taken
        // whatever it costs.
        if cost == 0 {
            cost = bus.usage(callee).outbox_bytes;
        }
    }
    // A lone sender holds a quarter of the budget at most -- half of its
    // user's half, its unit's whole -- as the shares by principal give it
    // (decision 0240, amended 2026-12-26): as many calls taken as fit in
    // it, and the rest refused. None of them waits for a reply, and the
    // callee is not ended -- it may read yet.
    let taken = SMALL.outbox_bytes / 4 / cost;
    assert!(taken >= 2, "{cost}");
    assert_eq!(refused, 6 - taken);
    assert_eq!(bus.usage(asker).pending_replies, taken);
    assert!(bus.usage(callee).outbox_bytes <= SMALL.outbox_bytes / 4);
    assert!(bus.broker.is_connected(callee));
    // Another connection of the same user, of no unit and so a place of
    // its own, has its own share of what the first left of their user's
    // part (decision 0240, amended 2026-12-26).
    let second = bus.join(1000);
    bus.send(second, call_to(&destination, "Big", text(50)))
        .expect("sent");
    assert!(bus.take(second).is_empty());
    assert_eq!(bus.take(callee).len(), taken + 1);
    // A signal to it alone, refused the same way, goes to nobody: there is
    // nobody to tell.
    for _ in 0..6 {
        let flood = signal("Changed", text(300))
            .with_destination(&destination)
            .expect("a signal");
        bus.send(asker, flood).expect("sent");
    }
    assert!(bus.take(asker).is_empty());
    assert_eq!(bus.take(callee).len(), taken);
    assert_eq!(bus.ended(), Vec::new());
}

#[test]
fn one_connection_cannot_end_another_by_filling_its_outbox() {
    // The review's three ways, on the bus's own budgets: a call of 9 MiB,
    // more than a whole outbox, and then a signal the victim's rule
    // matches, a leaving said to it, and a reply to its own call.
    let limits = Limits::default();
    let mut bus = bus(limits);
    let attacker = bus.join(1000);
    let victim = bus.join(1000);
    let service = bus.join(1000);
    for rule in ["member='Changed'", "member='NameOwnerChanged'"] {
        assert_eq!(add_match(&mut bus, victim, rule).kind(), Kind::MethodReturn);
    }
    let call = bus
        .send(victim, call_to(&service.unique_name(), "Ask", Vec::new()))
        .expect("sent");
    bus.send(
        attacker,
        call_to(&victim.unique_name(), "Huge", text(9 << 20)).with_flags(Flags::NO_REPLY_EXPECTED),
    )
    .expect("sent");
    assert!(bus.usage(victim).outbox_bytes > limits.outbox_bytes);
    // A signal from the attacker: beyond its share, not delivered.
    bus.send(attacker, signal("Changed", Vec::new()))
        .expect("sent");
    // A leaving: the bus's own, delivered.
    let accomplice = bus.join(1000);
    bus.broker.hang_up(accomplice);
    // The reply to its own call: its own, delivered.
    let asked = bus.take(service).pop().expect("the call");
    let reply = Message::method_return(&asked).expect("a reply");
    bus.send(service, reply).expect("sent");
    assert_eq!(bus.ended(), Vec::new());
    assert!(bus.broker.is_connected(victim));
    let read = bus.take(victim);
    let members: Vec<String> = read.iter().map(member).collect();
    assert_eq!(
        members,
        ["Huge", "NameOwnerChanged", "NameOwnerChanged", ""],
        "the call, the accomplice's coming and going, and the reply"
    );
    assert_eq!(read[3].reply_serial(), Some(call));
    assert_eq!(bus.usage(victim).outbox_bytes, 0);
}

#[test]
fn many_senders_at_once_cannot_end_a_reader_that_keeps_up() {
    let limits = Limits::default();
    let mut bus = bus(limits);
    let reader = bus.join(1000);
    let service = bus.join(1000);
    let senders: Vec<PeerId> = (0..64).map(|_| bus.join(1000)).collect();
    add_match(&mut bus, reader, "member='Changed'");
    add_match(&mut bus, reader, "member='NameOwnerChanged'");
    // A reply of 9 MiB to the reader's own call: its outbox over its budget
    // the whole time, so that only its reading keeps it.
    bus.send(reader, call_to(&service.unique_name(), "Big", Vec::new()))
        .expect("sent");
    let asked = bus.take(service).pop().expect("the call");
    let reply = Message::method_return(&asked)
        .and_then(|reply| reply.with_body(text(9 << 20)))
        .expect("a reply");
    bus.send(service, reply).expect("sent");
    let mut now = Instant::now();
    for round in 0..4_u32 {
        // In one round, before the reader reads: each sender a signal of
        // 128 KiB, a call of as much, and a name taken and given back --
        // twice its outbox's budget.
        for (index, sender) in senders.iter().enumerate() {
            let name = format!("org.example.S{index}");
            bus.send(*sender, signal("Changed", text(128 << 10)))
                .expect("sent");
            bus.send(
                *sender,
                call_to(&reader.unique_name(), "Call", text(128 << 10))
                    .with_flags(Flags::NO_REPLY_EXPECTED),
            )
            .expect("sent");
            bus.send(
                *sender,
                bus_call("RequestName", vec![name.as_str().into(), Value::Uint32(0)]),
            )
            .expect("sent");
            bus.send(*sender, bus_call("ReleaseName", vec![name.as_str().into()]))
                .expect("sent");
            bus.take(*sender);
        }
        // Over its budget, and looked at long after the last look: it took
        // a little since, and is waited for anew.
        assert!(bus.broker.expire(now).is_some(), "round {round}");
        assert!(bus.read_some(reader, 256 << 10));
        now += 2 * limits.stall;
        assert!(bus.broker.is_connected(reader), "round {round}");
    }
    assert!(bus.broker.expire(now).is_some());
    assert_eq!(bus.ended(), Vec::new());
    // Every name's coming and going, and the reply.
    let heard = bus.take(reader);
    let changes = heard
        .iter()
        .filter(|message| member(message) == "NameOwnerChanged")
        .count();
    assert_eq!(changes, 4 * 64 * 2);
    assert!(
        heard
            .iter()
            .any(|message| message.kind() == Kind::MethodReturn)
    );
}

#[test]
fn a_reply_with_no_room_is_answered_by_the_bus_in_its_place_and_the_caller_stays() {
    let mut bus = bus(SMALL);
    let asker = bus.join(1000);
    let callee = bus.join(1000);
    let monitor = bus.join(0);
    bus.send(
        monitor,
        become_monitor(&["type='method_return'", "type='error'"]),
    )
    .expect("sent");
    bus.take(monitor);
    let destination = callee.unique_name();
    let first = bus
        .send(asker, call_to(&destination, "Fill", Vec::new()))
        .expect("sent");
    let second = bus
        .send(asker, call_to(&destination, "Fill", Vec::new()))
        .expect("sent");
    let calls = bus.take(callee);
    // The first reply is longer than the budget, taken where no reply
    // waits; the second has no room, and the bus answers in its place.
    for (call, size) in calls.iter().zip([5000, 10]) {
        let reply = Message::method_return(call)
            .and_then(|reply| reply.with_body(text(size)))
            .expect("a reply");
        bus.send(callee, reply).expect("sent");
    }
    assert!(bus.take(callee).is_empty());
    assert_eq!(bus.ended(), Vec::new());
    let read = bus.take(asker);
    assert_eq!(read.len(), 2);
    assert_eq!(read[0].kind(), Kind::MethodReturn);
    assert_eq!(read[0].reply_serial(), Some(first));
    assert_eq!(error(&read[1]), "org.freedesktop.DBus.Error.LimitsExceeded");
    assert_eq!(read[1].reply_serial(), Some(second));
    assert_eq!(
        read[1].body().expect("a body")[0].string(),
        Some(
            "the reply has no room in the caller's outbox: the caller has not read as many \
             replies as it may hold"
        )
    );
    assert_eq!(bus.usage(asker).pending_replies, 0);
    // A monitor is shown what was delivered: the first reply, and the
    // bus's error in the second's place.
    let shown = bus.take(monitor);
    assert_eq!(shown.len(), 2);
    assert_eq!(shown[0].reply_serial(), Some(first));
    assert_eq!(
        error(&shown[1]),
        "org.freedesktop.DBus.Error.LimitsExceeded"
    );
}

#[test]
fn a_connection_that_leaves_the_bus_s_own_messages_unread_is_ended() {
    let mut bus = bus(SMALL);
    let asker = bus.join(1000);
    let watcher = bus.join(1000);
    add_match(&mut bus, watcher, "member='NameOwnerChanged'");
    brim(&mut bus, asker, &SMALL);
    bus.send(asker, bus_call("GetId", Vec::new()))
        .expect("sent");
    assert!(!bus.broker.is_connected(asker));
    assert_eq!(bus.ended(), [(asker, Ending::Unread)]);
    assert_eq!(
        Ending::Unread.to_string(),
        "it does not read the bus's own messages: they are over its outbox's budget"
    );
    // Its leaving said, as any leaving is.
    let left = bus.take(watcher);
    assert_eq!(left.len(), 1);
    assert_eq!(member(&left[0]), "NameOwnerChanged");
}

#[test]
fn a_reader_over_its_budget_is_ended_only_once_it_takes_nothing_for_its_patience() {
    let mut bus = bus(SMALL);
    let sender = bus.join(1000);
    let reader = bus.join(1000);
    let start = Instant::now();
    assert_eq!(bus.broker.expire(start), None);
    // One call longer than its budget: over it, and waited for.
    bus.send(
        sender,
        call_to(&reader.unique_name(), "Huge", text(8000)).with_flags(Flags::NO_REPLY_EXPECTED),
    )
    .expect("sent");
    assert_eq!(bus.broker.expire(start), Some(SMALL.stall));
    let second = Duration::from_secs(1);
    let six = start + 6 * second;
    assert_eq!(bus.broker.expire(six), Some(4 * second));
    // It takes a little: waited for anew.
    bus.broker.outbox(reader).expect("its outbox").written(100);
    assert_eq!(bus.broker.expire(six), Some(SMALL.stall));
    assert!(bus.broker.is_connected(reader));
    // And then nothing, for as long as the bus waits.
    assert_eq!(bus.broker.expire(six + SMALL.stall), None);
    assert!(!bus.broker.is_connected(reader));
    assert_eq!(bus.ended(), [(reader, Ending::Stalled)]);
    assert_eq!(
        Ending::Stalled.to_string(),
        "it took nothing of its outbox, over its budget, for as long as the bus waits"
    );
    assert!(bus.broker.is_connected(sender));
}

#[test]
fn where_nothing_of_a_sender_s_waits_its_one_frame_of_any_length_is_taken() {
    let mut bus = bus(SMALL);
    let asker = bus.join(1000);
    let other = bus.join(1000);
    let callee = bus.join(1000);
    // A call four times the budget reaches a callee no sender's frame waits
    // for.
    bus.send(asker, call_to(&callee.unique_name(), "Huge", text(16_384)))
        .expect("sent");
    assert!(bus.take(asker).is_empty());
    let usage = bus.usage(callee);
    assert!(usage.outbox_bytes > SMALL.outbox_bytes && usage.outbox_frames == 1);
    // And the next, of any length and from any sender, waits for it to
    // drain.
    for sender in [asker, other] {
        bus.send(sender, call_to(&callee.unique_name(), "Small", Vec::new()))
            .expect("sent");
        assert_eq!(
            error(&bus.take(sender)[0]),
            "org.freedesktop.DBus.Error.LimitsExceeded"
        );
    }
    assert_eq!(bus.take(callee).len(), 1);
    assert_eq!(bus.usage(callee), Usage::default());
    bus.send(other, call_to(&callee.unique_name(), "Small", Vec::new()))
        .expect("sent");
    assert_eq!(bus.take(callee).len(), 1);
}

#[test]
fn descriptors_waiting_for_a_callee_are_shared_out_as_its_bytes_are() {
    // Room for the replies the calls wait for, and a budget of four
    // descriptors, of which a lone sender holds a quarter.
    let mut bus = bus(Limits {
        pending_replies: 16,
        outbox_fds: 4,
        ..SMALL
    });
    let asker = bus.join(1000);
    let callee = bus.join(1000);
    let with_fds = |count: u32| {
        let indices = (0..count).map(Value::UnixFd).collect();
        call_to(&callee.unique_name(), "Fds", Vec::new())
            .with_body(vec![Value::Array(
                Array::new(Type::UnixFd, indices).expect("indices"),
            )])
            .expect("a call")
            .with_fds(nulls(usize::try_from(count).expect("small")))
    };
    // A lone sender holds a quarter of the budget of four: the first
    // descriptor is taken, the second refused, and a call without one
    // passes.
    bus.send(asker, with_fds(1)).expect("sent");
    bus.send(asker, with_fds(1)).expect("sent");
    assert_eq!(
        error(&bus.take(asker)[0]),
        "org.freedesktop.DBus.Error.LimitsExceeded"
    );
    bus.send(asker, with_fds(0)).expect("sent");
    assert!(bus.take(asker).is_empty());
    assert_eq!(bus.usage(callee).outbox_fds, 1);
    assert_eq!(bus.take(callee).len(), 2);
    assert_eq!(bus.usage(callee).outbox_fds, 0);
    // An empty outbox takes one frame of more than the budget, and then
    // nothing more until it drains.
    bus.send(asker, with_fds(5)).expect("sent");
    assert_eq!(bus.usage(callee).outbox_fds, 5);
    bus.send(asker, with_fds(0)).expect("sent");
    assert_eq!(
        error(&bus.take(asker)[0]),
        "org.freedesktop.DBus.Error.LimitsExceeded"
    );
    let arrived = bus.take(callee);
    assert_eq!(arrived.len(), 1);
    assert_eq!(arrived[0].fds().len(), 5);
}

#[test]
fn a_caller_waits_for_no_more_replies_than_its_budget() {
    let mut bus = bus(SMALL);
    let asker = bus.join(1000);
    let callee = bus.join(1000);
    let destination = callee.unique_name();
    for _ in 0..2 {
        bus.send(asker, call_to(&destination, "Wait", Vec::new()))
            .expect("sent");
    }
    let third = bus
        .send(asker, call_to(&destination, "Wait", Vec::new()))
        .expect("sent");
    let refused = bus.take(asker).pop().expect("refused");
    assert_eq!(error(&refused), "org.freedesktop.DBus.Error.LimitsExceeded");
    assert_eq!(refused.reply_serial(), Some(third));
    // A call that waits for nothing is no reply owed, and passes.
    bus.send(
        asker,
        call_to(&destination, "Tell", Vec::new()).with_flags(Flags::NO_REPLY_EXPECTED),
    )
    .expect("sent");
    assert!(bus.take(asker).is_empty());
    // One answered, one more may wait.
    let calls = bus.take(callee);
    assert_eq!(calls.len(), 3);
    let reply = Message::method_return(&calls[0]).expect("a reply");
    bus.send(callee, reply).expect("sent");
    assert_eq!(bus.take(asker).len(), 1);
    assert_eq!(bus.usage(asker).pending_replies, 1);
    bus.send(asker, call_to(&destination, "Wait", Vec::new()))
        .expect("sent");
    assert!(bus.take(asker).is_empty());
    assert_eq!(bus.usage(asker).pending_replies, 2);
}

#[test]
fn a_connection_owns_or_waits_for_no_more_names_than_its_budget() {
    let mut bus = bus(SMALL);
    let first = bus.join(1000);
    let second = bus.join(1000);
    let request = |name: &str| vec![name.into(), Value::Uint32(0)];
    assert_eq!(
        number(&bus.ask(first, "RequestName", request("org.example.A"))),
        1
    );
    // Waiting in a queue counts as holding the name.
    assert_eq!(
        number(&bus.ask(second, "RequestName", request("org.example.A"))),
        1 + 1
    );
    assert_eq!(
        number(&bus.ask(second, "RequestName", request("org.example.B"))),
        1
    );
    let refused = bus.ask(second, "RequestName", request("org.example.C"));
    assert_eq!(error(&refused), "org.freedesktop.DBus.Error.LimitsExceeded");
    assert_eq!(
        refused.body().expect("a body")[0].string(),
        Some("the connection owns or waits for 2 names, as many as it may")
    );
    // A name it holds already holds nothing new.
    assert_eq!(
        number(&bus.ask(second, "RequestName", request("org.example.B"))),
        4
    );
    assert_eq!(
        number(&bus.ask(second, "ReleaseName", vec!["org.example.A".into()])),
        1
    );
    assert_eq!(
        number(&bus.ask(second, "RequestName", request("org.example.C"))),
        1
    );
    assert_eq!(bus.usage(second).names, 2);
}

#[test]
fn a_connection_holds_no_more_match_rules_than_its_budget_nor_one_too_long() {
    let mut bus = bus(SMALL);
    let peer = bus.join(1000);
    // A rule added twice counts twice.
    for rule in ["member='A'", "member='A'", "member='B'"] {
        assert_eq!(add_match(&mut bus, peer, rule).kind(), Kind::MethodReturn);
    }
    let refused = add_match(&mut bus, peer, "member='C'");
    assert_eq!(error(&refused), "org.freedesktop.DBus.Error.LimitsExceeded");
    assert_eq!(
        refused.body().expect("a body")[0].string(),
        Some("the connection holds 3 match rules, as many as it may")
    );
    assert_eq!(
        bus.ask(peer, "RemoveMatch", vec!["member='A'".into()])
            .kind(),
        Kind::MethodReturn
    );
    assert_eq!(
        add_match(&mut bus, peer, "member='C'").kind(),
        Kind::MethodReturn
    );
    assert_eq!(bus.usage(peer).match_rules, 3);
    // Longer than dbus-daemon's DBUS_MAXIMUM_MATCH_RULE_LENGTH, refused as
    // it refuses it, before the rule is read.
    let mut bus = Driven::new(
        Ownership {
            unlisted: Unlisted::Permitted,
            ..Ownership::default()
        },
        Limits::default(),
    );
    let peer = bus.join(1000);
    let fits = format!("arg0='{}'", "x".repeat(LONGEST_MATCH_RULE - 7));
    assert_eq!(fits.len(), LONGEST_MATCH_RULE);
    assert_eq!(add_match(&mut bus, peer, &fits).kind(), Kind::MethodReturn);
    let long = format!("arg0='{}'", "x".repeat(LONGEST_MATCH_RULE - 6));
    let refused = add_match(&mut bus, peer, &long);
    assert_eq!(error(&refused), "org.freedesktop.DBus.Error.LimitsExceeded");
    assert_eq!(
        refused.body().expect("a body")[0].string(),
        Some("the match rule is 1025 bytes long, and one may be 1024")
    );
}

/// `BecomeMonitor` by `rules`.
fn become_monitor(rules: &[&str]) -> Message {
    let rules = rules.iter().map(|rule| Value::from(*rule)).collect();
    Message::method_call(atomos_dbus::specified::BUS_PATH, "BecomeMonitor")
        .and_then(|call| call.with_interface(MONITORING))
        .and_then(|call| call.with_destination(atomos_dbus::specified::BUS.word()))
        .and_then(|call| {
            call.with_body(vec![
                Value::Array(Array::new(Type::String, rules).expect("rules")),
                Value::Uint32(0),
            ])
        })
        .expect("a call")
}

#[test]
fn a_monitor_watches_by_no_more_rules_than_its_budget_and_is_ended_only_by_the_bus_s_own() {
    let mut bus = bus(SMALL);
    let sender = bus.join(1000);
    let greedy = bus.join(0);
    bus.send(greedy, become_monitor(&["member='A'"; 4]))
        .expect("sent");
    let refused = bus.take(greedy).pop().expect("refused");
    assert_eq!(error(&refused), "org.freedesktop.DBus.Error.LimitsExceeded");
    assert_eq!(
        refused.body().expect("a body")[0].string(),
        Some("a monitor may watch by 3 match rules, not 4")
    );
    let monitor = bus.join(0);
    bus.send(monitor, become_monitor(&[])).expect("sent");
    bus.take(monitor);
    // A connection's flood: its copies held to its share, the monitor
    // left be.
    for _ in 0..8 {
        bus.send(sender, signal("Changed", text(1000)))
            .expect("sent");
    }
    assert!(bus.broker.is_connected(monitor));
    let held = bus.usage(monitor).outbox_frames;
    assert!(held < 8, "{held}");
    // The bus's own, unread: connections coming and going, each said.
    for _ in 0..64 {
        if !bus.broker.is_connected(monitor) {
            break;
        }
        let passing = bus.join(1000);
        bus.broker.hang_up(passing);
    }
    assert!(!bus.broker.is_connected(monitor));
    assert_eq!(bus.ended(), [(monitor, Ending::Unread)]);
}

#[test]
fn ending_one_reader_that_ends_another_ends_both_in_turn() {
    let mut bus = bus(SMALL);
    let asker = bus.join(1000);
    let first = bus.join(1000);
    let second = bus.join(1000);
    // The first watches a name, the second the first's leaving; neither
    // reads, each to the brim of the bus's own.
    add_match(
        &mut bus,
        first,
        "member='NameOwnerChanged',arg0='org.example.Trigger'",
    );
    add_match(
        &mut bus,
        second,
        &format!("member='NameOwnerChanged',arg0='{}'", first.unique_name()),
    );
    for peer in [first, second] {
        // An answer to GetId is shorter than any NameOwnerChanged, whose
        // header alone is 160 bytes.
        let answer = brim(&mut bus, peer, &SMALL);
        assert!(answer < 160 + FRAME_COST, "{answer}");
    }
    // The name taken ends the first; its leaving, said to the second, ends
    // that one too, and the second's leaving is said to nobody left.
    assert_eq!(
        number(&bus.ask(
            asker,
            "RequestName",
            vec!["org.example.Trigger".into(), Value::Uint32(0)]
        )),
        1
    );
    assert_eq!(
        bus.ended(),
        [(first, Ending::Unread), (second, Ending::Unread)]
    );
    assert!(bus.broker.is_connected(asker));
}

#[test]
fn a_connection_that_breaks_the_protocol_is_named_among_the_ended() {
    let mut bus = bus(SMALL);
    let peer = bus.join(1000);
    assert!(bus.broker.receive(peer, &[b'x'; 16], Vec::new()).is_err());
    let ended = bus.ended();
    assert_eq!(ended.len(), 1);
    assert!(matches!(ended[0], (gone, Ending::Violation(_)) if gone == peer));
    assert_eq!(ended[0].1.to_string(), "it broke the protocol");
}

#[test]
fn a_connection_that_authenticates_without_reading_is_ended() {
    // A budget that two answers of SASL's go over, well before the
    // server's own end after 16 failures.
    let mut bus = bus(Limits {
        outbox_bytes: 64,
        ..SMALL
    });
    let peer = bus
        .broker
        .connect(atomos_bus::broker::Credentials {
            uid: 1000,
            gids: Vec::new(),
            pid: None,
            pidfd: None,
        })
        .expect("admitted");
    // Every line answered, nothing read: the answers fill its outbox.
    bus.broker
        .receive(peer, b"\0", Vec::new())
        .expect("the nought");
    let mut ended = Vec::new();
    for _ in 0..4 {
        bus.broker
            .receive(peer, b"AUTH\r\n", Vec::new())
            .expect("a line SASL answers");
        ended.extend(bus.ended());
    }
    assert_eq!(ended, [(peer, Ending::Unread)]);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// No run of requests, rules, calls, replies and floods, read or left
    /// unread, grows what any connection holds past its budget, and no
    /// sender ends a connection: only the bus's own messages left unread
    /// over it do.
    #[test]
    fn no_run_of_messages_grows_a_connection_past_its_budget(
        steps in proptest::collection::vec(
            (0_usize..3, select((0_u8..10).collect::<Vec<_>>()), 0_usize..3, 0_u32..4),
            1..120,
        ),
    ) {
        let mut bus = bus(SMALL);
        let mut peers: Vec<PeerId> = (0..3).map(|_| bus.join(1000)).collect();
        for (from, what, to, which) in steps {
            let sender = peers[from];
            let target = peers[to].unique_name();
            let name = format!("org.example.N{which}");
            let message = match what {
                0 => Some(bus_call("RequestName", vec![name.as_str().into(), Value::Uint32(which)])),
                1 => Some(bus_call("ReleaseName", vec![name.as_str().into()])),
                2 => Some(bus_call("AddMatch", vec![format!("member='M{which}'").as_str().into()])),
                3 => Some(bus_call("RemoveMatch", vec![format!("member='M{which}'").as_str().into()])),
                4 => Some(call_to(&target, "Call", text(usize::try_from(which).expect("small") * 700))),
                5 => Some(signal(&format!("M{which}"), text(900))),
                6 => Some(signal("M0", Vec::new()).with_destination(&target).expect("a signal")),
                7 => Some(call_to(&name, "Named", Vec::new())),
                _ => {
                    // The connection reads: all its outbox counted, each
                    // frame with its place, and nothing left after. Then it
                    // answers every call it read.
                    let usage = bus.usage(sender);
                    let before = bus.read(sender);
                    let read = bus.take(sender);
                    let after = bus.read(sender);
                    prop_assert!(
                        after.0 - before.0 + usage.outbox_frames * FRAME_COST == usage.outbox_bytes
                    );
                    prop_assert!(after.1 - before.1 == usage.outbox_fds);
                    prop_assert!(bus.usage(sender).outbox_frames == 0);
                    for call in read {
                        if call.kind() == Kind::MethodCall
                            && call.sender().is_some_and(|from| **from != *"org.freedesktop.DBus")
                        {
                            let reply = Message::method_return(&call)
                                .and_then(|reply| reply.with_body(text(usize::try_from(which).expect("small") * 700)))
                                .expect("a reply");
                            let _ = bus.send(sender, reply);
                        }
                    }
                    None
                }
            };
            if let Some(message) = message {
                let _ = bus.send(sender, message);
            }
            // The ended replaced, as the event loop closes them; a new
            // one's welcome may end another.
            loop {
                let ended = bus.ended();
                if ended.is_empty() {
                    break;
                }
                for (gone, why) in ended {
                    prop_assert!(why == Ending::Unread, "{why:?}");
                    let place = peers.iter().position(|each| *each == gone).expect("one of ours");
                    peers[place] = bus.join(1000);
                }
            }
            for peer in &peers {
                prop_assert!(within(bus.usage(*peer), &SMALL), "{:?}", bus.usage(*peer));
            }
        }
    }
}

#[test]
fn a_connection_ended_in_the_middle_of_a_read_is_read_no_further_and_sent_nothing_more() {
    let mut bus = bus(SMALL);
    let sender = bus.join(1000);
    let stalled = bus.join(1000);
    add_match(&mut bus, stalled, "member='Changed'");
    add_match(
        &mut bus,
        stalled,
        "member='NameOwnerChanged',arg0='org.example.Trigger'",
    );
    brim(&mut bus, stalled, &SMALL);
    let before = bus.usage(stalled);
    // A name taken and a signal in one read: the first ends it, the second
    // passes it by.
    let mut bytes = Vec::new();
    for (serial, message) in [
        (
            10,
            bus_call(
                "RequestName",
                vec!["org.example.Trigger".into(), Value::Uint32(0)],
            ),
        ),
        (11, signal("Changed", text(200))),
    ] {
        bytes.extend(
            message
                .encode(std::num::NonZeroU32::new(serial).expect("a serial"))
                .expect("written"),
        );
    }
    bus.broker
        .receive(sender, &bytes, Vec::new())
        .expect("taken");
    assert_eq!(bus.ended(), [(stalled, Ending::Unread)]);
    assert!(before.outbox_frames > 1);
    // A call whose answer ends its sender, then a call to another
    // connection in the same read: the second is never read, and never
    // reaches the other.
    let asker = bus.join(1000);
    bus.take(sender);
    brim(&mut bus, asker, &SMALL);
    let mut bytes = Vec::new();
    for (serial, call) in [
        (10, bus_call("GetId", Vec::new())),
        (
            11,
            call_to(&sender.unique_name(), "Never", Vec::new())
                .with_flags(Flags::NO_REPLY_EXPECTED),
        ),
    ] {
        bytes.extend(
            call.encode(std::num::NonZeroU32::new(serial).expect("a serial"))
                .expect("written"),
        );
    }
    bus.broker
        .receive(asker, &bytes, Vec::new())
        .expect("taken");
    assert_eq!(bus.ended(), [(asker, Ending::Unread)]);
    assert!(
        bus.take(sender)
            .iter()
            .all(|message| member(message) != "Never")
    );
}

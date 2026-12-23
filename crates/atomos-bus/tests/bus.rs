// SPDX-License-Identifier: Apache-2.0

//! The broker on real sockets, its event loop on a thread of the test's
//! own, and `atomos-dbus`'s client at the other end: names, calls and
//! their replies, signals by match rule and descriptors passed from one
//! process's socket to another's; and the loop holding on where a socket
//! fills, a client hangs up, or one breaks the protocol.

mod common;

use std::io::{Read as _, Seek as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;

use atomos_bus::broker::{Broker, Ending, Limits, Monitoring, Options};
use atomos_bus::event_loop::{self, EventLoop};
use atomos_cryptography::tls::Uninterrupted;
use atomos_dbus::authentication::GREETING;
use atomos_dbus::connection::Connection;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::value::Value;
use atomos_namespace::name;

use common::bus::{Bus, PATIENCE, listening, options};

/// The name a test's service owns.
const SERVICE: &str = "de.ts13.atomos.Test";

/// A call of `member` on `/a` to `destination`.
fn call_to(destination: &str, member: &str) -> Message {
    Message::method_call("/a", member)
        .and_then(|call| call.with_interface("de.ts13.atomos.Test"))
        .and_then(|call| call.with_destination(destination))
        .expect("a call")
}

/// The next message `connection` receives.
fn next(connection: &mut Connection) -> Message {
    connection
        .receive(PATIENCE)
        .expect("received")
        .expect("a message in time")
}

/// Whether `message` is a signal of the bus's own.
fn the_bus_s_signal(message: &Message) -> bool {
    message.kind() == Kind::Signal
        && message
            .sender()
            .is_some_and(|sender| **sender == *"org.freedesktop.DBus")
}

/// The next message `connection` receives that is not a signal of the
/// bus's own.
fn next_not_the_bus_s(connection: &mut Connection) -> Message {
    loop {
        let message = next(connection);
        if !the_bus_s_signal(&message) {
            return message;
        }
    }
}

/// A file holding `contents`, at its start.
fn file(contents: &[u8]) -> OwnedFd {
    let mut file = tempfile::tempfile().expect("a file");
    file.write_all(contents).expect("written");
    file.rewind().expect("rewound");
    file.into()
}

/// Verifies: REQ-NAMESPACE-5. Technique: partition, a name of atomos's own
/// asked for. Oracle: observation, the bus's answer.
#[test]
fn a_call_reaches_a_name_s_owner_and_its_reply_comes_back() {
    let bus = Bus::start();
    let mut service = bus.connect();
    let mut client = bus.connect();
    assert_eq!(service.unique_name().to_string(), ":1.1");
    assert!(service.unix_fds());
    assert_eq!(
        service
            .request_name(name!("Test"), 0, PATIENCE)
            .expect("asked"),
        1
    );
    assert_eq!(
        client
            .name_owner(SERVICE, PATIENCE)
            .expect("asked")
            .map(|owner| owner.to_string()),
        Some(":1.1".to_owned())
    );
    let serial = client
        .send(&call_to(SERVICE, "Echo"), PATIENCE)
        .expect("sent");
    let call = next_not_the_bus_s(&mut service);
    assert_eq!(
        call.member().map(ToString::to_string).as_deref(),
        Some("Echo")
    );
    assert_eq!(
        call.sender().map(ToString::to_string).as_deref(),
        Some(":1.2")
    );
    let reply = Message::method_return(&call)
        .and_then(|reply| reply.with_body(vec!["echoed".into()]))
        .expect("a reply");
    service.send(&reply, PATIENCE).expect("sent");
    let answer = next_not_the_bus_s(&mut client);
    assert_eq!(answer.reply_serial(), Some(serial));
    assert_eq!(answer.body().expect("a body"), [Value::from("echoed")]);
    drop(bus);
}

#[test]
fn a_signal_reaches_those_whose_rules_match_it() {
    let bus = Bus::start();
    let mut sender = bus.connect();
    let mut listener = bus.connect();
    let mut deaf = bus.connect();
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .interface("de.ts13.atomos.Test")
        .and_then(|rule| rule.argument(0, "wanted"))
        .expect("a rule");
    listener.add_match(&rule, PATIENCE).expect("added");
    deaf.add_match(&MatchRule::new().member("Other").expect("a rule"), PATIENCE)
        .expect("added");
    for first in ["unwanted", "wanted"] {
        let signal = Message::signal("/a", "de.ts13.atomos.Test", "Said")
            .and_then(|signal| signal.with_body(vec![first.into()]))
            .expect("a signal");
        sender.send(&signal, PATIENCE).expect("sent");
    }
    let heard = next_not_the_bus_s(&mut listener);
    assert_eq!(heard.body().expect("a body"), [Value::from("wanted")]);
    // What the deaf one got is the bus's welcome alone.
    while let Some(message) = deaf.receive(std::time::Duration::ZERO).expect("received") {
        assert!(the_bus_s_signal(&message), "{message:?}");
    }
}

#[test]
fn a_descriptor_passes_from_one_client_to_another() {
    let bus = Bus::start();
    let mut sender = bus.connect();
    let mut receiver = bus.connect();
    let call = call_to(":1.2", "Take")
        .with_body(vec![Value::UnixFd(0)])
        .expect("a call")
        .with_fds(vec![file(b"passed")]);
    sender.send(&call, PATIENCE).expect("sent");
    let mut arrived = next_not_the_bus_s(&mut receiver);
    let fds = arrived.take_fds();
    assert_eq!(fds.len(), 1);
    let mut contents = String::new();
    std::fs::File::from(fds.into_iter().next().expect("one"))
        .read_to_string(&mut contents)
        .expect("read");
    assert_eq!(contents, "passed");
}

#[test]
fn a_callee_that_hangs_up_is_answered_for() {
    let bus = Bus::start();
    let mut callee = bus.connect();
    let mut asker = bus.connect();
    asker
        .send(&call_to(":1.1", "Slow"), PATIENCE)
        .expect("sent");
    // The call reached it; it leaves without replying.
    let call = next_not_the_bus_s(&mut callee);
    assert_eq!(
        call.member().map(ToString::to_string).as_deref(),
        Some("Slow")
    );
    drop(callee);
    let answer = next_not_the_bus_s(&mut asker);
    assert_eq!(answer.kind(), Kind::Error);
    assert_eq!(
        answer.error_name().map(ToString::to_string).as_deref(),
        Some("org.freedesktop.DBus.Error.NoReply")
    );
}

#[test]
fn a_client_that_reads_slowly_gets_everything_in_order() {
    let bus = Bus::start();
    let mut client = bus.connect();
    let own = client.unique_name().to_string();
    // Calls to itself, larger together than its socket holds: the bus
    // waits for room, and loses nothing.
    let big = "x".repeat(512 * 1024);
    for number in 0..4_u32 {
        let call = call_to(&own, "Fill")
            .with_body(vec![Value::Uint32(number), big.as_str().into()])
            .expect("a call");
        client.send(&call, PATIENCE).expect("sent");
    }
    for number in 0..4_u32 {
        let arrived = next_not_the_bus_s(&mut client);
        assert_eq!(arrived.body().expect("a body")[0], Value::Uint32(number));
    }
}

#[test]
fn a_client_that_breaks_the_protocol_is_closed_and_the_bus_goes_on() {
    let bus = Bus::start();
    let mut breaker = Uninterrupted::new(bus.socket(), PATIENCE);
    breaker.write_all(GREETING).expect("greeted");
    breaker.write_all(&[b'x'; 16]).expect("broken");
    let mut rest = Vec::new();
    // Closed by the bus: what it had not written yet is let go with it.
    breaker.read_to_end(&mut rest).expect("closed by the bus");
    assert!(rest.is_empty() || rest.starts_with(b"DATA"));
    // A client that hangs up at once, and one that never greets.
    drop(bus.socket());
    let mut fine = bus.connect();
    assert!(fine.name_owner(":1.1", PATIENCE).expect("asked").is_none());
}

#[test]
fn a_client_gone_before_its_answer_is_written_is_let_go() {
    // The connection is made, its greeting and Hello sent and the socket
    // closed before the loop runs: the bus reads all of it, and its answer
    // finds the socket closed.
    let (directory, listener) = listening();
    let path = directory.path().join("bus");
    let mut gone = UnixStream::connect(&path).expect("connected");
    gone.write_all(GREETING).expect("greeted");
    let mut hello = Message::method_call("/org/freedesktop/DBus", "Hello")
        .and_then(|hello| hello.with_interface("org.freedesktop.DBus"))
        .and_then(|hello| hello.with_destination("org.freedesktop.DBus"))
        .expect("a Hello");
    let bytes = hello.encode(std::num::NonZeroU32::MIN).expect("written");
    let _ = hello.take_fds();
    gone.write_all(&bytes).expect("sent");
    drop(gone);
    let bus = Bus::serve(directory, listener.into(), options(Monitoring::Refused));
    let mut fine = bus.connect();
    assert_eq!(fine.unique_name().to_string(), ":1.2");
    assert!(fine.name_owner(":1.1", PATIENCE).expect("asked").is_none());
}

#[test]
fn a_listener_that_fails_ends_the_loop_with_its_reason() {
    // A connected socket given as the listener: readable, and accepting on
    // it fails.
    let (listener, mut other) = UnixStream::pair().expect("a pair");
    let (_stop, stopped) = UnixStream::pair().expect("a pair");
    other.write_all(b"x").expect("written");
    let mut event_loop = EventLoop::new(
        OwnedFd::from(listener),
        Broker::new(options(Monitoring::Refused)),
    )
    .expect("a loop");
    assert_eq!(event_loop.broker().peers().count(), 0);
    let ended = event_loop.run(stopped.as_fd(), &mut |_, _| {});
    assert!(matches!(ended, Err(event_loop::Error::Listener(_))));
    assert_eq!(
        ended.map_err(|error| error.to_string()),
        Err("the bus's listening socket failed".to_owned())
    );
    assert_eq!(
        event_loop::Error::Wait(atomos_syscall_process::Errno::INVAL).to_string(),
        "waiting on the bus's sockets failed"
    );
}

#[test]
fn a_reader_that_takes_nothing_is_closed_after_its_patience_and_a_flood_ends_nobody() {
    let (directory, listener) = listening();
    let limits = Limits {
        outbox_bytes: 64 * 1024,
        stall: std::time::Duration::from_secs(2),
        ..Limits::default()
    };
    let bus = Bus::serve(
        directory,
        listener.into(),
        Options {
            limits,
            ..options(Monitoring::Refused)
        },
    );
    let mut sender = bus.connect();
    let mut reader = bus.connect();
    let mut stalled = bus.connect();
    let rule = MatchRule::new().member("Flood").expect("a rule");
    for connection in [&mut reader, &mut stalled] {
        connection.add_match(&rule, PATIENCE).expect("added");
    }
    let flood = |number: u32, size: usize| {
        let body = "x".repeat(size);
        Message::signal("/a", "de.ts13.atomos.Test", "Flood")
            .and_then(|signal| signal.with_body(vec![Value::Uint32(number), body.as_str().into()]))
            .expect("a signal")
    };
    // A signal of 1 MiB, far more than the stalled reader's socket and its
    // outbox of 64 KiB hold, and then 4 MiB more, which the reader reads as
    // they come: the stalled one is sent no more than the sender's share,
    // and the flood ends nobody.
    let started = std::time::Instant::now();
    sender.send(&flood(0, 1 << 20), PATIENCE).expect("sent");
    for number in 0..257_u32 {
        if number > 0 {
            sender
                .send(&flood(number, 16 * 1024), PATIENCE)
                .expect("sent");
        }
        let heard = next_not_the_bus_s(&mut reader);
        assert_eq!(heard.body().expect("a body")[0], Value::Uint32(number));
    }
    // The stalled one, over its budget and taking nothing, is ended once
    // the bus has waited for it as long as it may.
    let (ended, why) = bus.ending();
    assert!(started.elapsed() >= limits.stall);
    assert_eq!(ended.unique_name(), stalled.unique_name().to_string());
    assert_eq!(why, Ending::Stalled);
    // The others go on: the stalled one is gone from the bus.
    let gone = sender
        .name_owner(stalled.unique_name().as_ref(), PATIENCE)
        .expect("asked");
    assert!(gone.is_none());
    assert!(
        reader
            .name_owner(SERVICE, PATIENCE)
            .expect("asked")
            .is_none()
    );
}

// SPDX-License-Identifier: Apache-2.0

//! The client on a bus of the test's own, atomos's own broker
//! (`atomos-bus`), the bus the images run: every message it sends is one
//! the broker takes, and every one it reads is one the broker wrote or
//! passed on -- names, calls between two connections with values of every
//! type in both byte orders, descriptors through the bus both ways,
//! signals by match rule, errors, properties, a message larger than the
//! socket holds, and a bus that goes away. The reference implementation,
//! Debian's `dbus-daemon`, holds the broker to itself in `atomos-bus`'s
//! differential tests, and sd-bus, GDBus and libdbus hold this client to
//! themselves in `peers.rs`.

mod common;

use std::net::Shutdown;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use atomos_dbus::connection::{Connection, Error};
use atomos_dbus::marshalling::Endianness;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Argument, Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::{Signature, Type};
use atomos_dbus::specified::BUS;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, name};
use atomos_testkit::bus::Configuration;

use common::bus::{Bus, PATIENCE, connected};
use common::descriptors::{contents, file};

/// The name the serving connection holds, and the interface it serves.
const TEST: ReverseDomainName = name!("Test");

/// [`TEST`]'s text, a destination.
const SERVICE: &str = TEST.word();

/// `RequestName`'s `DO_NOT_QUEUE`.
const DO_NOT_QUEUE: u32 = 4;

/// A value of every type.
fn every_type() -> Vec<Value> {
    vec![
        Value::Byte(200),
        Value::Boolean(true),
        Value::Int16(-2),
        Value::Uint16(2),
        Value::Int32(-4),
        Value::Uint32(4),
        Value::Int64(-8),
        Value::Uint64(8),
        Value::Double(0.25),
        Value::from("text"),
        ObjectPath::read("/de/ts13/atomos/a").expect("good").into(),
        Signature::read("a{sv}").expect("good").into(),
        Array::dictionary(
            Type::String,
            Type::Variant,
            vec![
                ("one".into(), Value::Variant(Box::new(Value::Uint32(1)))),
                (
                    "nested".into(),
                    Value::Variant(Box::new(Value::Struct(vec![
                        Value::Byte(1),
                        Value::Variant(Box::new(Value::from("deep"))),
                    ]))),
                ),
            ],
        )
        .expect("a dictionary")
        .into(),
        Value::Struct(vec![Value::Int64(1), Value::from("")]),
        Array::new(Type::Uint64, Vec::new()).expect("empty").into(),
    ]
}

/// A connection that holds [`SERVICE`].
fn service(bus: &Bus) -> Connection {
    let mut service = connected(bus);
    assert_eq!(
        service
            .request_name(name!("Test"), DO_NOT_QUEUE, PATIENCE)
            .expect("asked"),
        1
    );
    service
}

/// The next call `service` is sent, waited for.
fn next_call(service: &mut Connection) -> Message {
    loop {
        let message = service
            .receive(PATIENCE)
            .expect("received")
            .expect("a message in time");
        if message.kind() == Kind::MethodCall {
            return message;
        }
    }
}

/// A call of `member` on `/a` of [`SERVICE`], of `body`.
fn call(member: &str, body: Vec<Value>) -> Message {
    Message::method_call("/a", member)
        .and_then(|call| call.with_interface(TEST))
        .and_then(|call| call.with_destination(SERVICE))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// Verifies: REQ-NAMESPACE-5. Technique: partition, a name of atomos's own
/// asked for. Oracle: observation, the bus's answer.
#[test]
fn a_connection_is_greeted_with_a_unique_name_and_holds_a_name() {
    let bus = Bus::start("dbus");
    let mut first = connected(&bus);
    assert!(first.unique_name().is_unique(), "{}", first.unique_name());
    assert!(first.unix_fds());
    assert_eq!(
        first
            .request_name(name!("Test"), DO_NOT_QUEUE, PATIENCE)
            .expect("asked"),
        1
    );
    let mut second = connected(&bus);
    assert_ne!(second.unique_name(), first.unique_name());
    assert_eq!(
        second
            .request_name(name!("Test"), DO_NOT_QUEUE, PATIENCE)
            .expect("asked"),
        3
    );
    assert_eq!(
        second
            .name_owner(SERVICE, PATIENCE)
            .expect("asked")
            .as_ref(),
        Some(first.unique_name())
    );
    assert_eq!(
        second
            .name_owner("de.ts13.atomos.Nobody", PATIENCE)
            .expect("asked"),
        None
    );
    // A name of no grammar's is the bus's to refuse, and is said as it
    // refused it.
    let refused = second
        .call(
            &Message::method_call(atomos_dbus::specified::BUS_PATH, "RequestName")
                .and_then(|call| call.with_interface(BUS))
                .and_then(|call| call.with_destination("org.freedesktop.DBus"))
                .and_then(|call| call.with_body(vec!["not a name".into(), DO_NOT_QUEUE.into()]))
                .expect("a call"),
            PATIENCE,
        )
        .expect_err("refused");
    assert!(
        matches!(&refused, Error::Refused { name, .. }
            if name == "org.freedesktop.DBus.Error.InvalidArgs"),
        "{refused:?}"
    );
}

/// Verifies: REQ-OPS-5. Technique: partition. Oracle: observation.
#[test]
fn the_bus_names_a_connection_s_user_and_its_process_by_a_pidfd() {
    let bus = Bus::start("dbus");
    let mut asking = connected(&bus);
    let told = connected(&bus);
    let credentials = asking
        .credentials(told.unique_name().as_ref(), PATIENCE)
        .expect("told");
    // The process is this one, as the kernel names the descriptor's.
    let info = std::fs::read_to_string(format!(
        "/proc/self/fdinfo/{}",
        std::os::fd::AsRawFd::as_raw_fd(&credentials.process)
    ))
    .expect("its information");
    assert!(
        info.lines()
            .any(|line| line == format!("Pid:\t{}", std::process::id())),
        "{info}"
    );
    assert_eq!(
        credentials.uid,
        std::fs::metadata("/proc/self")
            .map(|meta| std::os::unix::fs::MetadataExt::uid(&meta))
            .expect("its owner")
    );
    let refused = asking.credentials(":1.9999", PATIENCE).expect_err("nobody");
    assert!(matches!(refused, Error::Refused { .. }), "{refused:?}");
}

/// Verifies: REQ-NAMESPACE-5. Technique: partition, a name of atomos's own
/// asked for. Oracle: observation, the bus's answer.
#[test]
fn a_connection_s_socket_taken_out_ends_the_connection_once_shut_whoever_holds_a_copy() {
    let bus = Bus::start("dbus");
    let mut held = connected(&bus);
    assert_eq!(
        held.request_name(name!("Test"), DO_NOT_QUEUE, PATIENCE)
            .expect("asked"),
        1
    );
    let mut asking = connected(&bus);
    let socket = OwnedFd::from(held);
    let copy = socket.try_clone().expect("a copy");
    // Taken out, the socket is still the connection's: the name held.
    assert!(
        asking
            .name_owner(SERVICE, PATIENCE)
            .expect("asked")
            .is_some()
    );
    // Shut both ways, the connection ends though a copy stays open: the
    // bus says the name has no owner.
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .sender("org.freedesktop.DBus")
        .and_then(|rule| rule.member("NameOwnerChanged"))
        .and_then(|rule| rule.argument(0, SERVICE))
        .expect("a rule");
    asking.add_match(&rule, PATIENCE).expect("listened");
    UnixStream::from(socket)
        .shutdown(Shutdown::Both)
        .expect("shut");
    let start = Instant::now();
    let let_go = std::iter::from_fn(|| {
        asking
            .receive(PATIENCE.saturating_sub(start.elapsed()))
            .expect("received")
    })
    .any(|message| {
        message.kind() == Kind::Signal
            && message.argument(0) == Some(Argument::Text(SERVICE))
            && message.argument(2) == Some(Argument::Text(""))
    });
    assert!(let_go, "the name is still held");
    assert_eq!(asking.name_owner(SERVICE, PATIENCE).expect("asked"), None);
    drop(copy);
}

/// State transition of a name's owner -- nobody, a connection, nobody
/// again -- oracle the bus's `GetNameOwner` and `NameOwnerChanged`: a
/// wait for an owner the name has is answered at once; one for an owner
/// it does not come to have ends with its window, nothing said; and one
/// that a holder's leaving answers ends at the bus's word of it.
#[test]
fn a_name_s_owner_is_waited_for_until_the_bus_says_the_name_is_so_held() {
    let bus = Bus::start("dbus");
    let mut asking = connected(&bus);
    let until = |asking: &mut Connection, owner: Option<&str>, within: Duration| {
        asking
            .until_name_owner(SERVICE, owner, within)
            .unwrap_or_else(|error| panic!("asked: {}", atomos_error::said(&error)))
    };
    assert!(until(&mut asking, None, PATIENCE), "nobody holds it");
    let mut holding = connected(&bus);
    assert_eq!(
        holding
            .request_name(name!("Test"), DO_NOT_QUEUE, PATIENCE)
            .expect("asked"),
        1
    );
    let holder = holding.unique_name().to_string();
    assert!(
        until(&mut asking, Some(&holder), PATIENCE),
        "{holder} holds it"
    );
    // Held, and left so: the window passes with nothing said.
    let window = Duration::from_millis(500);
    let asked = Instant::now();
    assert!(!until(&mut asking, None, window), "it is held");
    assert!(asked.elapsed() >= window, "{:?}", asked.elapsed());
    // The holder gone: the bus says the name has no owner.
    drop(holding);
    assert!(until(&mut asking, None, PATIENCE), "its holder left");
    assert_eq!(asking.name_owner(SERVICE, PATIENCE).expect("asked"), None);
}

/// State transition of a name's owner after the wait has asked -- held,
/// then nobody -- oracle the bus's `NameOwnerChanged` and the order in
/// which the one broker dispatches: a monitor (`BecomeMonitor`) sees the
/// waiter's `GetNameOwner`, which the broker answers -- the holder -- as
/// it dispatches it, and only then is the holder let go, so that the wait
/// ends by nothing but the bus's word of the change, said after the
/// answer.
#[test]
fn a_change_said_after_the_wait_asked_ends_the_wait() {
    let bus = Bus::configured("dbus", Configuration::session().monitored());
    let mut holding = connected(&bus);
    assert_eq!(
        holding
            .request_name(name!("Test"), DO_NOT_QUEUE, PATIENCE)
            .expect("asked"),
        1
    );
    let mut watching = connected(&bus);
    let monitor = Message::method_call(atomos_dbus::specified::BUS_PATH, "BecomeMonitor")
        .and_then(|call| call.with_interface(atomos_dbus::specified::MONITORING))
        .and_then(|call| call.with_destination(atomos_dbus::specified::BUS.word()))
        .and_then(|call| {
            call.with_body(vec![
                Value::Array(Array::new(Type::String, Vec::new()).expect("no rules")),
                Value::Uint32(0),
            ])
        })
        .expect("a call");
    watching.call(&monitor, PATIENCE).expect("a monitor");
    let mut asking = connected(&bus);
    let asker = asking.unique_name().to_string();
    let waiting = std::thread::spawn(move || asking.until_name_owner(SERVICE, None, PATIENCE));
    loop {
        let seen = watching
            .receive(PATIENCE)
            .expect("monitored")
            .expect("the waiter's question, monitored");
        if seen.kind() == Kind::MethodCall
            && seen
                .sender()
                .is_some_and(|name| name.as_ref() == asker.as_str())
            && seen
                .member()
                .is_some_and(|member| member.as_ref() == "GetNameOwner")
        {
            break;
        }
    }
    drop(holding);
    assert_eq!(
        waiting
            .join()
            .expect("waited")
            .map_err(|error| atomos_error::said(&error)),
        Ok(true),
        "its holder left"
    );
}

#[test]
fn a_call_with_every_type_is_answered_in_both_byte_orders() {
    let bus = Bus::start("dbus");
    let mut server = service(&bus);
    let mut client = connected(&bus);
    let answering = std::thread::spawn(move || {
        for order in [Endianness::Big, Endianness::Little] {
            let asked = next_call(&mut server);
            assert_eq!(asked.endianness(), order, "the bus passes the order on");
            assert_eq!(asked.body().expect("its body"), every_type());
            let answer = Message::method_return(&asked)
                .and_then(|answer| answer.with_body(asked.body().expect("its body").to_vec()))
                .expect("an answer")
                .with_endianness(Endianness::Big);
            server.send(&answer, PATIENCE).expect("answered");
        }
    });
    for order in [Endianness::Big, Endianness::Little] {
        let answer = client
            .call(&call("Echo", every_type()).with_endianness(order), PATIENCE)
            .expect("answered");
        assert_eq!(answer.endianness(), Endianness::Big);
        assert_eq!(answer.body().expect("its body"), every_type());
        assert_eq!(answer.signature().to_string(), "ybnqiuxtdsoga{sv}(xs)at");
    }
    answering.join().expect("the server answered");
}

#[test]
fn descriptors_pass_through_the_bus_both_ways() {
    let bus = Bus::start("dbus");
    let mut server = service(&bus);
    let mut client = connected(&bus);
    let answering = std::thread::spawn(move || {
        let mut asked = next_call(&mut server);
        assert_eq!(
            asked.body().expect("its body"),
            [Value::UnixFd(0), Value::UnixFd(1)]
        );
        let mut fds = asked.take_fds().into_iter();
        let first = contents(fds.next().expect("the first"));
        let second = contents(fds.next().expect("the second"));
        let answer = Message::method_return(&asked)
            .and_then(|answer| answer.with_body(vec![Value::UnixFd(0)]))
            .expect("an answer")
            .with_fds(vec![file(&[first, second].concat())]);
        server.send(&answer, PATIENCE).expect("answered");
    });
    let asked = call("Join", vec![Value::UnixFd(0), Value::UnixFd(1)])
        .with_fds(vec![file(b"one,"), file(b"two")]);
    let mut answer = client.call(&asked, PATIENCE).expect("answered");
    assert_eq!(answer.body().expect("its body"), [Value::UnixFd(0)]);
    let joined = answer.take_fds().into_iter().next().expect("a descriptor");
    assert_eq!(contents(joined), b"one,two");
    answering.join().expect("the server answered");
}

#[test]
fn a_signal_reaches_the_connection_whose_rule_matches_it_alone() {
    let bus = Bus::start("dbus");
    let mut listener = connected(&bus);
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .interface("de.ts13.atomos.Test")
        .and_then(|rule| rule.argument(0, "wanted"))
        .expect("a rule");
    listener.add_match(&rule, PATIENCE).expect("asked for");
    let mut emitter = connected(&bus);
    let signal = |argument: &str| {
        Message::signal("/a", TEST, "Changed")
            .and_then(|signal| signal.with_body(vec![argument.into()]))
            .expect("a signal")
    };
    emitter.send(&signal("unwanted"), PATIENCE).expect("sent");
    emitter.send(&signal("wanted"), PATIENCE).expect("sent");
    // The bus keeps a sender's order: the first signal to arrive is the
    // wanted one only where the unwanted one never does. NameAcquired, the
    // bus's own, is sent to every connection without a rule.
    let arrived = loop {
        let message = listener
            .receive(PATIENCE)
            .expect("received")
            .expect("in time");
        if message.member().is_some_and(|member| member == "Changed") {
            break message;
        }
        assert_eq!(message.member().map(AsRef::as_ref), Some("NameAcquired"));
    };
    assert_eq!(arrived.body().expect("its body"), [Value::from("wanted")]);
    assert_eq!(arrived.sender(), Some(emitter.unique_name()));
    assert!(rule.matches(&arrived));
    // Removed, the rule matches nothing more; removed again, it is refused.
    listener.remove_match(&rule, PATIENCE).expect("removed");
    emitter.send(&signal("wanted"), PATIENCE).expect("sent");
    let marker = Message::method_call("/a", "Ping")
        .and_then(|call| call.with_destination(listener.unique_name().as_ref()))
        .expect("a call");
    emitter.send(&marker, PATIENCE).expect("sent");
    let next = listener
        .receive(PATIENCE)
        .expect("received")
        .expect("in time");
    assert_eq!(
        next.member().map(AsRef::as_ref),
        Some("Ping"),
        "no signal before it"
    );
    assert!(matches!(
        listener.remove_match(&rule, PATIENCE),
        Err(atomos_dbus::connection::Error::Refused { .. })
    ));
}

#[test]
fn an_answer_that_is_an_error_is_said_with_its_name() {
    let bus = Bus::start("dbus");
    let mut client = connected(&bus);
    let unknown = Message::method_call(atomos_dbus::specified::BUS_PATH, "NoSuchMethod")
        .and_then(|call| call.with_interface(BUS))
        .and_then(|call| call.with_destination("org.freedesktop.DBus"))
        .expect("a call");
    match client.call(&unknown, PATIENCE) {
        Err(Error::Refused { name, text }) => {
            assert_eq!(name, "org.freedesktop.DBus.Error.UnknownMethod");
            assert!(text.contains("NoSuchMethod"), "{text}");
        }
        other => panic!("refused, not {other:?}"),
    }
    // A rule that asks to eavesdrop, which the broker refuses every
    // connection (decision 0228: a monitor watches, nobody eavesdrops) --
    // so the rule reached it with its `eavesdrop` key.
    let eavesdropping = MatchRule::new()
        .eavesdrop(true)
        .argument(0, "x")
        .expect("a rule");
    match client.add_match(&eavesdropping, PATIENCE) {
        Err(Error::Refused { name, .. }) => {
            assert_eq!(name, "org.freedesktop.DBus.Error.AccessDenied");
        }
        other => panic!("refused, not {other:?}"),
    }
    // And the plain rule is taken.
    let plain = MatchRule::new().argument(0, "x").expect("a rule");
    assert!(client.add_match(&plain, PATIENCE).is_ok());
}

#[test]
fn a_property_is_read_out_of_its_variant() {
    let bus = Bus::start("dbus");
    let mut server = service(&bus);
    let mut client = connected(&bus);
    let answering = std::thread::spawn(move || {
        let asked = next_call(&mut server);
        assert_eq!(
            asked.interface().map(AsRef::as_ref),
            Some("org.freedesktop.DBus.Properties")
        );
        assert_eq!(
            asked.body().expect("its body"),
            [Value::from("de.ts13.atomos.Test"), Value::from("Active")]
        );
        let answer = Message::method_return(&asked)
            .and_then(|answer| {
                answer.with_body(vec![Value::Variant(Box::new(Value::Boolean(true)))])
            })
            .expect("an answer");
        server.send(&answer, PATIENCE).expect("answered");
    });
    assert_eq!(
        client
            .property(SERVICE, "/a", TEST, "Active", PATIENCE)
            .expect("read"),
        Value::Boolean(true)
    );
    answering.join().expect("the server answered");
}

#[test]
fn what_arrives_while_a_call_waits_is_kept_in_order_and_said_pending() {
    let bus = Bus::start("dbus");
    let mut server = service(&bus);
    let mut client = connected(&bus);
    // NameAcquired, which the bus sent at once, read away first.
    let acquired = client
        .receive(PATIENCE)
        .expect("received")
        .expect("in time");
    assert_eq!(acquired.member().map(AsRef::as_ref), Some("NameAcquired"));
    assert!(!client.pending());
    let unique = client.unique_name().to_string();
    let answering = std::thread::spawn(move || {
        let asked = next_call(&mut server);
        for number in [1_u32, 2] {
            let signal = Message::signal("/a", TEST, "Before")
                .and_then(|signal| signal.with_destination(&unique))
                .and_then(|signal| signal.with_body(vec![number.into()]))
                .expect("a signal");
            server.send(&signal, PATIENCE).expect("sent");
        }
        let answer = Message::method_return(&asked).expect("an answer");
        server.send(&answer, PATIENCE).expect("answered");
    });
    client
        .call(&call("Ping", Vec::new()), PATIENCE)
        .expect("answered");
    answering.join().expect("the server answered");
    assert!(client.pending());
    for number in [1_u32, 2] {
        let kept = client
            .receive(Duration::ZERO)
            .expect("received")
            .expect("kept");
        assert_eq!(kept.body().expect("its body"), [Value::Uint32(number)]);
    }
    assert!(!client.pending());
    assert!(client.as_fd().try_clone_to_owned().is_ok());
}

#[test]
fn what_was_kept_while_a_call_waited_is_taken_apart_from_what_came_after_its_answer() {
    // Said before the answer, said after it: the first is older than the
    // answer, the second newer, and a program that follows a state by
    // signals and asks for it as well takes them on each side of it.
    let bus = Bus::start("dbus");
    let mut server = service(&bus);
    let mut client = connected(&bus);
    let acquired = client
        .receive(PATIENCE)
        .expect("received")
        .expect("in time");
    assert_eq!(acquired.member().map(AsRef::as_ref), Some("NameAcquired"));
    let unique = client.unique_name().to_string();
    let said = |member: &str, number: u32| {
        Message::signal("/a", TEST, member)
            .and_then(|signal| signal.with_destination(&unique))
            .and_then(|signal| signal.with_body(vec![number.into()]))
            .expect("a signal")
    };
    let before = [said("Before", 1), said("Before", 2)];
    let after = said("After", 3);
    let answering = std::thread::spawn(move || {
        let asked = next_call(&mut server);
        for signal in &before {
            server.send(signal, PATIENCE).expect("sent");
        }
        let answer = Message::method_return(&asked).expect("an answer");
        server.send(&answer, PATIENCE).expect("answered");
        server.send(&after, PATIENCE).expect("sent");
    });
    client
        .call(&call("Ping", Vec::new()), PATIENCE)
        .expect("answered");
    answering.join().expect("the server answered");
    for number in [1_u32, 2] {
        let kept = client.kept().expect("kept");
        assert_eq!(kept.member().map(AsRef::as_ref), Some("Before"));
        assert_eq!(kept.body().expect("its body"), [Value::Uint32(number)]);
    }
    assert!(client.kept().is_none(), "nothing after the answer is kept");
    let later = client
        .receive(PATIENCE)
        .expect("received")
        .expect("in time");
    assert_eq!(later.member().map(AsRef::as_ref), Some("After"));
    assert_eq!(later.body().expect("its body"), [Value::Uint32(3)]);
}

#[test]
fn a_message_larger_than_the_socket_holds_crosses_whole() {
    let bus = Bus::start("dbus");
    let mut server = service(&bus);
    let mut client = connected(&bus);
    let large: Vec<Value> = (0_u8..=255)
        .cycle()
        .take(4 << 20)
        .map(Value::Byte)
        .collect();
    let large = Array::new(Type::Byte, large).expect("bytes");
    let expected = large.clone();
    let answering = std::thread::spawn(move || {
        let asked = next_call(&mut server);
        assert_eq!(asked.body().expect("its body"), [Value::Array(expected)]);
        let answer = Message::method_return(&asked)
            .and_then(|answer| answer.with_body(asked.body().expect("its body").to_vec()))
            .expect("an answer");
        server.send(&answer, PATIENCE).expect("answered");
    });
    let answer = client
        .call(&call("Echo", vec![large.clone().into()]), PATIENCE)
        .expect("answered");
    assert_eq!(answer.body().expect("its body"), [Value::Array(large)]);
    answering.join().expect("the server answered");
}

#[test]
fn a_bus_that_goes_away_ends_the_connection_and_a_call_waits_its_time() {
    let mut bus = Bus::start("dbus");
    let mut client = connected(&bus);
    let _server = service(&bus);
    // A call the holder never answers waits as long as it was given.
    let given = Duration::from_millis(200);
    assert!(matches!(
        client.call(&call("Ignored", Vec::new()), given),
        Err(Error::TimedOut(within)) if within == given
    ));
    // Nothing comes, in no time at all.
    while client.receive(Duration::ZERO).expect("received").is_some() {}
    bus.stop();
    let ended = loop {
        match client.receive(PATIENCE) {
            Ok(Some(_)) => {}
            outcome => break outcome,
        }
    };
    assert!(matches!(ended, Err(Error::Closed)), "{ended:?}");
}

/// The variable that makes this test binary a client that calls the
/// test's service on the bus its value names, and ends once it is
/// answered: a caller that ends after a service asked who it is.
const CHILD: &str = "ATOMOS_DBUS_BUS_CHILD";

/// The test that is the child's part.
const CALLING: &str = "a_calling_child_calls_and_ends_once_answered_when_it_is_one";

/// The child's part: call [`SERVICE`] on the bus its variable names, and
/// end once answered.
#[test]
fn a_calling_child_calls_and_ends_once_answered_when_it_is_one() {
    if let Some(address) = std::env::var_os(CHILD) {
        let address = address.to_str().expect("an address in text");
        let mut connection = Connection::open(address, PATIENCE).expect("connected");
        connection
            .call(&call("Wait", Vec::new()), PATIENCE)
            .expect("answered");
        std::process::exit(0);
    }
}

/// The process a descriptor's information names (`Pid:`), as the kernel
/// says it: `-1` for a pidfd whose process ended and was waited for.
fn named_by(descriptor: &OwnedFd) -> String {
    let information = std::fs::read_to_string(format!(
        "/proc/self/fdinfo/{}",
        std::os::fd::AsRawFd::as_raw_fd(descriptor)
    ))
    .expect("the descriptor's information");
    information
        .lines()
        .find_map(|line| line.strip_prefix("Pid:\t"))
        .expect("a pidfd's Pid:")
        .to_owned()
}

/// Verifies: R22.35. Technique: state transition -- the caller calling,
/// then ended and waited for. Oracle: specification -- the D-Bus
/// Specification's `GetConnectionCredentials` (`UnixUserID`, `ProcessFD`)
/// and decision 0216: the pidfd names the process that connected, and
/// once it ended names no process at all, whatever since took its number.
#[test]
fn the_bus_names_a_caller_s_user_and_its_process_and_never_another_that_took_its_number() {
    let bus = Bus::start("dbus");
    let mut server = service(&bus);
    let mut child = atomos_testkit::run::test_started(CALLING, CHILD, bus.address())
        .expect("the child started");
    let asked = next_call(&mut server);
    let sender = asked.sender().expect("a sender").to_string();
    let told = server.credentials(&sender, PATIENCE).expect("told");
    assert_eq!(told.uid, atomos_syscall::process::getuid().as_raw());
    assert_eq!(named_by(&told.process), child.id().to_string());
    assert_eq!(
        atomos_syscall::process::pidfd_ended(&told.process),
        Ok(false)
    );
    let answered = Message::method_return(&asked).expect("an answer");
    server.send(&answered, PATIENCE).expect("answered");
    assert!(
        atomos_testkit::run::reaped(&mut child, atomos_testkit::timeout::Timeout::Start)
            .expect("the child ended and was waited for")
            .success()
    );
    // Its number is free for any other process now: the pidfd says the
    // caller ended, and names nobody.
    assert_eq!(
        atomos_syscall::process::pidfd_ended(&told.process),
        Ok(true)
    );
    assert_eq!(named_by(&told.process), "-1");
}

/// Verifies: R22.35. Technique: example. Oracle: specification -- the
/// D-Bus Specification: the bus answers a name nobody holds with
/// `org.freedesktop.DBus.Error.NameHasNoOwner`.
#[test]
fn the_bus_names_nobody_for_a_connection_it_does_not_know() {
    let bus = Bus::start("dbus");
    let mut client = connected(&bus);
    let untold = client.credentials(":1.4096", PATIENCE);
    assert!(
        matches!(&untold, Err(Error::Refused { name, .. })
            if name == atomos_dbus::specified::NAME_HAS_NO_OWNER.word()),
        "{untold:?}"
    );
}

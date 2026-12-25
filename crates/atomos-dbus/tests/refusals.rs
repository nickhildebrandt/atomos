// SPDX-License-Identifier: Apache-2.0

//! The client against a bus that misbehaves -- made by the test with this
//! crate's own server side, since a real bus never does: an authentication
//! rejected or never answered, a greeting of the wrong shape, messages
//! that break the protocol, descriptors declared and never sent, answers of
//! the wrong shape, a flood while a call waits, a socket that fills, a
//! peer that resets, a queue of connections that is full, and addresses
//! that name nothing to connect to.
//! Each ends the call or the connection with what went wrong, in time.

#[expect(
    dead_code,
    reason = "the crate's test programs share the helpers, and this one uses some of them"
)]
mod common;

use std::io::ErrorKind;
use std::num::NonZeroU32;
use std::os::fd::AsFd as _;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_dbus::authentication;
use atomos_dbus::connection::{Connection, Error, QUEUED_BYTES, QUEUED_FDS};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{self, Message};
use atomos_dbus::specified::{ACCESS_DENIED, NAME_HAS_NO_OWNER, SERVICE_UNKNOWN};
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, name};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::{AddressFamily, SocketAddrUnix, SocketType};
use atomos_syscall::time::Timespec;
use atomos_testkit::bus::Scripted;
use atomos_testkit::timeout::Timeout;
use atomos_testkit::waited;

use common::bus::PATIENCE;
use common::descriptors::file;

/// The interface the tests' signals are of.
const TEST: ReverseDomainName = name!("Test");

/// An interface of no service's, whose property is asked.
const EXAMPLE: ReverseDomainName = atomos_namespace::name!("Test", "B");

/// The error opening a connection to `fake` ends in.
fn refused_open(fake: &Scripted) -> Error {
    Connection::open(fake.address(), PATIENCE).expect_err("refused")
}

/// A connection to `fake`, authenticated and greeted.
fn opened(fake: &Scripted) -> Connection {
    Connection::open(fake.address(), PATIENCE)
        .unwrap_or_else(|error| panic!("opened: {}", atomos_error::said(&error)))
}

/// A signal `member` carrying the descriptor of index `index`.
fn handing(member: &str, index: u32) -> Message {
    Message::signal("/a", TEST, member)
        .and_then(|signal| signal.with_body(vec![Value::UnixFd(index)]))
        .expect("a signal")
}

#[test]
fn a_connection_to_the_fake_bus_is_greeted_with_its_name() {
    let fake = Scripted::serve(|peer| {
        assert!(peer.authenticate(true).unix_fds);
        peer.welcome();
    });
    // Past an address of a transport this does not speak, and an empty
    // one, to the bus's; given longer than a clock counts.
    let connection = Connection::open(
        &format!("tcp:host=localhost,port=1;;{}", fake.address()),
        Duration::MAX,
    )
    .expect("opened");
    assert_eq!(connection.unique_name().as_ref(), Scripted::UNIQUE);
    assert!(connection.unix_fds());
    fake.ended();
}

#[test]
fn an_authentication_rejected_is_said_as_the_server_said_it() {
    let fake = Scripted::serve(|peer| {
        assert_eq!(peer.read_some().first(), Some(&0));
        peer.write(b"REJECTED DBUS_COOKIE_SHA1\r\n");
    });
    let refused = refused_open(&fake);
    assert!(
        matches!(
            &refused,
            Error::Authentication(authentication::Error::Rejected { mechanisms })
                if mechanisms == &["DBUS_COOKIE_SHA1"]
        ),
        "{refused:?}"
    );
    fake.ended();
}

#[test]
fn a_bus_that_never_answers_the_authentication_is_waited_for_in_time() {
    let fake = Scripted::serve(|peer| {
        // The greeting read, and nothing said until the client gives up.
        assert_ne!(peer.read_some(), b"");
        assert_eq!(peer.read_some(), b"");
    });
    let given = Duration::from_millis(200);
    let started = Instant::now();
    assert!(matches!(
        Connection::open(fake.address(), given),
        Err(Error::TimedOut(within)) if within == given
    ));
    assert!(started.elapsed() >= given);
    fake.ended();
}

#[test]
fn a_bus_that_closes_during_the_authentication_ends_it() {
    let fake = Scripted::serve(|peer| {
        assert_ne!(peer.read_some(), b"");
    });
    assert!(matches!(refused_open(&fake), Error::Closed));
    fake.ended();
}

#[test]
fn a_greeting_that_names_nobody_is_refused() {
    let fake = Scripted::serve(|peer| {
        peer.authenticate(true);
        let hello = peer.message();
        let welcome = Message::method_return(&hello)
            .and_then(|welcome| welcome.with_body(vec![Value::Uint32(1)]))
            .expect("a welcome of the wrong shape");
        peer.send(&welcome);
    });
    assert!(matches!(
        refused_open(&fake),
        Error::Unexpected { method: "Hello" }
    ));
    fake.ended();
}

#[test]
fn a_message_that_breaks_the_protocol_ends_the_connection() {
    for (name, broken) in [
        (
            "a byte order of none",
            *b"x\x02\x00\x01\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00",
        ),
        (
            "a version of two",
            *b"l\x02\x00\x02\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00",
        ),
    ] {
        let fake = Scripted::serve(move |peer| {
            peer.authenticate(true);
            peer.welcome();
            peer.write(&broken);
        });
        let mut connection = opened(&fake);
        let ended = connection.receive(PATIENCE).expect_err(name);
        assert!(matches!(ended, Error::Message(_)), "{name}: {ended:?}");
        // The stream lost its framing: the connection is used no more.
        assert!(matches!(connection.receive(PATIENCE), Err(Error::Broken)));
        let signal = Message::signal("/a", TEST, "After").expect("a signal");
        assert!(matches!(
            connection.send(&signal, PATIENCE),
            Err(Error::Broken)
        ));
        fake.ended();
    }
}

#[test]
fn messages_that_came_together_are_handed_on_without_waiting() {
    let (go, going) = mpsc::channel::<()>();
    let (done, waiting) = mpsc::channel::<()>();
    let fake = Scripted::serve(move |peer| {
        peer.authenticate(true);
        peer.welcome();
        waited::received(&going, Timeout::Answer).expect("the client is open");
        // Two signals in one write, and the last one's first half.
        let signal = |serial| {
            Message::signal("/a", TEST, "Together")
                .expect("a signal")
                .encode(NonZeroU32::new(serial).expect("a serial"))
                .expect("written")
        };
        let mut bytes = [signal(1), signal(2)].concat();
        let third = signal(3);
        bytes.extend_from_slice(&third[..third.len() / 2]);
        peer.write(&bytes);
        let _ = waited::received(&waiting, Timeout::Answer);
    });
    let mut connection = opened(&fake);
    assert!(!connection.pending(), "nothing sent yet");
    go.send(()).expect("the fake bus waits");
    assert!(connection.receive(PATIENCE).expect("the first").is_some());
    assert!(connection.pending(), "the second, read with the first");
    assert!(connection.receive(PATIENCE).expect("the second").is_some());
    assert!(!connection.pending(), "half of the third is no message");
    done.send(()).expect("the fake bus waits");
    fake.ended();
}

#[test]
fn descriptors_declared_and_never_sent_end_the_connection() {
    let fake = Scripted::serve(|peer| {
        peer.authenticate(true);
        peer.welcome();
        // The message alone goes: the fake bus writes bytes, never
        // descriptors.
        peer.send(&handing("Handed", 0).with_fds(vec![file(b"never sent")]));
    });
    let mut connection = opened(&fake);
    assert!(matches!(
        connection.receive(PATIENCE),
        Err(Error::Message(message::Error::Descriptors {
            declared: 1,
            attached: 0
        }))
    ));
    assert!(matches!(connection.receive(PATIENCE), Err(Error::Broken)));
    fake.ended();
}

#[test]
fn a_message_declaring_descriptors_it_does_not_carry_is_not_sent() {
    let fake = Scripted::serve(|peer| {
        peer.authenticate(true);
        peer.welcome();
        // The one that is whole, and nothing before it.
        let sent = peer.message();
        assert_eq!(sent.member().map(AsRef::as_ref), Some("Handed"));
        assert_eq!(sent.unix_fds(), 1);
    });
    let mut connection = opened(&fake);
    // Read, its descriptor never attached.
    let written = handing("Handed", 0)
        .with_fds(vec![file(b"kept")])
        .encode(NonZeroU32::MIN)
        .expect("written");
    let unattached = Message::read(&written).expect("read");
    assert!(matches!(
        connection.send(&unattached, PATIENCE),
        Err(Error::Message(message::Error::Descriptors {
            declared: 1,
            attached: 0
        }))
    ));
    // Its descriptors taken, it declares none, and its index is past them.
    let mut taken = handing("Handed", 0).with_fds(vec![file(b"taken")]);
    assert_eq!(taken.take_fds().len(), 1);
    assert_eq!(taken.unix_fds(), 0);
    assert!(matches!(
        connection.send(&taken, PATIENCE),
        Err(Error::Message(message::Error::Body(_)))
    ));
    // Neither broke the stream.
    connection
        .send(
            &handing("Handed", 0).with_fds(vec![file(b"sent")]),
            PATIENCE,
        )
        .expect("sent");
    drop(connection);
    fake.ended();
}

/// A signal `member` of `length` bytes of text, written with `serial`.
fn spoken(member: &str, length: usize, serial: u32) -> Vec<u8> {
    Message::signal("/a", TEST, member)
        .and_then(|signal| signal.with_body(vec!["a".repeat(length).into()]))
        .expect("a signal")
        .encode(NonZeroU32::new(serial).expect("a serial"))
        .expect("written")
}

/// The call the flood tests make.
fn asking() -> Message {
    Message::method_call("/a", "Ask")
        .and_then(|call| call.with_destination("de.ts13.atomos.Asked"))
        .expect("a call")
}

#[test]
fn what_comes_during_a_call_past_its_bound_is_let_go_and_counted() {
    let longer = QUEUED_BYTES + 1;
    let fake = Scripted::serve(move |peer| {
        peer.authenticate(true);
        peer.welcome();
        // One message longer than the bound, alone in the queue: kept.
        let asked = peer.message();
        peer.write(&spoken("Long", longer, 1));
        peer.send(&Message::method_return(&asked).expect("an answer"));
        // Again, and one more, which would take the queue past its bound;
        // and one after the answer, which no wait holds.
        let asked = peer.message();
        let flood = [spoken("Long", longer, 2), spoken("More", 0, 3)].concat();
        peer.write(&flood);
        peer.send(&Message::method_return(&asked).expect("an answer"));
        peer.write(&spoken("After", 0, 4));
        // The connection goes on.
        let asked = peer.message();
        peer.send(&Message::method_return(&asked).expect("an answer"));
    });
    let mut connection = opened(&fake);
    let member = |message: Option<Message>| {
        message
            .expect("a message")
            .member()
            .map(ToString::to_string)
    };
    connection.call(&asking(), PATIENCE).expect("answered");
    assert_eq!(connection.let_go(), 0);
    assert_eq!(
        member(connection.receive(PATIENCE).expect("received")).as_deref(),
        Some("Long")
    );
    // The queue empty again, the long one is kept a second time.
    connection.call(&asking(), PATIENCE).expect("answered");
    assert_eq!(connection.let_go(), 1);
    assert_eq!(connection.let_go(), 0, "told once");
    assert_eq!(
        member(connection.receive(PATIENCE).expect("received")).as_deref(),
        Some("Long")
    );
    assert_eq!(
        member(connection.receive(PATIENCE).expect("received")).as_deref(),
        Some("After")
    );
    connection.call(&asking(), PATIENCE).expect("answered");
    fake.ended();
}

#[test]
fn a_stranger_s_flood_during_a_call_is_discarded_where_only_some_senders_are_kept() {
    let longer = QUEUED_BYTES + 1;
    let from = |sender: &str, member: &str, length: usize, serial: u32| {
        Message::signal("/a", TEST, member)
            .and_then(|signal| signal.with_sender(sender))
            .and_then(|signal| signal.with_body(vec!["a".repeat(length).into()]))
            .expect("a signal")
            .encode(NonZeroU32::new(serial).expect("a serial"))
            .expect("written")
    };
    let fake = Scripted::serve(move |peer| {
        peer.authenticate(true);
        peer.welcome();
        // While the call waits: a stranger's message past the bound, one
        // that names no sender, and then the kept senders' -- which,
        // unkept, would be let go behind the stranger's.
        let asked = peer.message();
        let flood = [
            from(":1.99", "Junk", longer, 1),
            spoken("Unsigned", 0, 2),
            from(":1.7", "Heeded", 0, 3),
            from("org.freedesktop.DBus", "OfTheBus", 0, 4),
        ]
        .concat();
        peer.write(&flood);
        peer.send(&Message::method_return(&asked).expect("an answer"));
        // With no call waiting, a stranger's is read all the same.
        peer.write(&from(":1.99", "Read", 0, 5));
    });
    let mut connection = opened(&fake);
    connection.keep_only_from(vec![":1.7".to_owned(), "org.freedesktop.DBus".to_owned()]);
    connection.call(&asking(), PATIENCE).expect("answered");
    assert_eq!(connection.let_go(), 0, "nothing heeded was let go");
    let members = (0..3)
        .map(|_| {
            connection
                .receive(PATIENCE)
                .expect("received")
                .and_then(|message| message.member().map(ToString::to_string))
        })
        .collect::<Vec<_>>();
    assert_eq!(
        members,
        [Some("Heeded"), Some("OfTheBus"), Some("Read")].map(|member| member.map(str::to_owned))
    );
    fake.ended();
}

#[test]
fn a_call_to_a_unique_name_is_answered_by_that_connection_or_the_bus_alone() {
    let answer = |asked: &Message, sender: &str, said: &str| {
        Message::method_return(asked)
            .and_then(|answer| answer.with_sender(sender))
            .and_then(|answer| answer.with_body(vec![Value::from(said)]))
            .expect("an answer")
    };
    let fake = Scripted::serve(move |peer| {
        peer.authenticate(true);
        peer.welcome();
        // A stranger's answer of the call's serial, and then the callee's.
        let asked = peer.message();
        peer.send(&answer(&asked, ":1.99", "forged"));
        peer.send(&answer(&asked, ":1.7", "answered"));
        // The bus's own, where the callee is gone.
        let asked = peer.message();
        peer.send(
            &Message::error(&asked, SERVICE_UNKNOWN, "gone")
                .and_then(|error| error.with_sender("org.freedesktop.DBus"))
                .expect("an error"),
        );
        // A call to a well-known name: whoever holds it answers.
        let asked = peer.message();
        peer.send(&answer(&asked, ":1.42", "held"));
    });
    let mut connection = opened(&fake);
    let to = |destination: &str| {
        Message::method_call("/a", "Ask")
            .and_then(|call| call.with_destination(destination))
            .expect("a call")
    };
    let said = |answer: Message| {
        answer.body().expect("a body")[0]
            .string()
            .map(str::to_owned)
    };
    let answered = connection.call(&to(":1.7"), PATIENCE).expect("answered");
    assert_eq!(said(answered).as_deref(), Some("answered"));
    // The forged answer is no message of anybody's either: nothing is kept.
    assert!(
        connection
            .receive(Duration::ZERO)
            .expect("received")
            .is_none()
    );
    let refused = connection
        .call(&to(":1.8"), PATIENCE)
        .expect_err("refused by the bus");
    assert!(
        matches!(&refused, Error::Refused { name, .. } if name == "org.freedesktop.DBus.Error.ServiceUnknown"),
        "{}",
        atomos_error::said(&refused)
    );
    let answered = connection
        .call(&to("de.ts13.atomos.Asked"), PATIENCE)
        .expect("answered");
    assert_eq!(said(answered).as_deref(), Some("held"));
    fake.ended();
}

#[test]
fn descriptors_that_come_during_a_call_past_their_bound_are_let_go() {
    let fake = Scripted::serve(|peer| {
        peer.authenticate(true);
        peer.welcome();
        let asked = peer.message();
        // One past the bound, each message with its descriptor.
        let handed = file(b"handed");
        for serial in 1..=QUEUED_FDS + 1 {
            let bytes = handing("Handed", 0)
                .with_fds(vec![file(b"declared")])
                .encode(NonZeroU32::new(u32::try_from(serial).expect("few")).expect("a serial"))
                .expect("written");
            atomos_syscall::net::sendmsg(
                peer.stream(),
                &bytes,
                &[handed.as_fd()],
                atomos_syscall::net::SendFlags::NOSIGNAL,
            )
            .expect("sent");
        }
        peer.send(&Message::method_return(&asked).expect("an answer"));
    });
    let mut connection = opened(&fake);
    connection.call(&asking(), PATIENCE).expect("answered");
    assert_eq!(connection.let_go(), 1);
    for _ in 0..QUEUED_FDS {
        let handed = connection
            .receive(PATIENCE)
            .expect("received")
            .expect("one kept");
        assert_eq!(handed.fds().len(), 1);
    }
    assert!(
        !connection.pending(),
        "the last let go, its descriptor closed"
    );
    fake.ended();
}

#[test]
fn a_connection_that_does_not_pass_descriptors_sends_none() {
    let fake = Scripted::serve(|peer| {
        assert!(!peer.authenticate(false).unix_fds);
        peer.welcome();
    });
    let mut connection = opened(&fake);
    assert!(!connection.unix_fds());
    assert!(matches!(
        connection.send(
            &handing("Handed", 0).with_fds(vec![file(b"kept")]),
            PATIENCE
        ),
        Err(Error::NoUnixFds)
    ));
    // One the codec refuses -- a descriptor it does not carry -- is
    // refused before anything is written.
    assert!(matches!(
        connection.send(&handing("Broken", 3), PATIENCE),
        Err(Error::Message(message::Error::Body(_)))
    ));
    fake.ended();
}

/// Verifies: REQ-NAMESPACE-5. Technique: partition, a name of atomos's own
/// asked for. Oracle: observation, the bus's answer.
#[test]
fn answers_of_the_wrong_shape_are_refused_by_each_method() {
    let fake = Scripted::serve(|peer| {
        peer.authenticate(true);
        peer.welcome();
        // GetNameOwner, RequestName and Get answered with nothing.
        for _ in 0..3 {
            let asked = peer.message();
            peer.send(&Message::method_return(&asked).expect("an answer"));
        }
        // GetNameOwner refused as nobody's, then as something else.
        let asked = peer.message();
        peer.send(&Message::error(&asked, NAME_HAS_NO_OWNER, "nobody").expect("refused"));
        let asked = peer.message();
        peer.send(&Message::error(&asked, ACCESS_DENIED, "no").expect("refused"));
        // AddMatch answered.
        let asked = peer.message();
        assert_eq!(
            asked.body().expect("its body"),
            [Value::from("type='signal'")]
        );
        peer.send(&Message::method_return(&asked).expect("an answer"));
    });
    let mut connection = opened(&fake);
    assert!(matches!(
        connection.name_owner("org.a.b", PATIENCE),
        Err(Error::Unexpected {
            method: "GetNameOwner"
        })
    ));
    assert!(matches!(
        connection.request_name(name!("a", "b"), 0, PATIENCE),
        Err(Error::Unexpected {
            method: "RequestName"
        })
    ));
    assert!(matches!(
        connection.property("org.a.b", "/a", EXAMPLE, "P", PATIENCE),
        Err(Error::Unexpected { method: "Get" })
    ));
    assert_eq!(
        connection
            .name_owner("org.a.b", PATIENCE)
            .expect("nobody's"),
        None
    );
    let refused = connection
        .name_owner("org.a.b", PATIENCE)
        .expect_err("refused");
    assert!(
        matches!(&refused, Error::Refused { name, text }
            if name == "org.freedesktop.DBus.Error.AccessDenied" && text == "no"),
        "{refused:?}"
    );
    connection
        .add_match(&MatchRule::new().kind(message::Kind::Signal), PATIENCE)
        .expect("asked for");
    // A call made of names that break their grammar is refused here,
    // before anything is written.
    assert!(matches!(
        connection.property("a", "/a", EXAMPLE, "P", PATIENCE),
        Err(Error::Message(message::Error::Name(_)))
    ));
    fake.ended();
}

#[test]
fn credentials_without_a_user_or_a_pidfd_tell_nothing() {
    /// A `GetConnectionCredentials` answer of `entries`.
    fn credentials(entries: Vec<(&str, Value)>) -> Vec<Value> {
        let entries = entries
            .into_iter()
            .map(|(key, value)| (Value::from(key), Value::Variant(Box::new(value))))
            .collect();
        vec![Value::Array(
            atomos_dbus::value::Array::dictionary(
                atomos_dbus::signature::Type::String,
                atomos_dbus::signature::Type::Variant,
                entries,
            )
            .expect("a dictionary"),
        )]
    }
    let fake = Scripted::serve(|peer| {
        peer.authenticate(true);
        peer.welcome();
        let answers = [
            // Nothing at all.
            Vec::new(),
            // A user and no process: a bus older than dbus-daemon 1.15.6.
            credentials(vec![("UnixUserID", Value::Uint32(1000))]),
        ];
        for body in answers {
            let asked = peer.message();
            assert_eq!(asked.body().expect("its body"), [Value::from(":1.7")]);
            peer.send(
                &Message::method_return(&asked)
                    .and_then(|answer| answer.with_body(body))
                    .expect("an answer"),
            );
        }
    });
    let mut connection = opened(&fake);
    let nothing = connection.credentials(":1.7", PATIENCE);
    assert!(
        matches!(
            nothing,
            Err(Error::Unexpected {
                method: "GetConnectionCredentials"
            })
        ),
        "{nothing:?}"
    );
    let no_process = connection.credentials(":1.7", PATIENCE);
    assert!(
        matches!(no_process, Err(Error::NoProcessFd)),
        "{no_process:?}"
    );
    fake.ended();
}

#[test]
fn a_socket_the_bus_does_not_read_fills_and_the_send_waits_its_time() {
    let (done, waiting) = mpsc::channel::<()>();
    let fake = Scripted::serve(move |peer| {
        peer.authenticate(true);
        peer.welcome();
        // Nothing read again until the client gave up.
        let _ = waited::received(&waiting, Timeout::Answer);
    });
    let mut connection = opened(&fake);
    // Far more than a socket's buffer holds.
    let large = Message::signal("/a", TEST, "Large")
        .and_then(|signal| signal.with_body(vec!["a".repeat(4 << 20).into()]))
        .expect("a signal");
    let given = Duration::from_millis(200);
    let started = Instant::now();
    assert!(matches!(
        connection.send(&large, given),
        Err(Error::TimedOut(within)) if within == given
    ));
    assert!(started.elapsed() >= given);
    // Half of it written, and the rest not: the stream lost its framing.
    let small = Message::signal("/a", TEST, "Small").expect("a signal");
    assert!(matches!(
        connection.send(&small, PATIENCE),
        Err(Error::Broken)
    ));
    done.send(()).expect("the fake bus waits");
    fake.ended();
}

#[test]
fn a_peer_that_resets_the_connection_ends_it() {
    let fake = Scripted::serve(|peer| {
        peer.authenticate(true);
        peer.welcome();
        // The client's next message waited for and left unread: a socket
        // closed with bytes unread resets the other end.
        let patience = Timespec {
            tv_sec: i64::try_from(Scripted::SILENCE.as_secs()).expect("seconds"),
            tv_nsec: 0,
        };
        let ready = atomos_syscall::event::poll(
            &mut [PollFd::new(peer.stream(), PollFlags::IN)],
            Some(&patience),
        )
        .expect("waited");
        assert_eq!(ready, 1);
    });
    let mut connection = opened(&fake);
    let signal = Message::signal("/a", TEST, "Unread").expect("a signal");
    connection.send(&signal, PATIENCE).expect("sent");
    fake.ended();
    // The reset the kernel says is the bus's end, as its end of file is.
    let reset = connection.receive(PATIENCE).expect_err("reset");
    assert!(matches!(reset, Error::Closed), "{reset:?}");
    // And a send, the broken pipe: nobody is at the other end.
    let gone = connection.send(&signal, PATIENCE).expect_err("gone");
    assert!(matches!(gone, Error::Closed), "{gone:?}");
}

#[test]
fn a_full_queue_of_connections_is_waited_on_until_the_time_is_up() {
    // A socket with room in its queue for one connection, that accepts
    // nobody. In a shallow directory, for the length of the path
    // a connection is given (§5d rule 31).
    let directory =
        atomos_testkit::shallow::directory("dbus-queue").expect("a directory of the test's own");
    let listening = atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::STREAM, None)
        .expect("a socket");
    let place = directory.path().join("bus");
    atomos_syscall::net::bind(&listening, &SocketAddrUnix::new(place).expect("short"))
        .expect("bound");
    atomos_syscall::net::listen(&listening, 0).expect("listening");
    let address = format!("unix:path={}", directory.path().join("bus").display());
    let given = Duration::from_millis(200);
    // The first takes the one place and is never answered; the second
    // finds the queue full, waits in connect(2) for room, and is refused
    // when its time is up: EAGAIN, as unix(7) says it.
    assert!(matches!(
        Connection::open(&address, given),
        Err(Error::TimedOut(within)) if within == given
    ));
    let started = Instant::now();
    let refused = Connection::open(&address, given).expect_err("the queue full");
    assert!(
        matches!(&refused, Error::Connect { source, .. } if source.kind() == ErrorKind::WouldBlock),
        "{refused:?}"
    );
    assert!(started.elapsed() >= given);
}

#[test]
fn an_address_that_names_nothing_to_connect_to_is_refused() {
    assert!(matches!(
        Connection::open("tcp:host=localhost,port=1", PATIENCE),
        Err(Error::Address(_))
    ));
    assert!(matches!(
        Connection::open("", PATIENCE),
        Err(Error::Address(_))
    ));
    // Every address tried, the last one's failure said.
    let nowhere = Connection::open(
        "unix:path=/nonexistent/atomos-dbus;unix:abstract=atomos-dbus-nobody-listens",
        PATIENCE,
    )
    .expect_err("nobody listens");
    assert!(
        matches!(&nowhere, Error::Connect { address, source }
            if address.starts_with("unix:path=/nonexistent")
                && source.kind() == ErrorKind::ConnectionRefused),
        "{nowhere:?}"
    );
    let long = format!("unix:path=/{}", "a".repeat(200));
    let refused = Connection::open(&long, PATIENCE).expect_err("too long");
    assert!(
        matches!(&refused, Error::Connect { source, .. } if source.kind() == ErrorKind::InvalidFilename),
        "{refused:?}"
    );
}

#[test]
fn each_error_says_what_went_wrong() {
    let said: Vec<String> = [
        Error::Address(atomos_dbus::address::Error::Empty),
        Error::Connect {
            address: "unix:path=/a".to_owned(),
            source: ErrorKind::NotFound.into(),
        },
        Error::Socket(atomos_syscall_process::Errno::IO),
        Error::Authentication(authentication::Error::Early),
        Error::Message(message::Error::Truncated),
        Error::Rule(atomos_dbus::matching::Error::Malformed {
            text: "a".to_owned(),
            why: "b".to_owned(),
        }),
        Error::Closed,
        Error::Cut,
        Error::TimedOut(Duration::from_secs(2)),
        Error::Refused {
            name: "a.B".to_owned(),
            text: "no".to_owned(),
        },
        Error::Unexpected { method: "Hello" },
        Error::NoUnixFds,
        Error::Broken,
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(
        said,
        [
            "the bus's address names nothing to connect to",
            "the bus at unix:path=/a could not be connected to",
            "the bus's socket failed",
            "the bus did not authenticate the connection",
            "a message broke the protocol",
            "a match rule broke its grammar",
            "the bus closed the connection",
            "the bus closed the connection within a message",
            "the bus did not answer within 2s",
            "the call was refused as a.B: no",
            "the answer to Hello is not of its method's shape",
            "the connection does not pass descriptors, and the message carries some",
            "the connection lost the framing of its stream before, and is used no more",
        ]
    );
}

// SPDX-License-Identifier: Apache-2.0

//! The service as a peer on the session bus: its name, its places, its
//! objects' standard interfaces and its life under systemd.
//!
//! Oracles: the D-Bus Specification (every object answers `Introspect` and
//! `Peer.Ping`; an introspection is the format of its DTD, its children
//! named), gnome-session's interface as GTK and the shell read it, and
//! `sd_notify(3)`'s watchdog.

mod common;

use std::num::NonZeroU32;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::{self, BUS};
use atomos_dbus::value::Value;
use atomos_journal::Recording;
use atomos_journal::message::session_manager::SESSION_MANAGER_SERVING;
use atomos_journal::notify::SHORTEST_BEAT;
use atomos_session_manager::ending::ASKED_AT_MOST;
use atomos_session_manager::interface::{INTERFACE, NAME, PATH};
use atomos_session_manager::program::{Error, Places, Service};
use atomos_syscall::net::SendFlags;
use atomos_testkit::bus::{Bus, Client, Configuration, Scripted};
use atomos_testkit::changed::Changed;
use atomos_testkit::timeout::Timeout;

use common::{
    INHIBITION, Journal, LOGOUT, Said, Session, Watching, awaited_let_go, refused, value,
};

/// The environment `pairs` give.
fn environment(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
    move |name| {
        pairs
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| (*value).to_owned())
    }
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn the_places_are_the_buses_the_environment_names() {
    // Partition: the system bus named or the specification's, the session
    // bus named or not.
    let places = Places::of(
        1000,
        environment(&[("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/session/bus")]),
    )
    .expect("places");
    assert_eq!(
        places,
        Places {
            system_bus: "unix:path=/run/dbus/system_bus_socket".to_owned(),
            session_bus: "unix:path=/run/session/bus".to_owned(),
            uid: 1000,
            asked_at_most: ASKED_AT_MOST,
            processes: "/proc".into(),
        }
    );
    let named = Places::of(
        7,
        environment(&[
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/s"),
            ("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/y"),
        ]),
    )
    .expect("places");
    assert_eq!(named.system_bus, "unix:path=/y");
    assert!(matches!(
        Places::of(1000, environment(&[])),
        Err(Error::NoSessionBus)
    ));
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn a_second_service_finds_the_name_held_and_ends() {
    let session = Session::serving(&Said::desktop());
    let places = Places {
        system_bus: session.system.address().to_owned(),
        session_bus: session.bus.address().to_owned(),
        uid: 1000,
        asked_at_most: ASKED_AT_MOST,
        processes: "/proc".into(),
    };
    let mut journal = Recording::default();
    assert!(matches!(
        Service::start(&places, &mut journal),
        Err(Error::Taken { name }) if name == NAME.word()
    ));
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn a_bus_that_cannot_be_reached_ends_the_start() {
    let system = Bus::configured("session-manager-alone", Configuration::system());
    let places = Places {
        system_bus: system.address().to_owned(),
        session_bus: "unix:path=/nonexistent/atomos-session-manager/bus".to_owned(),
        uid: 1000,
        asked_at_most: ASKED_AT_MOST,
        processes: "/proc".into(),
    };
    assert!(matches!(
        Service::start(&places, &mut Recording::default()),
        Err(Error::Bus { bus: "session", .. })
    ));
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn the_service_ends_when_its_session_bus_goes() {
    let session = Session::serving(&Said::desktop());
    session.journal.awaited(&SESSION_MANAGER_SERVING, "1000");
    assert!(matches!(
        session.ended(),
        Err(Error::Bus { bus: "session", .. })
    ));
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn the_objects_introspect_as_their_interfaces_with_each_inhibition_a_child() {
    let mut session = Session::serving(&Said::desktop());
    let cookie = session.inhibit("de.ts13.atomos.Files", "Copying", LOGOUT);
    let introspected = |session: &mut Session, path: &str| {
        let Value::String(text) = value(Session::call_at(
            &mut session.app,
            path,
            specified::INTROSPECTABLE,
            "Introspect",
            Vec::new(),
        )) else {
            panic!("a string");
        };
        text
    };
    let manager = introspected(&mut session, PATH);
    for part in [
        "<interface name=\"org.gnome.SessionManager\">",
        "<method name=\"Inhibit\">",
        "<arg name=\"toplevel_xid\" type=\"u\" direction=\"in\"/>",
        "<signal name=\"InhibitorAdded\">",
        "<property name=\"InhibitedActions\" type=\"u\" access=\"read\"/>",
        "<method name=\"Suspend\"/>",
        "<method name=\"CanSuspend\">\n      <arg name=\"availability\" type=\"u\" direction=\"out\"/>",
        "<method name=\"CanShutdown\">\n      <arg name=\"availability\" type=\"u\" direction=\"out\"/>",
        "<method name=\"CanReboot\">\n      <arg name=\"availability\" type=\"u\" direction=\"out\"/>",
        &format!("<node name=\"Inhibitor{cookie}\"/>"),
    ] {
        assert!(manager.contains(part), "{part} in {manager}");
    }
    assert!(manager.starts_with("<node>\n") && manager.ends_with("</node>\n"));
    let inhibitor = introspected(
        &mut session,
        &format!("/org/gnome/SessionManager/Inhibitor{cookie}"),
    );
    assert!(
        inhibitor.contains("<method name=\"GetAppId\">"),
        "{inhibitor}"
    );
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn every_object_answers_the_standard_interfaces_and_refuses_what_it_has_not() {
    let mut session = Session::serving(&Said::desktop());
    Session::call_at(&mut session.app, PATH, specified::PEER, "Ping", Vec::new()).expect("pinged");
    for (path, interface, member, error) in [
        (
            PATH,
            NAME,
            "RegisterClient",
            "org.freedesktop.DBus.Error.UnknownMethod",
        ),
        (
            "/org/gnome/SessionManager/Inhibitor7",
            INHIBITION,
            "GetAppId",
            "org.freedesktop.DBus.Error.UnknownObject",
        ),
        (
            "/org/gnome/SessionManager/Inhibitor07",
            INHIBITION,
            "GetAppId",
            "org.freedesktop.DBus.Error.UnknownObject",
        ),
        (
            "/",
            NAME,
            "Logout",
            "org.freedesktop.DBus.Error.UnknownObject",
        ),
        (
            PATH,
            specified::PEER,
            "GetMachineId",
            "org.freedesktop.DBus.Error.UnknownMethod",
        ),
    ] {
        assert_eq!(
            refused(Session::call_at(
                &mut session.app,
                path,
                interface,
                member,
                Vec::new()
            )),
            error,
            "{member} at {path}"
        );
    }
    let properties = specified::PROPERTIES;
    let all = value(Session::call_at(
        &mut session.app,
        PATH,
        properties,
        "GetAll",
        vec![INTERFACE.into()],
    ));
    assert_eq!(
        all.array()
            .and_then(|all| all.entry("InhibitedActions"))
            .and_then(Value::variant)
            .and_then(Value::uint32),
        Some(0)
    );
    for (body, error) in [
        (
            vec![Value::from(INTERFACE), "Renderer".into()],
            "org.freedesktop.DBus.Error.UnknownProperty",
        ),
        (
            vec![Value::from("org.gnome.Other"), "InhibitedActions".into()],
            "org.freedesktop.DBus.Error.UnknownInterface",
        ),
        (
            vec![Value::from(7_u32)],
            "org.freedesktop.DBus.Error.InvalidArgs",
        ),
    ] {
        assert_eq!(
            refused(Session::call_at(
                &mut session.app,
                PATH,
                properties,
                "Get",
                body
            )),
            error
        );
    }
    // All of another interface's properties: none of the object's.
    assert_eq!(
        refused(Session::call_at(
            &mut session.app,
            PATH,
            properties,
            "GetAll",
            vec![Value::from("org.gnome.Other")]
        )),
        "org.freedesktop.DBus.Error.UnknownInterface"
    );
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn systemd_is_told_the_service_lives_at_half_its_watchdog_s_time() {
    let session = Session::watched(&Said::desktop(), Some(Duration::from_millis(100)));
    session.awaited("three beats", || {
        session
            .told
            .lock()
            .expect("told")
            .iter()
            .filter(|told| *told == "WATCHDOG=1")
            .count()
            >= 3
    });
}

/// Requirement: D-20261224-1434-20 item 1, the coordinator's ruling 5 on
/// servicehangs' review -- the service beats at the tree's one period
/// (`atomos_journal::notify::Heartbeat`), never sooner than its shortest
/// beat, whatever the watchdog. Technique: boundary value, a watchdog of a
/// microsecond, whose half is nought. Oracle: [`SHORTEST_BEAT`], no more
/// beats than its count in the time gone by.
#[test]
fn a_watchdog_shorter_than_the_shortest_beat_is_told_at_the_shortest_beat() {
    let started = Instant::now();
    let session = Session::watched(&Said::desktop(), Some(SHORTEST_BEAT / 1000));
    let beats = || {
        session
            .told
            .lock()
            .expect("told")
            .iter()
            .filter(|told| *told == "WATCHDOG=1")
            .count()
    };
    session.awaited("two hundred beats", || beats() >= 200);
    let elapsed = started.elapsed();
    let told = beats();
    // A service that waited nought would have told hundreds at once.
    let most =
        usize::try_from(elapsed.as_nanos() / SHORTEST_BEAT.as_nanos()).unwrap_or(usize::MAX) + 1;
    assert!(told <= most, "{told} beats in {elapsed:?}");
}

/// The session bus's part of the service's start, as a bus says it: the
/// connection's `Hello`, the service's two rules and its name's request,
/// each read and the first three answered. The request, for the script to
/// answer.
fn started(client: &mut Client) -> Message {
    client.authenticate(true);
    client.welcome();
    for _ in 0..2 {
        let rule = client.message();
        assert_eq!(rule.member().map(AsRef::as_ref), Some("AddMatch"));
        client.answer(&rule, Vec::new());
    }
    let request = client.message();
    assert_eq!(request.member().map(AsRef::as_ref), Some("RequestName"));
    request
}

/// The service started at the scripted `system` and `session` buses and
/// served on a thread of its own: how it ended, once it does.
fn served(system: &Scripted, session: &Scripted) -> mpsc::Receiver<Error> {
    let places = Places {
        system_bus: system.address().to_owned(),
        session_bus: session.address().to_owned(),
        uid: 1000,
        asked_at_most: ASKED_AT_MOST,
        processes: "/proc".into(),
    };
    let (ended, end) = mpsc::channel();
    std::thread::spawn(move || {
        let changed = Changed::new();
        let (mut journal, _) = Journal::telling(&changed);
        let mut watching = Watching {
            told: Arc::default(),
            changed,
            watchdog: None,
        };
        let error = match Service::start(&places, &mut journal) {
            Ok(mut service) => loop {
                if let Err(error) = service.serve_once(&mut journal, &mut watching) {
                    break error;
                }
            },
            Err(error) => error,
        };
        let _ = ended.send(error);
    });
    end
}

/// A bus that says nothing more after the connection's `Hello` until
/// `release` is told or let go of -- within [`Timeout::Start`], longer than
/// any wait of a test's, so that no close of its wakes the service before
/// the test has judged it: then it closes the connection.
fn greeting_alone(release: mpsc::Receiver<()>) -> Scripted {
    Scripted::serve(move |client| {
        client.authenticate(true);
        client.welcome();
        let _ = release.recv_timeout(Timeout::Start.duration());
    })
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn a_call_that_comes_in_the_bytes_of_the_name_s_grant_is_answered() {
    // The coverage runs of 2026-12-24 and 2026-12-25: an app's first call,
    // made as soon as the name had its owner, came in the same bytes as
    // the bus's answer to the service's request for it. The service read it
    // with that answer, then waited on its socket, which never said it
    // again, and the app's refusal was waited for 30 s in vain. Here the
    // bus writes the grant and the call in one write, so the call is
    // always read with the grant, and nothing else comes to wake the
    // service after it.
    let (release, held) = mpsc::channel();
    let system = greeting_alone(held);
    let session = Scripted::serve(|client| {
        let request = started(client);
        let granted = Message::method_return(&request)
            .and_then(|granted| granted.with_sender(BUS.word()))
            .and_then(|granted| granted.with_body(vec![1_u32.into()]))
            .expect("the grant");
        let logout = Message::method_call(PATH, "Logout")
            .and_then(|call| call.with_interface(NAME))
            .and_then(|call| call.with_destination(NAME.word()))
            .and_then(|call| call.with_sender(":1.9"))
            .and_then(|call| call.with_body(vec![3_u32.into()]))
            .expect("a call");
        let (_, mut bytes) = client.encoded(&granted);
        let (serial, call) = client.encoded(&logout);
        bytes.extend(call);
        client.write(&bytes);
        let answer = client.message();
        assert_eq!(answer.kind(), Kind::Error, "{answer:?}");
        assert_eq!(answer.reply_serial().map(NonZeroU32::get), Some(serial));
        assert_eq!(
            answer.error_name().map(ToString::to_string).as_deref(),
            Some("org.freedesktop.DBus.Error.InvalidArgs")
        );
    });
    let end = served(&system, &session);
    session.ended();
    drop(release);
    system.ended();
    assert!(matches!(
        end.recv_timeout(Timeout::Answer.duration()),
        Ok(Error::Bus { .. })
    ));
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn an_answer_that_comes_in_the_bytes_of_the_greeting_is_let_go_at_once() {
    // The same on the system bus: what logind sends after a call gave up
    // waiting is let go, its descriptor closed, so that logind holds no
    // inhibitor the session does not know of. One read with the bus's
    // answer to `Hello` is let go at the first round, though nothing else
    // comes on either bus.
    let (release, held) = mpsc::channel::<()>();
    let (handing, handed) = mpsc::channel();
    let system = Scripted::serve(move |client| {
        client.authenticate(true);
        let hello = client.message();
        let welcome = Message::method_return(&hello)
            .and_then(|welcome| welcome.with_sender(BUS.word()))
            .and_then(|welcome| welcome.with_body(vec![Scripted::UNIQUE.into()]))
            .expect("the welcome");
        let (kept, given) = UnixStream::pair().expect("a pair of sockets");
        let late = Message::method_return(&hello)
            .and_then(|late| late.with_sender(BUS.word()))
            .and_then(|late| late.with_body(vec![Value::UnixFd(0)]))
            .expect("a late answer")
            .with_fds(vec![given.into()]);
        let (_, mut bytes) = client.encoded(&welcome);
        bytes.extend(client.encoded(&late).1);
        let descriptors: Vec<BorrowedFd<'_>> = late.fds().iter().map(|fd| fd.as_fd()).collect();
        let sent = atomos_syscall::net::sendmsg(
            client.stream(),
            &bytes,
            &descriptors,
            SendFlags::NOSIGNAL,
        )
        .expect("written");
        assert_eq!(sent, bytes.len(), "written in one");
        drop(late);
        handing
            .send(OwnedFd::from(kept))
            .expect("the kept end handed");
        let _ = held.recv_timeout(Timeout::Start.duration());
    });
    let (release_session, held_session) = mpsc::channel::<()>();
    let session = Scripted::serve(move |client| {
        let request = started(client);
        client.answer(&request, vec![1_u32.into()]);
        let _ = held_session.recv_timeout(Timeout::Start.duration());
    });
    let end = served(&system, &session);
    let kept = handed
        .recv_timeout(Timeout::Answer.duration())
        .expect("the kept end");
    awaited_let_go(
        &Arc::new(Mutex::new(vec![kept])),
        &[0],
        "the late answer's descriptor let go",
    );
    drop((release, release_session));
    system.ended();
    session.ended();
    assert!(matches!(
        end.recv_timeout(Timeout::Answer.duration()),
        Ok(Error::Bus { .. })
    ));
}

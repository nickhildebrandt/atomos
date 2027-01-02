// SPDX-License-Identifier: Apache-2.0

//! The service as a peer on the session bus: its name, its places, its
//! objects' standard interfaces and its life under systemd.
//!
//! Oracles: the D-Bus Specification (every object answers `Introspect` and
//! `Peer.Ping`; an introspection is the format of its DTD, its children
//! named), the objects' descriptions -- the interface crate's three methods
//! among them --, gnome-session's interface as GTK and the shell read it,
//! and `sd_notify(3)`'s watchdog.

mod common;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::num::NonZeroU32;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use atomos_dbus::address::Unnamed;
use atomos_dbus::connection::{Connection, QUEUED_BYTES};
use atomos_dbus::description::{Interface, Object};
use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::specified::{self, BUS};
use atomos_dbus::value::Value;
use atomos_journal::Recording;
use atomos_journal::message::session_manager::SESSION_MANAGER_SERVING;
use atomos_journal::notify::{RESTING, Told};
use atomos_session_manager::ending::ASKED_AT_MOST;
use atomos_session_manager::interface::{INHIBITOR, MANAGER};
use atomos_session_manager::program::{Error, Places, Service};
use atomos_session_manager_interface::gnome::{self, GENERAL_ERROR, NAME, PATH};
use atomos_syscall::net::SendFlags;
use atomos_testkit::bus::{Bus, Client, Configuration, Scripted};
use atomos_testkit::changed::Changed;
use atomos_testkit::timeout::Timeout;

use common::{
    Hold, INHIBITION, Journal, LOGOUT, SWITCH, Said, Session, awaited_let_go, refused,
    refused_with, value,
};

/// The environment `pairs` give.
fn environment(
    pairs: &'static [(&'static str, &'static str)],
) -> impl Fn(&str) -> Option<OsString> {
    move |name: &str| {
        pairs
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| OsString::from(*value))
    }
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn the_places_are_the_buses_the_environment_names() {
    // Partition: the system bus named or the specification's, the session
    // bus named, at `bus` in the runtime directory, or not.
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
            roots: atomos_peer::Roots::machine(),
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
    let runtime =
        Places::of(1000, environment(&[("XDG_RUNTIME_DIR", "/run/user/1000")])).expect("places");
    assert_eq!(runtime.session_bus, "unix:path=/run/user/1000/bus");
    assert!(matches!(
        Places::of(1000, environment(&[])),
        Err(Error::Unnamed(Unnamed::Session))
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
        roots: atomos_peer::Roots::machine(),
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
        roots: atomos_peer::Roots::machine(),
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

/// The document `Introspect` answers at `path`, asked by the app.
fn introspected(session: &mut Session, path: &str) -> String {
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
}

/// The object of `interface` alone, described.
fn described(interface: &'static Interface) -> Object {
    Object::new(&[interface]).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: R23.15, D-20261229-0227. Technique: example. Oracle: the
/// objects' descriptions -- the interface crate's three methods
/// (`gnome::DESCRIBED`) among the manager's, each as described -- and the
/// D-Bus Specification's children of an object.
#[test]
fn the_objects_introspect_as_their_descriptions_with_each_inhibition_a_child() {
    let mut session = Session::serving(&Said::desktop());
    let cookie = session.inhibit("de.ts13.atomos.Files", "Copying", LOGOUT);
    // Every method the interface crate describes is the manager's, with the
    // same arguments.
    for method in gnome::DESCRIBED.methods() {
        assert_eq!(
            MANAGER.method(method.name()),
            Some(method),
            "{}",
            method.name()
        );
    }
    let child = format!("Inhibitor{cookie}");
    let manager = introspected(&mut session, PATH);
    assert_eq!(
        manager,
        described(&MANAGER).document_with(&[child.as_str()])
    );
    // The shapes the shell and GTK read, as the description writes them:
    // the shipped `CanShutdown` answered `b` once, the shell read `u`.
    for part in [
        "<interface name=\"org.gnome.SessionManager\">",
        "<arg name=\"toplevel_xid\" type=\"u\" direction=\"in\"/>",
        "<signal name=\"InhibitorAdded\">",
        "<property name=\"InhibitedActions\" type=\"u\" access=\"read\"/>",
        "<method name=\"Suspend\"/>",
        "<method name=\"CanSuspend\">\n   <arg name=\"availability\" type=\"u\" direction=\"out\"/>",
        "<method name=\"CanShutdown\">\n   <arg name=\"availability\" type=\"u\" direction=\"out\"/>",
        "<method name=\"CanReboot\">\n   <arg name=\"availability\" type=\"u\" direction=\"out\"/>",
    ] {
        assert!(manager.contains(part), "{part} in {manager}");
    }
    let path = format!("{PATH}/{child}");
    assert_eq!(
        introspected(&mut session, &path),
        described(&INHIBITOR).document()
    );
    // Given back: no child, and no object at its path.
    session
        .call("Uninhibit", vec![cookie.into()])
        .expect("given back");
    assert_eq!(
        introspected(&mut session, PATH),
        described(&MANAGER).document_with(&[])
    );
    assert_eq!(
        refused(Session::call_at(
            &mut session.app,
            &path,
            specified::INTROSPECTABLE,
            "Introspect",
            Vec::new()
        )),
        "org.freedesktop.DBus.Error.UnknownObject"
    );
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification.
#[test]
fn every_object_answers_the_standard_interfaces_and_refuses_what_it_has_not() {
    let mut session = Session::serving(&Said::desktop());
    Session::call_at(&mut session.app, PATH, specified::PEER, "Ping", Vec::new()).expect("pinged");
    // The machine's identity kept, as the service kept it before its
    // connection answered `Peer`.
    assert_eq!(
        refused(Session::call_at(
            &mut session.app,
            PATH,
            specified::PEER,
            "GetMachineId",
            Vec::new()
        )),
        "org.freedesktop.DBus.Error.UnknownMethod"
    );
    // Refused in the description's words, never the caller's.
    assert_eq!(
        refused_with(Session::call_at(
            &mut session.app,
            PATH,
            NAME,
            "RegisterClient",
            Vec::new()
        )),
        (
            "org.freedesktop.DBus.Error.UnknownMethod".to_owned(),
            "the interface org.gnome.SessionManager has no such method".to_owned()
        )
    );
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
            "Quit",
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
}

/// Verifies: R23.15. Technique: fault-injection. Oracle: specification --
/// the D-Bus Specification's `Properties`: the one property described read,
/// and a property, an interface or arguments the object has not refused.
#[test]
fn the_manager_s_property_is_read_and_what_it_has_not_refused() {
    let mut session = Session::serving(&Said::desktop());
    let properties = specified::PROPERTIES;
    let all = value(Session::call_at(
        &mut session.app,
        PATH,
        properties,
        "GetAll",
        vec![NAME.word().into()],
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
            vec![Value::from(NAME.word()), "Renderer".into()],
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

/// Verifies: M3.418. Technique: example, a call that asks for no reply
/// before one that asks for one. Oracle: specification -- the D-Bus
/// Specification's `NO_REPLY_EXPECTED`: no reply comes of it, and the
/// service, which takes its calls in order, has answered the next call
/// after it.
#[test]
fn a_call_that_expects_no_reply_is_answered_with_none() {
    let mut session = Session::serving(&Said::desktop());
    let quiet = Message::method_call(PATH, "Introspect")
        .and_then(|call| call.with_interface(specified::INTROSPECTABLE))
        .and_then(|call| call.with_destination(NAME.word()))
        .expect("a call")
        .with_flags(Flags::NO_REPLY_EXPECTED);
    let serial = session
        .app
        .send(&quiet, Timeout::Answer.duration())
        .expect("sent");
    assert_eq!(
        value(session.call("IsInhibited", vec![Value::from(1_u32)])),
        Value::Boolean(false)
    );
    while let Some(kept) = session.app.kept() {
        assert_ne!(kept.reply_serial(), Some(serial), "{kept:?}");
    }
}

/// Verifies: REQ-OBSERVE-392, R22.5. Technique: state-transition.
/// Oracle: specification, `sd_notify(3)`'s `WATCHDOG_USEC=`.
///
/// Asked nothing, the service tells systemd once, half its watchdog's time
/// after its start, that it rests, and nothing more while nothing comes;
/// an app's call has it watched again with its unit's time first, before
/// the call's answer. The breaker, a beat at each half at rest: more than
/// the one word in the rest.
#[test]
fn an_idle_service_rests_and_an_app_s_call_has_it_watched_again_first() {
    let mut session = Session::watched(&Said::desktop(), Some(Duration::from_millis(100)));
    session
        .told
        .awaited_where("its rest", Timeout::Answer.duration(), |states| {
            states.iter().any(|told| told == RESTING)
        })
        .expect("its rest");
    // Four halves of the rest: nothing told in them.
    let rested = session.told.awaited_where(
        "a word after the rest",
        Duration::from_millis(100) * 2,
        |states| states.len() > 1,
    );
    assert_eq!(
        rested.map_err(|unsaid| unsaid.states),
        Err(vec![RESTING.to_owned()])
    );
    assert_eq!(
        value(session.call("IsInhibited", vec![LOGOUT.into()])),
        Value::Boolean(false)
    );
    assert_eq!(session.told.states(), [RESTING, "WATCHDOG_USEC=100000"]);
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
        roots: atomos_peer::Roots::machine(),
    };
    let (ended, end) = mpsc::channel();
    std::thread::spawn(move || {
        let changed = Changed::new();
        let (mut journal, _) = Journal::telling(&changed);
        let mut telling = Told::default();
        let error = match Service::start(&places, &mut journal) {
            Ok(mut service) => loop {
                if let Err(error) = service.serve_once(&mut journal, &mut telling) {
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

/// The calls of the burst [`a_burst_amid_a_suspend_is_answered_call_by_call`]
/// sends, as the probe sent them.
const BURST: usize = 40;

/// The length of each burst call's reason, in bytes: 1 MB, as the probe's.
const BURST_REASON: usize = 1_000_000;

/// The burst call, counted from 1, that `Suspend` is sent before: the
/// probe's 20th.
const SUSPEND_BEFORE: usize = 20;

/// The session bus's room for a connection in that test: 256 MiB, of which a
/// lone sender may fill a quarter (decision 0240) -- the whole burst and
/// more, as dbus-daemon's 1 GB (`max_outgoing_bytes`) held it for the probe
/// --, so that the bus refuses none of it and the service's own connection
/// meets all of it.
const BURST_ROOM: usize = 256 << 20;

/// A call of `member` of the manager's interface, with `body`.
fn manager_call(member: &str, body: Vec<Value>) -> Message {
    Message::method_call(PATH, member)
        .and_then(|call| call.with_interface(NAME))
        .and_then(|call| call.with_destination(NAME.word()))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// The answer to each of `called` that `client` receives, each once,
/// within `patience`: the bus's signals passed over.
fn answered_once(
    client: &mut Connection,
    called: &[NonZeroU32],
    patience: Duration,
) -> BTreeMap<NonZeroU32, Message> {
    let mut answers: BTreeMap<NonZeroU32, Message> = BTreeMap::new();
    let deadline = Instant::now() + patience;
    while answers.len() < called.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        let Some(answer) = client.receive(left).expect("received") else {
            panic!(
                "waited {patience:?} in vain: {} of {} calls answered, {:?} not",
                answers.len(),
                called.len(),
                called
                    .iter()
                    .filter(|serial| !answers.contains_key(*serial))
                    .collect::<Vec<_>>()
            );
        };
        // The bus's word of the name it gave the connection is no answer.
        let Some(serial) = answer.reply_serial() else {
            assert_eq!(answer.kind(), Kind::Signal, "{answer:?}");
            continue;
        };
        assert!(called.contains(&serial), "{answer:?}");
        assert!(answers.insert(serial, answer).is_none(), "answered twice");
    }
    answers
}

/// How the `inhibits` were refused among `answers`: how many as too long,
/// and the places in the burst, from 1, of those the service `service`
/// refused as past what its connection keeps while it waits.
fn refusals_of(
    inhibits: &[NonZeroU32],
    answers: &BTreeMap<NonZeroU32, Message>,
    service: &str,
) -> (usize, Vec<usize>) {
    let mut too_long = 0;
    let mut let_go = Vec::new();
    for (at, serial) in inhibits.iter().enumerate() {
        let answer = &answers[serial];
        assert_eq!(answer.kind(), Kind::Error, "{answer:?}");
        let name = answer.error_name().map(ToString::to_string);
        if name.as_deref() == Some(GENERAL_ERROR.word()) {
            too_long += 1;
        } else {
            assert_eq!(
                name.as_deref(),
                Some(specified::LIMITS_EXCEEDED.word()),
                "{answer:?}"
            );
            assert_eq!(
                answer.sender().map(ToString::to_string).as_deref(),
                Some(service),
                "refused by the service, not the bus"
            );
            let_go.push(at + 1);
        }
    }
    (too_long, let_go)
}

/// Verifies: REQ-BUS-161. Technique: fault injection -- 40 `Inhibit` calls
/// of a 1 MB reason each, a `Suspend` before the 20th, pipelined by one
/// client while the service waits on logind (its `CanSuspend` held), so that
/// all of it waits for the service at once; then logind answers. Oracle:
/// specification -- the D-Bus Specification 0.43, "Message Protocol",
/// Method Calls: every call is replied to, once, with its serial: each
/// `Inhibit` refused, as reason too long (gnome-session's `GeneralError`) or
/// by the service as past what its connection keeps while it asks the bus
/// who the caller of `Suspend` is (`LimitsExceeded`); the `Suspend` asked of
/// logind and answered; the service serving after. It reproduces the probe
/// of norms-r14 (smmid20), which left five of the burst's calls unanswered
/// until their caller gave up.
#[test]
fn a_burst_amid_a_suspend_is_answered_call_by_call() {
    let (hold, holding) = Hold::of("CanSuspend");
    let mut session = Session::on(
        &Said {
            held: Some(hold),
            ..Said::desktop()
        },
        Configuration::session().outbox_budget(BURST_ROOM),
    );
    let patience = Timeout::Answer.duration();
    let service = session
        .app
        .name_owner(NAME.word(), patience)
        .expect("the owner asked")
        .expect("the service's name owned")
        .to_string();
    let mut burst = session.bus.connect();
    // The service waits on logind, reading nothing of the session bus,
    // until the whole burst waits for it.
    let can = burst
        .send(&manager_call("CanSuspend", Vec::new()), patience)
        .expect("sent");
    holding
        .asked
        .recv_timeout(patience)
        .expect("logind asked CanSuspend in time");
    let reason = "x".repeat(BURST_REASON);
    let mut inhibits = Vec::with_capacity(BURST);
    let mut suspend = None;
    for at in 1..=BURST {
        if at == SUSPEND_BEFORE {
            suspend = Some(
                burst
                    .send(&manager_call("Suspend", Vec::new()), patience)
                    .expect("sent"),
            );
        }
        let inhibit = manager_call(
            "Inhibit",
            vec![
                "org.example.Burst".into(),
                0_u32.into(),
                reason.as_str().into(),
                SWITCH.into(),
            ],
        );
        inhibits.push(burst.send(&inhibit, patience).expect("sent"));
    }
    let suspend = suspend.expect("the suspend sent");
    drop(holding.release);
    let mut called = inhibits.clone();
    called.extend([can, suspend]);
    let answers = answered_once(&mut burst, &called, patience);
    assert_eq!(
        answers[&can].kind(),
        Kind::MethodReturn,
        "{:?}",
        answers[&can]
    );
    assert_eq!(
        answers[&suspend].kind(),
        Kind::MethodReturn,
        "{:?}",
        answers[&suspend]
    );
    assert_eq!(session.logind.calls("Suspend").len(), 1);
    let (too_long, let_go) = refusals_of(&inhibits, &answers, &service);
    // The first of those after the suspend kept, as many as the connection
    // keeps meanwhile; the rest of the burst refused.
    let kept = (BURST + 1 - SUSPEND_BEFORE).saturating_sub(let_go.len());
    assert!(
        !let_go.is_empty()
            && let_go.iter().copied().eq(BURST + 1 - let_go.len()..=BURST)
            && kept * BURST_REASON <= QUEUED_BYTES
            && (kept + 1) * BURST_REASON > QUEUED_BYTES,
        "the burst's calls past what is kept after the suspend refused, not {let_go:?} \
         ({too_long} too long)"
    );
    assert_eq!(
        value(Session::call_by(
            &mut burst,
            "IsInhibited",
            vec![SWITCH.into()]
        )),
        Value::Boolean(false)
    );
}

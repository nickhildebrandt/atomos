// SPDX-License-Identifier: GPL-3.0-or-later

//! The compositor's session on a bus of its own, kept by a logind of the
//! test's own: the session found, its control taken, devices taken, given
//! back and paused, the terminal switched, and every signal logind sends
//! read -- and none taken from anybody else. No machine's bus and no
//! machine's logind is anywhere near.
//!
//! The bus is a system bus of atomos's own broker, started for each test on
//! a socket in a directory of its own, whose policy lets the test's logind
//! alone own logind's name; logind is a connection on a thread of the test
//! that holds logind's name and answers as logind does, keeping every call
//! it was made for the test to read.

mod common;

use std::cell::RefCell;
use std::ffi::OsStr;
use std::os::fd::AsFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::process::Stdio;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_compositor::input::reader::Keeper as _;
use atomos_compositor::logind::{Change, Error, Logind, Pausing};
use atomos_compositor::session::Seat;
use atomos_dbus::connection::Connection;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::{BUS, BUS_PATH};
use atomos_journal::message::compositor::FRAMES_PRESENTED;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_testkit::timeout::Timeout;

use common::devices::FakeDevices;
use common::logind::{
    Bus, Caller, Flooder, Keeping, LogindStandIn, MANAGER, Misanswer, NULL, SESSION, Say, Switch,
    flooded_system_bus, system_bus,
};
use common::socket::readable;
use common::world::World;

/// How long a signal is waited for.
const ANSWER: Duration = Timeout::Answer.duration();

/// logind's manager's interface.
const MANAGER_INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1.Manager");

/// A session's interface of logind's.
const SESSION_INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1.Session");

/// Set in the test's own process started again, which reads its
/// environment.
const CHILD: &str = "ATOMOS_COMPOSITOR_LOGIND_CHILD";

/// The changes `logind` read, waited for until there are `count`: between
/// reads the test waits for the connection's socket, readable once the bus
/// brought something -- as the compositor's loop waits for it.
fn changes(logind: &mut Logind, count: usize) -> Vec<Change> {
    let started = Instant::now();
    let watched = logind.watch().expect("the socket");
    let mut changes = Vec::new();
    loop {
        changes.extend(logind.changes().expect("the changes read"));
        if changes.len() >= count {
            return changes;
        }
        assert!(started.elapsed() < ANSWER, "only these came: {changes:?}");
        readable(&[watched.as_fd()], ANSWER.saturating_sub(started.elapsed()));
    }
}

/// The session on `bus`: the test's own process's, as logind keeps it.
fn session(bus: &Bus) -> Logind {
    Logind::connect_to_session(Some(bus.address())).expect("the session")
}

/// Verifies: REQ-LOGIN-170. Technique: scenario. Oracle: specification.
/// The compositor's session is the one it runs in, and its control is
/// asked on `self`, the one object the system bus lets `TakeControl` reach
/// (decision 0365, amended 2026-12-28), on a bus that judges by the
/// image's own policy of it.
#[test]
fn its_own_session_is_controlled_by_self_and_its_seat_and_state_read() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let logind = session(&bus);
    assert_eq!(logind.seat(), "seat0");
    assert!(logind.is_active());
    assert_eq!(
        stand_in.calls(),
        [
            "GetSession self",
            "Get org.freedesktop.login1.Session Seat",
            "Get org.freedesktop.login1.Session VTNr",
            "Get org.freedesktop.login1.Session Active",
            "TakeControl 0",
        ]
    );
    assert_eq!(
        stand_in.paths_of("TakeControl"),
        [atomos_peer::session::OWN_SESSION]
    );
    // Everything else on the session's own path, which logind's signals
    // name.
    assert!(
        stand_in
            .paths_of("Get")
            .iter()
            .all(|path| path == common::logind::SESSION),
        "{:?}",
        stand_in.paths_of("Get")
    );
    assert!(format!("{logind:?}").contains("seat0"));
}

/// The bus is the one the environment names, and the session is still the
/// process's own, asked as `self`: a session `XDG_SESSION_ID` names is
/// never asked for, by name or by the process's id (decision 0365: the
/// variable is not read).
#[test]
fn the_bus_is_read_from_the_environment() {
    if std::env::var_os(CHILD).is_some() {
        let logind = Logind::connect(None).expect("the session of the environment");
        assert_eq!(logind.seat(), "seat0");
        return;
    }
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let status = atomos_testkit::run::command(std::env::current_exe().expect("the test binary"))
        .args(["--exact", "the_bus_is_read_from_the_environment"])
        .env(CHILD, "1")
        .env("DBUS_SYSTEM_BUS_ADDRESS", bus.address())
        .env("XDG_SESSION_ID", "c7")
        .stdout(Stdio::null())
        .status()
        .expect("the test again");
    assert!(status.success());
    assert_eq!(
        stand_in.calls(),
        [
            "GetSession self",
            "Get org.freedesktop.login1.Session Seat",
            "Get org.freedesktop.login1.Session VTNr",
            "Get org.freedesktop.login1.Session Active",
            "TakeControl 0",
        ]
    );
}

#[test]
fn a_system_bus_named_by_no_text_is_refused() {
    if std::env::var_os(CHILD).is_some() {
        let refused = Logind::connect(None).expect_err("no text");
        assert!(matches!(refused, Error::Unnamed(_)), "{refused:?}");
        assert_eq!(
            atomos_error::said(&refused),
            "the system bus is not named: DBUS_SYSTEM_BUS_ADDRESS holds no UTF-8 text: invalid \
             utf-8 sequence of 1 bytes from index 22"
        );
        return;
    }
    let status = atomos_testkit::run::command(std::env::current_exe().expect("the test binary"))
        .args(["--exact", "a_system_bus_named_by_no_text_is_refused"])
        .env(CHILD, "1")
        .env(
            "DBUS_SYSTEM_BUS_ADDRESS",
            OsStr::from_bytes(b"unix:path=/nonexistent\xff"),
        )
        .stdout(Stdio::null())
        .status()
        .expect("the test again");
    assert!(status.success());
}

#[test]
fn a_process_in_no_session_or_no_logind_at_all_is_refused() {
    let bus = system_bus();
    let refused = Logind::connect_to_session(Some(bus.address())).expect_err("no logind");
    // Nobody holds the name: logind is absent, and no refusal of the bus's
    // is made up for it.
    assert!(matches!(refused, Error::Absent), "{refused:?}");
    assert_eq!(
        atomos_error::said(&refused),
        "nobody holds logind's name on the bus"
    );
    let _stand_in = LogindStandIn::start(
        &bus,
        Keeping {
            caller: Caller::InNoSession,
            ..Keeping::default()
        },
    );
    let refused = Logind::connect_to_session(Some(bus.address())).expect_err("in no session");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("logind did not name the compositor's session"),
        "{said}"
    );
    assert!(
        said.contains("Caller does not belong to any known session."),
        "{said}"
    );
    let refused =
        Logind::connect_to_session(Some(atomos_testkit::bus::CLOSED)).expect_err("no bus");
    assert!(matches!(refused, Error::Connect(_)), "{refused:?}");
    assert_eq!(refused.to_string(), "the system bus could not be reached");
}

#[test]
fn a_session_on_no_seat_or_controlled_by_another_is_refused() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(
        &bus,
        Keeping {
            seat: None,
            ..Keeping::default()
        },
    );
    let refused = Logind::connect_to_session(Some(bus.address())).expect_err("no seat");
    assert!(matches!(refused, Error::NoSeat), "{refused:?}");
    assert!(
        !stand_in
            .calls()
            .iter()
            .any(|call| call.starts_with("TakeControl"))
    );
    drop(stand_in);
    let _stand_in = LogindStandIn::start(
        &bus,
        Keeping {
            refuses_control: true,
            ..Keeping::default()
        },
    );
    let refused = Logind::connect_to_session(Some(bus.address())).expect_err("another controller");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("give the compositor control of its session"),
        "{said}"
    );
    // logind's -EBUSY, as sd-bus says an errno.
    assert!(
        said.contains("System.Error.EBUSY: Device or resource busy"),
        "{said}"
    );
}

#[test]
fn a_device_is_taken_by_its_numbers_and_given_back() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut logind = session(&bus);
    let (fd, device) = logind
        .take_device(Path::new("/dev/null"))
        .expect("the device");
    assert_eq!(device, NULL);
    let stat = atomos_syscall::fs::fstat(&fd).expect("the descriptor's file");
    assert_eq!(
        (
            atomos_syscall::fs::major(stat.st_rdev),
            atomos_syscall::fs::minor(stat.st_rdev)
        ),
        (1, 3)
    );
    logind.release_device(device).expect("given back");
    let refused = logind
        .take_device(Path::new("/dev/zero"))
        .expect_err("not the session's");
    // No device of the seat: logind's -ENODEV, as sd-bus says an errno.
    assert!(
        atomos_error::said(&refused).contains("System.Error.ENODEV: No such device"),
        "{}",
        atomos_error::said(&refused)
    );
    let calls = stand_in.calls();
    assert_eq!(
        calls[4..],
        [
            "TakeControl 0",
            "TakeDevice 1 3",
            "ReleaseDevice 1 3",
            "TakeDevice 1 5"
        ]
    );
}

#[test]
fn the_input_thread_s_device_is_taken_and_given_back_over_the_loop_s_connection() {
    // The keeper the reader's thread asks through (input::reader): the
    // loop's connection to logind, which took control of the session.
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut keeper = Rc::new(RefCell::new(session(&bus)));
    let (_fd, device) = keeper.take(Path::new("/dev/null")).expect("the device");
    assert_eq!(device, NULL);
    keeper.give_back(device).expect("given back");
    assert_eq!(
        stand_in.calls()[4..],
        ["TakeControl 0", "TakeDevice 1 3", "ReleaseDevice 1 3"]
    );
}

#[test]
fn a_file_that_is_no_device_is_refused_before_logind_is_asked() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut logind = session(&bus);
    let file = tempfile::NamedTempFile::new().expect("a file");
    let refused = logind.take_device(file.path()).expect_err("a regular file");
    assert!(matches!(refused, Error::NotADevice { .. }), "{refused:?}");
    assert!(refused.to_string().ends_with("is no character device"));
    let refused = logind
        .take_device(Path::new("/dev/atomos-no-such-device"))
        .expect_err("no device of the kernel's");
    assert!(
        matches!(&refused, Error::Device { path, .. } if path == "/dev/atomos-no-such-device"),
        "{refused:?}"
    );
    assert!(
        !stand_in
            .calls()
            .iter()
            .any(|call| call.starts_with("TakeDevice"))
    );
}

#[test]
fn every_pause_kind_is_read_and_an_asked_one_is_answered_when_the_compositor_says() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut logind = session(&bus);
    // A device the compositor holds, as logind pauses no other.
    let _held = logind
        .take_device(Path::new("/dev/null"))
        .expect("the device");
    assert!(logind.changes().expect("nothing yet").is_empty());
    for kind in ["pause", "force", "gone", "a kind logind adds later"] {
        stand_in.say(Say::Pause(kind));
    }
    stand_in.say(Say::PauseMalformed);
    stand_in.say(Say::Resume);
    let read = changes(&mut logind, 5);
    let kinds: Vec<Pausing> = read
        .iter()
        .filter_map(|change| match change {
            Change::Paused { device, kind } if *device == NULL => Some(*kind),
            _ => None,
        })
        .collect();
    assert_eq!(
        kinds,
        [
            Pausing::Asked,
            Pausing::Forced,
            Pausing::Gone,
            Pausing::Forced
        ]
    );
    let Some(Change::Resumed { device, fd }) = read.last() else {
        panic!("a device resumed last: {read:?}");
    };
    assert_eq!(*device, NULL);
    assert!(atomos_syscall::fs::fstat(fd).is_ok());
    assert!(
        !stand_in
            .calls()
            .iter()
            .any(|call| call.starts_with("PauseDeviceComplete")),
        "answered before the compositor said so"
    );
    logind.paused(NULL).expect("the pause answered");
    assert_eq!(
        stand_in.calls().last().map(String::as_str),
        Some("PauseDeviceComplete 1 3")
    );
}

#[test]
fn the_session_coming_to_the_front_and_leaving_it_is_read() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut logind = session(&bus);
    stand_in.say(Say::Active(false, true));
    // The same again changes nothing.
    stand_in.say(Say::Active(false, true));
    // Said changed without its value: asked for.
    stand_in.say(Say::Active(true, false));
    stand_in.say(Say::OtherInterface);
    stand_in.say(Say::OtherProperty);
    stand_in.say(Say::PropertiesMalformed);
    stand_in.say(Say::ResumeMalformed);
    stand_in.say(Say::Unread);
    stand_in.say(Say::Call);
    // The last of them, to know every one before it came.
    stand_in.say(Say::Pause("gone"));
    let read = changes(&mut logind, 3);
    assert!(
        matches!(
            &read[..],
            [
                Change::Active(false),
                Change::Active(true),
                Change::Paused {
                    kind: Pausing::Gone,
                    ..
                }
            ]
        ),
        "{read:?}"
    );
    assert!(logind.is_active());
}

/// A call made of the compositor's connection is no signal, and nothing
/// the session's changes are read from: taken off the connection and let
/// go, the signal behind it read as ever. Made while no call of the
/// compositor's waits, so that it is read where every message is taken --
/// not only where it came while an answer was waited for and was kept.
#[test]
fn a_call_made_of_the_compositor_is_let_go_and_what_follows_is_read() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut logind = session(&bus);
    // Let through by the bus's policy, which names its interface: a call
    // it denied would be dropped unsaid, and the pause read all the same.
    stand_in.say(Say::Call);
    // Behind it on the same connection, so read after it: once this is
    // read, the call was taken.
    stand_in.say(Say::Pause("gone"));
    let read = changes(&mut logind, 1);
    assert!(
        matches!(
            &read[..],
            [Change::Paused {
                kind: Pausing::Gone,
                ..
            }]
        ),
        "{read:?}"
    );
    assert!(logind.changes().expect("nothing more").is_empty());
}

/// The bus's own method `member`, called by `connection`.
fn of_the_bus(connection: &mut Connection, member: &str) -> Message {
    let call = Message::method_call(BUS_PATH, member)
        .and_then(|call| call.with_interface(BUS))
        .and_then(|call| call.with_destination(BUS.word()))
        .expect("a call");
    connection.call(&call, ANSWER).expect("the bus's answer")
}

/// The unique names of every connection on the bus, the compositor's
/// among them: where a forgery is sent by name, past every match rule.
fn unique_names(connection: &mut Connection) -> Vec<String> {
    of_the_bus(connection, "ListNames")
        .body()
        .expect("its body")[0]
        .array()
        .expect("an array")
        .items()
        .iter()
        .filter_map(|name| name.string().filter(|name| name.starts_with(':')))
        .map(str::to_owned)
        .collect()
}

/// A round trip to the bus: it has routed all `connection` sent before
/// logind's next signal, so a forgery taken would be read first -- the bus
/// keeps the order of each sender's messages, not across senders.
fn routed(connection: &mut Connection) {
    of_the_bus(connection, "GetId");
}

#[test]
fn a_signal_from_anybody_but_logind_is_not_taken() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut logind = session(&bus);
    let mut impostor = Connection::open(bus.address(), ANSWER).expect("another connection");
    let pause = || {
        Message::signal(SESSION, SESSION_INTERFACE, "PauseDevice")
            .and_then(|pause| {
                pause.with_body(vec![NULL.major.into(), NULL.minor.into(), "force".into()])
            })
            .expect("a signal")
    };
    impostor.send(&pause(), ANSWER).expect("sent to all");
    // Sent to every connection by name, the compositor's among them, past
    // every match rule.
    for name in unique_names(&mut impostor) {
        let addressed = pause().with_destination(&name).expect("addressed");
        impostor.send(&addressed, ANSWER).expect("sent by name");
    }
    routed(&mut impostor);
    // logind's own, last.
    stand_in.say(Say::Pause("pause"));
    let read = changes(&mut logind, 1);
    assert!(
        matches!(
            &read[..],
            [Change::Paused {
                kind: Pausing::Asked,
                ..
            }]
        ),
        "only logind's: {read:?}"
    );
}

/// logind's name changing hands is the bus's to say: a stranger's
/// `NameOwnerChanged` saying logind left -- to everyone, to every
/// connection by name past every match rule, and so saying it is the
/// bus's (a sender the bus writes over) -- is not taken, and logind's own
/// signal after it is.
#[test]
fn logind_s_leaving_said_by_anybody_but_the_bus_is_not_taken() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut logind = session(&bus);
    let mut impostor = Connection::open(bus.address(), ANSWER).expect("another connection");
    let gone = || {
        Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
            .and_then(|gone| {
                gone.with_body(vec!["org.freedesktop.login1".into(), "".into(), "".into()])
            })
            .expect("a signal")
    };
    impostor.send(&gone(), ANSWER).expect("sent to all");
    for name in unique_names(&mut impostor) {
        let addressed = gone().with_destination(&name).expect("addressed");
        impostor.send(&addressed, ANSWER).expect("sent by name");
        let claimed = gone()
            .with_destination(&name)
            .and_then(|gone| gone.with_sender(BUS.word()))
            .expect("addressed");
        impostor
            .send(&claimed, ANSWER)
            .expect("sent by name as the bus");
    }
    routed(&mut impostor);
    // logind's own, last.
    stand_in.say(Say::Pause("pause"));
    let read = changes(&mut logind, 1);
    assert!(
        matches!(
            &read[..],
            [Change::Paused {
                kind: Pausing::Asked,
                ..
            }]
        ),
        "only logind's: {read:?}"
    );
}

#[test]
fn the_terminal_is_switched_through_the_seat_where_the_session_has_one() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut logind = session(&bus);
    logind.switch_to(3).expect("switched");
    assert_eq!(
        stand_in.calls().last().map(String::as_str),
        Some("SwitchTo 3")
    );
    let refused = logind.switch_to(64).expect_err("no such terminal");
    assert!(atomos_error::said(&refused).contains("Invalid virtual terminal"));
    drop(logind);
    drop(stand_in);
    let stand_in = LogindStandIn::start(
        &bus,
        Keeping {
            terminal: 0,
            ..Keeping::default()
        },
    );
    let mut logind = session(&bus);
    let refused = logind.switch_to(3).expect_err("no terminal");
    assert!(matches!(refused, Error::NoTerminal), "{refused:?}");
    assert!(
        !stand_in
            .calls()
            .iter()
            .any(|call| call.starts_with("SwitchTo"))
    );
}

#[test]
fn whether_the_session_is_in_front_is_asked_of_logind_and_a_difference_is_a_change() {
    // A switch logind made without a word yet: its last signal said the
    // session was in front, and only logind's answer, asked, says it is
    // away -- once, however often it is asked, and with the word that was
    // on its way read after it and changing nothing.
    let bus = system_bus();
    let stand_in = LogindStandIn::start(
        &bus,
        Keeping {
            switches: Switch::MadeUnsaid,
            ..Keeping::default()
        },
    );
    let mut logind = session(&bus);
    logind.switch_to(3).expect("switched");
    assert!(logind.is_active(), "no word of it yet");
    assert!(logind.changes().expect("read").is_empty());
    assert!(logind.ask_active().expect("asked"), "a change");
    assert!(!logind.is_active());
    assert_eq!(
        stand_in.calls().last().map(String::as_str),
        Some("Get org.freedesktop.login1.Session Active")
    );
    let read = logind.changes().expect("read");
    assert!(matches!(read[..], [Change::Active(false)]), "{read:?}");
    assert!(!logind.ask_active().expect("asked again"), "no change");
    assert!(logind.changes().expect("read").is_empty());
    // The word that was on its way, then the session in front again:
    // only the second is a change.
    stand_in.say(Say::Active(false, true));
    stand_in.say(Say::Active(true, true));
    let read = changes(&mut logind, 1);
    assert!(matches!(read[..], [Change::Active(true)]), "{read:?}");
    assert!(logind.is_active());
}

#[test]
fn logind_s_word_said_while_the_ask_waited_is_taken_before_its_answer_and_once() {
    // The session's leaving, said while the ask waited for its answer: the
    // older word is taken first, the answer after it agrees, and the
    // change is one.
    let bus = system_bus();
    let stand_in = LogindStandIn::start(
        &bus,
        Keeping {
            switches: Switch::MadeSaidWithTheAnswer,
            ..Keeping::default()
        },
    );
    let mut logind = session(&bus);
    logind.switch_to(3).expect("switched");
    assert!(logind.is_active(), "no word of it yet");
    assert!(logind.ask_active().expect("asked"), "a change");
    assert!(!logind.is_active());
    let read = logind.changes().expect("read");
    assert!(matches!(read[..], [Change::Active(false)]), "{read:?}");
    assert_eq!(
        stand_in.calls().last().map(String::as_str),
        Some("Get org.freedesktop.login1.Session Active")
    );
}

#[test]
fn an_ask_logind_does_not_answer_says_what_was_asked() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut logind = session(&bus);
    drop(stand_in);
    let refused = logind.ask_active().expect_err("no logind to answer");
    assert!(!refused.unanswered(), "gone, not hung: {refused:?}");
    assert!(
        matches!(refused, Error::Refused { asked, .. } if asked == "say whether the session is in front"),
        "{refused:?}"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn the_watched_descriptor_is_readable_when_logind_said_something() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut logind = session(&bus);
    // The device logind pauses, and the release then asks of, taken first.
    let _held = logind
        .take_device(Path::new("/dev/null"))
        .expect("the device");
    let watched = logind.watch().expect("the socket");
    let stat = atomos_syscall::fs::fstat(&watched).expect("its file");
    assert_eq!(
        atomos_syscall::fs::FileType::from_raw_mode(stat.st_mode),
        atomos_syscall::fs::FileType::Socket
    );
    stand_in.say(Say::Pause("force"));
    let mut polled = [atomos_syscall::event::PollFd::new(
        &watched,
        atomos_syscall::event::PollFlags::IN,
    )];
    let timeout = atomos_syscall::time::Timespec::from(ANSWER);
    let ready = atomos_syscall::event::poll(&mut polled, Some(&timeout)).expect("polled");
    assert_eq!(ready, 1, "the descriptor became readable");
    let read = changes(&mut logind, 1);
    assert!(matches!(read[0], Change::Paused { .. }));
    drop(watched);
    // The connection goes on without the duplicate.
    logind.switch_to(3).expect("still connected");
}

#[test]
fn a_stranger_s_flood_is_discarded_and_logind_s_word_after_it_kept() {
    let bus = flooded_system_bus();
    let stand_in = LogindStandIn::start(
        &bus,
        Keeping {
            floods_before: Some(("SwitchTo", Flooder::Stranger)),
            ..Keeping::default()
        },
    );
    let mut logind = session(&bus);
    assert!(logind.is_active());
    // The device given back, taken first: logind gives back none other.
    let _held = logind
        .take_device(Path::new("/dev/null"))
        .expect("the device");
    // While the release waits for its answer, more than the connection
    // keeps comes from a stranger, and then logind's word: /dev/null given
    // back, and the session leaving the front. The stranger's is discarded
    // as it comes; logind's is kept whole, the descriptor with it.
    logind.switch_to(3).expect("switched");
    let read = changes(&mut logind, 2);
    assert!(
        matches!(
            read[..],
            [Change::Resumed { device, .. }, Change::Active(false)] if device == NULL
        ),
        "{read:?}"
    );
    assert!(!logind.is_active());
    assert_eq!(
        stand_in
            .calls()
            .iter()
            .filter(|call| *call == "Get org.freedesktop.login1.Session Active")
            .count(),
        1,
        "asked once at the start, and never again: {:?}",
        stand_in.calls()
    );
}

#[test]
fn logind_s_own_word_past_the_connection_s_bound_ends_the_session_said() {
    let bus = flooded_system_bus();
    let _stand_in = LogindStandIn::start(
        &bus,
        Keeping {
            floods_before: Some(("SwitchTo", Flooder::Logind)),
            ..Keeping::default()
        },
    );
    let mut logind = session(&bus);
    let _held = logind
        .take_device(Path::new("/dev/null"))
        .expect("the device");
    // logind's own flood, then its word: what was let go cannot be asked
    // for again -- a device given back, a pause waiting for its answer --
    // so the session's devices are no longer known, and it ends, said.
    let error = logind.switch_to(3).expect_err("logind's word let go");
    let said = atomos_error::said(&error);
    assert!(matches!(error, Error::Overrun(lost) if lost >= 2), "{said}");
    assert!(
        said.contains(
            "messages were let go, and what the session's devices are is no longer known"
        ),
        "{said}"
    );
}

#[test]
fn an_answer_of_another_shape_than_its_method_s_is_refused() {
    let bus = system_bus();
    for (misanswered, asked, method) in [
        (
            ("GetSession", Misanswer::Empty),
            "name the compositor's session",
            "GetSession",
        ),
        (
            ("Get Seat", Misanswer::WrongType),
            "name the session's seat",
            "Get",
        ),
        (
            ("Get VTNr", Misanswer::WrongType),
            "name the session's virtual terminal",
            "Get",
        ),
        (
            ("Get Active", Misanswer::WrongType),
            "say whether the session is in front",
            "Get",
        ),
        (
            ("Get Active", Misanswer::Empty),
            "say whether the session is in front",
            "Get",
        ),
    ] {
        let _stand_in = LogindStandIn::start(
            &bus,
            Keeping {
                misanswers: Some(misanswered),
                ..Keeping::default()
            },
        );
        let refused = Logind::connect_to_session(Some(bus.address())).expect_err(misanswered.0);
        assert_eq!(
            atomos_error::said(&refused),
            format!("logind did not {asked}: the answer to {method} is not of its method's shape"),
            "{misanswered:?}"
        );
    }
    let _stand_in = LogindStandIn::start(
        &bus,
        Keeping {
            misanswers: Some(("TakeDevice", Misanswer::Empty)),
            ..Keeping::default()
        },
    );
    let refused = session(&bus)
        .take_device(Path::new("/dev/null"))
        .expect_err("no descriptor");
    assert_eq!(
        atomos_error::said(&refused),
        "logind did not open a device for the session: the answer to TakeDevice is not of its \
         method's shape"
    );
}

#[test]
fn a_bus_gone_is_said_when_the_changes_are_read() {
    let mut bus = system_bus();
    let _stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut logind = session(&bus);
    let watched = logind.watch().expect("the socket");
    bus.stop();
    // The bus's end is closed once no process holds it: a child another
    // test of this binary forks holds every descriptor of the test's
    // process until its exec (CONTRIBUTING.md §5d rule 36), so the hang-up
    // is waited for, an event, before the changes are read.
    assert!(
        atomos_testkit::peers::readable(&watched, Timeout::Answer),
        "the bus's hang-up came"
    );
    let refused = logind.changes().expect_err("the bus gone");
    assert!(matches!(refused, Error::Read(_)), "{refused:?}");
}

/// Verifies: REQ-COMPOSITOR-27. Technique: state-transition. Oracle:
/// specification.
#[test]
fn the_frames_each_output_kept_are_said_as_logind_says_the_machine_goes_to_sleep() {
    // Roadmap M7.75 as the coordinator ruled it, review 2 of the brief
    // poolrest: the ten minutes in which an output dropped no frame and
    // missed no refresh are kept, not said, and said before the machine
    // sleeps -- a session that then crashes would lose them.
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    // The session's own connection, watched as the compositor's loop
    // watches it (`serving::watch_seat`), so that the test waits for
    // logind's word rather than spin.
    let logind = session(&bus);
    let watched = logind.watch().expect("the socket");
    let mut world = World::on_seat(Seat::with_devices(logind, FakeDevices::none()));
    let presented = |world: &mut World| {
        world
            .session
            .take_records()
            .into_iter()
            .filter(|record| record.message == &FRAMES_PRESENTED)
            .filter_map(|record| record.field("ATOMOS_OUTPUT").map(str::to_owned))
            .collect::<Vec<_>>()
    };
    world.session.advance(world.now_us()).expect("a turn");
    assert_eq!(presented(&mut world), Vec::<String>::new());
    stand_in.say(Say::Sleep(true));
    let started = Instant::now();
    loop {
        world
            .session
            .read_logind(world.now_us())
            .expect("logind read");
        let said = presented(&mut world);
        if !said.is_empty() {
            assert_eq!(said, ["HEADLESS-1"]);
            break;
        }
        assert!(started.elapsed() < ANSWER, "never said before the sleep");
        readable(&[watched.as_fd()], ANSWER.saturating_sub(started.elapsed()));
    }
}

#[test]
fn a_lock_an_unlock_and_sleep_are_read_from_logind_alone() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut logind = session(&bus);
    stand_in.say(Say::Lock);
    stand_in.say(Say::Sleep(true));
    stand_in.say(Say::SleepMalformed);
    stand_in.say(Say::ManagerOther);
    stand_in.say(Say::SleepOnTheSession);
    stand_in.say(Say::Sleep(false));
    stand_in.say(Say::Unlock);
    let read = changes(&mut logind, 4);
    assert!(
        matches!(
            &read[..],
            [
                Change::Lock,
                Change::Sleep(true),
                Change::Sleep(false),
                Change::Unlock
            ]
        ),
        "{read:?}"
    );
    // The same signals from anybody else are no lock and no sleep.
    let mut impostor = Connection::open(bus.address(), ANSWER).expect("another connection");
    for name in unique_names(&mut impostor) {
        let forgeries = [
            Message::signal(MANAGER, MANAGER_INTERFACE, "PrepareForSleep")
                .and_then(|sleep| sleep.with_body(vec![true.into()])),
            Message::signal(SESSION, SESSION_INTERFACE, "Lock"),
            Message::signal(SESSION, SESSION_INTERFACE, "Unlock"),
        ];
        for forgery in forgeries {
            let addressed = forgery
                .and_then(|forgery| forgery.with_destination(&name))
                .expect("a signal by name");
            impostor.send(&addressed, ANSWER).expect("sent by name");
        }
    }
    routed(&mut impostor);
    stand_in.say(Say::Pause("gone"));
    let read = changes(&mut logind, 1);
    assert!(
        matches!(
            &read[..],
            [Change::Paused {
                kind: Pausing::Gone,
                ..
            }]
        ),
        "only logind's: {read:?}"
    );
}

#[test]
fn an_inhibitor_of_sleep_is_a_descriptor_held_until_it_is_closed() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut logind = session(&bus);
    let inhibitor = logind.inhibit_sleep().expect("an inhibitor");
    assert_eq!(
        stand_in.calls().last().map(String::as_str),
        Some("Inhibit sleep atomos Desktop The screen is locked before the machine sleeps delay")
    );
    assert_eq!(stand_in.inhibitors(), (1, 1));
    // The stand-in's word of a let-go inhibitor, as logind's: the
    // manager's `PropertiesChanged` of what the inhibitors hold back, said
    // as the far end it keeps reads end of file.
    let mut listening = Connection::open(bus.address(), ANSWER).expect("a connection");
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .path(MANAGER)
        .and_then(|rule| rule.member("PropertiesChanged"))
        .expect("a rule");
    listening.add_match(&rule, ANSWER).expect("the rule added");
    drop(inhibitor);
    // Closed once every copy is: the compositor's, and those the bus and
    // the test's logind let go of on threads and in processes of their
    // own, a moment after the answer came.
    let until = Instant::now() + ANSWER;
    let let_go = std::iter::from_fn(|| {
        listening
            .receive(until.saturating_duration_since(Instant::now()))
            .expect("received")
    })
    .any(|message| message.kind() == Kind::Signal && stand_in.inhibitors() == (1, 0));
    assert!(let_go, "still held: {:?}", stand_in.inhibitors());
    drop(logind);
    drop(stand_in);
    let refusing = LogindStandIn::start(
        &bus,
        Keeping {
            denied: &["Inhibit"],
            ..Keeping::default()
        },
    );
    let refused = session(&bus).inhibit_sleep().expect_err("refused");
    assert!(matches!(refused, Error::Refused { .. }), "{refused:?}");
    assert_eq!(
        atomos_error::said(&refused),
        "logind did not let the compositor delay sleep: the call was refused as \
         org.freedesktop.DBus.Error.AccessDenied: Permission denied"
    );
    drop(refusing);
    // An answer without its descriptor holds nothing.
    let _stand_in = LogindStandIn::start(
        &bus,
        Keeping {
            misanswers: Some(("Inhibit", Misanswer::Empty)),
            ..Keeping::default()
        },
    );
    let misanswered = session(&bus).inhibit_sleep().expect_err("no descriptor");
    assert_eq!(
        atomos_error::said(&misanswered),
        "logind did not let the compositor delay sleep: the answer to Inhibit is not of its \
         method's shape"
    );
}

#[test]
fn an_inhibitor_refused_as_a_sleep_runs_says_the_sleep() {
    let bus = system_bus();
    let _stand_in = LogindStandIn::start(
        &bus,
        Keeping {
            sleeping: true,
            ..Keeping::default()
        },
    );
    let refused = session(&bus).inhibit_sleep().expect_err("refused");
    assert!(matches!(refused, Error::SleepUnderway(_)), "{refused:?}");
    assert_eq!(
        atomos_error::said(&refused),
        "logind did not let the compositor delay sleep: the sleep runs already: the call was \
         refused as org.freedesktop.login1.OperationInProgress: The operation inhibition has \
         been requested for is already running"
    );
}

#[test]
fn whether_the_session_is_locked_is_told_to_logind() {
    let bus = system_bus();
    let stand_in = LogindStandIn::start(&bus, Keeping::default());
    let mut logind = session(&bus);
    logind.set_locked_hint(true).expect("told");
    logind.set_locked_hint(false).expect("told");
    let calls = stand_in.calls();
    assert_eq!(
        calls[calls.len() - 2..],
        ["SetLockedHint 1".to_owned(), "SetLockedHint 0".to_owned()]
    );
    // A session another user owns: logind's owner check refuses.
    stand_in.hand_to_another();
    let refused = logind.set_locked_hint(true).expect_err("refused");
    assert_eq!(
        atomos_error::said(&refused),
        "logind did not take whether the session is locked: the call was refused as \
         org.freedesktop.DBus.Error.AccessDenied: Only owner of session may set locked hint"
    );
}

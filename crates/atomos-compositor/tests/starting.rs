// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's start as its display server asks it (roadmap M0.203):
//! the session's target started by the person's service manager of the
//! test's own (`common::manager`) on a session's bus of the test's own,
//! once the manager is there; a refusal and a bus that cannot be reached
//! said; and a session nested in another's, which starts nothing of it.
//! The session holds its seat through a logind of the test's own
//! (`common::logind`), as the compositor on a DRM device holds it; a
//! headless screen stands in for the device.

mod common;

use std::os::unix::fs::FileExt as _;
use std::sync::mpsc;

use atomos_compositor::lock_record::{Handed, LOCKED, Record};
use atomos_compositor::session::Session;
use atomos_compositor::starting::{self, Interlock};
use atomos_dbus::message::Message;
use atomos_journal::Priority;
use atomos_testkit::bus::{Bus, CLOSED};
use atomos_testkit::timeout::Timeout;

use common::keyboard::us;
use common::logind::{FakeLogind, Keeping, seat, system_bus};
use common::manager::{Answer, starter};
use common::screen::headless;

/// The session's target the desktop's unit names.
const TARGET: &str = "atomos-desktop.target";

/// What the start said, once it ended.
fn said_by_the_start(address: &str) -> Vec<(Priority, String)> {
    let mut said = Vec::new();
    starting::start(address, TARGET, &Interlock::new(), |priority, line| {
        said.push((priority, line.to_owned()));
    });
    said
}

/// The manager's next `StartUnit`, once it came.
fn the_start_asked(asked: &mpsc::Receiver<Message>) -> Message {
    asked
        .recv_timeout(Timeout::Answer.duration())
        .expect("the manager was asked")
}

/// The line that says the session starts.
fn starts() -> (Priority, String) {
    (
        Priority::Info,
        String::from(
            "the person's graphical session starts: atomos-desktop.target starts in their service \
             manager",
        ),
    )
}

#[test]
fn the_session_s_target_is_started_in_the_person_s_manager_and_said() {
    let bus = Bus::start("compositor-starting");
    let asked = starter(&bus, Answer::Job);
    let said = said_by_the_start(bus.address());
    let call = the_start_asked(&asked);
    assert_eq!(
        call.member().map(ToString::to_string).as_deref(),
        Some("StartUnit")
    );
    assert_eq!(
        call.interface().map(ToString::to_string).as_deref(),
        Some("org.freedesktop.systemd1.Manager")
    );
    assert_eq!(
        call.body().expect("its body"),
        [TARGET.into(), "replace".into()]
    );
    assert_eq!(said, [starts()]);
}

#[test]
fn a_manager_not_yet_on_the_bus_is_waited_for_and_asked_once_it_came() {
    let bus = Bus::start("compositor-starting");
    let address = bus.address().to_owned();
    let (lines, said) = mpsc::channel();
    let start = std::thread::spawn(move || {
        starting::start(&address, TARGET, &Interlock::new(), |priority, line| {
            let _sent = lines.send((priority, line.to_owned()));
        });
    });
    // Nobody holds the manager's name: that it waits is said, and nothing
    // more until the manager came.
    let waiting = said
        .recv_timeout(Timeout::Answer.duration())
        .expect("the wait said");
    assert_eq!(
        waiting,
        (
            Priority::Notice,
            String::from(
                "the person's service manager is not on the session's bus: atomos-desktop.target \
                 starts once it is"
            )
        )
    );
    let asked = starter(&bus, Answer::Job);
    let call = the_start_asked(&asked);
    assert_eq!(
        call.body().expect("its body"),
        [TARGET.into(), "replace".into()]
    );
    assert_eq!(
        said.recv_timeout(Timeout::Answer.duration())
            .expect("the start said"),
        starts()
    );
    start.join().expect("the start ended");
}

#[test]
fn a_start_the_manager_refuses_is_said_at_error_with_its_word() {
    let bus = Bus::start("compositor-starting");
    let asked = starter(
        &bus,
        Answer::Refused(
            "org.freedesktop.systemd1.NoSuchUnit",
            "Unit atomos-desktop.target not found.",
        ),
    );
    let said = said_by_the_start(bus.address());
    the_start_asked(&asked);
    assert_eq!(
        said,
        [(
            Priority::Error,
            String::from(
                "the person's graphical session could not be started, and none of its apps runs: \
                 atomos-desktop.target was not started: the session's bus failed: the call was \
                 refused as org.freedesktop.systemd1.NoSuchUnit: Unit atomos-desktop.target not \
                 found."
            )
        )]
    );
}

#[test]
fn a_bus_that_cannot_be_reached_is_said_at_error() {
    let said = said_by_the_start(CLOSED);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, Priority::Error, "{said:?}");
    assert!(
        said[0].1.starts_with(
            "the person's graphical session could not be started, and none of its apps runs: \
             atomos-desktop.target was not started: the session's bus failed: "
        ),
        "{said:?}"
    );
}

#[test]
fn its_session_s_display_server_begins_the_start_on_a_thread_of_its_own() {
    let system = system_bus();
    let _logind = FakeLogind::start(&system, Keeping::default());
    let session = Session::new(headless(), us(), Some(seat(&system))).expect("a session");
    assert!(session.is_display_server());
    let bus = Bus::start("compositor-starting");
    let asked = starter(&bus, Answer::Job);
    let (lines, said) = mpsc::channel();
    starting::begin(
        &session,
        (bus.address().to_owned(), TARGET.to_owned()),
        Interlock::new(),
        move |priority, line| {
            let _sent = lines.send((priority, line.to_owned()));
        },
    )
    .expect("begun");
    assert_eq!(
        the_start_asked(&asked).body().expect("its body"),
        [TARGET.into(), "replace".into()]
    );
    assert_eq!(
        said.recv_timeout(Timeout::Answer.duration())
            .expect("the start said"),
        starts()
    );
}

/// Verifies: M0.203, M22.109. Technique: state-transition. Oracle:
/// specification -- a desktop that comes back to a session left locked
/// starts the session's target as one that comes back unlocked does, and
/// its lock stays up: the apps start behind the lock screen.
#[test]
fn a_desktop_that_comes_back_locked_starts_the_session_s_target_and_stays_locked() {
    let system = system_bus();
    let _logind = FakeLogind::start(&system, Keeping::default());
    let mut session = Session::new(headless(), us(), Some(seat(&system))).expect("a session");
    // Its record handed back by systemd says the session was locked.
    let record = tempfile::tempfile().expect("a file");
    record.write_all_at(&[LOCKED], 0).expect("written");
    session.keep_lock(Record::kept(None, None, Handed::read(record)).expect("kept"));
    assert!(session.desktop().is_locked());
    let bus = Bus::start("compositor-starting");
    let asked = starter(&bus, Answer::Job);
    let (lines, said) = mpsc::channel();
    starting::begin(
        &session,
        (bus.address().to_owned(), TARGET.to_owned()),
        Interlock::new(),
        move |priority, line| {
            let _sent = lines.send((priority, line.to_owned()));
        },
    )
    .expect("begun");
    assert_eq!(
        the_start_asked(&asked).body().expect("its body"),
        [TARGET.into(), "replace".into()]
    );
    assert_eq!(
        said.recv_timeout(Timeout::Answer.duration())
            .expect("the start said"),
        starts()
    );
    assert!(session.desktop().is_locked(), "the lock stays up");
}

#[test]
fn a_session_nested_in_another_s_starts_nothing_of_it_and_says_so() {
    // No seat: a compositor started headless in a terminal of a person's
    // session, not its display server.
    let session = Session::new(headless(), us(), None).expect("a session");
    let (lines, said) = mpsc::channel();
    starting::begin(
        &session,
        (String::from(CLOSED), TARGET.to_owned()),
        Interlock::new(),
        move |priority, line| {
            let _sent = lines.send((priority, line.to_owned()));
        },
    )
    .expect("begun");
    assert_eq!(
        said.try_iter().collect::<Vec<_>>(),
        [(Priority::Info, String::from(starting::NESTED))]
    );
}

#[test]
fn a_manager_gone_with_the_call_in_flight_is_waited_for_again_and_asked_once_it_came() {
    // It held its name when asked who did, and left before it answered
    // the start, as between the two runs of a re-execution; then it came
    // again.
    let bus = Bus::start("compositor-starting");
    let asked = starter(&bus, Answer::GoneOnce);
    let said = said_by_the_start(bus.address());
    for _ in 0..2 {
        assert_eq!(
            the_start_asked(&asked).body().expect("its body"),
            [TARGET.into(), "replace".into()]
        );
    }
    assert_eq!(
        said,
        [
            (
                Priority::Notice,
                String::from(
                    "the person's service manager is not on the session's bus: \
                     atomos-desktop.target starts once it is"
                )
            ),
            starts()
        ]
    );
}

#[test]
fn a_start_its_end_closed_first_asks_nothing_and_says_so() {
    let bus = Bus::start("compositor-starting");
    let asked = starter(&bus, Answer::Job);
    let interlock = Interlock::new();
    interlock.clone().close();
    let mut said = Vec::new();
    starting::start(bus.address(), TARGET, &interlock, |priority, line| {
        said.push((priority, line.to_owned()));
    });
    assert_eq!(
        said,
        [(
            Priority::Info,
            String::from(
                "the person's graphical session ends before atomos-desktop.target was started"
            )
        )]
    );
    // The manager's first call is the test's own, made once the start had
    // ended.
    common::manager::start_as_the_test(&bus, "the-test.target");
    assert_eq!(
        the_start_asked(&asked).body().expect("its body"),
        ["the-test.target".into(), "replace".into()]
    );
}

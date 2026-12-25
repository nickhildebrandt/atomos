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
use std::time::{Duration, Instant};

use atomos_compositor::headless::Headless;
use atomos_compositor::lock_record::{Handed, LOCKED, Record};
use atomos_compositor::session::Session;
use atomos_compositor::starting::{self, Interlock, MANAGER_COMES};
use atomos_dbus::connection::{Connection, REPLY_TIMEOUT};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::{BUS, BUS_PATH};
use atomos_journal::Priority;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_testkit::bus::{Bus, CLOSED};
use atomos_testkit::timeout::Timeout;

use common::keyboard::us;
use common::logind::{Keeping, LogindStandIn, seat, system_bus};
use common::manager::{Answer, starter};
use common::screen::headless;

/// The session's target the desktop's unit names.
const TARGET: &str = "atomos-desktop.target";

/// What the start said, once it ended.
fn said_by_the_start(address: &str) -> Vec<(Priority, String)> {
    let mut said = Vec::new();
    starting::start(
        address,
        TARGET,
        &Interlock::new(),
        MANAGER_COMES,
        |priority, line| {
            said.push((priority, line.to_owned()));
        },
    );
    said
}

/// The manager's next `StartUnit`, once it came.
fn the_start_asked(asked: &mpsc::Receiver<Message>) -> Message {
    atomos_testkit::waited::received(asked, Timeout::Answer).expect("the manager was asked")
}

/// How often [`asked_once_shown`] turns the session at most: a headless
/// frame is drawn and presented in a few turns, each until the session's
/// next deadline.
const TURNS: usize = 250;

/// The start asked of the manager once `session` showed its first frame,
/// drawn by turning it, each turn until its deadline: none is asked before
/// its first turn -- the start waits for every monitor's first frame
/// ([`Session::once_shown`]), and no thread asks it until then. Once the
/// session has nothing due, its first frame is presented and the start is
/// asked: it is waited for as for any answer.
fn asked_once_shown(session: &mut Session<Headless>, asked: &mpsc::Receiver<Message>) -> Message {
    assert!(
        matches!(asked.try_recv(), Err(mpsc::TryRecvError::Empty)),
        "the start was asked before any frame was shown"
    );
    for _ in 0..TURNS {
        let now_us = session.now_us().expect("the clock");
        session.advance(now_us).expect("a turn");
        let Some(deadline) = session.deadline() else {
            return atomos_testkit::waited::received(asked, Timeout::Answer)
                .expect("the start asked once the first frame was shown");
        };
        let until = Duration::from_micros(u64::try_from(deadline - now_us).unwrap_or(0));
        #[expect(
            clippy::disallowed_methods,
            reason = "a window that is the case's subject: the session's own deadline to its next frame, each turn, which only its turns as time passes reach"
        )]
        let call = asked.recv_timeout(until);
        if let Ok(call) = call {
            return call;
        }
    }
    panic!("the session still had frames due after {TURNS} turns");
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
        starting::start(
            &address,
            TARGET,
            &Interlock::new(),
            MANAGER_COMES,
            |priority, line| {
                let _sent = lines.send((priority, line.to_owned()));
            },
        );
    });
    // Nobody holds the manager's name: that it waits is said, and nothing
    // more until the manager came.
    let waiting = atomos_testkit::waited::received(&said, Timeout::Answer).expect("the wait said");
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
        atomos_testkit::waited::received(&said, Timeout::Answer).expect("the start said"),
        starts()
    );
    start.join().expect("the start ended");
}

/// The unique name of the next connection to come onto the bus `watcher`
/// is on, read from the bus's `NameOwnerChanged`, which `watcher` was
/// made to hear before that connection opened.
fn the_next_connection(watcher: &mut Connection) -> String {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "no connection came onto the bus");
        let Some(signal) = watcher.receive(left).expect("the bus's word") else {
            continue;
        };
        if let Ok([name, _, owner]) = signal.body()
            && let (Some(name), Some(owner)) = (name.string(), owner.string())
            && name.starts_with(':')
            && name == owner
        {
            return name.to_owned();
        }
    }
}

#[test]
fn a_manager_that_never_comes_is_said_at_error_once_the_bound_ran_out_whatever_else_came() {
    // A short bound, the test's: what MANAGER_COMES is to the compositor.
    const BOUND: Duration = Duration::from_secs(2);
    let bus = Bus::start("compositor-starting");
    // The traffic's connection is open before the wait starts, so that its
    // first message follows the wait's notice at once, and before the
    // watcher listens, so that it is not taken for the start's.
    let mut talker = bus.connect();
    let mut watcher = bus.connect();
    let names = MatchRule::new()
        .kind(Kind::Signal)
        .sender(BUS.word())
        .and_then(|rule| rule.interface(BUS.word()))
        .and_then(|rule| rule.member("NameOwnerChanged"))
        .and_then(|rule| rule.path(BUS_PATH))
        .expect("a rule");
    watcher
        .add_match(&names, REPLY_TIMEOUT)
        .expect("the bus's word of names heard");
    let address = bus.address().to_owned();
    let (lines, said) = mpsc::channel();
    let start = std::thread::spawn(move || {
        starting::start(
            &address,
            TARGET,
            &Interlock::new(),
            BOUND,
            |priority, line| {
                let _sent = lines.send((priority, line.to_owned()));
            },
        );
    });
    let waiting_one = the_next_connection(&mut watcher);
    assert_eq!(
        atomos_testkit::waited::received(&said, Timeout::Answer).expect("the wait said"),
        (
            Priority::Notice,
            String::from(
                "the person's service manager is not on the session's bus: atomos-desktop.target \
                 starts once it is"
            )
        )
    );
    // Traffic of other names to the waiting start until it says its next
    // line: a message each time 50 ms passed without one, for twenty
    // bounds at the most. A bound counted again at each message would not
    // run out while the traffic lasts.
    let other = Message::signal(
        "/org/example/Other",
        atomos_namespace::name!("Test", "Other"),
        "Changed",
    )
    .and_then(|signal| signal.with_destination(&waiting_one))
    .expect("a signal");
    let began = Instant::now();
    let mut sent = 0_usize;
    let error = loop {
        assert!(
            began.elapsed() < BOUND * 20,
            "the bound did not run out in twenty of it, {sent} messages of other names sent"
        );
        talker.send(&other, REPLY_TIMEOUT).expect("sent");
        sent += 1;
        #[expect(
            clippy::disallowed_methods,
            reason = "a window that is the case's subject: a message of another name each 50 ms while the start's bound runs, which only traffic over time can show does not renew it"
        )]
        match said.recv_timeout(Duration::from_millis(50)) {
            Ok(line) => break line,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!("the start ended unsaid"),
        }
    };
    start.join().expect("the start ended");
    assert!(sent >= 2, "only {sent} messages were sent in the wait");
    assert_eq!(
        error,
        (
            Priority::Error,
            String::from(
                "the person's graphical session could not be started, and \
                 none of its services runs: \
                 atomos-desktop.target was not started: the person's service manager did not \
                 come onto the session's bus within 2 s"
            )
        )
    );
    // Exactly the two lines: nothing after the error.
    assert_eq!(said.try_iter().collect::<Vec<_>>(), []);
}

#[test]
fn a_start_the_manager_refuses_is_said_at_error_with_its_word() {
    let bus = Bus::start("compositor-starting");
    let asked = starter(
        &bus,
        Answer::Refused(
            ReverseDomainName::standard(
                Standard::FreeDesktop,
                "org.freedesktop.systemd1.NoSuchUnit",
            ),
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
                "the person's graphical session could not be started, and none of its services \
                 runs: atomos-desktop.target was not started: the person's service manager \
                 refused it: systemd's manager has no such unit: Unit atomos-desktop.target not \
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
            "the person's graphical session could not be started, and \
             none of its services runs: \
             atomos-desktop.target was not started: the session's bus failed: "
        ),
        "{said:?}"
    );
}

#[test]
fn its_session_s_display_server_begins_the_start_on_a_thread_of_its_own() {
    let system = system_bus();
    let _logind = LogindStandIn::start(&system, Keeping::default());
    let mut session = Session::new(headless(), us(), Some(seat(&system))).expect("a session");
    assert!(session.is_display_server());
    let bus = Bus::start("compositor-starting");
    let asked = starter(&bus, Answer::Job);
    let (lines, said) = mpsc::channel();
    starting::begin(
        &mut session,
        (bus.address().to_owned(), TARGET.to_owned()),
        Interlock::new(),
        move |priority, line| {
            let _sent = lines.send((priority, line.to_owned()));
        },
    );
    assert_eq!(
        asked_once_shown(&mut session, &asked)
            .body()
            .expect("its body"),
        [TARGET.into(), "replace".into()]
    );
    assert_eq!(
        atomos_testkit::waited::received(&said, Timeout::Answer).expect("the start said"),
        starts()
    );
}

/// Verifies: M0.203, M22.109. Technique: state-transition. Oracle:
/// specification -- a desktop that comes back to a session left locked
/// starts the session's target as one that comes back unlocked does, and
/// its lock stays up: the session starts behind the lock screen.
#[test]
fn a_desktop_that_comes_back_locked_starts_the_session_s_target_and_stays_locked() {
    let system = system_bus();
    let _logind = LogindStandIn::start(&system, Keeping::default());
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
        &mut session,
        (bus.address().to_owned(), TARGET.to_owned()),
        Interlock::new(),
        move |priority, line| {
            let _sent = lines.send((priority, line.to_owned()));
        },
    );
    assert_eq!(
        asked_once_shown(&mut session, &asked)
            .body()
            .expect("its body"),
        [TARGET.into(), "replace".into()]
    );
    assert_eq!(
        atomos_testkit::waited::received(&said, Timeout::Answer).expect("the start said"),
        starts()
    );
    assert!(session.desktop().is_locked(), "the lock stays up");
}

/// Verifies: M0.203. Technique: state-transition. Oracle: specification --
/// a session away from the front shows no frame, so nothing is waited
/// for: its start is asked at once.
#[test]
fn a_session_away_from_the_front_asks_its_start_at_once() {
    let system = system_bus();
    let _logind = LogindStandIn::start(
        &system,
        Keeping {
            active: false,
            ..Keeping::default()
        },
    );
    let mut session = Session::new(headless(), us(), Some(seat(&system))).expect("a session");
    assert!(!session.is_in_front());
    let bus = Bus::start("compositor-starting");
    let asked = starter(&bus, Answer::Job);
    let (lines, said) = mpsc::channel();
    starting::begin(
        &mut session,
        (bus.address().to_owned(), TARGET.to_owned()),
        Interlock::new(),
        move |priority, line| {
            let _sent = lines.send((priority, line.to_owned()));
        },
    );
    assert_eq!(
        the_start_asked(&asked).body().expect("its body"),
        [TARGET.into(), "replace".into()]
    );
    assert_eq!(
        atomos_testkit::waited::received(&said, Timeout::Answer).expect("the start said"),
        starts()
    );
}

#[test]
fn a_session_nested_in_another_s_starts_nothing_of_it_and_says_so() {
    // No seat: a compositor started headless in a terminal of a person's
    // session, not its display server.
    let mut session = Session::new(headless(), us(), None).expect("a session");
    let (lines, said) = mpsc::channel();
    starting::begin(
        &mut session,
        (String::from(CLOSED), TARGET.to_owned()),
        Interlock::new(),
        move |priority, line| {
            let _sent = lines.send((priority, line.to_owned()));
        },
    );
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
    starting::start(
        bus.address(),
        TARGET,
        &interlock,
        MANAGER_COMES,
        |priority, line| {
            said.push((priority, line.to_owned()));
        },
    );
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

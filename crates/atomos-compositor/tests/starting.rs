// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's start as its display server asks it (roadmap M0.203):
//! the session's target started by the person's service manager of the
//! test's own (`common::manager`) on a session's bus of the test's own,
//! once the manager is there and the system's manager of the test's own
//! names it hers; a refusal, a holder of systemd's name the system's
//! manager does not name, and a bus that cannot be reached said; and a
//! session nested in another's, which starts nothing of it.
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
use atomos_dbus::message::{Kind, Message as Call};
use atomos_dbus::specified::{BUS, BUS_PATH};
use atomos_journal::Priority;
use atomos_journal::entry::Entry;
use atomos_journal::message::compositor::{
    COMPOSITOR_MANAGER_AWAITED, COMPOSITOR_NESTED, COMPOSITOR_SESSION_NOT_STARTED,
    COMPOSITOR_SESSION_START_ABANDONED, COMPOSITOR_SESSION_STARTED, REFUSAL,
};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_testkit::bus::{Bus, CLOSED};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::user_manager::SystemManager;

use common::keyboard::us;
use common::logind::{Keeping, LogindStandIn, seat, system_bus};
use common::manager::{Answer, starter};
use common::screen::headless;

/// The session's target the desktop's unit names.
const TARGET: &str = "atomos-desktop.target";

/// An entry the start said: its priority, the name of its message and its
/// text.
type Heard = (Priority, &'static str, String);

/// `heard` by its priority and message, and whether its text names the
/// session's target: the datum each of the start's entries carries.
fn of(heard: &Heard) -> (Priority, &'static str, bool) {
    (heard.0, heard.1, heard.2.contains(TARGET))
}

/// The system's manager of the test's own, naming the test's process the
/// person's manager: whoever of the test's connections holds systemd's
/// name on its session's bus is hers.
fn system_s_manager() -> SystemManager {
    SystemManager::played("compositor-system")
}

/// What the start said, once it ended, the person's manager anchored by
/// `system`.
fn said_by_the_start(address: &str, system: &SystemManager) -> Vec<Heard> {
    let mut said = Vec::new();
    starting::start(
        (address, system.address()),
        TARGET,
        &Interlock::new(),
        MANAGER_COMES,
        |entry: &Entry<'_>| {
            said.push(common::entry_named(entry));
        },
    );
    said
}

/// The manager's next `StartUnit`, once it came.
fn the_start_asked(asked: &mpsc::Receiver<Call>) -> Call {
    asked
        .recv_timeout(Timeout::Answer.duration())
        .expect("the manager was asked")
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
fn asked_once_shown(session: &mut Session<Headless>, asked: &mpsc::Receiver<Call>) -> Call {
    assert!(
        matches!(asked.try_recv(), Err(mpsc::TryRecvError::Empty)),
        "the start was asked before any frame was shown"
    );
    for _ in 0..TURNS {
        let now_us = session.now_us().expect("the clock");
        session.advance(now_us).expect("a turn");
        let Some(deadline) = session.deadline() else {
            return asked
                .recv_timeout(Timeout::Answer.duration())
                .expect("the start asked once the first frame was shown");
        };
        let until = Duration::from_micros(u64::try_from(deadline - now_us).unwrap_or(0));
        if let Ok(call) = asked.recv_timeout(until) {
            return call;
        }
    }
    panic!("the session still had frames due after {TURNS} turns");
}

/// The entry that says the session starts, naming its target.
fn starts() -> (Priority, &'static str, bool) {
    (Priority::Info, COMPOSITOR_SESSION_STARTED.name, true)
}

/// The entry that says the start waits for the manager, naming the target.
fn waits() -> (Priority, &'static str, bool) {
    (Priority::Notice, COMPOSITOR_MANAGER_AWAITED.name, true)
}

#[test]
fn the_session_s_target_is_started_in_the_person_s_manager_and_said() {
    let bus = Bus::start("compositor-starting");
    let asked = starter(&bus, Answer::Job);
    let system = system_s_manager();
    let said = said_by_the_start(bus.address(), &system);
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
    assert_eq!(said.iter().map(of).collect::<Vec<_>>(), [starts()]);
}

#[test]
fn a_manager_not_yet_on_the_bus_is_waited_for_and_asked_once_it_came() {
    let bus = Bus::start("compositor-starting");
    let address = bus.address().to_owned();
    let system = system_s_manager();
    let system_address = system.address().to_owned();
    let (lines, said) = mpsc::channel();
    let start = std::thread::spawn(move || {
        starting::start(
            (&address, &system_address),
            TARGET,
            &Interlock::new(),
            MANAGER_COMES,
            |entry: &Entry<'_>| {
                let _sent = lines.send(common::entry_named(entry));
            },
        );
    });
    // Nobody holds the manager's name: that it waits is said, and nothing
    // more until the manager came.
    let waiting = said
        .recv_timeout(Timeout::Answer.duration())
        .expect("the wait said");
    assert_eq!(of(&waiting), waits(), "{waiting:?}");
    let asked = starter(&bus, Answer::Job);
    let call = the_start_asked(&asked);
    assert_eq!(
        call.body().expect("its body"),
        [TARGET.into(), "replace".into()]
    );
    assert_eq!(
        of(&said
            .recv_timeout(Timeout::Answer.duration())
            .expect("the start said")),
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
    let system = system_s_manager();
    let system_address = system.address().to_owned();
    let (lines, said) = mpsc::channel();
    let start = std::thread::spawn(move || {
        starting::start(
            (&address, &system_address),
            TARGET,
            &Interlock::new(),
            BOUND,
            |entry: &Entry<'_>| {
                let _sent = lines.send(common::entry_named(entry));
            },
        );
    });
    let waiting_one = the_next_connection(&mut watcher);
    assert_eq!(
        of(&said
            .recv_timeout(Timeout::Answer.duration())
            .expect("the wait said")),
        waits()
    );
    // Traffic of other names to the waiting start until it says its next
    // line: a message each time 50 ms passed without one, for twenty
    // bounds at the most. A bound counted again at each message would not
    // run out while the traffic lasts.
    let other = Call::signal(
        "/org/example/Other",
        atomos_namespace::name!("Test", "Other"),
        "Changed",
    )
    .and_then(|signal| signal.with_destination(&waiting_one))
    .expect("a signal");
    let began = Instant::now();
    let mut sent = 0_usize;
    let unstarted = loop {
        assert!(
            began.elapsed() < BOUND * 20,
            "the bound did not run out in twenty of it, {sent} messages of other names sent"
        );
        talker.send(&other, REPLY_TIMEOUT).expect("sent");
        sent += 1;
        match said.recv_timeout(Duration::from_millis(50)) {
            Ok(line) => break line,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!("the start ended unsaid"),
        }
    };
    start.join().expect("the start ended");
    assert!(sent >= 2, "only {sent} messages were sent in the wait");
    assert_eq!(
        of(&unstarted),
        (Priority::Error, COMPOSITOR_SESSION_NOT_STARTED.name, true)
    );
    // Why: the bound ran out.
    assert!(
        unstarted.2.ends_with(
            "the person's service manager did not come onto the session's bus within 2 s"
        ),
        "{unstarted:?}"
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
    let system = system_s_manager();
    let said = said_by_the_start(bus.address(), &system);
    the_start_asked(&asked);
    assert_eq!(
        said.iter().map(of).collect::<Vec<_>>(),
        [(Priority::Error, COMPOSITOR_SESSION_NOT_STARTED.name, true)]
    );
    // The manager's word, with every cause.
    assert!(
        said[0].2.ends_with(
            "atomos-desktop.target was not started: the person's service manager refused it: \
             systemd's manager has no such unit: Unit atomos-desktop.target not found."
        ),
        "{said:?}"
    );
}

#[test]
fn a_bus_that_cannot_be_reached_is_said_at_error() {
    let said = said_by_the_start(CLOSED, &system_s_manager());
    assert_eq!(
        said.iter().map(of).collect::<Vec<_>>(),
        [(Priority::Error, COMPOSITOR_SESSION_NOT_STARTED.name, true)]
    );
    // Why: the bus.
    assert!(said[0].2.contains("the session's bus failed: "), "{said:?}");
}

#[test]
fn its_session_s_display_server_begins_the_start_on_a_thread_of_its_own() {
    let system = system_bus();
    let _logind = LogindStandIn::start(&system, Keeping::default());
    let mut session = Session::new(headless(), us(), Some(seat(&system))).expect("a session");
    assert!(session.is_display_server());
    let bus = Bus::start("compositor-starting");
    let manager = system_s_manager();
    let asked = starter(&bus, Answer::Job);
    let (lines, said) = mpsc::channel();
    starting::begin(
        &mut session,
        (
            bus.address().to_owned(),
            manager.address().to_owned(),
            TARGET.to_owned(),
        ),
        Interlock::new(),
        move |entry: &Entry<'_>| {
            let _sent = lines.send(common::entry_named(entry));
        },
    );
    assert_eq!(
        asked_once_shown(&mut session, &asked)
            .body()
            .expect("its body"),
        [TARGET.into(), "replace".into()]
    );
    assert_eq!(
        of(&said
            .recv_timeout(Timeout::Answer.duration())
            .expect("the start said")),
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
    let manager = system_s_manager();
    let asked = starter(&bus, Answer::Job);
    let (lines, said) = mpsc::channel();
    starting::begin(
        &mut session,
        (
            bus.address().to_owned(),
            manager.address().to_owned(),
            TARGET.to_owned(),
        ),
        Interlock::new(),
        move |entry: &Entry<'_>| {
            let _sent = lines.send(common::entry_named(entry));
        },
    );
    assert_eq!(
        asked_once_shown(&mut session, &asked)
            .body()
            .expect("its body"),
        [TARGET.into(), "replace".into()]
    );
    assert_eq!(
        of(&said
            .recv_timeout(Timeout::Answer.duration())
            .expect("the start said")),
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
    let manager = system_s_manager();
    let asked = starter(&bus, Answer::Job);
    let (lines, said) = mpsc::channel();
    starting::begin(
        &mut session,
        (
            bus.address().to_owned(),
            manager.address().to_owned(),
            TARGET.to_owned(),
        ),
        Interlock::new(),
        move |entry: &Entry<'_>| {
            let _sent = lines.send(common::entry_named(entry));
        },
    );
    assert_eq!(
        the_start_asked(&asked).body().expect("its body"),
        [TARGET.into(), "replace".into()]
    );
    assert_eq!(
        of(&said
            .recv_timeout(Timeout::Answer.duration())
            .expect("the start said")),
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
        (
            String::from(CLOSED),
            String::from(CLOSED),
            TARGET.to_owned(),
        ),
        Interlock::new(),
        move |entry: &Entry<'_>| {
            let _sent = lines.send(common::entry_named(entry));
        },
    );
    assert_eq!(
        said.try_iter().collect::<Vec<_>>(),
        [(
            Priority::Info,
            COMPOSITOR_NESTED.name,
            String::from(starting::NESTED)
        )]
    );
}

#[test]
fn a_manager_gone_with_the_call_in_flight_is_waited_for_again_and_asked_once_it_came() {
    // It held its name when asked who did, and left before it answered
    // the start, as between the two runs of a re-execution; then it came
    // again.
    let bus = Bus::start("compositor-starting");
    let asked = starter(&bus, Answer::GoneOnce);
    let system = system_s_manager();
    let said = said_by_the_start(bus.address(), &system);
    for _ in 0..2 {
        assert_eq!(
            the_start_asked(&asked).body().expect("its body"),
            [TARGET.into(), "replace".into()]
        );
    }
    assert_eq!(said.iter().map(of).collect::<Vec<_>>(), [waits(), starts()]);
}

#[test]
fn a_start_its_end_closed_first_asks_nothing_and_says_so() {
    let bus = Bus::start("compositor-starting");
    let asked = starter(&bus, Answer::Job);
    let system = system_s_manager();
    let interlock = Interlock::new();
    interlock.clone().close();
    let mut said = Vec::new();
    starting::start(
        (bus.address(), system.address()),
        TARGET,
        &interlock,
        MANAGER_COMES,
        |entry: &Entry<'_>| {
            said.push(common::entry_named(entry));
        },
    );
    assert_eq!(
        said.iter().map(of).collect::<Vec<_>>(),
        [(
            Priority::Info,
            COMPOSITOR_SESSION_START_ABANDONED.name,
            true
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

/// Requirement: the start is asked only of the holder of systemd's name
/// that the system's manager names the person's manager; a program of hers
/// that took the name swallows no start, and the refusal is said with its
/// word (attack-r19-1). Technique: the decision table's rows at the start's
/// seam -- the holder another program, no manager running, none loaded.
/// Oracle: the brief: refused and said, the holder never asked.
#[test]
fn a_holder_of_systemd_s_name_the_system_s_manager_does_not_name_is_never_asked_and_it_is_said() {
    let other = OtherProgram::started();
    let rows = [
        (other.pid(), true, "impostor"),
        (0, true, "manager-stopped"),
        (std::process::id(), false, "manager-unloaded"),
    ];
    for (main, loaded, word) in rows {
        let bus = Bus::start("compositor-starting");
        let asked = starter(&bus, Answer::Job);
        let system = system_s_manager();
        system.names(main);
        system.loads(loaded);
        let mut said = Vec::new();
        starting::start(
            (bus.address(), system.address()),
            TARGET,
            &Interlock::new(),
            MANAGER_COMES,
            |entry: &Entry<'_>| said.push(common::entry_named_with_fields(entry)),
        );
        let [((priority, message, text), fields)] = said.as_slice() else {
            panic!("one entry: {said:?}");
        };
        assert_eq!(
            (*priority, *message),
            (Priority::Error, COMPOSITOR_SESSION_NOT_STARTED.name)
        );
        assert!(
            text.ends_with(&format!(
                "{TARGET} was not started: the person's service manager was not anchored: {}",
                if !loaded {
                    format!(
                        "the system's manager has no user@{}.service loaded",
                        own_uid()
                    )
                } else if main == 0 {
                    format!("user@{}.service runs no main process", own_uid())
                } else {
                    format!(
                        "{}, holding systemd's name, is not process {main}, which the system's \
                         manager runs as user@{}.service",
                        holder(&bus),
                        own_uid()
                    )
                }
            )),
            "{text}"
        );
        assert_eq!(
            fields.as_slice(),
            [(REFUSAL.word().to_owned(), word.to_owned())]
        );
        // The holder was never asked to start anything.
        assert!(asked.try_recv().is_err(), "{word}");
    }
}

/// Another program of the person's, running while a test lasts: killed and
/// reaped when dropped.
struct OtherProgram(std::process::Child);

impl OtherProgram {
    fn started() -> Self {
        Self(
            atomos_testkit::run::command("sleep")
                .arg("60")
                .spawn()
                .expect("another program"),
        )
    }

    /// Its number.
    fn pid(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for OtherProgram {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The test's own user.
fn own_uid() -> u32 {
    atomos_testkit::peers::own_uid()
}

/// Who holds systemd's name on `bus`, by its unique name.
fn holder(bus: &Bus) -> String {
    bus.connect()
        .name_owner("org.freedesktop.systemd1", REPLY_TIMEOUT)
        .expect("the bus answered")
        .expect("held")
        .to_string()
}

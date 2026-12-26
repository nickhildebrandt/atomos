// SPDX-License-Identifier: Apache-2.0

//! The restart's run against a logind of the test's own, on a system bus of
//! the test's own (atomos-testkit's broker, whose policy lets the test own
//! logind's name): what it reads, what it waits for, and the moment it ends
//! at -- asking logind for nothing (M9.63; fleet-management-complete
//! §4.2.1, the owner's fleet question 5; org.freedesktop.login1(5) of
//! systemd 257). No machine's bus and no machine's logind is anywhere near.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atomos_dbus::connection::{Connection, PROPERTIES};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_maintenance::Maintenance;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::timeout::Timeout;
use atomos_update::deadline::{Deadline, Urgency};
use atomos_update::restart::logind::{
    Error, Kept, LOGIND, Logind, MANAGER, MANAGER_PATH, Ran, Reasons, Restarting, Seat, Woken, run,
};
use atomos_update::restart::{Inhibitors, Policy, Unlock, WARNING};
use jiff::{SignedDuration, Timestamp};
use proptest::prelude::*;

/// The one session the test's logind keeps.
const SESSION: &str = "/org/freedesktop/login1/session/_31";

/// What the test's logind says.
#[derive(Clone, Copy)]
struct Keeping {
    /// The session's class: `user` for a person, `greeter` for nobody;
    /// `gone` where the session ended before it is asked, `garbled` where
    /// logind answers it in no shape it gives, and `malformed` where the
    /// list of sessions is.
    class: &'static str,
    /// The manager's `BlockInhibited`.
    inhibited: &'static str,
    /// Whether the inhibitor is let go after it was first read: the first
    /// answer says `shutdown`, a change is announced at once, and every
    /// later answer says nothing held.
    lets_go: bool,
}

/// The test's logind on a thread of its own: every method asked of it, in
/// order. Told to stop as the test ends, it ends at its next call, the
/// bus's end or its wait's; nothing waits for that.
struct FakeLogind {
    asked: Arc<Mutex<Vec<String>>>,
    stop: Option<mpsc::Sender<()>>,
}

impl FakeLogind {
    fn start(bus: &Bus, keeping: Keeping) -> Self {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let (stop, stopped) = mpsc::channel();
        let (ready, started) = mpsc::channel();
        let address = bus.address().to_owned();
        let kept = Arc::clone(&asked);
        std::thread::spawn(move || {
            let mut connection =
                Connection::open(&address, Timeout::Answer.duration()).expect("connected");
            connection
                .request_name(
                    const { ReverseDomainName::standard(Standard::FreeDesktop, LOGIND) },
                    0,
                    Timeout::Answer.duration(),
                )
                .expect("logind's name");
            ready.send(()).expect("the test waits");
            let mut held = keeping.lets_go;
            while stopped.try_recv().is_err() {
                let call = match connection.receive(Timeout::Answer.duration()) {
                    Ok(Some(call)) => call,
                    Ok(None) => continue,
                    Err(_) => break,
                };
                if call.kind() != Kind::MethodCall {
                    continue;
                }
                let member: &str = call.member().map_or("", |member| member.as_ref());
                kept.lock()
                    .expect("the questions' lock")
                    .push(member.to_owned());
                let answer = match member {
                    "ListSessions" => reply(&call, vec![sessions(keeping.class == "malformed")]),
                    "Get" => {
                        let property = call
                            .body()
                            .ok()
                            .and_then(|body| body.get(1).and_then(Value::string).map(str::to_owned))
                            .unwrap_or_default();
                        match (property.as_str(), keeping.class) {
                            ("Class", "gone") => Message::error(
                                &call,
                                "org.freedesktop.DBus.Error.UnknownObject",
                                "Unknown object",
                            )
                            .expect("an error"),
                            ("Class", "garbled") => reply(&call, vec!["user".into()]),
                            ("Class", class) => {
                                reply(&call, vec![Value::Variant(Box::new(class.into()))])
                            }
                            _ if held => {
                                held = false;
                                // Let go at once: a change, announced
                                // before the answer that said it held.
                                connection
                                    .send(&changed(), Timeout::Answer.duration())
                                    .expect("sent");
                                reply(&call, vec![Value::Variant(Box::new("shutdown".into()))])
                            }
                            _ => reply(
                                &call,
                                vec![Value::Variant(Box::new(keeping.inhibited.into()))],
                            ),
                        }
                    }
                    _ => Message::error(&call, "org.freedesktop.DBus.Error.UnknownMethod", member)
                        .expect("an error"),
                };
                connection
                    .send(&answer, Timeout::Answer.duration())
                    .expect("answered");
            }
        });
        started
            .recv_timeout(Timeout::Start.duration())
            .expect("logind on the bus");
        Self {
            asked,
            stop: Some(stop),
        }
    }

    /// Every method asked of it, each once, in the order first asked.
    fn asked(&self) -> Vec<String> {
        let mut asked: Vec<String> = Vec::new();
        for member in self.asked.lock().expect("the questions' lock").iter() {
            if !asked.contains(member) {
                asked.push(member.clone());
            }
        }
        asked
    }
}

impl Drop for FakeLogind {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

/// The manager's `PropertiesChanged` of `BlockInhibited`, its value not
/// sent: what logind announces as an inhibitor is taken or let go.
fn changed() -> Message {
    Message::signal(MANAGER_PATH, PROPERTIES, "PropertiesChanged")
        .and_then(|signal| {
            signal.with_body(vec![
                MANAGER.into(),
                Value::Array(
                    Array::new(
                        Type::DictEntry(Box::new(Type::String), Box::new(Type::Variant)),
                        Vec::new(),
                    )
                    .expect("an array"),
                ),
                Value::Array(
                    Array::new(Type::String, vec!["BlockInhibited".into()]).expect("an array"),
                ),
            ])
        })
        .expect("a signal")
}

/// An answer to `call` with `body`.
fn reply(call: &Message, body: Vec<Value>) -> Message {
    Message::method_return(call)
        .and_then(|answer| answer.with_body(body))
        .expect("an answer")
}

/// `ListSessions`' answer: the one session, `a(susso)` -- or, `malformed`,
/// `a(suss)`, a shape logind never answers in.
fn sessions(malformed: bool) -> Value {
    let path = ObjectPath::read(SESSION).expect("a path");
    let mut types = vec![Type::String, Type::Uint32, Type::String, Type::String];
    let mut fields: Vec<Value> = vec![
        "31".into(),
        1000_u32.into(),
        "person".into(),
        "seat0".into(),
    ];
    if !malformed {
        types.push(Type::ObjectPath);
        fields.push(path.into());
    }
    Value::Array(Array::new(Type::Struct(types), vec![Value::Struct(fields)]).expect("an array"))
}

/// The system bus of the test, logind's name its own.
fn system_bus() -> Bus {
    Bus::configured("update-restart", Configuration::system().owning(LOGIND))
}

/// `seconds` from now, to the second.
fn in_seconds(seconds: i64) -> Timestamp {
    Timestamp::from_second(Timestamp::now().as_second() + seconds).expect("in range")
}

/// The run of the restart against the logind on `bus`, on a thread, the
/// reasons of a directory of the test's own watched -- `meanwhile` done to
/// it once they are, before the run starts -- waited for until it ended.
fn ran_through(
    bus: &Bus,
    restarting: Restarting,
    meanwhile: impl FnOnce(&std::path::Path) + Send + 'static,
) -> Ran {
    let address = bus.address().to_owned();
    let (done, ended) = mpsc::channel();
    std::thread::spawn(move || {
        let (reasons, watched) = watched();
        meanwhile(reasons.path());
        let ran = Logind::open(&address, watched)
            .and_then(|mut logind| run(&mut logind, &restarting, &mut Kept::default()))
            .map_err(|failed| atomos_error::said(&failed));
        let _ = done.send(ran);
    });
    ended
        .recv_timeout(Timeout::Answer.duration())
        .expect("the run ended")
        .expect("the run restarts")
}

/// A directory of reasons of the test's own, and its watch.
fn watched() -> (tempfile::TempDir, Reasons) {
    let reasons = tempfile::tempdir().expect("a directory");
    let watched = Reasons::watched(reasons.path()).expect("watched");
    (reasons, watched)
}

/// [`ran_through`], the reasons left as they are: how the restart stands
/// to logind's inhibitors.
fn restarted_through(bus: &Bus, restarting: Restarting) -> Inhibitors {
    match ran_through(bus, restarting, |_| {}) {
        Ran::Restarts(inhibitors) => inhibitors,
        Ran::Reasons => panic!("the reasons changed, and nothing changed them"),
    }
}

/// A seat of the test's own on clocks of the test's own: what it says, and
/// where it fails.
struct Scripted {
    /// Its clocks: the wall clock, which each wait sets to the moment
    /// waited for, and the time awake, which each wait moves on as far.
    clock: Clocks,
    /// The wall clock set, by this much, at the first wait, which the set
    /// wakes at once -- the time awake not moved.
    set: Option<SignedDuration>,
    /// Whether a person's session is there.
    person: bool,
    /// Whether a block inhibitor on shutdown is held.
    inhibited: bool,
    /// The waits it fails at, counted down: the first fails at nought.
    fails_waiting: Option<u32>,
    /// The waits that end at a change of logind's, the clock where it
    /// was, counted down.
    changes: u32,
    /// The moments a later version is written at, the earliest first: a
    /// wait that would end after the next of them ends there, at a change
    /// of the reasons, the clocks moved on to it.
    writes: Vec<Timestamp>,
}

impl Seat for Scripted {
    fn now(&self) -> Timestamp {
        self.clock.wall.get()
    }

    fn awake(&self) -> Result<Duration, Error> {
        Ok(self.clock.awake.get())
    }

    fn person(&mut self) -> Result<bool, Error> {
        Ok(self.person)
    }

    fn inhibited(&mut self) -> Result<bool, Error> {
        Ok(self.inhibited)
    }

    fn wait(&mut self, until: Option<Timestamp>) -> Result<Woken, Error> {
        if let Some(left) = self.fails_waiting {
            if left == 0 {
                return Err(Error::Answer("ListSessions"));
            }
            self.fails_waiting = Some(left - 1);
        }
        if let Some(&written) = self
            .writes
            .first()
            .filter(|written| until.is_none_or(|until| **written < until))
        {
            self.writes.remove(0);
            let span = Duration::try_from(written.duration_since(self.clock.wall.get()))
                .unwrap_or(Duration::ZERO);
            self.clock.passed(span);
            return Ok(Woken::Reasons);
        }
        if let Some(set) = self.set.take() {
            let wall = &self.clock.wall;
            wall.set(wall.get().checked_add(set).expect("in range"));
            return Ok(Woken::Decide);
        }
        if self.changes > 0 {
            self.changes -= 1;
            return Ok(Woken::Decide);
        }
        let until = until.expect("a moment to wait for");
        let span = Duration::try_from(until.duration_since(self.clock.wall.get()))
            .unwrap_or(Duration::ZERO);
        self.clock.passed(span);
        Ok(Woken::Decide)
    }
}

/// The clocks a test's seats share: the wall clock and the time awake.
#[derive(Clone)]
struct Clocks {
    wall: Rc<Cell<Timestamp>>,
    awake: Rc<Cell<Duration>>,
}

impl Clocks {
    /// Clocks showing `now`, the machine awake for a day.
    fn at(now: Timestamp) -> Self {
        Self {
            wall: Rc::new(Cell::new(now)),
            awake: Rc::new(Cell::new(Duration::from_hours(24))),
        }
    }

    /// Both moved on by `span`.
    fn passed(&self, span: Duration) {
        self.awake.set(self.awake.get() + span);
        let now = self.wall.get();
        self.wall.set(
            now.checked_add(SignedDuration::try_from(span).expect("a span"))
                .expect("in range"),
        );
    }
}

/// The run over `seat`: how it ended, and the moment it ended at, by the
/// seat's wall clock -- or what it failed with, said.
fn ran_over(mut seat: Scripted, restarting: &Restarting) -> Result<(Ran, Timestamp), String> {
    let wall = Rc::clone(&seat.clock.wall);
    run(&mut seat, restarting, &mut Kept::default())
        .map(|ran| (ran, wall.get()))
        .map_err(|failed| atomos_error::said(&failed))
}

/// A seat on `clock`: a person there, as `inhibited` says, failing
/// nothing, its wall clock never set.
fn seat(clock: &Clocks, inhibited: bool) -> Scripted {
    Scripted {
        clock: clock.clone(),
        set: None,
        person: true,
        inhibited,
        fails_waiting: None,
        changes: 0,
        writes: Vec::new(),
    }
}

/// A person's desktop restarting by `deadline`, an ordinary version.
fn session(deadline: Timestamp) -> Restarting {
    Restarting {
        policy: Policy::Session,
        zone: jiff::tz::TimeZone::UTC,
        unlock: Unlock::Unattended,
        deadline: Deadline {
            at: deadline,
            urgency: Urgency::Ordinary,
        },
    }
}

#[test]
fn a_person_is_restarted_at_the_later_of_the_deadline_and_a_quarter_of_an_hour_after_the_warning() {
    // Technique: state transitions on a clock of the test's own, the
    // version coming a day before its deadline, ten minutes before it, and
    // a week after it, an inhibitor held throughout or not; oracle: the
    // coordinator's ruling of 2026-12-24 on the review (a person in session
    // always gets fifteen minutes' warning: the restart comes at
    // max(deadline, arrival + 15 min)) and fleet question 5 (an inhibitor
    // holds it until the deadline, never after).
    let deadline = Timestamp::from_second(1_798_761_600).expect("in range");
    let quarter = 15 * 60;
    for (came, inhibited, restart) in [
        (-86_400, true, (Inhibitors::Overridden, 0)),
        (-86_400, false, (Inhibitors::Honoured, -86_400 + quarter)),
        (-600, true, (Inhibitors::Overridden, -600 + quarter)),
        (-600, false, (Inhibitors::Overridden, -600 + quarter)),
        (
            7 * 86_400,
            true,
            (Inhibitors::Overridden, 7 * 86_400 + quarter),
        ),
        (
            7 * 86_400,
            false,
            (Inhibitors::Overridden, 7 * 86_400 + quarter),
        ),
    ] {
        let clock =
            Clocks::at(Timestamp::from_second(deadline.as_second() + came).expect("in range"));
        let (how, at) = restart;
        assert_eq!(
            ran_over(seat(&clock, inhibited), &session(deadline)),
            Ok((
                Ran::Restarts(how),
                Timestamp::from_second(deadline.as_second() + at).expect("in range")
            )),
            "came {came} s from the deadline, held {inhibited}"
        );
    }
}

#[test]
fn a_machine_without_a_desktop_waits_for_its_window_through_logind_s_changes() {
    // Technique: state transition on a clock of the test's own -- an hour
    // before its window, a change of logind's meanwhile, then the window's
    // opening -- for a machine without a desktop and an ordinary version;
    // oracle: fleet question 5 (a server restarts in its written window).
    let opening = Timestamp::from_second(1_798_768_800).expect("in range");
    let clock = Clocks::at(Timestamp::from_second(opening.as_second() - 3_600).expect("in range"));
    let server = Scripted {
        person: false,
        changes: 1,
        ..seat(&clock, false)
    };
    assert_eq!(
        ran_over(
            server,
            &Restarting {
                policy: Policy::Windows("daily 02:00-03:00".parse().expect("read")),
                ..session(
                    Timestamp::from_second(opening.as_second() + 7 * 86_400).expect("in range")
                )
            }
        ),
        Ok((Ran::Restarts(Inhibitors::Honoured), opening))
    );
}

#[test]
fn a_logind_that_fails_the_run_ends_it_in_its_failure_for_systemd_to_start_it_again() {
    // Technique: state transitions over the seat's failures -- failing
    // during the warning's wait, and failing after a wait it completed
    // while an inhibitor held the restart -- on a clock of the test's own.
    // Oracle: the review of 2026-12-26 (the program keeps no pause of its
    // own: its unit's `Restart=on-failure` starts the run again, which
    // reads logind anew and warns anew, so that no version is left unrun).
    let deadline = Timestamp::from_second(1_798_761_600).expect("in range");
    let came = Timestamp::from_second(deadline.as_second() - 86_400).expect("in range");
    for fails_waiting in [0, 1] {
        let clock = Clocks::at(came);
        assert_eq!(
            ran_over(
                Scripted {
                    fails_waiting: Some(fails_waiting),
                    ..seat(&clock, true)
                },
                &session(deadline)
            ),
            Err("logind's answer to ListSessions is of no shape it gives".to_owned()),
            "failing at wait {fails_waiting}"
        );
    }
}

#[test]
fn a_change_of_the_reasons_ends_the_run_to_be_decided_anew() {
    // Technique: state transition -- the run warned, and waits, when the
    // reasons change: it ends there, restarting nothing, for the program to
    // read what it decides by anew. Oracle: the review of 2026-12-26 (a
    // version written later is decided by its own deadline).
    // A day before the deadline, an inhibitor held: woken in its wait for
    // the warning's moment; a moment before it, none held: woken in the
    // warning's quarter of an hour.
    let deadline = Timestamp::from_second(1_798_761_600).expect("in range");
    for (before, inhibited) in [(86_400, true), (60, false)] {
        let came = Timestamp::from_second(deadline.as_second() - before).expect("in range");
        let clock = Clocks::at(came);
        assert_eq!(
            ran_over(
                Scripted {
                    writes: vec![came],
                    ..seat(&clock, inhibited)
                },
                &session(deadline)
            ),
            Ok((Ran::Reasons, came)),
            "{before} s before the deadline"
        );
    }
}

#[test]
fn a_wall_clock_set_while_the_run_waits_keeps_the_warning_s_quarter_of_an_hour_awake() {
    // Requirement: the coordinator's rulings of 2026-12-24 (a person in
    // session always gets fifteen minutes' warning, without exception) and
    // 2026-12-26 (a clock step during the wait). Technique: state
    // transitions on clocks of the test's own -- the wall clock set an
    // hour forward, past the deadline, and a day back, each while the
    // warning's quarter of an hour runs, the set waking the run as
    // `TFD_TIMER_CANCEL_ON_SET` wakes it. Oracle: the deadline is a moment
    // of the wall clock and the warning a span of the machine's time awake
    // (CLOCK_MONOTONIC): the restart comes a quarter of an hour awake after
    // the warning, and past the deadline over every inhibitor.
    let deadline = Timestamp::from_second(1_798_761_600).expect("in range");
    let came = Timestamp::from_second(deadline.as_second() - 3_600).expect("in range");
    for (set, how) in [
        (SignedDuration::from_hours(2), Inhibitors::Overridden),
        (SignedDuration::from_hours(-24), Inhibitors::Honoured),
    ] {
        let clock = Clocks::at(came);
        let warned_awake = clock.awake.get();
        let (ended, at) = ran_over(
            Scripted {
                set: Some(set),
                ..seat(&clock, false)
            },
            &session(deadline),
        )
        .expect("ran");
        assert_eq!(ended, Ran::Restarts(how), "set by {set}");
        assert_eq!(
            clock
                .awake
                .get()
                .checked_sub(warned_awake)
                .expect("awake since"),
            Duration::try_from(atomos_update::restart::WARNING).expect("a span"),
            "set by {set}"
        );
        assert_eq!(
            at,
            came.checked_add(set)
                .and_then(|set| set.checked_add(atomos_update::restart::WARNING))
                .expect("in range"),
            "set by {set}"
        );
    }
}

#[test]
fn a_machine_without_a_desktop_restarts_an_exploited_version_at_its_deadline_outside_its_window() {
    // Technique: decision table row -- no desktop, nobody there, its one
    // window days away, an exploited version: waited for on the wall clock
    // until the deadline, then ended over every inhibitor, logind read and
    // asked nothing; oracle: fleet question 5 (an exploited finding
    // overrides the window) and the coordinator's ruling of 2026-12-26
    // (systemd restarts the machine as the unit succeeds; nothing of the
    // updater's asks logind or systemd's manager).
    let bus = system_bus();
    let logind = FakeLogind::start(
        &bus,
        Keeping {
            class: "greeter",
            inhibited: "",
            lets_go: false,
        },
    );
    let today = jiff::tz::TimeZone::UTC
        .to_datetime(Timestamp::now())
        .date()
        .weekday();
    let elsewhere = today.wrapping_add(3);
    let window: Maintenance = format!(
        "{} 00:00-00:01",
        ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
            [usize::try_from(elsewhere.to_monday_zero_offset()).expect("a day")]
    )
    .parse()
    .expect("read");
    let deadline = in_seconds(2);
    let inhibitors = restarted_through(
        &bus,
        Restarting {
            policy: Policy::Windows(window),
            zone: jiff::tz::TimeZone::UTC,
            unlock: Unlock::Unattended,
            deadline: Deadline {
                at: deadline,
                urgency: Urgency::Exploited,
            },
        },
    );
    assert!(Timestamp::now() >= deadline);
    assert_eq!(inhibitors, Inhibitors::Overridden);
    assert_eq!(logind.asked(), ["ListSessions", "Get"]);
}

#[test]
fn an_inhibitor_let_go_is_read_at_logind_s_change_and_the_run_ends_honouring_it() {
    // Technique: state transition -- an inhibitor held as the run first
    // reads it, let go with a change announced: read again at the change,
    // and the run ends before the deadline, honouring inhibitors, having
    // asked logind for nothing; oracle: fleet question 5 and the
    // coordinator's ruling of 2026-12-26.
    let bus = system_bus();
    let logind = FakeLogind::start(
        &bus,
        Keeping {
            class: "greeter",
            inhibited: "",
            lets_go: true,
        },
    );
    let inhibitors = restarted_through(
        &bus,
        Restarting {
            policy: Policy::Windows(Maintenance::Any),
            zone: jiff::tz::TimeZone::UTC,
            unlock: Unlock::Unattended,
            deadline: Deadline {
                // Two days ahead: no deadline the run reaches.
                at: Timestamp::from_second(Timestamp::now().as_second() + 2 * 86_400)
                    .expect("in range"),
                urgency: Urgency::Ordinary,
            },
        },
    );
    assert_eq!(inhibitors, Inhibitors::Honoured);
    assert_eq!(logind.asked(), ["ListSessions", "Get"]);
    // Read twice -- the sessions, the session's class, the inhibitors --
    // the inhibitor's change between: no question more.
    assert_eq!(logind.asked.lock().expect("the questions' lock").len(), 6);
}

#[test]
fn a_reason_left_in_the_directory_watched_wakes_the_run_waiting_on_logind() {
    // Technique: state transition through the kernel -- an inhibitor held
    // throughout, the deadline days away, and a reason left in the reasons'
    // directory once it is watched: the run decides once, waits, and is
    // woken by inotify(7) to end, asking logind nothing more. Oracle:
    // inotify(7) (`IN_CLOSE_WRITE`, a file written into a watched
    // directory) and the review of 2026-12-26.
    let bus = system_bus();
    let logind = FakeLogind::start(
        &bus,
        Keeping {
            class: "greeter",
            inhibited: "shutdown",
            lets_go: false,
        },
    );
    let ran = ran_through(
        &bus,
        Restarting {
            policy: Policy::Windows(Maintenance::Any),
            ..session(
                Timestamp::from_second(Timestamp::now().as_second() + 2 * 86_400)
                    .expect("in range"),
            )
        },
        |reasons| std::fs::write(reasons.join("written"), "left\n").expect("a reason left"),
    );
    assert_eq!(ran, Ran::Reasons);
    assert_eq!(logind.asked(), ["ListSessions", "Get"]);
}

/// The program's runs of the restart over `seat`, one for each version
/// written: the first of `first`, and at each of the seat's writes the next
/// of `later`, its deadline, each run keeping what the run before kept --
/// the moment the machine restarts at, by the seat's wall clock, or what a
/// run failed with, said.
fn restarted_over_writes(
    mut seat: Scripted,
    first: &Restarting,
    later: &[Deadline],
) -> Result<Timestamp, String> {
    let wall = Rc::clone(&seat.clock.wall);
    let mut kept = Kept::default();
    let mut written = std::iter::once(first.deadline).chain(later.iter().copied());
    loop {
        let restarting = Restarting {
            deadline: written.next().ok_or("woken by a write of no version")?,
            ..first.clone()
        };
        match run(&mut seat, &restarting, &mut kept)
            .map_err(|failed| atomos_error::said(&failed))?
        {
            Ran::Restarts(_) => return Ok(wall.get()),
            Ran::Reasons => {}
        }
    }
}

/// An ordinary deadline at `at`.
fn ordinary(at: Timestamp) -> Deadline {
    Deadline {
        at,
        urgency: Urgency::Ordinary,
    }
}

#[test]
fn a_version_written_over_one_not_yet_run_keeps_its_deadline_and_its_warning() {
    // Requirement: decision 0067 as amended 2026-12-26 -- the deadline
    // belongs to the oldest version not yet run; a later version takes it
    // over and never moves it later, and a person warned is not warned
    // anew. Technique: state transitions on clocks of the test's own, a
    // second version written ten minutes into the first one's wait, its own
    // deadline a week away. Oracle: the ruling's moments -- the first
    // warning's quarter of an hour where the first deadline had come; the
    // first deadline where an inhibitor held the restart to it.
    let came = Timestamp::from_second(1_798_761_600).expect("in range");
    let at = |seconds: i64| {
        came.checked_add(SignedDuration::from_secs(seconds))
            .expect("in range")
    };
    let week = ordinary(at(7 * 86_400));
    // A minute before its deadline, nothing held: warned as it came, and
    // restarted a quarter of an hour after that warning, never after a
    // second one.
    let clock = Clocks::at(came);
    assert_eq!(
        restarted_over_writes(
            Scripted {
                writes: vec![at(600)],
                ..seat(&clock, false)
            },
            &session(at(60)),
            &[week]
        ),
        Ok(at(900))
    );
    // An hour before it, an inhibitor held: restarted at the first
    // deadline, over the inhibitor, never at the second version's.
    let clock = Clocks::at(came);
    assert_eq!(
        restarted_over_writes(
            Scripted {
                writes: vec![at(600)],
                ..seat(&clock, true)
            },
            &session(at(3_600)),
            &[week]
        ),
        Ok(at(3_600))
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_stream_of_pushes_never_puts_the_restart_past_the_first_deadline_and_one_warning(
        first in -3_600_i64..2 * 86_400,
        later in proptest::collection::vec((1_i64..7_200, -3_600_i64..7 * 86_400), 0..8),
        person in any::<bool>(),
        inhibited in any::<bool>(),
    ) {
        // Requirement: decision 0067 as amended 2026-12-26. Technique:
        // property over sequences of writes -- each a gap after the one
        // before and its version's deadline, a person there or not, an
        // inhibitor held throughout or not. Oracle: the ruling -- the
        // restart comes no later than the first deadline and one warning,
        // the first version's coming where that is later.
        let came = Timestamp::from_second(1_798_761_600).expect("in range");
        let at = |seconds: i64| {
            came.checked_add(SignedDuration::from_secs(seconds))
                .expect("in range")
        };
        let mut written = 0;
        let mut writes = Vec::new();
        let mut deadlines = Vec::new();
        for (gap, deadline) in later {
            written += gap;
            writes.push(at(written));
            deadlines.push(ordinary(at(deadline)));
        }
        let clock = Clocks::at(came);
        let restarted = restarted_over_writes(
            Scripted {
                person,
                writes,
                ..seat(&clock, inhibited)
            },
            &session(at(first)),
            &deadlines,
        );
        let bound = at(first.max(0)).checked_add(WARNING).expect("in range");
        prop_assert!(
            restarted.as_ref().is_ok_and(|restarted| *restarted <= bound),
            "{restarted:?}, bound {bound}"
        );
    }
}

#[test]
fn a_run_with_no_reason_left_waits_for_the_next_reason_written() {
    // Technique: state transition through the kernel -- the reasons'
    // directory empty and watched, as a later push's writer leaves it as it
    // begins to overwrite the version; a reason left in it on another
    // thread ends the wait. Oracle: inotify(7) and decision 0067 as amended
    // 2026-12-26.
    let (reasons, watched) = watched();
    let (done, ended) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(
            watched
                .changed()
                .map_err(|failed| atomos_error::said(&failed)),
        );
    });
    std::fs::write(reasons.path().join("written"), "left\n").expect("a reason left");
    assert_eq!(
        ended
            .recv_timeout(Timeout::Answer.duration())
            .expect("woken by the reason left"),
        Ok(())
    );
}

#[test]
fn logind_out_of_reach_ends_the_run_said() {
    // Technique: error guessing -- a bus that is not there, and a
    // directory of reasons that is not there to be watched.
    let (_reasons, watched) = watched();
    let refused =
        Logind::open("unix:path=/nonexistent/atomos-update/bus", watched).expect_err("refused");
    assert_eq!(refused.to_string(), "logind could not be asked");
    let unwatched = Reasons::watched(std::path::Path::new("/nonexistent/atomos-update/restart"))
        .expect_err("refused");
    assert_eq!(unwatched.to_string(), "the restart's wait failed");
}

#[test]
fn a_session_gone_before_it_is_asked_is_nobody_s_and_an_answer_of_no_shape_is_said() {
    // Technique: error guessing over logind's answers -- a session that
    // ended between the list and the question about it, which logind no
    // longer knows; an answer of another shape than its method's; a list of
    // sessions of another shape. Oracle: org.freedesktop.login1(5) -- a
    // session gone is nobody's; anything else is no answer to restart by.
    let asked = |class: &'static str| {
        let bus = system_bus();
        let _logind = FakeLogind::start(
            &bus,
            Keeping {
                class,
                inhibited: "",
                lets_go: false,
            },
        );
        let (_reasons, watched) = watched();
        let mut logind = Logind::open(bus.address(), watched).expect("opened");
        logind
            .person()
            .map_err(|refused| atomos_error::said(&refused))
    };
    assert_eq!(asked("gone"), Ok(false));
    assert_eq!(asked("user"), Ok(true));
    assert!(asked("garbled").is_err());
    assert_eq!(
        asked("malformed"),
        Err("logind's answer to ListSessions is of no shape it gives".to_owned())
    );
}

#[test]
fn a_moment_long_past_is_waited_for_as_the_first_second_of_the_clock() {
    // Technique: boundary values -- a moment at the clock's start, which
    // a timer of nought would disarm. Oracle: timerfd_settime(2) -- an
    // absolute moment past expires at once. A first wait may end at what
    // the bus said as the connection opened (its NameAcquired, kept while
    // the matches were asked for), without the timer; the second, nothing
    // left to read, is the timer's.
    let bus = system_bus();
    let (_reasons, watched) = watched();
    let mut logind = Logind::open(bus.address(), watched).expect("opened");
    for _ in 0..2 {
        assert_eq!(
            logind.wait(Some(Timestamp::UNIX_EPOCH)).expect("waited"),
            Woken::Decide
        );
    }
}

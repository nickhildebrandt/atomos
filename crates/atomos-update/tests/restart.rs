// SPDX-License-Identifier: Apache-2.0

//! The restart's run against a logind of the test's own, on a system bus of
//! the test's own (atomos-testkit's broker, whose policy lets the test own
//! logind's name): what it asks, what it waits for, and the restart it asks
//! for (M9.63; fleet-management-complete §4.2.1, the owner's fleet question
//! 5; org.freedesktop.login1(5) of systemd 257). No machine's bus and no
//! machine's logind is anywhere near.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::ffi::OsString;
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
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::timeout::Timeout;
use atomos_update::deadline::{Deadline, Urgency};
use atomos_update::restart::logind::{
    Error, LOGIND, Logind, MANAGER, MANAGER_PATH, REBOOT_TARGET, Reach, Restarting, SYSTEMD, Seat,
    run,
};
use atomos_update::restart::{Inhibitors, Policy, Unlock};
use jiff::{SignedDuration, Timestamp};

/// The one session the test's logind keeps.
const SESSION: &str = "/org/freedesktop/login1/session/_31";

/// What the test's logind says, and how it answers the restart.
#[derive(Clone, Copy)]
struct Keeping {
    /// The session's class: `user` for a person, `greeter` for nobody;
    /// `gone` where the session ended before it is asked, `garbled` where
    /// logind answers it in no shape it gives, and `malformed` where the
    /// list of sessions is.
    class: &'static str,
    /// The manager's `BlockInhibited`.
    inhibited: &'static str,
    /// Whether the first restart is refused, as logind refuses one an
    /// inhibitor holds -- a change announced before the refusal.
    refuses_first: bool,
}

/// The test's logind and systemd manager on a thread of their own: every
/// restart asked, by whom and how. Told to stop as the test ends, it ends
/// at its next call, the
/// bus's end or its wait's; nothing waits for that.
struct FakeLogind {
    restarts: Arc<Mutex<Vec<String>>>,
    stop: Option<mpsc::Sender<()>>,
}

impl FakeLogind {
    fn start(bus: &Bus, keeping: Keeping) -> Self {
        let restarts = Arc::new(Mutex::new(Vec::new()));
        let (stop, stopped) = mpsc::channel();
        let (ready, started) = mpsc::channel();
        let address = bus.address().to_owned();
        let kept = Arc::clone(&restarts);
        std::thread::spawn(move || {
            let mut connection =
                Connection::open(&address, Timeout::Answer.duration()).expect("connected");
            connection
                .request_name(LOGIND, 0, Timeout::Answer.duration())
                .expect("logind's name");
            connection
                .request_name(SYSTEMD.0, 0, Timeout::Answer.duration())
                .expect("systemd's name");
            ready.send(()).expect("the test waits");
            let mut refused = !keeping.refuses_first;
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
                            _ => reply(
                                &call,
                                vec![Value::Variant(Box::new(keeping.inhibited.into()))],
                            ),
                        }
                    }
                    "RebootWithFlags" => {
                        let flags = call
                            .body()
                            .ok()
                            .and_then(|body| match body.first() {
                                Some(Value::Uint64(flags)) => Some(*flags),
                                _ => None,
                            })
                            .expect("its flags");
                        kept.lock()
                            .expect("the restarts' lock")
                            .push(format!("logind {flags}"));
                        if refused {
                            reply(&call, Vec::new())
                        } else {
                            refused = true;
                            // A change, announced while the call waits.
                            let changed = changed();
                            connection
                                .send(&changed, Timeout::Answer.duration())
                                .expect("sent");
                            Message::error(
                                &call,
                                "org.freedesktop.login1.BlockedByInhibitorLock",
                                "Operation inhibited by \"atomos\"",
                            )
                            .expect("an error")
                        }
                    }
                    "StartUnit" => {
                        let (started, answer) = unit_started(&call);
                        kept.lock().expect("the restarts' lock").push(started);
                        answer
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
            restarts,
            stop: Some(stop),
        }
    }

    fn restarts(&self) -> Vec<String> {
        self.restarts.lock().expect("the restarts' lock").clone()
    }
}

impl Drop for FakeLogind {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

/// systemd's manager's answer to `call`, a `StartUnit`, with the start it
/// was asked: its job, as systemd answers, after the call is checked to be
/// the manager's.
fn unit_started(call: &Message) -> (String, Message) {
    let to = (
        call.destination().map_or("", |name| name.as_ref()),
        call.path().map_or("", |path| path.as_ref()),
        call.interface().map_or("", |interface| interface.as_ref()),
    );
    assert_eq!(to, SYSTEMD, "systemd's manager asked");
    let asked: Vec<String> = call
        .body()
        .expect("its body")
        .iter()
        .filter_map(Value::string)
        .map(str::to_owned)
        .collect();
    let job = ObjectPath::read("/org/freedesktop/systemd1/job/1").expect("a path");
    (
        format!("systemd {}", asked.join(" ")),
        reply(call, vec![job.into()]),
    )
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
    Bus::configured(
        "update-restart",
        Configuration::system().owning(LOGIND).owning(SYSTEMD.0),
    )
}

/// `seconds` from now, to the second.
fn in_seconds(seconds: i64) -> Timestamp {
    Timestamp::from_second(Timestamp::now().as_second() + seconds).expect("in range")
}

/// The run of the restart against `logind` on `bus`, on a thread, waited
/// for until it ended: the restart asked.
fn restarted_through(bus: &Bus, restarting: Restarting) {
    let address = bus.address().to_owned();
    let (done, ended) = mpsc::channel();
    std::thread::spawn(move || {
        run(
            &mut atomos_update::restart::logind::Bus { address: &address },
            &restarting,
        );
        let _ = done.send(());
    });
    ended
        .recv_timeout(Timeout::Answer.duration())
        .expect("the run ended");
}

/// A seat of the test's own on a clock of the test's own: what it says,
/// where it fails, and every restart asked of it, with the moment.
struct Scripted {
    /// The clock, which each wait sets to the moment waited for.
    clock: Rc<Cell<Timestamp>>,
    /// Whether a person's session is there.
    person: bool,
    /// Whether a block inhibitor on shutdown is held.
    inhibited: bool,
    /// The waits it fails at, counted down: the first fails at nought.
    fails_waiting: Option<u32>,
    /// Whether it refuses every restart, logind shutting down.
    refuses: bool,
    /// The waits that end at a change of logind's, the clock where it
    /// was, counted down.
    changes: u32,
    /// Every restart asked: how, and when.
    restarts: Rc<RefCell<Vec<(Inhibitors, Timestamp)>>>,
}

impl Seat for Scripted {
    fn now(&self) -> Timestamp {
        self.clock.get()
    }

    fn person(&mut self) -> Result<bool, Error> {
        Ok(self.person)
    }

    fn inhibited(&mut self) -> Result<bool, Error> {
        Ok(self.inhibited)
    }

    fn restart(&mut self, inhibitors: Inhibitors) -> Result<(), Error> {
        self.restarts
            .borrow_mut()
            .push((inhibitors, self.clock.get()));
        if self.refuses {
            return Err(Error::Answer("RebootWithFlags"));
        }
        Ok(())
    }

    fn wait(&mut self, until: Option<Timestamp>) -> Result<(), Error> {
        if let Some(left) = self.fails_waiting {
            if left == 0 {
                return Err(Error::Answer("ListSessions"));
            }
            self.fails_waiting = Some(left - 1);
        }
        if self.changes > 0 {
            self.changes -= 1;
            return Ok(());
        }
        self.clock.set(until.expect("a moment to wait for"));
        Ok(())
    }
}

/// Seats reached one after another -- none where reaching fails -- on one
/// clock, and every pause made, which moves the clock on.
struct Reaching {
    seats: VecDeque<Option<Scripted>>,
    clock: Rc<Cell<Timestamp>>,
    pauses: Vec<Duration>,
}

impl Reach for Reaching {
    type Seat = Scripted;

    fn reach(&mut self) -> Result<Scripted, Error> {
        self.seats
            .pop_front()
            .expect("a seat the test gives")
            .ok_or(Error::Answer("Hello"))
    }

    fn pause(&mut self, pause: Duration) {
        self.pauses.push(pause);
        let now = self.clock.get();
        self.clock.set(
            now.checked_add(SignedDuration::try_from(pause).expect("a pause"))
                .expect("in range"),
        );
    }
}

/// A seat on `clock`, recording into `restarts`: a person there, as
/// `inhibited` says, failing and refusing nothing.
fn seat(
    clock: &Rc<Cell<Timestamp>>,
    restarts: &Rc<RefCell<Vec<(Inhibitors, Timestamp)>>>,
    inhibited: bool,
) -> Scripted {
    Scripted {
        clock: Rc::clone(clock),
        person: true,
        inhibited,
        fails_waiting: None,
        refuses: false,
        changes: 0,
        restarts: Rc::clone(restarts),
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
        let clock = Rc::new(Cell::new(
            Timestamp::from_second(deadline.as_second() + came).expect("in range"),
        ));
        let restarts = Rc::new(RefCell::new(Vec::new()));
        let mut reaching = Reaching {
            seats: VecDeque::from([Some(seat(&clock, &restarts, inhibited))]),
            clock: Rc::clone(&clock),
            pauses: Vec::new(),
        };
        run(&mut reaching, &session(deadline));
        let (how, at) = restart;
        assert_eq!(
            *restarts.borrow(),
            [(
                how,
                Timestamp::from_second(deadline.as_second() + at).expect("in range")
            )],
            "came {came} s from the deadline, held {inhibited}"
        );
        assert_eq!(reaching.pauses, []);
    }
}

#[test]
fn a_machine_without_a_desktop_waits_for_its_window_through_logind_s_changes() {
    // Technique: state transition on a clock of the test's own -- an hour
    // before its window, a change of logind's meanwhile, then the window's
    // opening -- for a machine without a desktop and an ordinary version;
    // oracle: fleet question 5 (a server restarts in its written window).
    let opening = Timestamp::from_second(1_798_768_800).expect("in range");
    let clock = Rc::new(Cell::new(
        Timestamp::from_second(opening.as_second() - 3_600).expect("in range"),
    ));
    let restarts = Rc::new(RefCell::new(Vec::new()));
    let server = Scripted {
        person: false,
        changes: 1,
        ..seat(&clock, &restarts, false)
    };
    let mut reaching = Reaching {
        seats: VecDeque::from([Some(server)]),
        clock: Rc::clone(&clock),
        pauses: Vec::new(),
    };
    run(
        &mut reaching,
        &Restarting {
            policy: Policy::Windows("daily 02:00-03:00".parse().expect("read")),
            ..session(Timestamp::from_second(opening.as_second() + 7 * 86_400).expect("in range"))
        },
    );
    assert_eq!(*restarts.borrow(), [(Inhibitors::Honoured, opening)]);
}

#[test]
fn a_logind_that_fails_the_run_is_reached_anew_after_a_growing_pause_and_the_warning_is_kept() {
    // Technique: state transitions over the seat's failures -- unreachable
    // twice, failing during the warning's wait, failing after a wait it
    // completed while an inhibitor held the restart, then answering -- on
    // a clock of the test's own; oracle: the review's first finding (a
    // version written is never left unrun because the bus or logind
    // restarted) and the ruling on its third (the warning runs once, and
    // the restart comes a quarter of an hour after it, not after a second).
    let deadline = Timestamp::from_second(1_798_761_600).expect("in range");
    let came = Timestamp::from_second(deadline.as_second() - 86_400).expect("in range");
    let clock = Rc::new(Cell::new(came));
    let restarts = Rc::new(RefCell::new(Vec::new()));
    let failing = Scripted {
        fails_waiting: Some(0),
        ..seat(&clock, &restarts, false)
    };
    let mut reaching = Reaching {
        seats: VecDeque::from([
            None,
            None,
            Some(failing),
            Some(Scripted {
                fails_waiting: Some(1),
                ..seat(&clock, &restarts, true)
            }),
            Some(seat(&clock, &restarts, false)),
        ]),
        clock: Rc::clone(&clock),
        pauses: Vec::new(),
    };
    run(&mut reaching, &session(deadline));
    // One, two, then four: the first failing seat answered, and completed
    // no wait before it failed; one again after the second, which
    // completed its wait for the warning's end before it failed.
    assert_eq!(
        reaching.pauses,
        [1, 2, 4, 1].map(Duration::from_secs),
        "the pauses"
    );
    // Warned once, three seconds after it came, by the first seat that
    // failed: the restart comes once the inhibitor is gone, a quarter of an
    // hour and the last pause after that warning, never warned again.
    let warned = came.as_second() + 3;
    assert_eq!(
        *restarts.borrow(),
        [(
            Inhibitors::Honoured,
            Timestamp::from_second(warned + 901).expect("in range")
        )]
    );
}

#[test]
fn a_restart_refused_over_every_inhibitor_is_asked_again_after_a_pause_that_grows_to_a_minute() {
    // Technique: boundary value of the pause -- eight failures in a row
    // reach the longest pause and stay there -- and a restart refused past
    // the deadline asked again; oracle: the review's first finding (a
    // bounded pause; the run ends at the restart alone).
    let deadline = Timestamp::from_second(1_798_761_600).expect("in range");
    let clock = Rc::new(Cell::new(deadline));
    let restarts = Rc::new(RefCell::new(Vec::new()));
    let nobody = |refuses| Scripted {
        person: false,
        refuses,
        ..seat(&clock, &restarts, true)
    };
    let mut seats: VecDeque<Option<Scripted>> = std::iter::repeat_with(|| None).take(7).collect();
    seats.push_back(Some(nobody(true)));
    seats.push_back(Some(nobody(false)));
    let mut reaching = Reaching {
        seats,
        clock: Rc::clone(&clock),
        pauses: Vec::new(),
    };
    run(&mut reaching, &session(deadline));
    assert_eq!(
        reaching.pauses,
        [1, 2, 4, 8, 16, 32, 60, 60].map(Duration::from_secs)
    );
    let refused = deadline.as_second() + 1 + 2 + 4 + 8 + 16 + 32 + 60;
    assert_eq!(
        *restarts.borrow(),
        [
            (
                Inhibitors::Overridden,
                Timestamp::from_second(refused).expect("in range")
            ),
            (
                Inhibitors::Overridden,
                Timestamp::from_second(refused + 60).expect("in range")
            ),
        ]
    );
    // The machine's reach: a bus out of reach is refused, and its pause is
    // the wall clock's.
    let mut bus = atomos_update::restart::logind::Bus {
        address: "unix:path=/nonexistent/atomos-update/bus",
    };
    assert!(bus.reach().is_err());
    bus.pause(Duration::ZERO);
}

#[test]
fn a_machine_without_a_desktop_restarts_an_exploited_version_at_its_deadline_outside_its_window() {
    // Technique: decision table row -- no desktop, nobody there, its one
    // window days away, an exploited version: waited for on the wall clock
    // until the deadline, then restarted over every inhibitor; oracle:
    // fleet question 5 (an exploited finding overrides the window).
    let bus = system_bus();
    let logind = FakeLogind::start(
        &bus,
        Keeping {
            class: "greeter",
            inhibited: "",
            refuses_first: false,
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
    restarted_through(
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
    assert_eq!(
        logind.restarts(),
        [format!("systemd {} {}", REBOOT_TARGET.0, REBOOT_TARGET.1)]
    );
}

#[test]
fn a_restart_refused_by_an_inhibitor_taken_meanwhile_is_asked_again_at_logind_s_change() {
    // Technique: state transition -- the restart honouring inhibitors,
    // refused, a change announced: asked again, and taken; oracle:
    // org.freedesktop.login1(5) (systemd 257 honours a block inhibitor for
    // a privileged caller) and fleet question 5.
    let bus = system_bus();
    let logind = FakeLogind::start(
        &bus,
        Keeping {
            class: "greeter",
            inhibited: "",
            refuses_first: true,
        },
    );
    restarted_through(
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
    assert_eq!(logind.restarts(), ["logind 0", "logind 0"]);
}

#[test]
fn logind_out_of_reach_ends_the_run_said() {
    // Technique: error guessing -- a bus that is not there.
    let refused = Logind::open("unix:path=/nonexistent/atomos-update/bus").expect_err("refused");
    assert_eq!(refused.to_string(), "logind could not be asked");
}

#[test]
fn the_program_started_by_a_writer_that_took_nothing_restarts_nothing() {
    // Technique: the program as its unit starts it, systemd's
    // $MONITOR_EXIT_STATUS not set in the test: nothing written to
    // restart into.
    let root = tempfile::tempdir().expect("a directory");
    let context = atomos_update::program::Context {
        root: root.path().to_path_buf(),
        agent: atomos_update::fetch::agent(),
        today: "2026-12-24".parse().expect("a day"),
        idle: Timeout::Answer.duration(),
        credentials: None,
    };
    let arguments = ["atomos-update", "restart"].map(OsString::from);
    let status =
        atomos_update::program::run_with(arguments, &context, &mut &b""[..], &mut Vec::new());
    assert_eq!(status, 0);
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
                refuses_first: false,
            },
        );
        let mut logind = Logind::open(bus.address()).expect("opened");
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
    let mut logind = Logind::open(bus.address()).expect("opened");
    for _ in 0..2 {
        logind.wait(Some(Timestamp::UNIX_EPOCH)).expect("waited");
    }
}

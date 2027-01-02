// SPDX-License-Identifier: Apache-2.0

//! A person's session started, and brought to the front, on a system bus of
//! the test's own -- atomos's own broker, whose policy lets the test's
//! systemd and logind alone own their names: `StartUnit` of the session
//! unit's instance for the account, in mode `replace`, its job awaited to
//! its end; then the session its main process leads activated through
//! logind, and awaited in front, the login screen's session behind it.
//! And each way it does not come to the front, said.

use std::sync::mpsc;

use atomos_dbus::connection::Connection;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::value::Value;
use atomos_login::session::{Error, Sessions as _, Systemd};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::logind::{Logind, Session, State};
use atomos_testkit::timeout::Timeout;

/// systemd's name.
const SYSTEMD: &str = "org.freedesktop.systemd1";

/// logind's name.
const LOGIND: &str = "org.freedesktop.login1";

/// The main process of every unit the test's systemd keeps.
const MAIN_PID: u32 = 4242;

/// How long a start is waited for in whole here: the stand-ins' answers'
/// timeout, which the test of a session that never comes to the front
/// waits out whole.
const WITHIN: std::time::Duration = atomos_testkit::timeout::Timeout::Answer.duration();

/// The system bus, its policy letting the test own systemd's and logind's
/// names.
fn system_bus() -> Bus {
    Bus::configured(
        "login",
        Configuration::system().owning(SYSTEMD).owning(LOGIND),
    )
}

/// The machine's logind: the person's session `2` on `seat0`'s second
/// console, not in front, and the login screen's `c1` on its first, in
/// front -- each on `seat`, or on none where `seat` is `false`.
fn machine(seated: bool) -> State {
    let seat = seated.then(|| "seat0".to_owned());
    let person = Session {
        active: false,
        seat: seat.clone(),
        ..Session::graphical("2", 1000)
    };
    let greeter = Session {
        class: "greeter".to_owned(),
        terminal: 1,
        seat,
        ..Session::graphical("c1", 990)
    };
    let mut state = State::of(person);
    state.sessions.push(greeter);
    state
}

/// A systemd on the bus: each `Subscribe` answered; each `StartUnit`
/// answered with a job, its unit and mode sent to `started`, and its end
/// then said with `result` -- never, where there is none; and each unit's
/// `MainPID` `pid`.
fn systemd(
    address: &str,
    (result, pid): (Option<&'static str>, u32),
    started: mpsc::Sender<(String, String)>,
) {
    let patience = Timeout::Answer.duration();
    let mut connection = Connection::open(address, patience).expect("connected");
    assert_eq!(
        connection
            .request_name(
                ReverseDomainName::standard(Standard::FreeDesktop, SYSTEMD),
                2 | 4,
                patience,
            )
            .expect("the name"),
        1
    );
    let manager =
        ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.Manager");
    std::thread::spawn(move || {
        while let Ok(received) = connection.receive(patience) {
            let Some(call) = received else {
                continue;
            };
            if call.kind() != Kind::MethodCall {
                continue;
            }
            let member = call.member().map_or_default(ToString::to_string);
            let body = call.body().expect("its body").to_vec();
            let answer = match (member.as_str(), body.as_slice()) {
                ("Subscribe", []) => Message::method_return(&call),
                ("StartUnit", [unit, mode]) => {
                    let unit = unit.string().expect("a unit").to_owned();
                    let _ = started.send((unit.clone(), mode.string().expect("a mode").to_owned()));
                    let job = ObjectPath::read("/org/freedesktop/systemd1/job/1").expect("a path");
                    let answer = Message::method_return(&call)
                        .and_then(|answer| answer.with_body(vec![Value::from(job.clone())]))
                        .expect("an answer");
                    let _ = connection.send(&answer, patience);
                    let Some(result) = result else {
                        continue;
                    };
                    let removed =
                        Message::signal("/org/freedesktop/systemd1", manager, "JobRemoved")
                            .and_then(|signal| {
                                signal.with_body(vec![
                                    1_u32.into(),
                                    Value::from(job),
                                    unit.into(),
                                    result.into(),
                                ])
                            })
                            .expect("the job's end");
                    let _ = connection.send(&removed, patience);
                    continue;
                }
                ("Get", [_, property]) if property.string() == Some("MainPID") => {
                    Message::method_return(&call).and_then(|answer| {
                        answer.with_body(vec![Value::Variant(Box::new(pid.into()))])
                    })
                }
                _ => continue,
            };
            let _ = connection.send(&answer.expect("an answer"), patience);
        }
    });
}

/// Verifies: REQ-LOGIN-40, REQ-LOGIN-69. Technique: scenario against the
/// stand-ins of systemd and logind. Oracle: org.freedesktop.systemd1(5)
/// and org.freedesktop.login1(5): the calls made, and logind's sessions
/// after. The person's session unit is started, its start awaited, and the
/// session it opened brought to the front -- the login screen's behind it
/// -- before the call returns (decision 0269, point 5).
#[test]
fn the_session_unit_of_the_person_is_started_and_brought_to_the_front() {
    let bus = system_bus();
    let (started, heard) = mpsc::channel();
    systemd(bus.address(), (Some("done"), MAIN_PID), started);
    let logind = Logind::start(&bus, machine(true));
    let systemd = Systemd {
        address: bus.address().to_owned(),
        within: WITHIN,
    };
    systemd.start("alice").expect("started");
    assert_eq!(
        heard.recv_timeout(Timeout::Answer.duration()),
        Ok((
            "atomos-desktop@alice.service".to_owned(),
            "replace".to_owned()
        ))
    );
    assert_eq!(
        logind.bodies("GetSessionByPID"),
        [vec![Value::from(MAIN_PID)]]
    );
    let state = logind.state();
    assert!(state.sessions[0].active, "{state:?}");
    assert!(!state.sessions[1].active, "{state:?}");
}

/// Verifies: REQ-LOGIN-40. Technique: fault injection, the job failed.
/// Oracle: systemd's `JobRemoved` result. A start that does not run to its
/// end is said, and no session is brought to the front.
#[test]
fn a_start_that_failed_is_said_and_nothing_comes_to_the_front() {
    let bus = system_bus();
    let (started, _heard) = mpsc::channel();
    systemd(bus.address(), (Some("failed"), MAIN_PID), started);
    let logind = Logind::start(&bus, machine(true));
    let systemd = Systemd {
        address: bus.address().to_owned(),
        within: WITHIN,
    };
    match systemd.start("alice") {
        Err(Error::NotStarted { unit, result }) => {
            assert_eq!(unit, "atomos-desktop@alice.service");
            assert_eq!(result, "failed");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(logind.bodies("Activate").len(), 0, "Activate asked");
    assert!(!logind.state().sessions[0].active);
}

/// Verifies: REQ-LOGIN-69. Technique: fault injection, the action denied.
/// Oracle: org.freedesktop.login1(5)'s `Activate`, asked of polkit.
/// logind's refusal to bring the session to the front -- the authority's
/// no -- is said.
#[test]
fn logind_s_refusal_to_bring_the_session_to_the_front_is_said() {
    let bus = system_bus();
    let (started, _heard) = mpsc::channel();
    systemd(bus.address(), (Some("done"), MAIN_PID), started);
    let mut state = machine(true);
    state.denied.push("Activate".to_owned());
    let logind = Logind::start(&bus, state);
    let systemd = Systemd {
        address: bus.address().to_owned(),
        within: WITHIN,
    };
    assert!(matches!(systemd.start("alice"), Err(Error::Logind { .. })));
    assert!(!logind.state().sessions[0].active);
}

/// Verifies: REQ-LOGIN-69. Technique: boundary, a session on no seat,
/// which logind's activation leaves where it is. Oracle: the session's
/// `Active`, false throughout. A session that does not come to the front
/// is said once its wait is over, never taken for one in front.
#[test]
fn a_session_that_does_not_come_to_the_front_is_said() {
    let bus = system_bus();
    let (started, _heard) = mpsc::channel();
    systemd(bus.address(), (Some("done"), MAIN_PID), started);
    let _logind = Logind::start(&bus, machine(false));
    let systemd = Systemd {
        address: bus.address().to_owned(),
        within: WITHIN,
    };
    assert!(matches!(
        systemd.start("alice"),
        Err(Error::NotInFront { .. })
    ));
}

/// Verifies: REQ-LOGIN-40. Technique: fault injection, a bus address no
/// bus listens at. Oracle: the error's kind: systemd not reached, said.
#[test]
fn a_bus_that_is_not_there_is_said() {
    let directory =
        atomos_testkit::shallow::directory("login-no-bus").expect("a directory of the test's own");
    let systemd = Systemd {
        address: format!("unix:path={}", directory.path().join("none").display()),
        within: WITHIN,
    };
    assert!(systemd.start("alice").is_err());
}

/// The person's session's object at the logind of
/// [`a_logind_that_brings_the_session_in_front_after_it_answers`].
const LATE: &str = "/org/freedesktop/login1/session/_32";

/// A logind on the bus that brings the session to the front only after it
/// answered: `GetSessionByPID` answered with [`LATE`]; `Activate` answered,
/// and the session's `Active` then said false and true, each in a
/// `PropertiesChanged` of its own; its `Active` asked answered false, as a logind asked before the
/// switch of the consoles was done answers.
fn a_logind_that_brings_the_session_in_front_after_it_answers(address: &str) {
    let patience = Timeout::Answer.duration();
    let mut connection = Connection::open(address, patience).expect("connected");
    assert_eq!(
        connection
            .request_name(
                ReverseDomainName::standard(Standard::FreeDesktop, LOGIND),
                2 | 4,
                patience,
            )
            .expect("the name"),
        1
    );
    let session =
        ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1.Session");
    std::thread::spawn(move || {
        while let Ok(received) = connection.receive(patience) {
            let Some(call) = received else {
                continue;
            };
            if call.kind() != Kind::MethodCall {
                continue;
            }
            let answer = match call.member().map_or_default(ToString::to_string).as_str() {
                "GetSessionByPID" => Message::method_return(&call).and_then(|answer| {
                    answer.with_body(vec![Value::from(ObjectPath::read(LATE).expect("a path"))])
                }),
                "Activate" => {
                    let answer = Message::method_return(&call).expect("an answer");
                    let _ = connection.send(&answer, patience);
                    // A word of the session that is not the front's first,
                    // then the front's.
                    for active in [false, true] {
                        let changed = atomos_testkit::logind::properties_changed(
                            LATE,
                            session,
                            vec![("Active", active.into())],
                            &[],
                        );
                        let _ = connection.send(&changed, patience);
                    }
                    continue;
                }
                "Get" => Message::method_return(&call).and_then(|answer| {
                    answer.with_body(vec![Value::Variant(Box::new(false.into()))])
                }),
                _ => continue,
            };
            let _ = connection.send(&answer.expect("an answer"), patience);
        }
    });
}

/// Verifies: REQ-LOGIN-69. Technique: scenario, logind's word of the
/// session in front coming after its answers. Oracle:
/// org.freedesktop.login1(5)'s `PropertiesChanged` of the session's
/// `Active`. A session logind brings to the front only after it answered
/// is awaited to its word, and the start returns then.
#[test]
fn a_session_that_comes_to_the_front_after_logind_answered_is_awaited() {
    let bus = system_bus();
    let (started, _heard) = mpsc::channel();
    systemd(bus.address(), (Some("done"), MAIN_PID), started);
    a_logind_that_brings_the_session_in_front_after_it_answers(bus.address());
    let systemd = Systemd {
        address: bus.address().to_owned(),
        within: WITHIN,
    };
    systemd.start("alice").expect("in front");
}

/// Verifies: REQ-LOGIN-40. Technique: boundary, a unit whose main process
/// is none (`MainPID` 0). Oracle: org.freedesktop.systemd1(5)'s `MainPID`.
/// A session unit that runs no process is said, and logind is not asked
/// for a session of it.
#[test]
fn a_unit_that_runs_no_process_is_said() {
    let bus = system_bus();
    let (started, _heard) = mpsc::channel();
    systemd(bus.address(), (Some("done"), 0), started);
    let logind = Logind::start(&bus, machine(true));
    let systemd = Systemd {
        address: bus.address().to_owned(),
        within: WITHIN,
    };
    match systemd.start("alice") {
        Err(Error::NoProcess { unit }) => assert_eq!(unit, "atomos-desktop@alice.service"),
        other => panic!("{other:?}"),
    }
    assert_eq!(logind.bodies("GetSessionByPID").len(), 0);
}

/// Verifies: REQ-LOGIN-40. Technique: fault injection, a job whose end
/// systemd never says. Oracle: the start's own bound, `within`. A start
/// that does not end in time is said as one, and nothing is brought to the
/// front.
#[test]
fn a_start_that_does_not_end_in_time_is_said() {
    let bus = system_bus();
    let (started, _heard) = mpsc::channel();
    systemd(bus.address(), (None, MAIN_PID), started);
    let logind = Logind::start(&bus, machine(true));
    let systemd = Systemd {
        address: bus.address().to_owned(),
        within: WITHIN,
    };
    match systemd.start("alice") {
        Err(Error::NotStarted { result, .. }) => {
            assert_eq!(result, format!("not within {WITHIN:?}"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(logind.bodies("Activate").len(), 0, "Activate asked");
}

/// Verifies: REQ-LOGIN-69. Technique: fault injection, logind knowing no
/// session of the unit's process. Oracle: org.freedesktop.login1(5)'s
/// `GetSessionByPID` refusal. A unit whose process leads no session logind
/// knows is said, and nothing is activated.
#[test]
fn a_process_that_leads_no_session_logind_knows_is_said() {
    let bus = system_bus();
    let (started, _heard) = mpsc::channel();
    systemd(bus.address(), (Some("done"), MAIN_PID), started);
    let mut state = machine(true);
    state.sessions.clear();
    let logind = Logind::start(&bus, state);
    let systemd = Systemd {
        address: bus.address().to_owned(),
        within: WITHIN,
    };
    match systemd.start("alice") {
        Err(Error::Logind { asked, .. }) => assert_eq!(asked, "name the person's session"),
        other => panic!("{other:?}"),
    }
    assert_eq!(logind.bodies("Activate").len(), 0, "Activate asked");
}

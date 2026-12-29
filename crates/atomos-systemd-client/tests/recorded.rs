// SPDX-License-Identifier: Apache-2.0

//! Each call of the client held to the call sd-bus makes for the same
//! method, and each answer systemd gave it read into its type, from
//! `fixtures/recorded/messages`, `fixtures/recorded/activation` and
//! `fixtures/recorded/reference` (systemd 257.13, recorded with `busctl
//! capture`; each one's header says how).
//!
//! Requirement: the client speaks `org.freedesktop.systemd1` as systemd
//! itself does (the brief's marshalling golden). Technique: golden of a
//! reference implementation -- every recorded method, its call's object,
//! interface, member, destination, signature, body values and body bytes,
//! and its answer's reading, success and refusal alike.

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;

use atomos_dbus::message::{Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_error::said;
use atomos_systemd_client::manager::{self, Instance, JobRemoved, Mode, Placed};
use atomos_systemd_client::service::MainEnded;
use atomos_systemd_client::unit::{
    self, Activation, ActiveState, Listed, LoadState, Unit, UnitPath,
};
use atomos_systemd_client::{Call, Error};

/// The recorded messages of `kind` -- `call`, `answer` or `signal` -- by
/// their name, in the order recorded.
fn messages(kind: &str) -> Vec<(String, Message)> {
    messages_of(include_str!("fixtures/recorded/messages"), kind)
}

/// The messages of `kind` that `recording` holds, by their name, in the
/// order recorded.
fn messages_of(recording: &str, kind: &str) -> Vec<(String, Message)> {
    recording
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let [name, recorded, bytes] = line.split(' ').collect::<Vec<_>>()[..] else {
                panic!("a line of another shape: {line}");
            };
            assert!(
                ["call", "answer", "signal"].contains(&recorded),
                "a line of another kind: {line}"
            );
            let bytes = atomos_hexadecimal::decode::<Vec<u8>>(bytes).expect("hexadecimal");
            let message =
                Message::read(&bytes).unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
            (recorded == kind).then(|| (name.to_owned(), message))
        })
        .collect()
}

/// The recorded calls: by method, its call and its answer.
fn recorded() -> BTreeMap<String, (Message, Message)> {
    calls_of(include_str!("fixtures/recorded/messages"))
}

/// The calls `recording` holds: by method, its call and its answer.
fn calls_of(recording: &str) -> BTreeMap<String, (Message, Message)> {
    let mut answers: BTreeMap<String, Message> =
        messages_of(recording, "answer").into_iter().collect();
    messages_of(recording, "call")
        .into_iter()
        .map(|(name, call)| {
            let answer = answers.remove(&name).expect("its answer");
            (name, (call, answer))
        })
        .collect()
}

/// The manager whose answers and signals were recorded, by its unique
/// name.
const MANAGER: &str = ":1.309";

/// The body of the message `bytes` are, as its bytes: after its header,
/// padded to eight.
fn body_bytes(bytes: &[u8]) -> &[u8] {
    let number = |at: usize| {
        usize::try_from(u32::from_le_bytes(
            bytes[at..at + 4].try_into().expect("four bytes"),
        ))
        .expect("a length")
    };
    let start = (16 + number(12)).next_multiple_of(8);
    &bytes[start..start + number(4)]
}

/// That `call` makes the call recorded as `name`, and that its answer
/// recorded is read as `expected`.
fn held<A: std::fmt::Debug>(
    recorded: &BTreeMap<String, (Message, Message)>,
    name: &str,
    call: Call<A>,
    expected: impl FnOnce(Result<A, Error>),
) {
    let (sd_bus, answer) = &recorded[name];
    let ours = call.message();
    let text = |part: Option<String>| part.unwrap_or_default();
    assert_eq!(ours.kind(), Kind::MethodCall, "{name}");
    for (part, theirs, mine) in [
        (
            "path",
            sd_bus.path().map(ToString::to_string),
            ours.path().map(ToString::to_string),
        ),
        (
            "interface",
            sd_bus.interface().map(ToString::to_string),
            ours.interface().map(ToString::to_string),
        ),
        (
            "member",
            sd_bus.member().map(ToString::to_string),
            ours.member().map(ToString::to_string),
        ),
        (
            "destination",
            sd_bus.destination().map(ToString::to_string),
            ours.destination().map(ToString::to_string),
        ),
    ] {
        assert_eq!(text(mine), text(theirs), "{name}: its {part}");
    }
    assert_eq!(
        ours.signature().to_string(),
        sd_bus.signature().to_string(),
        "{name}: its signature"
    );
    assert_eq!(
        ours.unix_fds(),
        sd_bus.unix_fds(),
        "{name}: its descriptors"
    );
    assert_eq!(
        ours.body().expect("its body"),
        sd_bus.body().expect("its body"),
        "{name}: its values"
    );
    let serial = NonZeroU32::MIN;
    assert_eq!(
        atomos_hexadecimal::encode(body_bytes(&ours.encode(serial).expect("written"))),
        atomos_hexadecimal::encode(body_bytes(&sd_bus.encode(serial).expect("written"))),
        "{name}: its body's bytes"
    );
    let (_, reading) = call.into_parts();
    expected(reading.read(answer));
}

/// The unit none of the recordings' managers has.
const ABSENT: &str = "atomos-golden-absent.service";

/// A pidfd of this process.
fn own_pidfd() -> OwnedFd {
    let pid = atomos_syscall_process::process::Pid::from_raw(
        i32::try_from(std::process::id()).expect("a process ID"),
    )
    .expect("not zero");
    atomos_syscall::process::pidfd_open(pid, atomos_syscall::process::PidfdFlags::empty())
        .expect("a pidfd")
}

/// That `answer` is systemd's refusal of a unit it has not loaded, or
/// found.
fn no_such_unit<A: std::fmt::Debug>(found: &'static str) -> impl FnOnce(Result<A, Error>) {
    move |answer| match answer {
        Err(Error::NoSuchUnit { text }) => {
            assert_eq!(text, format!("Unit {ABSENT} {found}."));
        }
        other => panic!("not refused as a unit it has not: {other:?}"),
    }
}

#[test]
fn a_unit_asked_for_or_queued_a_job_is_sd_bus_s_call_and_its_refusal_is_read() {
    let recorded = recorded();
    held(
        &recorded,
        "get_unit",
        manager::unit(Instance::System, "init.scope").expect("a call"),
        |answer| {
            let path = answer.expect("the unit's object");
            assert_eq!(path.as_ref(), "/org/freedesktop/systemd1/unit/init_2escope");
            assert_eq!(path.name().as_deref(), Some("init.scope"));
        },
    );
    held(
        &recorded,
        "get_unit_absent",
        manager::unit(Instance::System, ABSENT).expect("a call"),
        no_such_unit("not loaded"),
    );
    held(
        &recorded,
        "start_unit_absent",
        manager::start_unit(Instance::System, ABSENT, Mode::Replace).expect("a call"),
        no_such_unit("not found"),
    );
    held(
        &recorded,
        "start_unit_irreversibly_absent",
        manager::start_unit(Instance::System, ABSENT, Mode::ReplaceIrreversibly).expect("a call"),
        no_such_unit("not found"),
    );
    held(
        &recorded,
        "stop_unit_absent",
        manager::stop_unit(Instance::System, ABSENT, Mode::Replace).expect("a call"),
        no_such_unit("not loaded"),
    );
    held(
        &recorded,
        "restart_unit_absent",
        manager::restart_unit(Instance::System, ABSENT, Mode::Replace).expect("a call"),
        no_such_unit("not found"),
    );
    held(
        &recorded,
        "try_restart_unit_absent",
        manager::try_restart_unit(Instance::System, ABSENT, Mode::Fail).expect("a call"),
        no_such_unit("not found"),
    );
    held(
        &recorded,
        "freeze_unit_absent",
        manager::freeze_unit(Instance::System, ABSENT).expect("a call"),
        no_such_unit("not loaded"),
    );
    held(
        &recorded,
        "thaw_unit_absent",
        manager::thaw_unit(Instance::System, ABSENT).expect("a call"),
        no_such_unit("not loaded"),
    );
}

#[test]
fn a_list_a_subscription_and_properties_are_sd_bus_s_calls_and_read() {
    let recorded = recorded();
    held(
        &recorded,
        "list_units_by_patterns",
        manager::units_by_patterns(Instance::System, &[], &["init.scope"]).expect("a call"),
        |answer| {
            assert_eq!(
                answer.expect("the units"),
                vec![Listed {
                    name: "init.scope".to_owned(),
                    description: "System and Service Manager".to_owned(),
                    load_state: LoadState::Loaded,
                    active_state: ActiveState::Active,
                    sub_state: "running".to_owned(),
                    following: String::new(),
                    path: UnitPath::of("init.scope"),
                    job: None,
                }]
            );
        },
    );
    held(
        &recorded,
        "subscribe",
        manager::subscribe(Instance::System).expect("a call"),
        |answer| {
            answer.expect("subscribed");
        },
    );
    held(
        &recorded,
        "unit_active_state",
        unit::ACTIVE_STATE
            .of(Instance::System, &UnitPath::of("init.scope"))
            .expect("a call"),
        |answer| assert_eq!(answer.expect("its state"), ActiveState::Active),
    );
    held(
        &recorded,
        "unit_properties",
        unit::described(Instance::System, &UnitPath::of("init.scope")).expect("a call"),
        |answer| {
            assert_eq!(
                answer.expect("the unit"),
                Unit {
                    id: "init.scope".to_owned(),
                    load_state: LoadState::Loaded,
                    active_state: ActiveState::Active,
                    sub_state: "running".to_owned(),
                    // The manager made it as it started: no file of it.
                    transient: true,
                    fragment: String::new(),
                    drop_ins: Vec::new(),
                }
            );
        },
    );
    held(
        &recorded,
        "virtualisation",
        manager::virtualisation(Instance::System).expect("a call"),
        |answer| assert_eq!(answer.expect("its virtualisation"), ""),
    );
}

#[test]
fn a_process_s_unit_and_the_name_s_owner_are_sd_bus_s_calls_and_read() {
    let recorded = recorded();
    held(
        &recorded,
        "owner",
        manager::owner().expect("a call"),
        |answer| {
            assert_eq!(answer.expect("its owner").to_string(), MANAGER);
        },
    );
    held(
        &recorded,
        "unit_by_pidfd",
        manager::unit_of_process(Instance::System, own_pidfd()).expect("a call"),
        |answer| {
            let Placed {
                path,
                id,
                invocation,
            } = answer.expect("its unit");
            assert_eq!(id, "atomos-golden-placed.scope");
            assert_eq!(path, UnitPath::of("atomos-golden-placed.scope"));
            assert_eq!(invocation.len(), 16);
        },
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the client's start of a transient unit, asked of a real manager and recorded (ci/owners.tsv)"
)]
fn a_transient_unit_s_start_its_job_s_end_and_its_main_process_s_end_are_read() {
    // The unit's program ends at once: its start job ends `done`, and of
    // its Service interface's changes the one that says its main process
    // is gone, exited (`CLD_EXITED`, 1) with status 0, is its end.
    let recorded = recorded();
    let mut job = None;
    held(
        &recorded,
        "start_transient_unit",
        manager::start_transient_unit(
            Instance::System,
            "atomos-golden-ended.service",
            Mode::Fail,
            vec![
                ("Description", "atomos golden recording".into()),
                (
                    "ExecStart",
                    Value::Array(
                        Array::new(
                            Type::Struct(vec![
                                Type::String,
                                Type::Array(Box::new(Type::String)),
                                Type::Boolean,
                            ]),
                            vec![Value::Struct(vec![
                                "/usr/bin/true".into(),
                                Value::Array(
                                    Array::new(Type::String, vec!["/usr/bin/true".into()])
                                        .expect("as"),
                                ),
                                false.into(),
                            ])],
                        )
                        .expect("a(sasb)"),
                    ),
                ),
            ],
        )
        .expect("a call"),
        |answer| job = Some(answer.expect("its job")),
    );
    let job = job.expect("its job");
    let signals = messages("signal");
    let removed: Vec<JobRemoved> = signals
        .iter()
        .filter_map(|(_, signal)| JobRemoved::read(signal, MANAGER))
        .collect();
    assert_eq!(
        removed,
        [JobRemoved {
            id: 902_541,
            job,
            unit: "atomos-golden-ended.service".to_owned(),
            result: "done".to_owned(),
        }]
    );
    assert!(removed[0].done());
    let ended: Vec<MainEnded> = signals
        .iter()
        .filter_map(|(_, signal)| MainEnded::read(signal, MANAGER))
        .collect();
    assert_eq!(
        ended,
        [MainEnded {
            unit: UnitPath::of("atomos-golden-ended.service"),
            code: 1,
            status: 0,
        }]
    );
    // Heard from another sender, none of them is the manager's.
    assert!(
        signals
            .iter()
            .all(|(_, signal)| JobRemoved::read(signal, ":1.1").is_none()
                && MainEnded::read(signal, ":1.1").is_none())
    );
}

/// The recording of a unit's course of runs.
const ACTIVATION: &str = include_str!("fixtures/recorded/activation");

/// The manager that recording was made of, by its unique name.
const ACTIVATION_MANAGER: &str = ":1.1";

/// The unit of the recording's own.
const GOLDEN_RUN: &str = "atomos-golden-run.service";

#[test]
fn a_unit_s_course_of_runs_is_sd_bus_s_call_and_its_changes_are_read() {
    // A unit loaded by its name, and its course read by GetAll of its unit
    // interface -- after its run, whose unit nothing held, so that systemd
    // collected it and loaded it again: inactive, no job, no run yet.
    let recorded = calls_of(ACTIVATION);
    let path = UnitPath::of(GOLDEN_RUN);
    let loading = || manager::load_unit(Instance::System, GOLDEN_RUN).expect("a call");
    let reading = || unit::activation(Instance::System, &path).expect("a call");
    held(&recorded, "load_unit", loading(), |answer| {
        assert_eq!(answer.expect("its object"), UnitPath::of(GOLDEN_RUN));
    });
    held(&recorded, "unit_activation", reading(), |answer| {
        assert_eq!(
            answer.expect("its course"),
            Activation {
                active_state: ActiveState::Inactive,
                sub_state: "dead".to_owned(),
                job: None,
                invocation: Vec::new(),
            }
        );
    });
    // An answer of another method -- LoadUnit's, an object, and
    // Subscribe's, which holds nothing -- is not read as a course.
    let subscribed = &self::recorded()["subscribe"].1;
    for other in [&recorded["load_unit"].1, subscribed] {
        let (_, read) = reading().into_parts();
        assert!(matches!(
            read.read(other),
            Err(Error::Unexpected { method: "GetAll" })
        ));
    }
    // And GetAll's answer, a course, or Subscribe's is no object of a unit
    // loaded.
    for other in [&recorded["unit_activation"].1, subscribed] {
        let (_, read) = loading().into_parts();
        assert!(matches!(
            read.read(other),
            Err(Error::Unexpected { method: "LoadUnit" })
        ));
    }
    // Its run, as each change of its unit interface said it: begun with
    // its start job queued, running, its job ended, ended -- one
    // invocation throughout. A change of its service interface is none of
    // them.
    let run: Vec<u8> =
        atomos_hexadecimal::decode("bc830e739fc44716940f8a4f75b55470").expect("hexadecimal");
    let course: Vec<Activation> = messages_of(ACTIVATION, "signal")
        .iter()
        .filter_map(|(_, signal)| Activation::changed(signal, ACTIVATION_MANAGER, &path))
        .collect();
    let said = |active, sub: &str, job| Activation {
        active_state: active,
        sub_state: sub.to_owned(),
        job,
        invocation: run.clone(),
    };
    assert_eq!(
        course,
        [
            said(ActiveState::Activating, "start", Some(135)),
            said(ActiveState::Active, "running", Some(135)),
            said(ActiveState::Active, "running", None),
            said(ActiveState::Inactive, "dead", None),
        ]
    );
    // The job's end comes between, before the change that says the job
    // gone: the order the step that names a run reads it in.
    let order: Vec<&str> = messages_of(ACTIVATION, "signal")
        .iter()
        .filter_map(|(_, signal)| {
            if JobRemoved::read(signal, ACTIVATION_MANAGER).is_some() {
                Some("removed")
            } else {
                Activation::changed(signal, ACTIVATION_MANAGER, &path).map(|_| "changed")
            }
        })
        .collect();
    assert_eq!(
        order,
        ["changed", "changed", "removed", "changed", "changed"]
    );
    // Heard from another sender, or of another unit, none is the unit's.
    let other = UnitPath::of("init.scope");
    assert!(messages_of(ACTIVATION, "signal").iter().all(|(_, signal)| {
        Activation::changed(signal, ":1.2", &path).is_none()
            && Activation::changed(signal, ACTIVATION_MANAGER, &other).is_none()
    }));
    // The unit's own change with its body cut short -- its interface, and
    // no properties -- says nothing.
    let short = Message::signal(
        path.as_ref(),
        atomos_dbus::specified::PROPERTIES,
        "PropertiesChanged",
    )
    .and_then(|signal| signal.with_sender(ACTIVATION_MANAGER))
    .and_then(|signal| signal.with_body(vec!["org.freedesktop.systemd1.Unit".into()]))
    .expect("a signal");
    assert_eq!(Activation::changed(&short, ACTIVATION_MANAGER, &path), None);
    // The rule that asks the bus for them names the unit's object and its
    // unit interface alone.
    let rule = unit::changes(Instance::System, &path).expect("a rule");
    assert_eq!(
        rule.to_string(),
        format!(
            "type='signal',sender='org.freedesktop.systemd1',\
             interface='org.freedesktop.DBus.Properties',member='PropertiesChanged',\
             path='{path}',arg0='org.freedesktop.systemd1.Unit'"
        )
    );
}

#[test]
fn every_method_recorded_is_one_the_client_makes() {
    // The control of the test above: no recording is left unheld, and
    // none is held twice under another name.
    let names: Vec<String> = recorded().into_keys().collect();
    assert_eq!(
        names,
        [
            "freeze_unit_absent",
            "get_unit",
            "get_unit_absent",
            "list_units_by_patterns",
            "owner",
            "restart_unit_absent",
            "start_transient_unit",
            "start_unit_absent",
            "start_unit_irreversibly_absent",
            "stop_unit_absent",
            "subscribe",
            "thaw_unit_absent",
            "try_restart_unit_absent",
            "unit_active_state",
            "unit_by_pidfd",
            "unit_properties",
            "virtualisation",
        ]
    );
    // Every reader of a signal has its recording: the manager's job's
    // end, and a service's change.
    let signals: Vec<String> = messages("signal")
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(
        signals,
        [
            "service_changed_1",
            "service_changed_2",
            "job_removed",
            "service_changed_3",
            "service_changed_4",
            "service_changed_5",
        ]
    );
    // And the recording of a unit's course: its two calls, and its run's
    // signals, each read above.
    assert_eq!(
        calls_of(ACTIVATION).into_keys().collect::<Vec<_>>(),
        ["load_unit", "unit_activation"]
    );
    assert_eq!(
        messages_of(ACTIVATION, "signal")
            .into_iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>(),
        [
            "changed_1",
            "changed_2",
            "changed_3",
            "changed_4",
            "job_removed",
            "changed_5",
            "changed_6",
            "changed_7",
            "changed_8",
        ]
    );
    // The values the recordings hold are not this client's own: sd-bus
    // wrote them, and an answer of another method is not read as this
    // one's.
    let recorded = recorded();
    let (_, listed) = &recorded["list_units_by_patterns"];
    let (_, reading) = manager::unit(Instance::System, "init.scope")
        .expect("a call")
        .into_parts();
    assert!(matches!(
        reading.read(listed),
        Err(Error::Unexpected { method: "GetUnit" })
    ));
    assert_eq!(listed.body().expect("its body").len(), 1);
    assert!(matches!(
        listed.body().expect("its body")[0],
        Value::Array(_)
    ));
}

#[test]
fn a_unit_held_for_the_caller_is_sd_bus_s_call_and_its_empty_answer_is_read() {
    // `Ref` of the unit interface, at the unit's object, as sd-bus calls
    // it, for a unit every manager has and for one none has: systemd loads
    // the one it does not have and holds it all the same; each answer holds
    // nothing.
    let recorded = calls_of(include_str!("fixtures/recorded/reference"));
    for (name, unit) in [("unit_ref", "init.scope"), ("unit_ref_absent", ABSENT)] {
        held(
            &recorded,
            name,
            unit::referenced(Instance::System, &UnitPath::of(unit)).expect("a call"),
            |answer| answer.expect("held"),
        );
    }
    // An answer that holds something -- LoadUnit's object -- is no hold.
    let (_, reading) = unit::referenced(Instance::System, &UnitPath::of(GOLDEN_RUN))
        .expect("a call")
        .into_parts();
    assert!(matches!(
        reading.read(&calls_of(ACTIVATION)["load_unit"].1),
        Err(Error::Unexpected { method: "Ref" })
    ));
}

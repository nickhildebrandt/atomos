// SPDX-License-Identifier: GPL-3.0-or-later

//! The interface's tests: its calls read and made, `Get`'s answer and
//! `Changed` said and read back, its refusals and its one description --
//! a module of its own, as the interface's file is long enough without.

use atomos_clocks_model::record::Value as Kept;
use atomos_dbus::description::Method;
use atomos_dbus::message::Kind;
use atomos_dbus::value::Value;

use super::{
    CHANGED, CLOCKS, Call, DESCRIPTION, INTERFACE, Mistyped, NAME, PATH, Refusal, changed, lists,
    object, said,
};

/// Every call, with arguments.
fn calls() -> Vec<Call> {
    let record = vec![("name".to_owned(), Kept::Text("Tea".to_owned()))];
    let id = "0123456789abcdef0123456789abcdef".to_owned();
    vec![
        Call::Get,
        Call::SetAlarm(record.clone()),
        Call::RemoveAlarm(id.clone()),
        Call::SetAlarmActive(id.clone(), true),
        Call::StopAlarm(id.clone()),
        Call::SnoozeAlarm(id.clone()),
        Call::SetTimer(record),
        Call::RemoveTimer(id.clone()),
        Call::StartTimer(id.clone()),
        Call::PauseTimer(id.clone()),
        Call::ResetTimer(id),
    ]
}

/// The described method `name`.
fn method(name: &str) -> &'static Method {
    DESCRIPTION
        .method(name)
        .unwrap_or_else(|| panic!("{name} is described"))
}

#[test]
fn the_clocks_identifier_is_a_valid_application_identifier() {
    assert!(CLOCKS.word().parse::<atomos_app_id::AppId>().is_ok());
    assert_eq!(NAME.word(), "de.ts13.atomos.Clocks.Alarms");
}

/// Verifies: R14.1. Technique: partition (each method). Oracle:
/// specification (the description: one call per method, its arguments of
/// the method's types) and relation (a call's message reads back whole).
#[test]
fn every_call_is_a_method_of_the_description_and_reads_back_whole() {
    let calls = calls();
    assert_eq!(
        DESCRIPTION.methods().len(),
        calls.len(),
        "one call per method, and no method without its call"
    );
    for call in calls {
        let described = method(call.method());
        let message = call
            .message(NAME.word())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(message.signature().to_string(), described.input_signature());
        assert_eq!(
            message.path().map(ToString::to_string).as_deref(),
            Some(PATH)
        );
        assert_eq!(
            message.interface().map(ToString::to_string).as_deref(),
            Some(INTERFACE.word())
        );
        assert_eq!(
            message.destination().map(ToString::to_string).as_deref(),
            Some(NAME.word())
        );
        let body = message.body().unwrap_or_default();
        assert_eq!(Call::read(described, body), Ok(call));
    }
    assert!(DESCRIPTION.signal(CHANGED).is_some());
}

/// Verifies: R18.2. Technique: partition (each method with arguments of
/// another type, a method of another interface). Oracle: specification
/// (refused, naming the method).
#[test]
fn a_call_of_another_method_or_type_is_refused() {
    for described in DESCRIPTION.methods() {
        assert_eq!(
            Call::read(described, &[Value::Int32(7)]),
            Err(Mistyped {
                method: described.name()
            }),
            "{}",
            described.name()
        );
    }
    let record = vec![Value::from("not a record")];
    assert!(Call::read(method("SetTimer"), &record).is_err());
    assert_eq!(
        Call::read(method("SetAlarm"), &[]),
        Err(Mistyped { method: "SetAlarm" }),
        "a record's call without its record"
    );
    let other = Method::new("Explode", &[], &[]);
    assert_eq!(Call::read(&other, &[]), Err(Mistyped { method: "Explode" }));
    assert!(
        Mistyped { method: "Explode" }
            .to_string()
            .starts_with("Explode is no method")
    );
    assert!(call_message_refuses_a_destination_that_is_no_bus_name());
}

/// Whether a call's message to what is no bus name is refused.
fn call_message_refuses_a_destination_that_is_no_bus_name() -> bool {
    Call::Get.message("no bus name!").is_err()
}

/// Verifies: R14.1. Technique: partition (the description, its
/// introspection). Oracle: specification (the D-Bus Specification's
/// introspection format: every method and the signal named).
#[test]
fn the_object_is_described_once_and_introspected_from_it() {
    let object = object().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let document = object.document();
    for described in DESCRIPTION.methods() {
        assert!(
            document.contains(&format!("<method name=\"{}\">", described.name())),
            "{}",
            described.name()
        );
    }
    assert!(document.contains(&format!("<signal name=\"{CHANGED}\">")));
    assert!(document.contains(INTERFACE.word()));
}

/// Verifies: R14.1. Technique: partition (Get's answer, Changed, another
/// type). Oracle: relation (what is said reads back).
#[test]
fn every_alarm_and_timer_is_said_and_read_back() {
    let alarm = vec![("hour".to_owned(), Kept::Integer(7))];
    let timer = vec![("duration".to_owned(), Kept::Integer(300))];
    let said_again = said(&lists(
        std::slice::from_ref(&alarm),
        std::slice::from_ref(&timer),
    ));
    assert_eq!(said_again, Some((vec![alarm.clone()], vec![timer.clone()])));
    let signal = changed(std::slice::from_ref(&alarm), std::slice::from_ref(&timer))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(signal.kind(), Kind::Signal);
    assert_eq!(
        signal.member().map(ToString::to_string).as_deref(),
        Some(CHANGED)
    );
    assert_eq!(
        signal.path().map(ToString::to_string).as_deref(),
        Some(PATH)
    );
    assert_eq!(
        said(signal.body().unwrap_or_default()),
        Some((vec![alarm], vec![timer]))
    );
    assert_eq!(said(&[Value::from("alarms")]), None);
    assert_eq!(said(&[Value::from("a"), Value::from("b")]), None);
    let list = lists(&[], &[]).remove(0);
    assert_eq!(said(&[list, Value::from("b")]), None);
}

#[test]
fn every_refusal_is_named_in_the_interface_s_own_errors() {
    for refusal in [
        Refusal::Unknown,
        Refusal::NotRinging,
        Refusal::Full,
        Refusal::Malformed,
        Refusal::Failed,
    ] {
        let name = refusal.name();
        assert!(
            name.word()
                .starts_with("de.ts13.atomos.Clocks.Alarms.Error."),
            "{refusal:?}"
        );
        let failure = refusal.failure("why");
        assert_eq!(failure.name(), name);
        assert_eq!(failure.text(), "why");
    }
}

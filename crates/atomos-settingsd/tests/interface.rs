// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon's object on the session bus (decision 0215): every method
//! and property answered as the D-Bus Specification and the interface's
//! introspection say, every wrong call refused by its standard error.

use std::num::NonZeroU32;

use atomos_dbus::message::{Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_settingsd::interface::{
    Handled, INTERFACE, INTROSPECTION, NAME, PATH, Published, brightness_answer, changed, handled,
    no_backlight,
};
use atomos_settingsd::power::Warning;
use atomos_settingsd::state::{Asked, Display};

/// What a laptop at 55 % publishes, its display on, on its battery at 64 %.
const LAPTOP: Published = Published {
    brightness: Some(55),
    display: Display::On,
    battery: Some(64),
    charging: false,
    on_battery: true,
    warning: Warning::None,
};

/// A call of `member` of `interface` on `path` with `body`, as the bus
/// hands it on: sent, with a serial and a sender.
fn call(path: &str, interface: Option<&str>, member: &str, body: Vec<Value>) -> Message {
    let mut call = Message::method_call(path, member).expect("a call");
    if let Some(interface) = interface {
        call = call.with_interface(interface).expect("an interface");
    }
    let call = call
        .with_sender(":1.7")
        .and_then(|call| call.with_body(body))
        .expect("a call");
    Message::read(&call.encode(NonZeroU32::MIN).expect("encoded")).expect("read back")
}

/// What `call` is answered, where it is answered at once.
fn answered(call: &Message, published: Published) -> Message {
    match handled(call, &published).expect("handled") {
        Handled::Answer(answer) => answer,
        other => panic!("answered at once, not {other:?}"),
    }
}

/// The error an answer is, by its name.
fn error_name(answer: &Message) -> Option<String> {
    answer.error_name().map(ToString::to_string)
}

/// A property's interface and name, as the properties' methods take them.
fn named(property: &str) -> Vec<Value> {
    vec![INTERFACE.into(), property.into()]
}

#[test]
fn the_steps_are_asked_of_the_program_with_and_without_the_interface() {
    for interface in [Some(INTERFACE), None] {
        for (member, asked) in [("StepUp", Asked::Up), ("StepDown", Asked::Down)] {
            let handled =
                handled(&call(PATH, interface, member, Vec::new()), &LAPTOP).expect("handled");
            assert!(
                matches!(handled, Handled::Brightness(got) if got == asked),
                "{member}"
            );
        }
    }
    let answer = answered(
        &call(PATH, Some(INTERFACE), "StepUp", vec![1_u32.into()]),
        LAPTOP,
    );
    assert_eq!(
        error_name(&answer).as_deref(),
        Some("org.freedesktop.DBus.Error.InvalidArgs")
    );
}

#[test]
fn the_properties_are_got_one_by_one_and_all_together() {
    let answer = answered(
        &call(
            PATH,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            named("Brightness"),
        ),
        LAPTOP,
    );
    assert_eq!(
        answer.body().expect("a body"),
        [Value::Variant(Box::new(Value::Int32(55)))]
    );
    let dark = Published {
        display: Display::Off,
        ..Published::default()
    };
    let answer = answered(
        &call(
            PATH,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            named("Brightness"),
        ),
        dark,
    );
    assert_eq!(
        answer.body().expect("a body"),
        [Value::Variant(Box::new(Value::Int32(-1)))]
    );
    let answer = answered(
        &call(
            PATH,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            named("Display"),
        ),
        dark,
    );
    assert_eq!(
        answer.body().expect("a body"),
        [Value::Variant(Box::new("off".into()))]
    );
    let answer = answered(
        &call(
            PATH,
            Some("org.freedesktop.DBus.Properties"),
            "GetAll",
            vec![INTERFACE.into()],
        ),
        LAPTOP,
    );
    let body = answer.body().expect("a body");
    let all = body[0].array().expect("a dictionary");
    assert_eq!(
        all.entry("Brightness").and_then(Value::variant),
        Some(&Value::Int32(55))
    );
    assert_eq!(
        all.entry("Display").and_then(Value::variant),
        Some(&Value::from("on"))
    );
}

#[test]
fn the_battery_s_four_are_published_for_the_shell_s_indicator() {
    let dark = Published::default();
    let answer = answered(
        &call(
            PATH,
            Some("org.freedesktop.DBus.Properties"),
            "GetAll",
            vec![INTERFACE.into()],
        ),
        LAPTOP,
    );
    let body = answer.body().expect("a body");
    let all = body[0].array().expect("a dictionary");
    // The battery's four, for the shell's indicator.
    for (name, value) in [
        ("Battery", Value::Int32(64)),
        ("Charging", false.into()),
        ("OnBattery", true.into()),
        ("Warning", "none".into()),
    ] {
        assert_eq!(
            all.entry(name).and_then(Value::variant),
            Some(&value),
            "{name}"
        );
        let answer = answered(
            &call(
                PATH,
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                named(name),
            ),
            LAPTOP,
        );
        assert_eq!(
            answer.body().expect("a body"),
            [Value::Variant(Box::new(value))],
            "{name}"
        );
    }
    assert_eq!(all.items().len(), 6);
    // No battery known: -1, as a brightness without a backlight.
    let answer = answered(
        &call(
            PATH,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            named("Battery"),
        ),
        dark,
    );
    assert_eq!(
        answer.body().expect("a body"),
        [Value::Variant(Box::new(Value::Int32(-1)))]
    );
}

#[test]
fn the_brightness_is_set_from_nought_to_a_hundred_and_the_display_never() {
    let set = |value: Value, published: &Published| {
        let mut body = named("Brightness");
        body.push(Value::Variant(Box::new(value)));
        handled(
            &call(PATH, Some("org.freedesktop.DBus.Properties"), "Set", body),
            published,
        )
        .expect("handled")
    };
    assert!(matches!(
        set(Value::Int32(70), &LAPTOP),
        Handled::Brightness(Asked::Percent(70))
    ));
    for wrong in [Value::Int32(101), Value::Int32(-1), Value::Uint32(5)] {
        let Handled::Answer(answer) = set(wrong.clone(), &LAPTOP) else {
            panic!("{wrong:?} refused");
        };
        assert_eq!(
            error_name(&answer).as_deref(),
            Some("org.freedesktop.DBus.Error.InvalidArgs")
        );
    }
    let dark = Published::default();
    let Handled::Answer(answer) = set(Value::Int32(50), &dark) else {
        panic!("refused without a backlight");
    };
    assert_eq!(
        error_name(&answer).as_deref(),
        Some("de.ts13.atomos.SettingsDaemon.Error.NoBacklight")
    );
    // Every other property is the daemon's to say.
    for (name, value) in [
        ("Display", Value::from("off")),
        ("Battery", Value::Int32(100)),
        ("Charging", true.into()),
        ("OnBattery", false.into()),
        ("Warning", "none".into()),
    ] {
        let mut body = named(name);
        body.push(Value::Variant(Box::new(value)));
        let answer = answered(
            &call(PATH, Some("org.freedesktop.DBus.Properties"), "Set", body),
            LAPTOP,
        );
        assert_eq!(
            error_name(&answer).as_deref(),
            Some("org.freedesktop.DBus.Error.PropertyReadOnly"),
            "{name}"
        );
    }
}

#[test]
fn wrong_properties_interfaces_objects_and_methods_are_refused_by_their_errors() {
    let properties = Some("org.freedesktop.DBus.Properties");
    let cases = [
        (
            call(PATH, properties, "Get", named("Colour")),
            "org.freedesktop.DBus.Error.UnknownProperty",
        ),
        (
            call(PATH, properties, "Set", {
                let mut body = named("Colour");
                body.push(Value::Variant(Box::new("red".into())));
                body
            }),
            "org.freedesktop.DBus.Error.UnknownProperty",
        ),
        (
            call(
                PATH,
                properties,
                "Get",
                vec!["org.example.Other".into(), "Brightness".into()],
            ),
            "org.freedesktop.DBus.Error.UnknownInterface",
        ),
        (
            call(PATH, properties, "Get", vec![INTERFACE.into()]),
            "org.freedesktop.DBus.Error.InvalidArgs",
        ),
        (
            call(PATH, properties, "GetAll", Vec::new()),
            "org.freedesktop.DBus.Error.InvalidArgs",
        ),
        (
            call("/elsewhere", Some(INTERFACE), "StepUp", Vec::new()),
            "org.freedesktop.DBus.Error.UnknownObject",
        ),
        (
            call("/elsewhere", None, "Introspect", Vec::new()),
            "org.freedesktop.DBus.Error.UnknownObject",
        ),
        (
            call(PATH, Some(INTERFACE), "Dim", Vec::new()),
            "org.freedesktop.DBus.Error.UnknownMethod",
        ),
        (
            call(
                PATH,
                Some("org.freedesktop.DBus.Peer"),
                "GetMachineId",
                Vec::new(),
            ),
            "org.freedesktop.DBus.Error.UnknownMethod",
        ),
    ];
    for (call, error) in cases {
        let answer = answered(&call, LAPTOP);
        assert_eq!(answer.kind(), Kind::Error, "{call:?}");
        assert_eq!(error_name(&answer).as_deref(), Some(error), "{call:?}");
    }
}

#[test]
fn ping_and_introspect_are_answered_and_the_introspection_names_the_interface() {
    let answer = answered(
        &call(
            "/anywhere",
            Some("org.freedesktop.DBus.Peer"),
            "Ping",
            Vec::new(),
        ),
        LAPTOP,
    );
    assert_eq!(answer.kind(), Kind::MethodReturn);
    let answer = answered(
        &call(
            PATH,
            Some("org.freedesktop.DBus.Introspectable"),
            "Introspect",
            Vec::new(),
        ),
        LAPTOP,
    );
    assert_eq!(answer.body().expect("a body"), [Value::from(INTROSPECTION)]);
    for named in [
        "<interface name=\"de.ts13.atomos.SettingsDaemon.Power\">",
        "<property name=\"Brightness\" type=\"i\" access=\"readwrite\"/>",
        "<property name=\"Display\" type=\"s\" access=\"read\"/>",
        "<method name=\"StepUp\">",
        "<method name=\"StepDown\">",
    ] {
        assert!(INTROSPECTION.contains(named), "{named}");
    }
    // Every property published is introspected, with its value's type.
    for (name, value) in LAPTOP.properties() {
        let access = if name == "Brightness" {
            "readwrite"
        } else {
            "read"
        };
        let line = format!(
            "<property name=\"{name}\" type=\"{}\" access=\"{access}\"/>",
            value.type_of()
        );
        assert!(INTROSPECTION.contains(&line), "{line}");
    }
    assert_eq!(
        (NAME.word(), PATH, INTERFACE),
        (
            "de.ts13.atomos.SettingsDaemon",
            "/de/ts13/atomos/SettingsDaemon/Power",
            "de.ts13.atomos.SettingsDaemon.Power"
        )
    );
}

#[test]
fn what_is_no_call_is_not_answered() {
    let signal = Message::signal(PATH, INTERFACE, "Changed").expect("a signal");
    assert!(matches!(
        handled(&signal, &LAPTOP).expect("handled"),
        Handled::Nothing
    ));
}

#[test]
fn a_call_whose_arguments_do_not_read_is_refused() {
    // A body that says a string and holds a number.
    let good = call(PATH, Some(INTERFACE), "StepUp", vec!["text".into()]);
    let mut bytes = good.encode(NonZeroU32::MIN).expect("encoded");
    // The string's terminating NUL, the body's last byte, made a letter.
    let last = bytes.len() - 1;
    bytes[last] = b'x';
    if let Ok(broken) = Message::read(&bytes) {
        let answer = answered(&broken, LAPTOP);
        assert_eq!(answer.kind(), Kind::Error);
        assert_eq!(
            error_name(&answer).as_deref(),
            Some("org.freedesktop.DBus.Error.InvalidArgs")
        );
    } else {
        panic!("the header reads; the body is read when asked for");
    }
}

#[test]
fn a_brightness_reached_is_answered_by_its_percent_and_a_failure_by_its_reason() {
    let step = call(PATH, Some(INTERFACE), "StepUp", Vec::new());
    let answer = brightness_answer(&step, Ok(60)).expect("an answer");
    assert_eq!(answer.body().expect("a body"), [Value::Int32(60)]);
    let mut body = named("Brightness");
    body.push(Value::Variant(Box::new(Value::Int32(60))));
    let set = call(PATH, Some("org.freedesktop.DBus.Properties"), "Set", body);
    let answer = brightness_answer(&set, Ok(60)).expect("an answer");
    assert_eq!(answer.kind(), Kind::MethodReturn);
    assert_eq!(answer.body().expect("a body"), []);
    let answer = brightness_answer(&step, Err("logind refused")).expect("an answer");
    assert_eq!(
        error_name(&answer).as_deref(),
        Some("de.ts13.atomos.SettingsDaemon.Error.Failed")
    );
    assert_eq!(answer.error_text(), Some("logind refused"));
    let answer = no_backlight(&step).expect("an answer");
    assert_eq!(
        error_name(&answer).as_deref(),
        Some("de.ts13.atomos.SettingsDaemon.Error.NoBacklight")
    );
}

#[test]
fn a_change_announces_only_what_changed() {
    assert!(changed(&LAPTOP, &LAPTOP).expect("made").is_none());
    let dimmed = Published {
        display: Display::Dimmed,
        ..LAPTOP
    };
    let signal = changed(&LAPTOP, &dimmed).expect("made").expect("a signal");
    let body = signal.body().expect("a body");
    assert_eq!(body[0], Value::from(INTERFACE));
    let all = body[1].array().expect("a dictionary");
    assert_eq!(
        all.entry("Display").and_then(Value::variant),
        Some(&Value::from("dimmed"))
    );
    assert_eq!(all.entry("Brightness"), None);
    assert_eq!(
        body[2],
        Array::new(Type::String, Vec::new()).expect("empty").into()
    );
    let brighter = Published {
        brightness: Some(60),
        ..LAPTOP
    };
    let signal = changed(&LAPTOP, &brighter)
        .expect("made")
        .expect("a signal");
    let body = signal.body().expect("a body");
    let all = body[1].array().expect("a dictionary");
    assert_eq!(
        all.entry("Brightness").and_then(Value::variant),
        Some(&Value::Int32(60))
    );
    // The battery's changes, each announced, the rest not.
    let lower = Published {
        battery: Some(20),
        warning: Warning::Low,
        ..LAPTOP
    };
    let signal = changed(&LAPTOP, &lower).expect("made").expect("a signal");
    let body = signal.body().expect("a body");
    let all = body[1].array().expect("a dictionary");
    assert_eq!(all.items().len(), 2);
    assert_eq!(
        all.entry("Battery").and_then(Value::variant),
        Some(&Value::Int32(20))
    );
    assert_eq!(
        all.entry("Warning").and_then(Value::variant),
        Some(&Value::from("low"))
    );
    let plugged = Published {
        charging: true,
        on_battery: false,
        ..LAPTOP
    };
    let signal = changed(&LAPTOP, &plugged).expect("made").expect("a signal");
    let body = signal.body().expect("a body");
    let all = body[1].array().expect("a dictionary");
    assert_eq!(
        (
            all.entry("Charging").and_then(Value::variant),
            all.entry("OnBattery").and_then(Value::variant)
        ),
        (Some(&Value::from(true)), Some(&Value::from(false)))
    );
}

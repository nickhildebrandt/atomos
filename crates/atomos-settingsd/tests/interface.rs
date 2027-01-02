// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon's objects on the session bus (decision 0215), served from
//! atomos-settingsd-interface's descriptions: each method and property of
//! the power's object answered as the D-Bus Specification and the
//! description say, every wrong call refused by its standard error, and
//! each object's `Introspect` the description's own document -- on a
//! machine laid out for the daemon, called over its session bus.

mod common;

use std::time::Duration;

use atomos_dbus::connection;
use atomos_dbus::description::{Object, document_of_children};
use atomos_dbus::message::{self, Kind, Message};
use atomos_dbus::specified::{INTROSPECTABLE, PEER, PROPERTIES};
use atomos_dbus::value::{Array, Value};
use atomos_settingsd_interface::power::{self, DESCRIBED, Display, INTERFACE, PATH, Step, Warning};
use atomos_settingsd_interface::{NAME, sound};
use atomos_testkit::timeout::Timeout;

use common::machine::{Machine, Setup};
use common::power::{Order as Power, laptop};
use common::{awaited, percent, refused};

/// A property's interface and name, as the properties' methods take them.
fn named(property: &str) -> Vec<Value> {
    vec![INTERFACE.word().into(), property.into()]
}

/// The body of a write of `property` to `value`.
fn power_setting(property: &str, value: Value) -> Vec<Value> {
    let mut body = named(property);
    body.push(Value::Variant(Box::new(value)));
    body
}

/// What `Get` of `property` answers.
fn got(machine: &mut Machine, property: &str) -> Value {
    let answer = machine
        .call(PROPERTIES, "Get", named(property))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    answer.body().expect("a body")[0]
        .variant()
        .expect("a variant")
        .clone()
}

/// `call`, as atomos-settingsd-interface makes it, sent to the daemon by
/// the client: its answer.
fn called(
    machine: &mut Machine,
    call: Result<Message, message::Error>,
) -> Result<Message, connection::Error> {
    let call = call.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    machine.client.call(&call, Timeout::Answer.duration())
}

/// What `GetAll` answers, asked by the interface's own call.
fn all(machine: &mut Machine) -> Message {
    called(machine, power::get_all())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The dictionary of every property an answer to `GetAll` carries, as it
/// came, each value in its variant.
fn dictionary(answer: &Message) -> Array {
    answer.body().expect("a body")[0]
        .array()
        .expect("a dictionary")
        .clone()
}

/// What the daemon publishes, as the interface's reader reads an answer
/// to `GetAll`.
fn read_published(answer: &Message) -> power::Power {
    power::Power::read(answer).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A laptop's machine without a backlight.
fn dark() -> Machine {
    Machine::serving(Setup {
        backlights: Vec::new(),
        ..Setup::laptop()
    })
}

#[test]
fn the_steps_are_answered_with_and_without_the_interface() {
    // The laptop's panel at 50 %: each step a twentieth -- asked by the
    // interface's own calls, which name the interface, read by its reader,
    // and by hand without the interface.
    let mut machine = Machine::serving(Setup::laptop());
    for (step, reached) in [(Step::Up, 55), (Step::Down, 50)] {
        let answer = called(&mut machine, power::step(step))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(power::stepped(&answer), Ok(Some(reached)), "{step:?}");
    }
    for (member, reached) in [("StepUp", 55), ("StepDown", 50)] {
        assert_eq!(
            percent(machine.call_at(PATH, None, member, Vec::new())),
            reached,
            "{member}"
        );
    }
    // A step with an argument is refused as one of the interface's, and of
    // another interface as no method of it.
    for (interface, member, refusal) in [
        (
            Some(INTERFACE),
            "StepUp",
            "org.freedesktop.DBus.Error.InvalidArgs",
        ),
        (None, "StepDown", "org.freedesktop.DBus.Error.InvalidArgs"),
        (
            Some(PEER),
            "StepUp",
            "org.freedesktop.DBus.Error.UnknownMethod",
        ),
    ] {
        assert_eq!(
            refused(machine.call_at(PATH, interface, member, vec![1_u32.into()])),
            refusal,
            "{member}"
        );
    }
    assert_eq!(machine.level("intel_backlight"), 505);
}

#[test]
fn the_properties_are_got_one_by_one_and_all_together() {
    let mut machine = Machine::serving(Setup::laptop());
    assert_eq!(got(&mut machine, "Brightness"), Value::Int32(50));
    assert_eq!(got(&mut machine, "Display"), Value::from("on"));
    let answer = all(&mut machine);
    let published = read_published(&answer);
    assert_eq!(
        (published.brightness, published.display),
        (Some(50), Display::On)
    );
    let every = dictionary(&answer);
    // Every property of the description, of its type.
    assert_eq!(every.items().len(), DESCRIBED.properties().len());
    for described in DESCRIBED.properties() {
        let value = every
            .entry(described.name())
            .and_then(Value::variant)
            .unwrap_or_else(|| panic!("{} among every property", described.name()));
        assert_eq!(value.type_of().to_string(), described.signature());
    }
    // No backlight: -1, as GNOME says it.
    assert_eq!(got(&mut dark(), "Brightness"), Value::Int32(-1));
}

#[test]
fn the_battery_s_four_are_published_for_the_shell_s_indicator() {
    let mut machine = Machine::serving(Setup::laptop());
    machine
        .power
        .as_ref()
        .expect("the power service")
        .order(Power::State(laptop(false, 64, false)));
    awaited("the battery said", || {
        got(&mut machine, "Battery") == Value::Int32(64)
    });
    let published = read_published(&all(&mut machine));
    assert_eq!(
        (
            published.battery,
            published.charging,
            published.on_battery,
            published.warning
        ),
        (Some(64), false, true, Warning::None)
    );
    for (name, value) in [
        ("Battery", Value::Int32(64)),
        ("Charging", false.into()),
        ("OnBattery", true.into()),
        ("Warning", "none".into()),
    ] {
        assert_eq!(got(&mut machine, name), value, "{name}");
    }
    // No battery known: -1, as a brightness without a backlight.
    let mut unknown = Machine::serving(Setup {
        power: common::machine::Socket::Left,
        ..Setup::laptop()
    });
    assert_eq!(got(&mut unknown, "Battery"), Value::Int32(-1));
}

#[test]
fn the_brightness_is_set_from_nought_to_a_hundred_and_the_display_never() {
    let mut machine = Machine::serving(Setup::laptop());
    called(&mut machine, power::set_brightness(70))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(got(&mut machine, "Brightness"), Value::Int32(70));
    for wrong in [Value::Int32(101), Value::Int32(-1), Value::Uint32(5)] {
        assert_eq!(
            refused(machine.call(
                PROPERTIES,
                "Set",
                power_setting("Brightness", wrong.clone())
            )),
            "org.freedesktop.DBus.Error.InvalidArgs",
            "{wrong:?}"
        );
    }
    assert_eq!(got(&mut machine, "Brightness"), Value::Int32(70));
    // Every other property is the daemon's to say.
    for (name, value) in [
        ("Display", Value::from("off")),
        ("Battery", Value::Int32(100)),
        ("Charging", true.into()),
        ("OnBattery", false.into()),
        ("Warning", "none".into()),
    ] {
        assert_eq!(
            refused(machine.call(PROPERTIES, "Set", power_setting(name, value))),
            "org.freedesktop.DBus.Error.PropertyReadOnly",
            "{name}"
        );
    }
    assert_eq!(
        refused(called(&mut dark(), power::set_brightness(50))),
        "de.ts13.atomos.SettingsDaemon.Error.NoBacklight"
    );
}

#[test]
fn wrong_properties_interfaces_objects_and_methods_are_refused_by_their_errors() {
    let mut machine = Machine::serving(Setup::laptop());
    let properties = Some(PROPERTIES);
    let cases = [
        (
            PATH,
            properties,
            "Get",
            named("Colour"),
            "org.freedesktop.DBus.Error.UnknownProperty",
        ),
        (
            PATH,
            properties,
            "Set",
            power_setting("Colour", "red".into()),
            "org.freedesktop.DBus.Error.UnknownProperty",
        ),
        (
            PATH,
            properties,
            "Get",
            vec!["org.example.Other".into(), "Brightness".into()],
            "org.freedesktop.DBus.Error.UnknownInterface",
        ),
        (
            PATH,
            properties,
            "Get",
            vec![INTERFACE.word().into()],
            "org.freedesktop.DBus.Error.InvalidArgs",
        ),
        (
            PATH,
            properties,
            "GetAll",
            Vec::new(),
            "org.freedesktop.DBus.Error.InvalidArgs",
        ),
        (
            "/elsewhere",
            Some(INTERFACE),
            "StepUp",
            Vec::new(),
            "org.freedesktop.DBus.Error.UnknownObject",
        ),
        (
            "/elsewhere",
            None,
            "Introspect",
            Vec::new(),
            "org.freedesktop.DBus.Error.UnknownObject",
        ),
        (
            "/de/ts13/atomos/SettingsDaemon",
            Some(INTERFACE),
            "StepUp",
            Vec::new(),
            "org.freedesktop.DBus.Error.UnknownObject",
        ),
        (
            PATH,
            Some(INTERFACE),
            "Dim",
            Vec::new(),
            "org.freedesktop.DBus.Error.UnknownMethod",
        ),
        (
            sound::PATH,
            Some(INTERFACE),
            "StepUp",
            Vec::new(),
            "org.freedesktop.DBus.Error.UnknownInterface",
        ),
    ];
    for (path, interface, member, body, error) in cases {
        assert_eq!(
            refused(machine.call_at(path, interface, member, body)),
            error,
            "{member} at {path}"
        );
    }
}

/// Verifies: the brief's "the service serves the same description" for
/// the settings daemon. Technique: example, each object and the paths
/// above them. Oracle: atomos-settingsd-interface's descriptions, whose
/// documents atomos-dbus writes, and the D-Bus Specification's
/// `Introspect` of a path that lists what is below it.
#[test]
fn each_object_introspects_as_its_description_and_the_paths_above_list_it() {
    let mut machine = Machine::serving(Setup::laptop());
    let introspected = |machine: &mut Machine, path: &str| {
        let answer = machine
            .call_at(path, Some(INTROSPECTABLE), "Introspect", Vec::new())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        answer.body().expect("a body").to_vec()
    };
    for (path, described) in [(PATH, &DESCRIBED), (sound::PATH, &sound::DESCRIBED)] {
        let object = Object::new(&[described])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            introspected(&mut machine, path),
            [Value::from(object.document())],
            "{path}"
        );
    }
    for (path, below) in [
        ("/", &["de"][..]),
        ("/de/ts13", &["atomos"][..]),
        ("/de/ts13/atomos/SettingsDaemon", &["Power", "Sound"][..]),
    ] {
        assert_eq!(
            introspected(&mut machine, path),
            [Value::from(document_of_children(below))],
            "{path}"
        );
    }
    // A peer's ping is answered at any path, by the connection itself.
    let pinged = machine
        .call_at("/anywhere", Some(PEER), "Ping", Vec::new())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(pinged.kind(), Kind::MethodReturn);
    assert_eq!(
        (NAME.word(), PATH, INTERFACE.word()),
        (
            "de.ts13.atomos.SettingsDaemon",
            "/de/ts13/atomos/SettingsDaemon/Power",
            "de.ts13.atomos.SettingsDaemon.Power"
        )
    );
}

/// Verifies: decision 0150, the daemon's connection answers a peer's
/// `Ping` and keeps the machine's identity from it (program.rs's
/// `keep_machine_identity`). Technique: example, each method of
/// `org.freedesktop.DBus.Peer` at each of the daemon's objects. Oracle: the
/// D-Bus Specification's `org.freedesktop.DBus.Peer`, whose `Ping` returns
/// nothing, and atomos-dbus's kept identity, which refuses `GetMachineId`
/// as no method of it.
#[test]
fn a_peer_s_ping_is_answered_empty_and_the_machine_s_identity_is_kept() {
    let mut machine = Machine::serving(Setup::laptop());
    for path in [PATH, sound::PATH] {
        let pinged = machine
            .call_at(path, Some(PEER), "Ping", Vec::new())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(pinged.returned("").map(<[Value]>::len), Ok(0), "{path}");
        assert_eq!(
            refused(machine.call_at(path, Some(PEER), "GetMachineId", Vec::new())),
            "org.freedesktop.DBus.Error.UnknownMethod",
            "{path}"
        );
    }
}

#[test]
fn what_is_no_call_is_not_answered() {
    let mut machine = Machine::serving(Setup::laptop());
    let signal = Message::signal(PATH, INTERFACE, "Changed")
        .and_then(|signal| signal.with_destination(NAME.word()))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    machine
        .client
        .send(&signal, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Answered in order: the call after the signal is, the signal not.
    assert_eq!(got(&mut machine, "Brightness"), Value::Int32(50));
    let errors = std::iter::from_fn(|| {
        machine
            .client
            .receive(Duration::ZERO)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    })
    .filter(|message| message.kind() == Kind::Error)
    .count();
    assert_eq!(errors, 0);
}

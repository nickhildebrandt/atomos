// SPDX-License-Identifier: Apache-2.0

//! The person's service manager as a test plays it: the units it has
//! loaded, and its answers to the questions that prove a caller's unit.

use atomos_dbus::message::Message;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::FAILED;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_systemd_client::unit::UnitPath;
use atomos_testkit::bus::{Bus, Service as StandIn};

/// systemd's name on the bus, which the person's service manager takes.
pub(crate) const SYSTEMD: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1");

/// Where the image installs a person's own manager's units.
pub(crate) const USER_UNITS: &str = "/usr/lib/systemd/user";

/// A unit the person's service manager has loaded, as a test's manager
/// says it: its name, the group it runs it in and the file it was loaded
/// from.
pub(crate) struct Loaded {
    /// Its name.
    pub(crate) unit: String,
    /// Its group, from the hierarchy's root (`ControlGroup`).
    pub(crate) group: String,
    /// Its file (`FragmentPath`).
    pub(crate) fragment: String,
}

impl Loaded {
    /// The unit `unit` of the person's apps' slice, as the image installs
    /// it, run where its name says.
    pub(crate) fn installed(unit: &str) -> Self {
        let uid = atomos_syscall::process::getuid().as_raw();
        Self {
            unit: unit.to_owned(),
            group: format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit}"),
            fragment: format!("{USER_UNITS}/{unit}"),
        }
    }
}

/// The person's service manager on `bus`, as systemd's user instance
/// answers the questions that prove a caller's unit: `GetUnit`, the unit's
/// `ControlGroup` and its `Unit` interface whole; `loaded` its one unit,
/// where it has one, and every other name not loaded. It answers a call to
/// its unique name alone.
pub(crate) fn manager(bus: &Bus, loaded: Option<Loaded>) -> StandIn {
    StandIn::start(bus, &[SYSTEMD], move |call| {
        // A call by systemd's name could reach whoever took it since the
        // anchoring: the one anchored is asked by its unique name.
        let answer = if call
            .destination()
            .is_some_and(atomos_dbus::names::BusName::is_unique)
        {
            answered(call, loaded.as_ref())
        } else {
            Message::error(call, FAILED, "asked by systemd's name")
        };
        vec![answer.expect("an answer")]
    })
}

/// The manager's answer to `call`, `loaded` its one unit.
pub(crate) fn answered(
    call: &Message,
    loaded: Option<&Loaded>,
) -> Result<Message, atomos_dbus::message::Error> {
    let member = call.member().map_or_else(String::new, ToString::to_string);
    let body = call.body().expect("a body").to_vec();
    let path = call.path().map_or_else(String::new, ToString::to_string);
    let ours = |unit: &Loaded| path == UnitPath::of(&unit.unit).as_ref();
    match (member.as_str(), loaded) {
        ("GetUnit", Some(unit)) if body[0].string() == Some(unit.unit.as_str()) => {
            let object = atomos_dbus::names::ObjectPath::read(UnitPath::of(&unit.unit).as_ref())
                .expect("a path");
            Message::method_return(call)
                .and_then(|answer| answer.with_body(vec![Value::ObjectPath(object)]))
        }
        ("Get", Some(unit)) if ours(unit) && body[1].string() == Some("ControlGroup") => {
            Message::method_return(call).and_then(|answer| {
                answer.with_body(vec![Value::Variant(Box::new(unit.group.as_str().into()))])
            })
        }
        ("GetAll", Some(unit)) if ours(unit) => {
            let text = |value: &str| Value::Variant(Box::new(value.into()));
            let properties = Array::dictionary(
                Type::String,
                Type::Variant,
                vec![
                    ("Id".into(), text(&unit.unit)),
                    ("LoadState".into(), text("loaded")),
                    ("ActiveState".into(), text("active")),
                    ("SubState".into(), text("running")),
                    ("Transient".into(), Value::Variant(Box::new(false.into()))),
                    ("FragmentPath".into(), text(&unit.fragment)),
                    (
                        "DropInPaths".into(),
                        Value::Variant(Box::new(Value::Array(
                            Array::new(Type::String, Vec::new()).expect("as"),
                        ))),
                    ),
                ],
            )
            .expect("a{sv}");
            Message::method_return(call)
                .and_then(|answer| answer.with_body(vec![Value::Array(properties)]))
        }
        _ => Message::error(
            call,
            const {
                ReverseDomainName::standard(
                    Standard::FreeDesktop,
                    "org.freedesktop.systemd1.NoSuchUnit",
                )
            },
            "not loaded",
        ),
    }
}

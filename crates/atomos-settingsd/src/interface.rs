// SPDX-License-Identifier: GPL-3.0-or-later

//! The settings daemon's interface on the session bus (decision 0215),
//! for the shell's quick settings, the brightness keys and Settings:
//! `de.ts13.atomos.SettingsDaemon.Power` at
//! `/de/ts13/atomos/SettingsDaemon/Power`, under the name
//! `de.ts13.atomos.SettingsDaemon`.
//!
//! - **`Brightness`** (`i`, read and write): the panel's brightness in
//!   percent of the way from its floor to its top, as a person sees it
//!   ([`crate::backlight`]); -1 where the machine has no backlight, as
//!   GNOME says it. Written, the panel goes there.
//! - **`StepUp`**, **`StepDown`** (`() -> i`): one of twenty steps, the
//!   brightness keys' and the slider's; they answer the brightness reached.
//! - **`Display`** (`s`, read): `on`, `dimmed` or `off` -- what the idle
//!   policy has made of the display, which the compositor follows to turn
//!   its outputs off (roadmap M22.71).
//! - **`Battery`** (`i`, read): the batteries' charge in percent, as the
//!   power service says it; -1 where there is no battery that says one, or
//!   the power service is not there.
//! - **`Charging`** (`b`, read): whether a battery is being charged.
//! - **`OnBattery`** (`b`, read): whether the machine runs on its battery
//!   -- no outside supply, a battery that says its charge, none charging.
//! - **`Warning`** (`s`, read): `none`, `low`, `critical` or `action` -- how
//!   low the battery is, at `UPower`'s levels ([`crate::power::Warning`]).
//!
//! The battery's four are the shell's battery indicator's source, over the
//! session bus as every desktop component speaks to another (Q-629): the
//! daemon is the one reader of the power service's state in the session,
//! and the indicator shows what the notices are made of.
//!
//! Every change is announced by `PropertiesChanged` with the new value,
//! and `Get`, `GetAll`, `Set`, `Introspect` and `Peer.Ping` are answered as
//! the D-Bus Specification has every object answer them. The methods are
//! not privileged (rulebook R22.35): they do nothing the person cannot do
//! with logind directly, and the session bus is the person's alone.

use atomos_dbus::connection::PROPERTIES;
use atomos_dbus::message::{self, Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{self, Array, Value};
use atomos_namespace::ReverseDomainName;

use crate::power::Warning;
use crate::state::{Asked, Display};

/// The daemon's name on the session bus.
pub const NAME: ReverseDomainName = atomos_namespace::name!("SettingsDaemon");

/// Its object.
pub const PATH: &str = "/de/ts13/atomos/SettingsDaemon/Power";

/// Its interface.
pub const INTERFACE: &str = atomos_namespace::reverse_domain!("SettingsDaemon", "Power");

/// The error a brightness logind refused is answered with.
pub const FAILED: &str = atomos_namespace::reverse_domain!("SettingsDaemon", "Error", "Failed");

/// The error a brightness asked of a machine without a backlight is
/// answered with.
pub const NO_BACKLIGHT: &str =
    atomos_namespace::reverse_domain!("SettingsDaemon", "Error", "NoBacklight");

/// The interface every object's introspection is asked over.
pub(crate) const INTROSPECTABLE: &str = "org.freedesktop.DBus.Introspectable";

/// The interface every peer answers.
pub(crate) const PEER: &str = "org.freedesktop.DBus.Peer";

/// The object's introspection, as `Introspect` answers it: the D-Bus
/// Specification's format, without the document type declaration, which
/// the specification shows but no reader needs -- its address is one atomos
/// names nowhere else.
pub const INTROSPECTION: &str = concat!(
    r#"<node>
  <interface name=""#,
    atomos_namespace::reverse_domain!("SettingsDaemon", "Power"),
    r#"">
    <property name="Brightness" type="i" access="readwrite"/>
    <property name="Display" type="s" access="read"/>
    <property name="Battery" type="i" access="read"/>
    <property name="Charging" type="b" access="read"/>
    <property name="OnBattery" type="b" access="read"/>
    <property name="Warning" type="s" access="read"/>
    <method name="StepUp">
      <arg name="brightness" type="i" direction="out"/>
    </method>
    <method name="StepDown">
      <arg name="brightness" type="i" direction="out"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get">
      <arg name="interface" type="s" direction="in"/>
      <arg name="property" type="s" direction="in"/>
      <arg name="value" type="v" direction="out"/>
    </method>
    <method name="GetAll">
      <arg name="interface" type="s" direction="in"/>
      <arg name="properties" type="a{sv}" direction="out"/>
    </method>
    <method name="Set">
      <arg name="interface" type="s" direction="in"/>
      <arg name="property" type="s" direction="in"/>
      <arg name="value" type="v" direction="in"/>
    </method>
    <signal name="PropertiesChanged">
      <arg name="interface" type="s"/>
      <arg name="changed" type="a{sv}"/>
      <arg name="invalidated" type="as"/>
    </signal>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect">
      <arg name="data" type="s" direction="out"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
    <method name="GetMachineId">
      <arg name="machine_uuid" type="s" direction="out"/>
    </method>
  </interface>
</node>
"#,
);

/// Why an answer could not be made.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A message that breaks the protocol.
    #[error("the answer breaks the protocol")]
    Message(#[from] message::Error),
    /// A value that breaks its type.
    #[error("a value of the answer breaks its type")]
    Value(#[from] value::Error),
}

/// What the interface publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Published {
    /// The brightness in percent, where there is a backlight.
    pub brightness: Option<u8>,
    /// What the display shows.
    pub display: Display,
    /// The batteries' charge in percent, where one says it.
    pub battery: Option<u8>,
    /// Whether a battery is being charged.
    pub charging: bool,
    /// Whether the machine runs on its battery.
    pub on_battery: bool,
    /// How low the battery is.
    pub warning: Warning,
}

impl Published {
    /// Each property's name and value, in the introspection's order: a
    /// percent unknown is -1, as GNOME says a brightness without a
    /// backlight.
    #[must_use]
    pub fn properties(&self) -> [(&'static str, Value); 6] {
        let percent = |value: Option<u8>| Value::Int32(value.map_or(-1, i32::from));
        [
            ("Brightness", percent(self.brightness)),
            ("Display", self.display.word().into()),
            ("Battery", percent(self.battery)),
            ("Charging", self.charging.into()),
            ("OnBattery", self.on_battery.into()),
            ("Warning", self.warning.word().into()),
        ]
    }

    /// The property `name`'s value, where the object has one of that name.
    #[must_use]
    pub fn property(&self, name: &str) -> Option<Value> {
        self.properties()
            .into_iter()
            .find_map(|(property, value)| (property == name).then_some(value))
    }
}

/// What a call asks.
#[expect(
    clippy::large_enum_variant,
    reason = "made once a call and taken apart at once, never kept"
)]
#[derive(Debug)]
pub enum Handled {
    /// It is answered by this message, at once.
    Answer(Message),
    /// It asks for a brightness, which the program sets and answers.
    Brightness(Asked),
    /// It asks nothing of this object: no answer, as it is no call.
    Nothing,
}

/// What `call` asks of the object, `published` being what it shows.
///
/// # Errors
///
/// [`Error`] where an answer could not be made of `call`.
pub fn handled(call: &Message, published: &Published) -> Result<Handled, Error> {
    if call.kind() != Kind::MethodCall {
        return Ok(Handled::Nothing);
    }
    let interface = call.interface().map(|name| -> &str { name });
    let member = call.member().map_or_default(|name| -> &str { name });
    let path = call.path().map(|path| -> &str { path });
    let Ok(body) = call.body() else {
        return refused(
            call,
            "org.freedesktop.DBus.Error.InvalidArgs",
            "the arguments do not read",
        );
    };
    match (interface, member) {
        (Some(PEER) | None, "Ping") => answer(call, Vec::new()),
        (Some(PEER) | None, "GetMachineId") => refused(
            call,
            "org.freedesktop.DBus.Error.UnknownMethod",
            "the daemon does not tell the machine's identity",
        ),
        (Some(INTROSPECTABLE) | None, "Introspect") if path == Some(PATH) => {
            answer(call, vec![INTROSPECTION.into()])
        }
        _ if path != Some(PATH) => refused(
            call,
            "org.freedesktop.DBus.Error.UnknownObject",
            "no such object",
        ),
        (Some(INTERFACE) | None, "StepUp") if body.is_empty() => Ok(Handled::Brightness(Asked::Up)),
        (Some(INTERFACE) | None, "StepDown") if body.is_empty() => {
            Ok(Handled::Brightness(Asked::Down))
        }
        (Some(PROPERTIES), "Get" | "GetAll" | "Set") => properties(call, member, body, *published),
        (Some(INTERFACE) | None, "StepUp" | "StepDown") => refused(
            call,
            "org.freedesktop.DBus.Error.InvalidArgs",
            "the method takes no arguments",
        ),
        _ => refused(
            call,
            "org.freedesktop.DBus.Error.UnknownMethod",
            "no such method",
        ),
    }
}

/// A call of the properties' interface.
fn properties(
    call: &Message,
    member: &str,
    body: &[Value],
    published: Published,
) -> Result<Handled, Error> {
    let interface = body.first().and_then(Value::string);
    let property = body.get(1).and_then(Value::string);
    if interface.is_some_and(|interface| interface != INTERFACE) {
        return refused(
            call,
            "org.freedesktop.DBus.Error.UnknownInterface",
            "no such interface",
        );
    }
    let value = property.and_then(|name| published.property(name));
    match (member, property, body.len()) {
        ("GetAll", _, 1) => {
            let all = published
                .properties()
                .into_iter()
                .map(|(name, value)| (name.into(), Value::Variant(Box::new(value))))
                .collect();
            let all = Array::dictionary(Type::String, Type::Variant, all)?;
            answer(call, vec![all.into()])
        }
        ("Get", Some(_), 2) => match value {
            Some(value) => answer(call, vec![Value::Variant(Box::new(value))]),
            None => unknown_property(call),
        },
        ("Set", Some("Brightness"), 3) => match body[2].variant() {
            Some(Value::Int32(_)) if published.brightness.is_none() => {
                Ok(Handled::Answer(no_backlight(call)?))
            }
            Some(Value::Int32(percent)) => match u8::try_from(*percent) {
                Ok(percent) if percent <= 100 => Ok(Handled::Brightness(Asked::Percent(percent))),
                _ => refused(
                    call,
                    "org.freedesktop.DBus.Error.InvalidArgs",
                    "a brightness is from 0 to 100",
                ),
            },
            _ => refused(
                call,
                "org.freedesktop.DBus.Error.InvalidArgs",
                "a brightness is an int32",
            ),
        },
        ("Set", Some(_), 3) if value.is_some() => refused(
            call,
            "org.freedesktop.DBus.Error.PropertyReadOnly",
            "the property is the daemon's to say",
        ),
        ("Set", Some(_), 3) => unknown_property(call),
        _ => refused(
            call,
            "org.freedesktop.DBus.Error.InvalidArgs",
            "the arguments are not the method's",
        ),
    }
}

/// The refusal of `call`, which names no property of the object.
fn unknown_property(call: &Message) -> Result<Handled, Error> {
    refused(
        call,
        "org.freedesktop.DBus.Error.UnknownProperty",
        "no such property",
    )
}

/// The answer to `call` with `body`.
fn answer(call: &Message, body: Vec<Value>) -> Result<Handled, Error> {
    Ok(Handled::Answer(
        Message::method_return(call)?.with_body(body)?,
    ))
}

/// The refusal of `call` as `name`, saying `text`.
fn refused(call: &Message, name: &str, text: &str) -> Result<Handled, Error> {
    Ok(Handled::Answer(Message::error(call, name, text)?))
}

/// The answer to a brightness asked by `call`: the brightness reached, or
/// the refusal where the machine has none or logind refused.
///
/// # Errors
///
/// [`Error`] where it could not be made of `call`.
pub fn brightness_answer(call: &Message, reached: Result<u8, &str>) -> Result<Message, Error> {
    let property_set = call.member().map(|member| -> &str { member }) == Some("Set");
    Ok(match reached {
        Ok(_) if property_set => Message::method_return(call)?,
        Ok(percent) => Message::method_return(call)?.with_body(vec![i32::from(percent).into()])?,
        Err(why) => Message::error(call, FAILED, why)?,
    })
}

/// The refusal of a brightness asked by `call` where the machine has no
/// backlight.
///
/// # Errors
///
/// [`Error`] where it could not be made of `call`.
pub fn no_backlight(call: &Message) -> Result<Message, Error> {
    Ok(Message::error(
        call,
        NO_BACKLIGHT,
        "the machine has no backlight",
    )?)
}

/// `PropertiesChanged` announcing what changed from `before` to `now`;
/// `None` where nothing did.
///
/// # Errors
///
/// [`Error`] where it could not be made.
pub fn changed(before: &Published, now: &Published) -> Result<Option<Message>, Error> {
    let entries: Vec<(Value, Value)> = before
        .properties()
        .into_iter()
        .zip(now.properties())
        .filter(|((_, was), (_, is))| was != is)
        .map(|(_, (name, value))| (name.into(), Value::Variant(Box::new(value))))
        .collect();
    if entries.is_empty() {
        return Ok(None);
    }
    let changed = Array::dictionary(Type::String, Type::Variant, entries)?;
    let invalidated = Array::new(Type::String, Vec::new())?;
    let body = vec![INTERFACE.into(), changed.into(), invalidated.into()];
    let signal = Message::signal(PATH, PROPERTIES, "PropertiesChanged")?.with_body(body)?;
    Ok(Some(signal))
}

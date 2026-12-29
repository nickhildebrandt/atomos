// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The daemon's sound on the session bus: `de.ts13.atomos.SettingsDaemon.Sound`
//! at `/de/ts13/atomos/SettingsDaemon/Sound`, under the daemon's name, for
//! the shell's quick settings and the volume keys (roadmap M22.12, M22.19),
//! as the desktop's components speak to each other (Q-629).
//!
//! Each direction's default device, as the sound server says it:
//!
//! - **`OutputVolume`**, **`InputVolume`** (`i`, read and write): its level
//!   in percent of the norm, 0 to 100 -- the scale gnome-shell's slider
//!   moves on, `PulseAudio`'s, whose cube PipeWire applies to the samples --;
//!   -1 where there is no default device or no sound server. Written,
//!   nought mutes the device, any other level unmutes it
//!   ([`super::requests`]).
//! - **`OutputMuted`**, **`InputMuted`** (`b`, read and write): whether it is
//!   muted. Written false, a silent device is raised to a quarter first.
//! - **`Output`**, **`Input`** (`s`, read and write): its name, empty where
//!   there is none. Written, the device of that name becomes the default.
//! - **`Outputs`**, **`Inputs`** (`a(ss)`, read): the devices to choose from,
//!   each its name and its description, in the server's order; a sink's
//!   monitor is no input.
//! - **`OutputHeadphones`** (`b`, read): whether the default output is
//!   headphones ([`super::headphones`]).
//! - **`Recording`** (`b`, read): whether an application records
//!   ([`super::Snapshot::recording`]), which shows the input's slider.
//!
//! Every change is announced by `PropertiesChanged`; `Get`, `GetAll`, `Set`,
//! `Introspect` and `Ping` are answered as the D-Bus Specification has every
//! object answer them. A write is answered once its requests are sent, its effect
//! published at once and the server's own word after it. None of it is
//! privileged (rulebook R22.35): it does what the person's own client of
//! their own sound server may do, and the session bus is the person's
//! alone.

use atomos_dbus::message::{Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{
    INTROSPECTABLE, INVALID_ARGS, PEER, PROPERTIES, PROPERTY_READ_ONLY, UNKNOWN_INTERFACE,
    UNKNOWN_METHOD, UNKNOWN_PROPERTY,
};
use atomos_dbus::value::{self, Array, Value};
use atomos_namespace::ReverseDomainName;
use atomos_pulseaudio::Direction;

use super::{Change, Published, Refusal, Side};
use crate::interface::Error;

/// Its object.
pub const PATH: &str = atomos_namespace::reverse_domain_path!("SettingsDaemon", "Sound");

/// Its interface.
pub const INTERFACE: ReverseDomainName = atomos_namespace::name!("SettingsDaemon", "Sound");

/// The error a change asked with no sound server is answered with.
pub const NO_SOUND_SERVER: ReverseDomainName =
    atomos_namespace::name!("SettingsDaemon", "Error", "NoSoundServer");

/// The error a change of a direction without a device is answered with.
pub const NO_DEVICE: ReverseDomainName =
    atomos_namespace::name!("SettingsDaemon", "Error", "NoDevice");

/// The error a device the server does not know is answered with.
pub const UNKNOWN_DEVICE: ReverseDomainName =
    atomos_namespace::name!("SettingsDaemon", "Error", "UnknownDevice");

/// The object's introspection, as `Introspect` answers it.
pub const INTROSPECTION: &str = concat!(
    r#"<node>
  <interface name=""#,
    atomos_namespace::reverse_domain!("SettingsDaemon", "Sound"),
    r#"">
    <property name="OutputVolume" type="i" access="readwrite"/>
    <property name="OutputMuted" type="b" access="readwrite"/>
    <property name="Output" type="s" access="readwrite"/>
    <property name="Outputs" type="a(ss)" access="read"/>
    <property name="OutputHeadphones" type="b" access="read"/>
    <property name="InputVolume" type="i" access="readwrite"/>
    <property name="InputMuted" type="b" access="readwrite"/>
    <property name="Input" type="s" access="readwrite"/>
    <property name="Inputs" type="a(ss)" access="read"/>
    <property name="Recording" type="b" access="read"/>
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
"#
);

/// The properties a write changes, by their names.
const WRITABLE: [(&str, Direction, Field); 6] = [
    ("OutputVolume", Direction::Output, Field::Volume),
    ("OutputMuted", Direction::Output, Field::Muted),
    ("Output", Direction::Output, Field::Device),
    ("InputVolume", Direction::Input, Field::Volume),
    ("InputMuted", Direction::Input, Field::Muted),
    ("Input", Direction::Input, Field::Device),
];

/// What of a direction a property writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    /// The level.
    Volume,
    /// The muting.
    Muted,
    /// The default device.
    Device,
}

impl Published {
    /// Each property's name and value, in the introspection's order.
    ///
    /// # Errors
    ///
    /// [`value::Error`] where a list of devices could not be made.
    pub fn properties(&self) -> Result<[(&'static str, Value); 10], value::Error> {
        let output = side(&self.output)?;
        let input = side(&self.input)?;
        Ok([
            ("OutputVolume", output.0),
            ("OutputMuted", output.1),
            ("Output", output.2),
            ("Outputs", output.3),
            ("OutputHeadphones", self.headphones.into()),
            ("InputVolume", input.0),
            ("InputMuted", input.1),
            ("Input", input.2),
            ("Inputs", input.3),
            ("Recording", self.recording.into()),
        ])
    }
}

/// A side's four values: its level, -1 where none; its muting; its device;
/// its devices.
fn side(side: &Side) -> Result<(Value, Value, Value, Value), value::Error> {
    let pair = Type::Struct(vec![Type::String, Type::String]);
    let devices = side
        .devices
        .iter()
        .map(|(name, description)| {
            Value::Struct(vec![name.as_str().into(), description.as_str().into()])
        })
        .collect();
    Ok((
        Value::Int32(side.volume.map_or(-1, i32::from)),
        side.muted.into(),
        side.device.as_str().into(),
        Array::new(pair, devices)?.into(),
    ))
}

/// What a call asks of the object.
#[expect(
    clippy::large_enum_variant,
    reason = "made once a call and taken apart at once, never kept"
)]
#[derive(Debug)]
pub enum Handled {
    /// It is answered by this message, at once.
    Answer(Message),
    /// It asks a change, which the program asks of the server and answers.
    Change(Change),
}

/// What `call`, a method call of [`PATH`], asks, `published` being what the
/// object shows.
///
/// # Errors
///
/// [`Error`] where an answer could not be made of `call`.
pub fn handled(call: &Message, published: &Published) -> Result<Handled, Error> {
    let interface = call.interface();
    // Whether the call names `name`, or no interface at all.
    let names = |name: ReverseDomainName| interface.is_none_or(|interface| *interface == name);
    let member = call.member().map_or_default(|name| -> &str { name });
    let Ok(body) = call.body() else {
        return refused(call, INVALID_ARGS, "the arguments do not read");
    };
    match member {
        "Ping" if names(PEER) => answer(call, Vec::new()),
        "GetMachineId" if names(PEER) => refused(
            call,
            UNKNOWN_METHOD,
            "the daemon does not tell the machine's identity",
        ),
        "Introspect" if names(INTROSPECTABLE) => answer(call, vec![INTROSPECTION.into()]),
        "Get" | "GetAll" | "Set" if interface.is_some_and(|interface| *interface == PROPERTIES) => {
            properties(call, member, body, published)
        }
        _ => refused(call, UNKNOWN_METHOD, "no such method"),
    }
}

/// A call of the properties' interface.
fn properties(
    call: &Message,
    member: &str,
    body: &[Value],
    published: &Published,
) -> Result<Handled, Error> {
    let interface = body.first().and_then(Value::string);
    let property = body.get(1).and_then(Value::string);
    if interface.is_some_and(|interface| interface != INTERFACE.word()) {
        return refused(call, UNKNOWN_INTERFACE, "no such interface");
    }
    let all = published.properties()?;
    let value = property.and_then(|name| {
        all.iter()
            .find_map(|(property, value)| (*property == name).then(|| value.clone()))
    });
    match (member, property, body.len()) {
        ("GetAll", _, 1) => {
            let all = all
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
        ("Set", Some(name), 3) => {
            let Some((_, direction, field)) =
                WRITABLE.iter().find(|(writable, ..)| *writable == name)
            else {
                return match value {
                    Some(_) => refused(
                        call,
                        PROPERTY_READ_ONLY,
                        "the property is the daemon's to say",
                    ),
                    None => unknown_property(call),
                };
            };
            written(call, *direction, *field, body[2].variant())
        }
        _ => refused(call, INVALID_ARGS, "the arguments are not the method's"),
    }
}

/// The change a write of `field` of `direction` to `value` asks.
fn written(
    call: &Message,
    direction: Direction,
    field: Field,
    value: Option<&Value>,
) -> Result<Handled, Error> {
    let invalid = |text| refused(call, INVALID_ARGS, text);
    match (field, value) {
        (Field::Volume, Some(Value::Int32(percent))) => match u8::try_from(*percent) {
            Ok(percent) if percent <= 100 => {
                Ok(Handled::Change(Change::Volume(direction, percent)))
            }
            _ => invalid("a volume is from 0 to 100"),
        },
        (Field::Volume, _) => invalid("a volume is an int32"),
        (Field::Muted, Some(Value::Boolean(muted))) => {
            Ok(Handled::Change(Change::Muted(direction, *muted)))
        }
        (Field::Muted, _) => invalid("a muting is a boolean"),
        (Field::Device, Some(Value::String(name))) => {
            Ok(Handled::Change(Change::Device(direction, name.clone())))
        }
        (Field::Device, _) => invalid("a device is named by a string"),
    }
}

/// The answer to a change asked by `call`: nothing, where it was asked of
/// the server, or its refusal.
///
/// # Errors
///
/// [`Error`] where it could not be made of `call`.
pub fn change_answer(call: &Message, asked: Result<(), &Refusal>) -> Result<Message, Error> {
    Ok(match asked {
        Ok(()) => Message::method_return(call)?,
        Err(refusal) => {
            let name = match refusal {
                Refusal::NoServer => NO_SOUND_SERVER,
                Refusal::NoDevice => NO_DEVICE,
                Refusal::Unknown(_) => UNKNOWN_DEVICE,
            };
            Message::error(call, name, &refusal.to_string())?
        }
    })
}

/// `PropertiesChanged` announcing what changed from `before` to `now`;
/// `None` where nothing did.
///
/// # Errors
///
/// [`Error`] where it could not be made.
pub fn changed(before: &Published, now: &Published) -> Result<Option<Message>, Error> {
    let entries: Vec<(Value, Value)> = before
        .properties()?
        .into_iter()
        .zip(now.properties()?)
        .filter(|((_, was), (_, is))| was != is)
        .map(|(_, (name, value))| (name.into(), Value::Variant(Box::new(value))))
        .collect();
    if entries.is_empty() {
        return Ok(None);
    }
    let changed = Array::dictionary(Type::String, Type::Variant, entries)?;
    let invalidated = Array::new(Type::String, Vec::new())?;
    let body = vec![INTERFACE.word().into(), changed.into(), invalidated.into()];
    let signal = Message::signal(PATH, PROPERTIES, "PropertiesChanged")?.with_body(body)?;
    Ok(Some(signal))
}

/// Whether `call` is a method call of the object.
#[must_use]
pub fn of_object(call: &Message) -> bool {
    call.kind() == Kind::MethodCall && call.path().map(|path| -> &str { path }) == Some(PATH)
}

/// The refusal of `call`, which names no property of the object.
fn unknown_property(call: &Message) -> Result<Handled, Error> {
    refused(call, UNKNOWN_PROPERTY, "no such property")
}

/// The answer to `call` with `body`.
fn answer(call: &Message, body: Vec<Value>) -> Result<Handled, Error> {
    Ok(Handled::Answer(
        Message::method_return(call)?.with_body(body)?,
    ))
}

/// The refusal of `call` as `name`, saying `text`.
fn refused(call: &Message, name: ReverseDomainName, text: &str) -> Result<Handled, Error> {
    Ok(Handled::Answer(Message::error(call, name, text)?))
}

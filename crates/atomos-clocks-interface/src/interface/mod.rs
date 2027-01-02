// SPDX-License-Identifier: GPL-3.0-or-later

//! The service's interface on the session bus, one definition for both of
//! its sides (CONTRIBUTING §5d rule 28): the service serves it, Clocks asks
//! it (decision 0138, rules R14.1), each by `atomos-dbus` (decision 0393).
//!
//! `de.ts13.atomos.Clocks.Alarms` at `/de/ts13/atomos/Clocks/Alarms`:
//!
//! - `Get` answers every alarm and every timer, as the records of the
//!   model ([`atomos_clocks_model::record`]), `aa{sv}` each;
//! - `Changed` says them all again after any change, whole, so that a
//!   client that missed one misses nothing;
//! - the commands each change one alarm or timer, named by its
//!   identifier, or set one from its record.
//!
//! The interface is described once ([`DESCRIPTION`]): its introspection,
//! and the refusal of a call of a method it has not or of arguments of
//! other types, are `atomos-dbus`'s from it, never a second text. A call
//! read ([`Call::read`]) is carried out by the service; a refusal is a
//! D-Bus error of the interface's own names ([`Refusal`]).

use atomos_clocks_model::record::Record;
use atomos_dbus::description::{Argument, Interface, Method, Object, Signal};
use atomos_dbus::message::{self, Message};
use atomos_dbus::served::Failure;
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, name};

use crate::records;

/// The service's name on the session bus.
pub const NAME: ReverseDomainName = name!("Clocks", "Alarms");

/// The object the interface is served at.
pub const PATH: &str = atomos_namespace::reverse_domain_path!("Clocks", "Alarms");

/// The interface's name.
pub const INTERFACE: ReverseDomainName = name!("Clocks", "Alarms");

/// The signal that says every alarm and timer after a change.
pub const CHANGED: &str = "Changed";

/// The Clocks app's application identifier: its name on the session bus,
/// where it serves the freedesktop `org.freedesktop.Application` interface
/// at the path `atomos_activation` makes of it (decision 0239).
pub const CLOCKS: ReverseDomainName = name!("Clocks");

/// The type of a record: `a{sv}`.
const RECORD: &str = "a{sv}";

/// The type of a list of records: `aa{sv}`.
const RECORDS: &str = "aa{sv}";

/// The lists every alarm and timer are said in: `Get`'s answer and
/// `Changed`'s arguments.
const LISTS: &[Argument] = &[
    Argument::new("alarms", RECORDS),
    Argument::new("timers", RECORDS),
];

/// A command's one argument: the identifier of an alarm or a timer.
const IDENTIFIER: &[Argument] = &[Argument::new("id", "s")];

/// The interface, described: what `Introspect` answers and what a call is
/// held to.
pub const DESCRIPTION: Interface = Interface::new(
    INTERFACE,
    &[
        Method::new("Get", &[], LISTS),
        Method::new("SetAlarm", &[Argument::new("alarm", RECORD)], &[]),
        Method::new("RemoveAlarm", IDENTIFIER, &[]),
        Method::new(
            "SetAlarmActive",
            &[Argument::new("id", "s"), Argument::new("active", "b")],
            &[],
        ),
        Method::new("StopAlarm", IDENTIFIER, &[]),
        Method::new("SnoozeAlarm", IDENTIFIER, &[]),
        Method::new("SetTimer", &[Argument::new("timer", RECORD)], &[]),
        Method::new("RemoveTimer", IDENTIFIER, &[]),
        Method::new("StartTimer", IDENTIFIER, &[]),
        Method::new("PauseTimer", IDENTIFIER, &[]),
        Method::new("ResetTimer", IDENTIFIER, &[]),
    ],
    &[Signal::new(CHANGED, LISTS)],
    &[],
);

/// The object the service serves at [`PATH`]: [`DESCRIPTION`].
///
/// # Errors
///
/// `atomos-dbus`'s, were the description to break the grammars, which a
/// test holds it to.
pub fn object() -> Result<Object, atomos_dbus::description::Error> {
    Object::new(&[&DESCRIPTION])
}

/// A call of the interface, its arguments read.
#[derive(Debug, Clone, PartialEq)]
pub enum Call {
    /// `Get`.
    Get,
    /// `SetAlarm`: an alarm's record, new or edited.
    SetAlarm(Record),
    /// `RemoveAlarm`.
    RemoveAlarm(String),
    /// `SetAlarmActive`.
    SetAlarmActive(String, bool),
    /// `StopAlarm`.
    StopAlarm(String),
    /// `SnoozeAlarm`.
    SnoozeAlarm(String),
    /// `SetTimer`: a timer's record, new or edited.
    SetTimer(Record),
    /// `RemoveTimer`.
    RemoveTimer(String),
    /// `StartTimer`.
    StartTimer(String),
    /// `PauseTimer`.
    PauseTimer(String),
    /// `ResetTimer`.
    ResetTimer(String),
}

/// A call whose method the interface has not, or whose arguments are of
/// other types than it takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{method} is no method of the alarms, or takes other arguments")]
pub struct Mistyped {
    /// The method's name.
    pub method: &'static str,
}

impl Call {
    /// The method's name.
    #[must_use]
    pub fn method(&self) -> &'static str {
        match self {
            Self::Get => "Get",
            Self::SetAlarm(_) => "SetAlarm",
            Self::RemoveAlarm(_) => "RemoveAlarm",
            Self::SetAlarmActive(..) => "SetAlarmActive",
            Self::StopAlarm(_) => "StopAlarm",
            Self::SnoozeAlarm(_) => "SnoozeAlarm",
            Self::SetTimer(_) => "SetTimer",
            Self::RemoveTimer(_) => "RemoveTimer",
            Self::StartTimer(_) => "StartTimer",
            Self::PauseTimer(_) => "PauseTimer",
            Self::ResetTimer(_) => "ResetTimer",
        }
    }

    /// The call's arguments, of the method's types.
    #[must_use]
    pub fn arguments(&self) -> Vec<Value> {
        match self {
            Self::Get => Vec::new(),
            Self::SetAlarm(record) | Self::SetTimer(record) => vec![records::dictionary(record)],
            Self::SetAlarmActive(id, active) => vec![id.as_str().into(), (*active).into()],
            Self::RemoveAlarm(id)
            | Self::StopAlarm(id)
            | Self::SnoozeAlarm(id)
            | Self::RemoveTimer(id)
            | Self::StartTimer(id)
            | Self::PauseTimer(id)
            | Self::ResetTimer(id) => vec![id.as_str().into()],
        }
    }

    /// The message that asks the service named `destination` -- [`NAME`],
    /// or its unique name -- for the call.
    ///
    /// # Errors
    ///
    /// `atomos-dbus`'s, where `destination` is no bus name.
    pub fn message(&self, destination: &str) -> Result<Message, message::Error> {
        Message::method_call(PATH, self.method())?
            .with_interface(INTERFACE)?
            .with_destination(destination)?
            .with_body(self.arguments())
    }

    /// The call of `method` -- the method of [`DESCRIPTION`] a call named,
    /// as `atomos-dbus` hands it to the service -- with the arguments
    /// `body`.
    ///
    /// # Errors
    ///
    /// [`Mistyped`] where `method` is none of the interface's, or `body` is
    /// of other types than it takes: what `atomos-dbus` refuses before a
    /// call reaches the service.
    pub fn read(method: &Method, body: &[Value]) -> Result<Self, Mistyped> {
        let mistyped = Mistyped {
            method: method.name(),
        };
        let identifier = || match body {
            [Value::String(id)] => Ok(id.clone()),
            _ => Err(mistyped),
        };
        let record = || match body {
            [dictionary] => records::record_of(dictionary).ok_or(mistyped),
            _ => Err(mistyped),
        };
        Ok(match method.name() {
            "Get" if body.is_empty() => Self::Get,
            "SetAlarm" => Self::SetAlarm(record()?),
            "RemoveAlarm" => Self::RemoveAlarm(identifier()?),
            "SetAlarmActive" => match body {
                [Value::String(id), Value::Boolean(active)] => {
                    Self::SetAlarmActive(id.clone(), *active)
                }
                _ => return Err(mistyped),
            },
            "StopAlarm" => Self::StopAlarm(identifier()?),
            "SnoozeAlarm" => Self::SnoozeAlarm(identifier()?),
            "SetTimer" => Self::SetTimer(record()?),
            "RemoveTimer" => Self::RemoveTimer(identifier()?),
            "StartTimer" => Self::StartTimer(identifier()?),
            "PauseTimer" => Self::PauseTimer(identifier()?),
            "ResetTimer" => Self::ResetTimer(identifier()?),
            _ => return Err(mistyped),
        })
    }
}

/// `Get`'s answer and `Changed`'s arguments: every alarm's record, then
/// every timer's.
#[must_use]
pub fn lists(alarms: &[Record], timers: &[Record]) -> Vec<Value> {
    vec![records::written(alarms), records::written(timers)]
}

/// The signal `Changed`, saying `alarms` and `timers`.
///
/// # Errors
///
/// None the interface's own names make; `atomos-dbus`'s type for it.
pub fn changed(alarms: &[Record], timers: &[Record]) -> Result<Message, message::Error> {
    Message::signal(PATH, INTERFACE, CHANGED)?.with_body(lists(alarms, timers))
}

/// The alarms' and the timers' records `Get`'s answer or `Changed` says
/// in `body`; none where it is of another type than `aa{sv}aa{sv}`.
#[must_use]
pub fn said(body: &[Value]) -> Option<(Vec<Record>, Vec<Record>)> {
    match body {
        [alarms, timers]
            if alarms.type_of() == records::list_type()
                && timers.type_of() == records::list_type() =>
        {
            Some((records::read(alarms), records::read(timers)))
        }
        _ => None,
    }
}

/// Why the service refused a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No alarm or timer has the identifier.
    Unknown,
    /// The alarm to stop or snooze is not ringing.
    NotRinging,
    /// The service keeps as many as it may.
    Full,
    /// A record that is not an alarm or a timer.
    Malformed,
    /// The service could not carry the call out: its clocks could not be
    /// read.
    Failed,
}

impl Refusal {
    /// The D-Bus error's name.
    #[must_use]
    pub fn name(self) -> ReverseDomainName {
        match self {
            Self::Unknown => name!("Clocks", "Alarms", "Error", "Unknown"),
            Self::NotRinging => name!("Clocks", "Alarms", "Error", "NotRinging"),
            Self::Full => name!("Clocks", "Alarms", "Error", "Full"),
            Self::Malformed => name!("Clocks", "Alarms", "Error", "Malformed"),
            Self::Failed => name!("Clocks", "Alarms", "Error", "Failed"),
        }
    }

    /// The failure a call is answered with, saying `why`.
    #[must_use]
    pub fn failure(self, why: impl Into<String>) -> Failure {
        Failure::new(self.name(), why)
    }
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: GPL-3.0-or-later

//! The service's interface on the session bus, one definition for both of
//! its sides (CONTRIBUTING §5d rule 28): the service serves it, Clocks asks
//! it (decision 0138, rules R14.1).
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
//! A refusal is a D-Bus error of the interface's own names ([`Refusal`]),
//! never GLib's unmapped error of a quark.

use atomos_clocks_model::record::Record;
use glib::prelude::*;

use crate::records;

/// The service's name on the session bus.
pub const NAME: &str = "de.ts13.atomos.Clocks.Alarms";

/// The object the interface is served at.
pub const PATH: &str = "/de/ts13/atomos/Clocks/Alarms";

/// The interface's name.
pub const INTERFACE: &str = "de.ts13.atomos.Clocks.Alarms";

/// The signal that says every alarm and timer after a change.
pub const CHANGED: &str = "Changed";

/// The Clocks app's application identifier: its name on the session bus,
/// where it serves the freedesktop `org.freedesktop.Application` interface,
/// as every `GApplication` does, at [`CLOCKS_PATH`].
pub const CLOCKS: &str = "de.ts13.atomos.Clocks";

/// The object the Clocks app serves `org.freedesktop.Application` at: its
/// identifier as a path.
pub const CLOCKS_PATH: &str = "/de/ts13/atomos/Clocks";

/// The interface's introspection, as GDBus serves it.
pub const XML: &str = r#"<node>
  <interface name="de.ts13.atomos.Clocks.Alarms">
    <method name="Get">
      <arg name="alarms" type="aa{sv}" direction="out"/>
      <arg name="timers" type="aa{sv}" direction="out"/>
    </method>
    <method name="SetAlarm">
      <arg name="alarm" type="a{sv}" direction="in"/>
    </method>
    <method name="RemoveAlarm">
      <arg name="id" type="s" direction="in"/>
    </method>
    <method name="SetAlarmActive">
      <arg name="id" type="s" direction="in"/>
      <arg name="active" type="b" direction="in"/>
    </method>
    <method name="StopAlarm">
      <arg name="id" type="s" direction="in"/>
    </method>
    <method name="SnoozeAlarm">
      <arg name="id" type="s" direction="in"/>
    </method>
    <method name="SetTimer">
      <arg name="timer" type="a{sv}" direction="in"/>
    </method>
    <method name="RemoveTimer">
      <arg name="id" type="s" direction="in"/>
    </method>
    <method name="StartTimer">
      <arg name="id" type="s" direction="in"/>
    </method>
    <method name="PauseTimer">
      <arg name="id" type="s" direction="in"/>
    </method>
    <method name="ResetTimer">
      <arg name="id" type="s" direction="in"/>
    </method>
    <signal name="Changed">
      <arg name="alarms" type="aa{sv}"/>
      <arg name="timers" type="aa{sv}"/>
    </signal>
  </interface>
</node>"#;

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

    /// The call's arguments, as a tuple.
    #[must_use]
    pub fn parameters(&self) -> glib::Variant {
        match self {
            Self::Get => ().to_variant(),
            Self::SetAlarm(record) | Self::SetTimer(record) => {
                glib::Variant::tuple_from_iter([records::dictionary(record)])
            }
            Self::SetAlarmActive(id, active) => (id.as_str(), *active).to_variant(),
            Self::RemoveAlarm(id)
            | Self::StopAlarm(id)
            | Self::SnoozeAlarm(id)
            | Self::RemoveTimer(id)
            | Self::StartTimer(id)
            | Self::PauseTimer(id)
            | Self::ResetTimer(id) => (id.as_str(),).to_variant(),
        }
    }
}

impl gio::prelude::DBusMethodCall for Call {
    fn parse_call(
        _path: &str,
        interface: Option<&str>,
        method: &str,
        parameters: glib::Variant,
    ) -> Result<Self, glib::Error> {
        if interface.is_some_and(|name| name != INTERFACE) {
            return Err(refused(gio::DBusError::UnknownInterface, interface));
        }
        let identifier = || {
            parameters
                .get::<(String,)>()
                .map(|(id,)| id)
                .ok_or_else(|| mistyped(method))
        };
        let record = || {
            parameters
                .try_child_value(0)
                .and_then(|dictionary| records::record_of(&dictionary))
                .ok_or_else(|| mistyped(method))
        };
        Ok(match method {
            "Get" => Self::Get,
            "SetAlarm" => Self::SetAlarm(record()?),
            "RemoveAlarm" => Self::RemoveAlarm(identifier()?),
            "SetAlarmActive" => {
                let (id, active) = parameters
                    .get::<(String, bool)>()
                    .ok_or_else(|| mistyped(method))?;
                Self::SetAlarmActive(id, active)
            }
            "StopAlarm" => Self::StopAlarm(identifier()?),
            "SnoozeAlarm" => Self::SnoozeAlarm(identifier()?),
            "SetTimer" => Self::SetTimer(record()?),
            "RemoveTimer" => Self::RemoveTimer(identifier()?),
            "StartTimer" => Self::StartTimer(identifier()?),
            "PauseTimer" => Self::PauseTimer(identifier()?),
            "ResetTimer" => Self::ResetTimer(identifier()?),
            _ => return Err(refused(gio::DBusError::UnknownMethod, Some(method))),
        })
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
    pub fn word(self) -> &'static str {
        match self {
            Self::Unknown => "de.ts13.atomos.Clocks.Alarms.Error.Unknown",
            Self::NotRinging => "de.ts13.atomos.Clocks.Alarms.Error.NotRinging",
            Self::Full => "de.ts13.atomos.Clocks.Alarms.Error.Full",
            Self::Malformed => "de.ts13.atomos.Clocks.Alarms.Error.Malformed",
            Self::Failed => "de.ts13.atomos.Clocks.Alarms.Error.Failed",
        }
    }
}

/// The error of arguments of another type than the method takes.
fn mistyped(method: &str) -> glib::Error {
    glib::Error::new(
        gio::DBusError::InvalidArgs,
        &format!("{method} takes other arguments"),
    )
}

/// The interface's description, as GDBus registers it: [`XML`] read.
///
/// # Errors
///
/// GLib's error of an introspection that does not read, or names no
/// interface [`INTERFACE`] -- which a test holds [`XML`] to.
pub fn info() -> Result<gio::DBusInterfaceInfo, glib::Error> {
    info_of(XML)
}

/// The interface [`INTERFACE`] an introspection describes.
fn info_of(xml: &str) -> Result<gio::DBusInterfaceInfo, glib::Error> {
    gio::DBusNodeInfo::for_xml(xml)?
        .lookup_interface(INTERFACE)
        .ok_or_else(|| {
            glib::Error::new(
                gio::DBusError::UnknownInterface,
                &format!("the introspection names no {INTERFACE}"),
            )
        })
}

/// The error of an interface or method the service does not have.
fn refused(kind: gio::DBusError, name: Option<&str>) -> glib::Error {
    glib::Error::new(kind, &format!("{} is not served here", name.unwrap_or("")))
}

#[cfg(test)]
mod tests {
    use atomos_clocks_model::record::Value;
    use gio::prelude::DBusMethodCall as _;
    use glib::prelude::*;

    use super::{CLOCKS, CLOCKS_PATH, Call, INTERFACE, Refusal, XML};

    /// Every call, with arguments.
    fn calls() -> Vec<Call> {
        let record = vec![("name".to_owned(), Value::Text("Tea".to_owned()))];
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

    /// The types of a method's arguments in, as the introspection lists
    /// them, joined.
    fn arguments_in(method: &str) -> String {
        let start = XML
            .find(&format!("<method name=\"{method}\">"))
            .unwrap_or_else(|| panic!("{method} is in the introspection"));
        let block = &XML[start..];
        let block = &block[..block.find("</method>").unwrap_or(block.len())];
        block
            .lines()
            .filter(|line| line.contains("direction=\"in\""))
            .filter_map(|line| line.split("type=\"").nth(1)?.split('"').next())
            .collect()
    }

    #[test]
    fn the_clocks_are_reached_at_the_path_gio_makes_of_their_identifier() {
        // GApplication serves org.freedesktop.Application at its identifier
        // made a path: each dot a slash.
        assert_eq!(CLOCKS_PATH, format!("/{}", CLOCKS.replace('.', "/")));
        assert!(gio::Application::id_is_valid(CLOCKS));
    }

    #[test]
    fn every_call_is_a_method_of_the_introspection_and_reads_back_whole() {
        let node = gio::DBusNodeInfo::for_xml(XML)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        let interface = node
            .lookup_interface(INTERFACE)
            .unwrap_or_else(|| panic!("the introspection names {INTERFACE}"));
        let calls = calls();
        assert_eq!(
            XML.matches("<method name=").count(),
            calls.len(),
            "one call per method, and no method without its call"
        );
        for call in calls {
            assert!(
                interface.lookup_method(call.method()).is_some(),
                "{} is in the introspection",
                call.method()
            );
            let wanted = arguments_in(call.method());
            let parameters = call.parameters();
            assert_eq!(
                parameters.type_().as_str(),
                format!("({wanted})"),
                "{}",
                call.method()
            );
            let read = Call::parse_call("/", Some(INTERFACE), call.method(), parameters)
                .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
            assert_eq!(read, call);
        }
        assert!(interface.lookup_signal("Changed").is_some());
    }

    #[test]
    fn a_call_of_another_interface_method_or_type_is_refused() {
        let other = Call::parse_call("/", Some("org.example.Other"), "Get", ().to_variant());
        assert!(
            other
                .as_ref()
                .is_err_and(|error| error.matches(gio::DBusError::UnknownInterface)),
            "{other:?}"
        );
        let unknown = Call::parse_call("/", None, "Explode", ().to_variant());
        assert!(
            unknown
                .as_ref()
                .is_err_and(|error| error.matches(gio::DBusError::UnknownMethod)),
            "{unknown:?}"
        );
        for method in [
            "SetAlarm",
            "RemoveAlarm",
            "SetAlarmActive",
            "StopAlarm",
            "SnoozeAlarm",
            "SetTimer",
            "RemoveTimer",
            "StartTimer",
            "PauseTimer",
            "ResetTimer",
        ] {
            let wrong = Call::parse_call("/", Some(INTERFACE), method, (7_i32,).to_variant());
            assert!(
                wrong
                    .as_ref()
                    .is_err_and(|error| error.matches(gio::DBusError::InvalidArgs)),
                "{method}: {wrong:?}"
            );
        }
    }

    #[test]
    fn the_introspection_reads_and_one_without_the_interface_is_refused() {
        assert!(super::info().is_ok());
        let without = super::info_of("<node><interface name=\"org.example.Other\"/></node>");
        assert!(
            without
                .as_ref()
                .is_err_and(|error| error.matches(gio::DBusError::UnknownInterface)),
            "{without:?}"
        );
        assert!(super::info_of("<node").is_err(), "no XML at all");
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
            assert!(
                refusal
                    .word()
                    .starts_with("de.ts13.atomos.Clocks.Alarms.Error."),
                "{refusal:?}"
            );
            assert!(gio::dbus_is_error_name(refusal.word()));
        }
    }
}

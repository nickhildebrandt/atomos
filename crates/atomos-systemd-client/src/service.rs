// SPDX-License-Identifier: Apache-2.0

//! A service's own interface: the properties atomos reads of it -- a
//! property of its resource control by the name its caller gives
//! ([`resource`]) among them -- and the change of them that says its main
//! process ended.

use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::PROPERTIES;
use atomos_dbus::value::Value;

use crate::call::{Call, Error, Property, get};
use crate::interface::SERVICE;
use crate::manager::Instance;
use crate::timer::microseconds;
use crate::unit::{UnitPath, text};

/// How long it may run before the manager stops it (`RuntimeMaxUSec`), in
/// microseconds: `u64::MAX` where it may run for ever.
pub const RUNTIME_MAX: Property<u64> = Property::new(SERVICE, "RuntimeMaxUSec", microseconds);

/// The process ID of its main process (`MainPID`): 0 where none runs.
pub const MAIN_PID: Property<u32> = Property::new(SERVICE, "MainPID", Value::uint32);

/// Its control group, below the root of the hierarchy (`ControlGroup`):
/// empty where it has none, as while it waits for its restart.
pub const CONTROL_GROUP: Property<String> = Property::new(SERVICE, "ControlGroup", text);

/// The slice its control group is placed in (`Slice`): `system.slice`
/// where its file names none.
pub const SLICE: Property<String> = Property::new(SERVICE, "Slice", text);

/// The kernel's out-of-memory weight its processes start at
/// (`OOMScoreAdjust`, `oom_score_adj` of proc(5)): -1000 to 1000.
pub const OOM_SCORE_ADJUST: Property<i32> = Property::new(SERVICE, "OOMScoreAdjust", Value::int32);

/// What the manager does where the kernel's killer ended one of its
/// processes (`OOMPolicy`): `continue`, `stop` or `kill`.
pub const OOM_POLICY: Property<String> = Property::new(SERVICE, "OOMPolicy", text);

/// How its last run ended (`Result`): `success`, or what failed --
/// `exit-code`, `signal`, `timeout`, `start-limit-hit`, ...
pub const RESULT: Property<String> = Property::new(SERVICE, "Result", text);

/// How its main process last ended (`ExecMainCode`): `waitid(2)`'s
/// `si_code`, `CLD_EXITED` or the signal's.
pub const EXEC_MAIN_CODE: Property<i32> = Property::new(SERVICE, "ExecMainCode", Value::int32);

/// The status its main process last ended with (`ExecMainStatus`): its
/// exit status, or the signal's number.
pub const EXEC_MAIN_STATUS: Property<i32> = Property::new(SERVICE, "ExecMainStatus", Value::int32);

/// How often the manager started it again by its `Restart=` since it last
/// set the count to nought (`NRestarts`): a start asked for by hand adds
/// none, and the count is nought when the machine starts and after
/// `systemctl reset-failed` (systemctl(1)).
pub const N_RESTARTS: Property<u32> = Property::new(SERVICE, "NRestarts", Value::uint32);

/// When its main process last started, in microseconds of the monotonic
/// clock since the machine started (`ExecMainStartTimestampMonotonic`); 0
/// where none has started in this boot.
pub const EXEC_MAIN_START_MONOTONIC: Property<u64> =
    Property::new(SERVICE, "ExecMainStartTimestampMonotonic", microseconds);

/// The call that asks the service at `unit` of the manager `to` for the
/// property `name` of its resource control that systemd says as an
/// unsigned number of 64 bits (`t`, `systemd.resource-control(5)`): a
/// weight, a bound, a count -- `CPUWeight`, `MemoryMax`, `TasksMax` --
/// named by its caller, so that a claim states the property it holds a
/// unit to as data. systemd says `u64::MAX` where the unit sets none, or
/// sets it `infinity`; a property of another type is an answer of another
/// shape ([`Error::Unexpected`]).
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made.
pub fn resource(to: Instance<'_>, unit: &UnitPath, name: &str) -> Result<Call<u64>, Error> {
    // A `t` is read as the microseconds are: the one reader of the type.
    get(to, unit.as_ref(), SERVICE, name, microseconds)
}

/// The rule of the changes to the service interface of the unit at `unit`,
/// sent by the manager `from`: those of one service alone, so that no
/// other unit's change wakes whoever listens.
///
/// # Errors
///
/// [`Error::Rule`]: never, for a unit's object and the names an
/// [`Instance`] has.
pub fn changes(from: Instance<'_>, unit: &UnitPath) -> Result<MatchRule, Error> {
    Ok(MatchRule::new()
        .kind(Kind::Signal)
        .sender(from.name())
        .and_then(|rule| rule.interface(PROPERTIES.word()))
        .and_then(|rule| rule.member("PropertiesChanged"))
        .and_then(|rule| rule.path(unit.as_ref()))
        .and_then(|rule| rule.argument(0, SERVICE))?)
}

/// A service's main process ended, as the manager says it the moment it
/// does -- `MainPID` 0, `ExecMainCode` not -- while other processes may
/// keep the unit running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MainEnded {
    /// The service's object.
    pub unit: UnitPath,
    /// `waitid(2)`'s code.
    pub code: i32,
    /// Its status.
    pub status: i32,
}

impl MainEnded {
    /// The end `message` says, where it is the manager's
    /// `PropertiesChanged` of a service's interface sent by `manager`, its
    /// unique name, and says the main process ended.
    #[must_use]
    pub fn read(message: &Message, manager: &str) -> Option<Self> {
        Self::told(message).filter(|_| message.sender().is_some_and(|sender| *sender == manager))
    }

    /// The end `message` says, where it is a `PropertiesChanged` of a
    /// service's interface and says the main process ended, whoever sent
    /// it: what a connection to the manager alone reads -- its private
    /// socket ([`crate::manager::PRIVATE_SOCKET`]), where nothing but the manager
    /// speaks and no message carries a sender. On a bus, [`MainEnded::read`].
    #[must_use]
    pub fn told(message: &Message) -> Option<Self> {
        let changed = message.kind() == Kind::Signal
            && message
                .interface()
                .is_some_and(|interface| *interface == PROPERTIES)
            && message
                .member()
                .is_some_and(|member| *member == "PropertiesChanged");
        let unit = message
            .path()
            .filter(|_| changed)
            .and_then(|path| UnitPath::read(path))?;
        let body = message.body().ok()?;
        let [interface, properties, ..] = body else {
            return None;
        };
        let properties = properties
            .array()
            .filter(|_| interface.string() == Some(SERVICE))?;
        let value = |name: &str| properties.entry(name).and_then(Value::variant);
        let main = value("MainPID").and_then(Value::uint32)?;
        let code = value("ExecMainCode").and_then(Value::int32)?;
        let status = value("ExecMainStatus").and_then(Value::int32)?;
        (main == 0 && code != 0).then_some(Self { unit, code, status })
    }
}

#[cfg(test)]
mod tests {
    use atomos_dbus::value::Value;

    use super::{SLICE, resource};
    use crate::manager::Instance;
    use crate::unit::UnitPath;

    /// Technique: example. Oracle: specification,
    /// `org.freedesktop.systemd1(5)` -- a service's resource control and its
    /// slice are properties of the service's own interface, asked by
    /// `org.freedesktop.DBus.Properties.Get` at the unit's object.
    #[test]
    fn a_resource_named_by_its_caller_is_asked_as_a_constant_property_is() {
        let unit = UnitPath::of("web.service");
        let named = resource(Instance::System, &unit, "CPUWeight").expect("a call");
        let constant = SLICE.of(Instance::System, &unit).expect("a call");
        for (message, property) in [
            (named.message(), "CPUWeight"),
            (constant.message(), "Slice"),
        ] {
            assert_eq!(
                message.path().map(ToString::to_string).as_deref(),
                Some("/org/freedesktop/systemd1/unit/web_2eservice")
            );
            assert_eq!(
                message.interface().map(ToString::to_string).as_deref(),
                Some("org.freedesktop.DBus.Properties")
            );
            assert_eq!(
                message.member().map(ToString::to_string).as_deref(),
                Some("Get")
            );
            assert_eq!(
                message.destination().map(ToString::to_string).as_deref(),
                Some("org.freedesktop.systemd1")
            );
            assert_eq!(
                message.body().expect("its body"),
                [
                    Value::from("org.freedesktop.systemd1.Service"),
                    Value::from(property)
                ]
            );
        }
    }
}

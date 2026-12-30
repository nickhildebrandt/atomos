// SPDX-License-Identifier: Apache-2.0

//! A service's own interface: the properties atomos reads of it, and the
//! change of them that says its main process ended.

use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::PROPERTIES;
use atomos_dbus::value::Value;

use crate::call::{Error, Property};
use crate::interface::SERVICE;
use crate::manager::Instance;
use crate::timer::microseconds;
use crate::unit::{UnitPath, text};

/// How long it may run before the manager stops it (`RuntimeMaxUSec`), in
/// microseconds: `u64::MAX` where it may run for ever.
pub const RUNTIME_MAX: Property<u64> = Property::new(SERVICE, "RuntimeMaxUSec", microseconds);

/// The process ID of its main process (`MainPID`): 0 where none runs.
pub const MAIN_PID: Property<u32> = Property::new(SERVICE, "MainPID", Value::uint32);

/// Its control group, below the root of the hierarchy (`ControlGroup`).
pub const CONTROL_GROUP: Property<String> = Property::new(SERVICE, "ControlGroup", text);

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

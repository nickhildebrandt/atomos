// SPDX-License-Identifier: Apache-2.0

//! systemd's names on the bus, as `org.freedesktop.systemd1(5)` gives
//! them: private to the crate, so that nothing else in atomos declares
//! them.

use atomos_namespace::{ReverseDomainName, Standard};

/// The name systemd's manager holds on the bus.
pub(crate) const NAME: &str = "org.freedesktop.systemd1";

/// The manager's object.
pub(crate) const PATH: &str = "/org/freedesktop/systemd1";

/// The object path every unit's object is under, at its name escaped.
pub(crate) const UNITS: &str = "/org/freedesktop/systemd1/unit";

/// The manager's interface.
pub(crate) const MANAGER: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.Manager");

/// The interface of every unit's object.
pub(crate) const UNIT: &str = "org.freedesktop.systemd1.Unit";

/// The interface of every unit's object, as a call names it.
pub(crate) const UNIT_INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, UNIT);

/// The interface of a service's object.
pub(crate) const SERVICE: &str = "org.freedesktop.systemd1.Service";

/// The interface of a timer's object.
pub(crate) const TIMER: &str = "org.freedesktop.systemd1.Timer";

/// The interface of a slice's object.
pub(crate) const SLICE: &str = "org.freedesktop.systemd1.Slice";

/// systemd's error for a unit it does not have loaded, or cannot find.
pub(crate) const NO_SUCH_UNIT: &str = "org.freedesktop.systemd1.NoSuchUnit";

/// The bus's error for a call the callee refuses to its caller: what
/// systemd answers a caller its policy does not let call.
pub(crate) const ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";

/// The bus's error for a call that needs an authorisation the caller would
/// have to be asked for, and did not allow to be asked.
pub(crate) const INTERACTIVE_AUTHORIZATION_REQUIRED: &str =
    "org.freedesktop.DBus.Error.InteractiveAuthorizationRequired";

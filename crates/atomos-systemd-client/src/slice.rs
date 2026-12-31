// SPDX-License-Identifier: Apache-2.0

//! A slice's own interface: a property of its resource control by the
//! name its caller gives ([`resource`]).

use crate::call::{Call, Error, get};
use crate::interface::SLICE;
use crate::manager::Instance;
use crate::timer::microseconds;
use crate::unit::UnitPath;

/// The call that asks the slice at `unit` of the manager `to` for the
/// property `name` of its resource control that systemd says as an
/// unsigned number of 64 bits (`t`, `systemd.resource-control(5)`): a
/// floor, a bound, a count -- `MemoryMin`, `MemoryMax`, `TasksMax` --
/// named by its caller, as a service's is
/// ([`crate::service::resource`]). systemd says `u64::MAX` where the slice
/// bounds nothing, or is bounded `infinity`; a property of another type is
/// an answer of another shape ([`Error::Unexpected`]).
///
/// # Errors
///
/// [`Error::Message`] where the message cannot be made.
pub fn resource(to: Instance<'_>, unit: &UnitPath, name: &str) -> Result<Call<u64>, Error> {
    // A `t` is read as the microseconds are: the one reader of the type.
    get(to, unit.as_ref(), SLICE, name, microseconds)
}

#[cfg(test)]
mod tests {
    use atomos_dbus::value::Value;

    use super::resource;
    use crate::manager::Instance;
    use crate::unit::UnitPath;

    /// Technique: example. Oracle: specification,
    /// `org.freedesktop.systemd1(5)` -- a slice's resource control is a
    /// property of the slice's own interface, asked by
    /// `org.freedesktop.DBus.Properties.Get` at the unit's object.
    #[test]
    fn a_slice_s_resource_is_asked_of_the_slice_s_own_interface() {
        let unit = UnitPath::of("workload.slice");
        let call = resource(Instance::System, &unit, "MemoryMax").expect("a call");
        let message = call.message();
        assert_eq!(
            message.path().map(ToString::to_string).as_deref(),
            Some("/org/freedesktop/systemd1/unit/workload_2eslice")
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
                Value::from("org.freedesktop.systemd1.Slice"),
                Value::from("MemoryMax")
            ]
        );
    }
}

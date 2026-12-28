// SPDX-License-Identifier: Apache-2.0

//! A timer's own interface: the properties of its next and its last
//! elapse, and how its last ended.

use atomos_dbus::value::Value;

use crate::call::Property;
use crate::interface::TIMER;
use crate::unit::text;

/// When it next elapses on the wall clock, in microseconds since the
/// epoch (`NextElapseUSecRealtime`); 0 where no calendar time is next.
pub const NEXT_ELAPSE_REALTIME: Property<u64> =
    Property::new(TIMER, "NextElapseUSecRealtime", microseconds);

/// When it last elapsed on the wall clock, in microseconds since the epoch
/// (`LastTriggerUSec`); 0 where it never did.
pub const LAST_TRIGGER: Property<u64> = Property::new(TIMER, "LastTriggerUSec", microseconds);

/// How its last elapse ended (`Result`): `success`, or what failed.
pub const RESULT: Property<String> = Property::new(TIMER, "Result", text);

/// `value` as microseconds, `t`.
pub(crate) const fn microseconds(value: &Value) -> Option<u64> {
    match value {
        Value::Uint64(microseconds) => Some(*microseconds),
        _ => None,
    }
}

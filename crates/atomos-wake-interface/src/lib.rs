// SPDX-License-Identifier: Apache-2.0

//! The interface between the broker that wakes a suspended machine,
//! `atomos-wake`, and a person's alarm service, `atomos-clocks-alarms`
//! (decision 0138): where the broker listens, which unit may ask it, and
//! the request and the answer ([`protocol`]) -- held once, so that neither
//! program links the other's library and the two cannot write the eight
//! bytes two ways (CONTRIBUTING §5d rule 4).
//!
//! The units the desktop writes (`atomos-modules`) take the socket's place
//! and the alarm service's unit from here too, so that the socket systemd
//! listens on, the one the service connects to and the unit the broker
//! answers are each one constant.
//!
//! ```
//! use std::time::Duration;
//!
//! use atomos_wake_interface::protocol::{Answer, Request, read};
//!
//! // A wake three seconds and seven nanoseconds after the boot, asked and
//! // read back; the broker answers it with one byte.
//! let record = Request::Wake(Duration::new(3, 7)).encoded();
//! assert_eq!(read(&record), Ok(Request::Wake(Duration::new(3, 7))));
//! assert_eq!(Answer::read(0), Some(Answer::Held));
//! ```

#![forbid(unsafe_code)]

pub mod protocol;

/// Where the broker listens: systemd's socket, `atomos-wake.socket`, and
/// the one place a person's alarm service connects to.
pub const SOCKET: &str = "/run/atomos-wake/socket";

/// The alarm service's unit's name, written once for [`UNIT`] and
/// [`SERVICE`].
macro_rules! alarm_unit {
    () => {
        "atomos-clocks-alarms"
    };
}

/// The alarm service's unit's name, as the desktop writes the unit.
pub const UNIT: &str = alarm_unit!();

/// The one unit of a person's own service manager the broker answers: the
/// alarm service's.
pub const SERVICE: &str = concat!(alarm_unit!(), ".service");

/// The slice of the person's service manager the alarm service runs in:
/// the desktop's infrastructure (rulebook R22.46).
pub const SLICE: &str = "session.slice";

#[cfg(test)]
mod tests {
    use super::{SERVICE, SLICE, SOCKET, UNIT};

    /// Verifies: REQ-PERM-266, REQ-PERM-68, R22.46. Technique: example. Oracle:
    /// specification, decision 0138 and the rulebook: the broker listens at
    /// its socket of systemd's and answers the alarm service's unit in the
    /// desktop's slice alone.
    #[test]
    fn the_broker_listens_where_the_decision_says_and_answers_the_alarm_service() {
        assert_eq!(SOCKET, "/run/atomos-wake/socket");
        assert_eq!(UNIT, "atomos-clocks-alarms");
        assert_eq!(SERVICE, "atomos-clocks-alarms.service");
        assert_eq!(SLICE, "session.slice");
    }
}

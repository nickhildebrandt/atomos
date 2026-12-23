// SPDX-License-Identifier: Apache-2.0

//! What a unit may do with the clock (decision 0207): the reading of the
//! kernel's discipline a service is granted, and why the baseline's
//! `ProtectClock=` is left out of a unit that sets, wakes by or reads it.

use super::{Capability, Service};

/// What a service may do with the kernel's discipline of the clock --
/// whether the clock is synchronised, its maximum error, its frequency
/// correction -- short of setting it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockAccess {
    /// Nothing: the baseline's `ProtectClock=yes`, which refuses every call
    /// of `@clock`, a reading among them.
    Closed,
    /// Read it: `adjtimex(2)` asked to change nothing, a call of `@clock`,
    /// which `@system-service` leaves out and `ProtectClock=` refuses
    /// whatever it asks. Its unit allows the calls and is written without
    /// `ProtectClock=`; with no `CAP_SYS_TIME` in its bounding set the
    /// kernel refuses every change it could ask. A positive act, as a
    /// capability is.
    Read,
}

/// Why the baseline's `ProtectClock=` is left out of `service`'s unit, if
/// it is: it takes `CAP_SYS_TIME` and `CAP_WAKE_ALARM` out of the bounding
/// set again and refuses every call of `@clock` -- what a unit granted one
/// of them, or the reading of the clock's discipline, is for.
pub(super) fn protect_clock_left_out(service: &Service) -> Option<&'static str> {
    if service.capabilities.contains(&Capability::SetClock) {
        // The real-time clock's device stays behind DevicePolicy=closed --
        // the kernel writes it itself, every eleven minutes, while the clock
        // is synchronised.
        Some(
            "setting the clock is what this unit is for; the real-time clock's device stays \
             closed to it.",
        )
    } else if service.capabilities.contains(&Capability::WakeAlarm) {
        // What else it does holds without it: the calls that set the clock
        // are outside @system-service, the real-time clock's device behind
        // DevicePolicy=closed, and CAP_SYS_TIME outside the bounding set.
        Some(
            "it would take CAP_WAKE_ALARM away again; the clock's calls and device stay closed \
             to it.",
        )
    } else if service.clock == ClockAccess::Read {
        // The capability a change takes stays outside the bounding set.
        Some(
            "it reads the kernel's discipline of the clock, which ProtectClock= refuses; \
             without CAP_SYS_TIME the kernel refuses every change.",
        )
    } else {
        None
    }
}

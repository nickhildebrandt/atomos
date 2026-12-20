// SPDX-License-Identifier: GPL-3.0-or-later

//! Alarms as the tests make them.

use atomos_clocks_model::alarm::{Alarm, new_id};
use atomos_clocks_model::weekdays::Weekdays;

/// An alarm at a time on days, with an identifier of its own.
pub(crate) fn alarm_at(hour: u8, minute: u8, days: Weekdays) -> Alarm {
    let mut alarm = Alarm::new(new_id(), hour, minute);
    alarm.days = days;
    alarm
}

// SPDX-License-Identifier: Apache-2.0

//! The locale's calendar: the day its weeks start on, as the C library
//! holds it and GTK and gnome-shell read it -- `_NL_TIME_FIRST_WEEKDAY`
//! counted from `_NL_TIME_WEEK_1STDAY` (`gtkcalendar.c`,
//! `shell_util_get_week_start`) -- read once for the program by
//! `atomos-textdomain` (decision 0331).

use atomos_textdomain::Weekday;

/// The day the locale's weeks start on in a calendar: Monday in Germany,
/// Sunday in the United States, Saturday in Egypt.
#[must_use]
pub fn first_weekday() -> Weekday {
    crate::conventions::read().first_weekday
}

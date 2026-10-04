// SPDX-License-Identifier: Apache-2.0

//! A moment, written down for a person or for a record.
//!
//! In UTC, always: a build machine's time zone is a property of the machine,
//! and a manifest that said "14:00" without saying where would be a record
//! nobody can compare with another one.

use std::time::{SystemTime, UNIX_EPOCH};

/// As a person reads it in a warning: `2024-02-29 12:00 UTC`.
pub(crate) fn readable(moment: SystemTime) -> String {
    let (year, month, day, hour, minute, _) = parts(moment);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02} UTC")
}

/// As a record keeps it: RFC 3339, `2024-02-29T12:00:00Z`.
pub(crate) fn recorded(moment: SystemTime) -> String {
    let (year, month, day, hour, minute, second) = parts(moment);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// The calendar parts of a moment. Before 1970 is 1970: nothing this project
/// records happened then.
fn parts(moment: SystemTime) -> (u64, u64, u64, u64, u64, u64) {
    let seconds = moment
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    let (year, month, day) = civil(days);
    (year, month, day, rest / 3600, rest % 3600 / 60, rest % 60)
}

/// Days since 1970-01-01 as a calendar date, by Howard Hinnant's algorithm.
fn civil(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/utils.vala`; ported to Rust, the radix handed in.
//!
//! How far a place's clock is from the local one:
//! `get_time_difference_message` of `src/utils.vala:54-83`.
//!
//! The difference is written in hours: whole as `%.0f`, a half as `%.1f`,
//! anything else -- a quarter of an hour, as Kathmandu's and the Chatham
//! Islands' offsets have -- as `%.2f`, in the locale's radix. The plural's
//! count is the whole hours, the difference truncated, as upstream's
//! `((int) diff).abs ()` counts it.

use crate::text::{CURRENT_TIMEZONE, HOURS_AHEAD, HOURS_BEHIND, Text};

/// The seconds of an hour.
const HOUR: i64 = 3600;

/// The difference between the local clock and a place's, in seconds: the
/// local offset minus the place's, so that a positive difference is a place
/// behind.
#[must_use]
pub fn time_difference(seconds: i64, radix: char) -> Text {
    if seconds == 0 {
        return Text::of(CURRENT_TIMEZONE);
    }
    let whole = seconds / HOUR;
    let message = if seconds > 0 {
        HOURS_BEHIND
    } else {
        HOURS_AHEAD
    };
    Text::counted(
        message,
        whole.unsigned_abs(),
        vec![Text::Literal(hours(seconds.unsigned_abs(), radix))],
    )
}

/// The hours of a difference written as upstream writes them: no fraction
/// where they are whole, one digit where they are a half, two otherwise.
fn hours(seconds: u64, radix: char) -> String {
    let rest = seconds % HOUR.unsigned_abs();
    let text = if rest == 0 {
        (seconds / HOUR.unsigned_abs()).to_string()
    } else {
        // The hours as the double upstream divides, written as printf
        // writes it: Rust's formatting, like glibc's, rounds the double's
        // exact value, so a hundredth that looks like a tie (18 seconds)
        // goes the way its binary value lies.
        #[expect(
            clippy::cast_precision_loss,
            reason = "the double is upstream's own; an offset's seconds are far below 2^53"
        )]
        let hours = seconds as f64 / 3600.0;
        if rest == 1800 {
            format!("{hours:.1}")
        } else {
            format!("{hours:.2}")
        }
    };
    text.replace('.', &radix.to_string())
}

#[cfg(test)]
mod tests {
    use super::{hours, time_difference};

    #[test]
    fn the_local_offset_is_the_current_timezone() {
        assert_eq!(time_difference(0, '.').to_string(), "Current timezone");
    }

    #[test]
    fn a_place_behind_and_ahead_is_said_in_hours() {
        assert_eq!(time_difference(3600, '.').to_string(), "1 hour behind");
        assert_eq!(time_difference(-7200, '.').to_string(), "2 hours ahead");
        assert_eq!(
            time_difference(-1800, '.').to_string(),
            "0.5 hours ahead",
            "half an hour counts as no whole hour"
        );
        assert_eq!(
            time_difference(-20_700, ',').to_string(),
            "5,75 hours ahead"
        );
    }

    #[test]
    fn hours_are_written_with_upstream_s_precision() {
        assert_eq!(hours(7200, '.'), "2");
        assert_eq!(hours(5400, '.'), "1.5");
        assert_eq!(hours(45_900, '.'), "12.75");
        assert_eq!(hours(4800, '.'), "1.33", "an hour and twenty minutes");
        assert_eq!(hours(6000, '.'), "1.67", "rounded up");
        assert_eq!(hours(18, '.'), "0.01", "0.005 is a little more as a double");
        assert_eq!(hours(54, '.'), "0.01", "0.015 is a little less as a double");
        assert_eq!(hours(1, '.'), "0.00");
    }
}

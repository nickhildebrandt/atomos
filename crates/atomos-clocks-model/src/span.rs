// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/utils.vala`, `src/cutils.c`; ported to Rust without ICU, each
//! unit a counted catalogue phrase joined by a list pattern.
//!
//! The time until an alarm rings, as the "Alarm set for %s from now" toast
//! says it: `ceil_time_span` of `src/utils.vala:85-90` and
//! `clocks_cutils_format_time_span` of `src/cutils.c:115-137`, without ICU
//! (the porting specification, section 2.5).
//!
//! Upstream rounds the span up to the whole minute (`alarm-face.vala:149`)
//! and hands ICU the skeleton `unit/day-and-hour-and-minute
//! unit-width-full-name`, which writes each unit that is not zero as a whole
//! phrase and joins them as the locale lists units: "1 day, 2 hours, 5
//! minutes" in English. Here each unit is a counted phrase of upstream
//! 49.0's catalogue ("%s day", "%s hour", "%s minute", translated in every
//! language 49 shipped), and two or three are joined by a list pattern
//! whose order the translator owns -- never a sentence of translated pieces.
//!
//! A zero span, which upstream never shows (an alarm's ring time is after
//! the moment it is set), would have handed ICU an empty unit, which it
//! refuses, and the toast would have said "(null)". Here it is "0 minutes":
//! the minute phrase counted zero.

use atomos_gettext::Message;
use jiff::SignedDuration;

use crate::text::{DAYS, HOURS, MINUTES, THREE_UNITS, TWO_UNITS, Text};

/// The nanoseconds of a minute.
const MINUTE: u128 = 60_000_000_000;

/// The span, its sign dropped and rounded up to the whole minute, as days,
/// hours and minutes.
#[must_use]
pub fn until(span: SignedDuration) -> Text {
    let nanoseconds = span.as_nanos().unsigned_abs();
    let minutes = nanoseconds.div_ceil(MINUTE);
    let units = [
        (DAYS, minutes / 1440),
        (HOURS, minutes / 60 % 24),
        (MINUTES, minutes % 60),
    ];
    let mut phrases: Vec<Text> = units
        .into_iter()
        .filter(|(_, count)| *count > 0)
        .map(|(message, count)| phrase(message, count))
        .collect();
    match phrases.len() {
        0 => phrase(MINUTES, 0),
        1 => phrases.remove(0),
        2 => Text::with(TWO_UNITS, phrases),
        _ => Text::with(THREE_UNITS, phrases),
    }
}

/// A unit's phrase: its message counted, the count its value.
fn phrase(message: Message, count: u128) -> Text {
    let count = u64::try_from(count).unwrap_or(u64::MAX);
    Text::counted(message, count, vec![Text::Literal(count.to_string())])
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;

    use super::{phrase, until};
    use crate::text::DAYS;

    /// A span of seconds.
    fn seconds(count: i64) -> SignedDuration {
        SignedDuration::from_secs(count)
    }

    #[test]
    fn a_span_is_rounded_up_to_the_minute() {
        assert_eq!(until(seconds(1)).to_string(), "1 minute");
        assert_eq!(until(seconds(60)).to_string(), "1 minute");
        assert_eq!(until(seconds(61)).to_string(), "2 minutes");
        assert_eq!(until(SignedDuration::new(0, 1)).to_string(), "1 minute");
    }

    #[test]
    fn units_are_joined_as_a_list() {
        assert_eq!(
            until(seconds(93_900)).to_string(),
            "1 day, 2 hours, 5 minutes"
        );
        assert_eq!(until(seconds(7_260)).to_string(), "2 hours, 1 minute");
        assert_eq!(until(seconds(172_800)).to_string(), "2 days");
    }

    #[test]
    fn a_zero_span_is_no_minutes() {
        assert_eq!(until(SignedDuration::ZERO).to_string(), "0 minutes");
    }

    #[test]
    fn a_negative_span_is_said_by_its_length() {
        assert_eq!(until(seconds(-3_600)).to_string(), "1 hour");
    }

    #[test]
    fn a_count_beyond_sixty_four_bits_is_the_largest() {
        assert_eq!(
            phrase(DAYS, u128::MAX).to_string(),
            format!("{} days", u64::MAX)
        );
    }
}

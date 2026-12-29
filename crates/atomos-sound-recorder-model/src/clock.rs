// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `vocalis`: `src/utils.ts`; ported to Rust, the hours counting on and the tenths one
//! digit.
//!
//! A duration as the Sound Recorder shows it, under the recorder's waveform
//! and beside each recording: hours, minutes and seconds with U+2236 RATIO
//! between them, then a point and the tenths, small
//! (upstream's `formatTime`, `src/utils.ts`).
//!
//! Upstream made a JavaScript `Date` of the milliseconds, so the hours
//! wrapped to 0 after 23, and wrote the milliseconds divided by 100 where
//! one digit of tenths was meant: `5.23` for 523 ms. Here the hours count
//! on and the tenths are one digit.

/// Nanoseconds in a second, `GStreamer`'s unit of time.
pub const SECOND: u64 = 1_000_000_000;

/// A duration in hours, minutes, seconds and tenths, each truncated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Clock {
    /// Whole hours, without bound.
    pub hours: u64,
    /// Minutes past the hour, 0 to 59.
    pub minutes: u64,
    /// Seconds past the minute, 0 to 59.
    pub seconds: u64,
    /// Tenths of the second, 0 to 9.
    pub tenths: u64,
}

impl Clock {
    /// The clock of `nanoseconds`.
    #[must_use]
    pub const fn of(nanoseconds: u64) -> Self {
        let tenths = nanoseconds / (SECOND / 10);
        let seconds = tenths / 10;
        Self {
            hours: seconds / 3600,
            minutes: seconds / 60 % 60,
            seconds: seconds % 60,
            tenths: tenths % 10,
        }
    }

    /// The clock as Pango markup, as upstream writes it: the fields two
    /// digits each, U+2236 RATIO between them, and the tenths in
    /// `<small>`.
    #[must_use]
    pub fn markup(self) -> String {
        format!(
            "{:02} \u{2236} {:02} \u{2236} {:02} . <small>{}</small>",
            self.hours, self.minutes, self.seconds, self.tenths
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Clock, SECOND};

    #[test]
    fn a_clock_truncates_each_field() {
        let clock = Clock::of(3_723 * SECOND + 987_654_321);
        assert_eq!(
            clock,
            Clock {
                hours: 1,
                minutes: 2,
                seconds: 3,
                tenths: 9
            }
        );
        assert_eq!(
            clock.markup(),
            "01 \u{2236} 02 \u{2236} 03 . <small>9</small>"
        );
        assert_eq!(Clock::of(0), Clock::default());
    }
}

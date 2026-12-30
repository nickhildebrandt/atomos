// SPDX-License-Identifier: GPL-3.0-or-later

//! A duration as the Sound Recorder shows it, under the recorder's waveform
//! and beside each recording: the desktop's one running face
//! (`atomos_time_notation::duration`, roadmap M22.352) -- minutes and
//! seconds with U+2236 RATIO between them, the hours from an hour on, then
//! the locale's decimal mark and the tenth, small (upstream's `formatTime`,
//! `src/utils.ts`, wrote every field of two digits, the hours always).
//!
//! Upstream made a JavaScript `Date` of the milliseconds, so the hours
//! wrapped to 0 after 23, and wrote the milliseconds divided by 100 where
//! one digit of tenths was meant: `5.23` for 523 ms. Here the hours count
//! on and the tenth is one digit, cut.

use std::time::Duration;

use atomos_time_notation::duration::{Precision, running};

/// Nanoseconds in a second, `GStreamer`'s unit of time.
pub const SECOND: u64 = 1_000_000_000;

/// `nanoseconds` as Pango markup: the running face in tenths, its tenth
/// after `radix`, the locale's decimal mark, in `<small>`.
#[must_use]
pub fn markup(nanoseconds: u64, radix: char) -> String {
    let face = running(Duration::from_nanos(nanoseconds), Precision::Tenths, radix);
    // The face ends in its one digit of tenths.
    let (whole, tenth) = face.split_at(face.len() - 1);
    format!("{whole}<small>{tenth}</small>")
}

#[cfg(test)]
mod tests {
    use super::{SECOND, markup};

    #[test]
    fn the_tenth_is_small_after_the_locale_s_mark() {
        assert_eq!(
            markup(3_723 * SECOND + 987_654_321, '.'),
            "1\u{2236}02\u{2236}03.<small>9</small>"
        );
        assert_eq!(markup(2_500_000_000, ','), "0\u{2236}02,<small>5</small>");
        assert_eq!(markup(0, '.'), "0\u{2236}00.<small>0</small>");
    }
}

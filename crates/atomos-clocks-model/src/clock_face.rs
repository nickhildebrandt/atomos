// SPDX-License-Identifier: GPL-3.0-or-later

//! A time as a clock shows it -- `WallClock.format_time` of
//! `src/utils.vala:174-193` -- and the hour of the alarm's dialog in either
//! format, `set_from_alarm` and `apply_to_alarm` of
//! `src/alarm-setup-dialog.vala:218-229` and `:268-280`.
//!
//! Upstream asked `GDateTime.format` for `%H:%M` or `%I:%M %p` of its own,
//! the hour always padded and the period always last. The Clocks write the
//! time of day as the top bar does, by the desktop's one formatter
//! (`atomos_time_notation::clock`, architecture review r31, R31-10): its
//! format the catalogue's, which writes the period where the language
//! writes it, and a one-digit hour unpadded, so that 13:01 reads one way
//! everywhere.

use atomos_gettext::Translation;
use atomos_time_notation::clock::{self, Format as Shown};
use jiff::civil::Time;

use crate::locale::Words;

/// The desktop's clock format, `org.gnome.desktop.interface`'s
/// `clock-format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Format {
    /// `00:00` to `23:59`.
    #[default]
    TwentyFour,
    /// `12:00 AM` to `11:59 PM`.
    Twelve,
}

impl Format {
    /// The format a value of the setting names: `12h` is the 12-hour
    /// format, and anything else the 24-hour one, as upstream's
    /// `update_format` (`src/utils.vala:163-165`) reads it.
    #[must_use]
    pub fn of_setting(value: &str) -> Self {
        if value == "12h" {
            Self::Twelve
        } else {
            Self::TwentyFour
        }
    }
}

/// The half of the day a 12-hour time is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Period {
    /// Before noon.
    Am,
    /// From noon on.
    Pm,
}

/// The time as the desktop's clocks write it, in a format, with or without
/// its seconds, its format and its words the locale's.
#[must_use]
pub fn written(
    time: Time,
    format: Format,
    seconds: bool,
    translation: &dyn Translation,
    words: &Words,
) -> String {
    let shown = Shown {
        seconds,
        ..Shown::time_of_day(format == Format::Twelve)
    };
    // The format writes no date: any day carries the time.
    let at = jiff::civil::DateTime::from_parts(jiff::civil::Date::ZERO, time);
    clock::written(shown, at, translation, &words.calendar)
}

/// An hour of the day on a 12-hour clock, as the alarm's dialog shows it:
/// midnight is 12 AM, noon 12 PM. An hour beyond 23 is read modulo 24.
#[must_use]
pub fn twelve_hour(hour: u8) -> (u8, Period) {
    let hour = hour % 24;
    let period = if hour < 12 { Period::Am } else { Period::Pm };
    match hour % 12 {
        0 => (12, period),
        within => (within, period),
    }
}

/// The hour of the day a 12-hour clock's hour and period name: 12 AM is
/// 0, 12 PM is 12, 1 PM is 13. An hour beyond 12 is read modulo 12, so the
/// result is always an hour of the day.
#[must_use]
pub fn twenty_four_hour(hour: u8, period: Period) -> u8 {
    match period {
        Period::Am => hour % 12,
        Period::Pm => hour % 12 + 12,
    }
}

#[cfg(test)]
mod tests {
    use atomos_gettext::English;
    use jiff::civil::time;

    use super::{Format, Period, twelve_hour, twenty_four_hour, written};
    use crate::locale::Words;

    #[test]
    fn a_24_hour_time_is_written_as_the_top_bar_writes_it() {
        let words = Words::english();
        assert_eq!(
            written(
                time(7, 5, 9, 0),
                Format::TwentyFour,
                false,
                &English,
                &words
            ),
            "07\u{2236}05"
        );
        assert_eq!(
            written(
                time(23, 59, 9, 0),
                Format::TwentyFour,
                true,
                &English,
                &words
            ),
            "23\u{2236}59\u{2236}09"
        );
    }

    #[test]
    fn a_12_hour_time_has_an_unpadded_hour_and_the_locale_s_period() {
        let words = Words::english();
        assert_eq!(
            written(time(0, 30, 0, 0), Format::Twelve, false, &English, &words),
            "12\u{2236}30 AM"
        );
        assert_eq!(
            written(time(13, 1, 2, 0), Format::Twelve, true, &English, &words),
            "1\u{2236}01\u{2236}02 PM"
        );
    }

    #[test]
    fn the_setting_names_the_twelve_hour_format_alone() {
        assert_eq!(Format::of_setting("12h"), Format::Twelve);
        assert_eq!(Format::of_setting("24h"), Format::TwentyFour);
        assert_eq!(Format::of_setting(""), Format::TwentyFour);
        assert_eq!(Format::default(), Format::TwentyFour);
    }

    #[test]
    fn hours_go_to_twelve_and_back() {
        assert_eq!(twelve_hour(0), (12, Period::Am));
        assert_eq!(twelve_hour(11), (11, Period::Am));
        assert_eq!(twelve_hour(12), (12, Period::Pm));
        assert_eq!(twelve_hour(13), (1, Period::Pm));
        assert_eq!(twelve_hour(25), (1, Period::Am), "modulo 24");
        for hour in 0..24 {
            let (twelve, period) = twelve_hour(hour);
            assert_eq!(twenty_four_hour(twelve, period), hour);
        }
        assert_eq!(twenty_four_hour(13, Period::Pm), 13, "modulo 12");
    }
}

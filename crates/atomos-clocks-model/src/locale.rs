// SPDX-License-Identifier: GPL-3.0-or-later

//! The locale's words: what upstream read from the C library and GLib
//! itself, here read by the program and handed in.
//!
//! Upstream wrote the period of a 12-hour time with `strftime`'s `%p`
//! (`src/utils.vala:178-180`), the weekdays' abbreviations and names with
//! `%a` and `%A` of the first week of year 1 (`src/utils.vala:292-324`), the
//! first weekday from `nl_langinfo` (`src/cutils.c:140-185`) and a number's
//! radix through `printf("%.1f")`, which follows `LC_NUMERIC`. The engine
//! knows no locale: the program hands it the desktop's calendar words, which
//! the desktop's one writer of times says (`atomos_time_notation::Words`),
//! and the first weekday and the radix the C library holds, as [`Words`].

use atomos_gettext::English;
use jiff::civil::Weekday;

/// The words of the locale a clock is shown in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Words {
    /// The periods, the weekdays' and the months' names, as the desktop's
    /// one writer of times says them.
    pub calendar: atomos_time_notation::Words,
    /// The day the locale's week starts on.
    pub first_weekday: Weekday,
    /// The character between a number's whole and its fraction.
    pub radix: char,
}

impl Words {
    /// The words of the C locale's English, with the week starting on
    /// Sunday as the United States start it.
    #[must_use]
    pub fn english() -> Self {
        Self {
            calendar: atomos_time_notation::Words::of(&English),
            first_weekday: Weekday::Sunday,
            radix: '.',
        }
    }
}

#[cfg(test)]
mod tests {
    use jiff::civil::Weekday;

    use super::Words;

    #[test]
    fn english_words_are_the_c_locale_s() {
        let words = Words::english();
        assert_eq!(
            (words.calendar.period(0), words.calendar.period(12)),
            ("AM", "PM")
        );
        assert_eq!(words.calendar.weekday_abbreviation(Weekday::Monday), "Mon");
        assert_eq!(words.calendar.weekday_name(Weekday::Sunday), "Sunday");
        assert_eq!(words.first_weekday, Weekday::Sunday);
        assert_eq!(words.radix, '.');
    }
}

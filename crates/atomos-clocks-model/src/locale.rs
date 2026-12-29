// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/utils.vala`, `src/cutils.c`; ported to Rust as words the
//! program reads and hands in, the engine knowing no locale.
//!
//! The locale's words: what upstream read from the C library and GLib
//! itself, here read by the program and handed in.
//!
//! Upstream wrote the period of a 12-hour time with `strftime`'s `%p`
//! (`src/utils.vala:178-180`), the weekdays' abbreviations and names with
//! `%a` and `%A` of the first week of year 1 (`src/utils.vala:292-324`), the
//! first weekday from `nl_langinfo` (`src/cutils.c:140-185`) and a number's
//! radix through `printf("%.1f")`, which follows `LC_NUMERIC`. The engine
//! knows no locale, so the program reads each from GLib once and gives them
//! to it as [`Words`].

use jiff::civil::Weekday;

/// The words of the locale a clock is shown in. The arrays run from Monday
/// to Sunday, as ISO 8601 numbers the days.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Words {
    /// The period before noon, `%p` of 01:00 (`AM`).
    pub am: String,
    /// The period after noon, `%p` of 13:00 (`PM`).
    pub pm: String,
    /// Each weekday's abbreviation, `%a` (`Mon`).
    pub abbreviations: [String; 7],
    /// Each weekday's name, `%A` (`Monday`).
    pub names: [String; 7],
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
        let owned = |words: [&str; 7]| words.map(str::to_owned);
        Self {
            am: "AM".to_owned(),
            pm: "PM".to_owned(),
            abbreviations: owned(["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]),
            names: owned([
                "Monday",
                "Tuesday",
                "Wednesday",
                "Thursday",
                "Friday",
                "Saturday",
                "Sunday",
            ]),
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
        assert_eq!((words.am.as_str(), words.pm.as_str()), ("AM", "PM"));
        assert_eq!(words.abbreviations[0], "Mon");
        assert_eq!(words.names[6], "Sunday");
        assert_eq!(words.first_weekday, Weekday::Sunday);
        assert_eq!(words.radix, '.');
    }
}

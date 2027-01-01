// SPDX-License-Identifier: GPL-3.0-or-later

//! The locale's words the engine writes times and days with -- the names
//! of the periods before and after noon and of the weekdays, the first day
//! of the week and the radix -- read once by the kit, as upstream read them
//! (`GLib.DateTime.format ("%p")`, `"%a"`, `"%A"`,
//! `clocks_cutils_get_week_start`, `printf ("%.1f")`): the names as the
//! desktop's one writer of times says them in its own domain
//! (`atomos_time_notation`, roadmap M22.352), the first day of the week and
//! the radix as the C library holds them (decision 0331).

use atomos_clocks_model::locale::Words;
use atomos_desktop_kit::{calendar, numbers};

/// The locale's words, as the kit reads them.
#[must_use]
pub fn words() -> Words {
    Words {
        calendar: calendar::words().as_ref().clone(),
        first_weekday: calendar::first_weekday(),
        radix: numbers::radix(),
    }
}

#[cfg(test)]
mod tests {
    use atomos_desktop_kit::{calendar, numbers};
    use jiff::civil::Weekday;

    use super::words;

    #[test]
    fn the_words_of_the_test_locale_are_english() {
        // The tests run in the C library's untranslated locale, the
        // notation's domain bound to no catalogue.
        let read = words();
        assert_eq!(read.calendar.period(1), "AM");
        assert_eq!(read.calendar.period(13), "PM");
        assert_eq!(read.calendar.weekday_abbreviation(Weekday::Monday), "Mon");
        assert_eq!(read.calendar.weekday_name(Weekday::Sunday), "Sunday");
        // The radix and the week's first day are the locale's, as the kit
        // reads them from the C library.
        assert_eq!(read.radix, numbers::radix());
        assert_eq!(read.first_weekday, calendar::first_weekday());
    }
}

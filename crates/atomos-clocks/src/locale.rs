// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/utils.vala`, `src/cutils.c`; ported to Rust, the words read
//! once and handed to the engine, which knows no locale.
//!
//! The locale's words the engine writes times and days with -- the names
//! of the periods before and after noon, the weekdays' names, the first day
//! of the week and the radix -- read once from GLib and the C library, as
//! upstream read them (`GLib.DateTime.format ("%p")`, `"%a"`, `"%A"`,
//! `clocks_cutils_get_week_start`, `printf ("%.1f")`): the first day of the
//! week and the radix by the kit, which reads them as upstream did, with
//! `nl_langinfo` (decision 0331).

use atomos_clocks_model::locale::Words;
use atomos_desktop_kit::{calendar, numbers};

/// The locale's words, as GLib and the C library write them now.
#[must_use]
pub fn words() -> Words {
    written_by(formatted)
}

/// The locale's words, the periods' and the weekdays' names as `write`
/// writes the hour of a January day of 2024 in a format; English where it
/// writes nothing.
fn written_by(write: impl Fn(i32, i32, &str) -> Option<String>) -> Words {
    let english = Words::english();
    let mut abbreviations = english.abbreviations;
    let mut names = english.names;
    // 2024-01-01 was a Monday: the seven days from it name the week.
    for (day, (abbreviation, name)) in (1_i32..).zip(abbreviations.iter_mut().zip(&mut names)) {
        if let Some(written) = write(day, 0, "%a") {
            *abbreviation = written;
        }
        if let Some(written) = write(day, 0, "%A") {
            *name = written;
        }
    }
    Words {
        am: write(1, 1, "%p").unwrap_or(english.am),
        pm: write(1, 13, "%p").unwrap_or(english.pm),
        abbreviations,
        names,
        first_weekday: calendar::first_weekday(),
        radix: numbers::radix(),
    }
}

/// What GLib writes for the hour `hour` of January `day`, 2024, in
/// `format`; nothing where it writes nothing, as a locale without periods
/// writes `%p`.
fn formatted(day: i32, hour: i32, format: &str) -> Option<String> {
    let written = glib::DateTime::from_utc(2024, 1, day, hour, 0, 0.0)
        .ok()?
        .format(format)
        .ok()?;
    (!written.is_empty()).then(|| written.to_string())
}

#[cfg(test)]
mod tests {
    use atomos_desktop_kit::{calendar, numbers};

    use super::{formatted, words, written_by};

    #[test]
    fn the_words_of_the_test_locale_are_english() {
        // The tests run in the C library's untranslated locale.
        let read = words();
        assert_eq!(read.am, "AM");
        assert_eq!(read.pm, "PM");
        assert_eq!(read.abbreviations[0], "Mon");
        assert_eq!(read.names[6], "Sunday");
        // The radix and the week's first day are the locale's, as the kit
        // reads them from the C library.
        assert_eq!(read.radix, numbers::radix());
        assert_eq!(read.first_weekday, calendar::first_weekday());
    }

    #[test]
    fn a_locale_that_writes_nothing_keeps_the_english_words() {
        let read = written_by(|_, _, _| None);
        assert_eq!(read.am, "AM");
        assert_eq!(read.pm, "PM");
        assert_eq!(read.abbreviations[2], "Wed");
        assert_eq!(read.names[4], "Friday");
    }

    #[test]
    fn glib_writes_nothing_for_a_day_that_is_not_or_an_empty_format() {
        assert_eq!(formatted(0, 0, "%a"), None, "January has no day 0");
        assert_eq!(formatted(1, 0, ""), None);
        assert_eq!(formatted(1, 0, "%Q"), None, "GLib knows no %Q");
        assert_eq!(formatted(2, 0, "%A").as_deref(), Some("Tuesday"));
    }
}

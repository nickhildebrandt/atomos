// SPDX-License-Identifier: GPL-3.0-or-later

//! The locale's words the engine writes times and days with -- the names
//! of the periods before and after noon, the weekdays' names, the first day
//! of the week and the radix -- read once from GLib and the C library, as
//! upstream read them (`GLib.DateTime.format ("%p")`, `"%a"`, `"%A"`,
//! `clocks_cutils_get_week_start`, `printf ("%.1f")`).
//!
//! Upstream read the first weekday with `nl_langinfo (_NL_TIME_FIRST_WEEKDAY)`,
//! which no safe binding offers. It falls back on GTK's own catalogue, whose
//! translators state the week's start (`calendar:week_start:0`, as
//! `gtkcalendar.c` reads it); that is what is read here, from GTK's domain.

use atomos_clocks_model::locale::Words;
use jiff::civil::Weekday;

/// GTK's translation domain, which GTK binds as it starts.
const GTK_DOMAIN: &str = "gtk40";

/// The message GTK's translators state the first weekday in: `0` Sunday to
/// `6` Saturday after its last colon.
const WEEK_START: &str = "calendar:week_start:0";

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
        first_weekday: first_weekday(&glib::dgettext(Some(GTK_DOMAIN), WEEK_START)),
        radix: radix(&glib::format_size_full(
            1500,
            glib::FormatSizeFlags::LONG_FORMAT,
        )),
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

/// The first weekday GTK's translation of [`WEEK_START`] states; Sunday,
/// GTK's own default, where it states none GTK would read.
fn first_weekday(translated: &str) -> Weekday {
    match translated.rsplit(':').next() {
        Some("1") => Weekday::Monday,
        Some("2") => Weekday::Tuesday,
        Some("3") => Weekday::Wednesday,
        Some("4") => Weekday::Thursday,
        Some("5") => Weekday::Friday,
        Some("6") => Weekday::Saturday,
        _ => Weekday::Sunday,
    }
}

/// The radix of a size as GLib writes it in the long format, `1.5 kB (1,500
/// bytes)` in English, which uses the locale's radix: the character between
/// the `1` and the `5`, a full stop where there is none.
fn radix(written: &str) -> char {
    let characters: Vec<char> = written.chars().collect();
    characters
        .windows(3)
        .find(|window| window[0] == '1' && window[2] == '5' && !window[1].is_ascii_digit())
        .map_or('.', |window| window[1])
}

#[cfg(test)]
mod tests {
    use jiff::civil::Weekday;

    use super::{first_weekday, formatted, radix, words, written_by};

    #[test]
    fn the_first_weekday_is_gtk_s_translators_word() {
        assert_eq!(first_weekday("calendar:week_start:1"), Weekday::Monday);
        assert_eq!(first_weekday("calendar:week_start:2"), Weekday::Tuesday);
        assert_eq!(first_weekday("calendar:week_start:3"), Weekday::Wednesday);
        assert_eq!(first_weekday("calendar:week_start:4"), Weekday::Thursday);
        assert_eq!(first_weekday("calendar:week_start:5"), Weekday::Friday);
        assert_eq!(first_weekday("calendar:week_start:6"), Weekday::Saturday);
        assert_eq!(first_weekday("calendar:week_start:0"), Weekday::Sunday);
        // A translation GTK would not read either.
        assert_eq!(first_weekday("calendar:week_start:9"), Weekday::Sunday);
        assert_eq!(first_weekday("Montag"), Weekday::Sunday);
    }

    #[test]
    fn the_radix_is_the_character_between_one_and_five() {
        assert_eq!(radix("1.5 kB (1,500 bytes)"), '.');
        assert_eq!(radix("1,5 kB (1.500 Bytes)"), ',');
        assert_eq!(radix("15 kB"), '.');
    }

    #[test]
    fn the_words_of_the_test_locale_are_english() {
        // The tests run in the C library's untranslated locale.
        let read = words();
        assert_eq!(read.am, "AM");
        assert_eq!(read.pm, "PM");
        assert_eq!(read.abbreviations[0], "Mon");
        assert_eq!(read.names[6], "Sunday");
        assert_eq!(read.radix, '.');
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

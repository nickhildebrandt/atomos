// SPDX-License-Identifier: Apache-2.0

//! The time of day as the desktop's clock shows it: gnome-desktop's
//! `GnomeWallClock` (`libgnome-desktop/gnome-wall-clock.c`, 44.x), which
//! gnome-shell's top bar shows, and here every other place that shows a
//! time of day -- the Clocks' faces, the shell's live items, the lock, the
//! lists of the apps -- so that one time reads one way everywhere.
//!
//! The four settings of `org.gnome.desktop.interface` choose one of sixteen
//! `strftime` formats ([`Format`]): `clock-format` (24 or 12 hours, the
//! person's choice, R23.10), `clock-show-weekday`, `clock-show-date` and
//! `clock-show-seconds`. The formats are gnome-desktop's messages, which
//! its translators reorder per language; an underscore in one stands for
//! the space between the date and the time. The pattern's own text is
//! finished as upstream's `date_time_format` finishes it in a UTF-8 locale:
//! the underscore becomes an en space and each colon the ratio sign, a
//! ratio sign a translator wrote already kept. The words a conversion
//! writes are left as they are.

use atomos_gettext::{Message, Translation};
use jiff::civil::DateTime;

use crate::{Words, pattern};

/// The en space the underscore of a format becomes (U+2002).
pub const EN_SPACE: char = '\u{2002}';

/// The ratio sign a colon becomes (U+2236), which sits on the digits'
/// middle rather than on their baseline.
pub const RATIO: char = '\u{2236}';

/// gnome-desktop's sixteen clock formats (`gnome-wall-clock.c`), in the
/// order [`Format::message`] indexes them: 24 hours, then 12; within each,
/// date and weekday, date, weekday, neither; within each, with seconds,
/// then without.
pub const FORMATS: [Message; 16] = [
    Message::new("%a %b %-e_%R:%S"),
    Message::new("%a %b %-e_%R"),
    Message::new("%b %-e_%R:%S"),
    Message::new("%b %-e_%R"),
    Message::new("%a %R:%S"),
    Message::new("%a %R"),
    Message::new("%R:%S"),
    Message::new("%R"),
    Message::new("%a %b %-e_%l:%M:%S %p"),
    Message::new("%a %b %-e_%l:%M %p"),
    Message::new("%b %-e_%l:%M:%S %p"),
    Message::new("%b %-e_%l:%M %p"),
    Message::new("%a %l:%M:%S %p"),
    Message::new("%a %l:%M %p"),
    Message::new("%l:%M:%S %p"),
    Message::new("%l:%M %p"),
];

/// gnome-desktop's comments of its clock formats, one per pair.
const NOTES: [&str; 8] = [
    "Translators: This is the time format with full date\n\
     plus day used in 24-hour mode. Please keep the under-\n\
     score to separate the date from the time.",
    "Translators: This is the time format with full date\n\
     used in 24-hour mode. Please keep the underscore to\n\
     separate the date from the time.",
    "Translators: This is the time format with day used\n\
     in 24-hour mode.",
    "Translators: This is the time format without date used\n\
     in 24-hour mode.",
    "Translators: This is a time format with full date plus day used\n\
     for AM/PM. Please keep the under-score to separate the date from\n\
     the time.",
    "Translators: This is a time format with full date used\n\
     for AM/PM. Please keep the underscore to separate the date\n\
     from the time.",
    "Translators: This is a time format with day used\n\
     for AM/PM.",
    "Translators: This is a time format without date used\n\
     for AM/PM.",
];

/// What the clock shows: the desktop's four settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the four settings of org.gnome.desktop.interface, each a switch"
)]
pub struct Format {
    /// `clock-format` is `12h`: the person's 12-hour choice.
    pub twelve_hours: bool,
    /// `clock-show-weekday`.
    pub weekday: bool,
    /// `clock-show-date`.
    pub date: bool,
    /// `clock-show-seconds`.
    pub seconds: bool,
}

impl Format {
    /// The time of day alone, its hours and minutes, on the person's
    /// clock: what every place but the top bar shows.
    #[must_use]
    pub const fn time_of_day(twelve_hours: bool) -> Self {
        Self {
            twelve_hours,
            weekday: false,
            date: false,
            seconds: false,
        }
    }

    /// The format's message: gnome-desktop's `strftime` format for the
    /// settings (`gnome_wall_clock_string_for_datetime`).
    #[must_use]
    pub const fn message(&self) -> Message {
        let hours = if self.twelve_hours { 1 } else { 0 };
        let shown = match (self.date, self.weekday) {
            (true, true) => 0,
            (true, false) => 1,
            (false, true) => 2,
            (false, false) => 3,
        };
        let seconds = if self.seconds { 0 } else { 1 };
        FORMATS[hours * 8 + shown * 2 + seconds]
    }
}

/// `at` as the clock shows it in `format`, its format translated by
/// `translation` and its words `words`.
#[must_use]
pub fn written(
    format: Format,
    at: DateTime,
    translation: &dyn Translation,
    words: &Words,
) -> String {
    finished(&translation.text(&format.message()), at, words)
}

/// `at` written by the clock's pattern `format` -- a format of the desktop's
/// catalogues, gnome-desktop's or gnome-shell's -- its own text finished:
/// each underscore an en space, each colon a ratio sign; the conversions
/// `%R` and `%T` written with ratio signs too.
#[must_use]
pub fn finished(format: &str, at: DateTime, words: &Words) -> String {
    let mut prepared = String::with_capacity(format.len() * 2);
    let mut characters = format.chars();
    while let Some(character) = characters.next() {
        match character {
            '%' => {
                // The conversion and its flags, kept as they are: an
                // underscore there is GLib's flag, not a space.
                prepared.push('%');
                for flag in characters.by_ref() {
                    match flag {
                        'R' => {
                            prepared.push('H');
                            prepared.push(RATIO);
                            prepared.push_str("%M");
                            break;
                        }
                        'T' => {
                            prepared.push('H');
                            prepared.push(RATIO);
                            prepared.push_str("%M");
                            prepared.push(RATIO);
                            prepared.push_str("%S");
                            break;
                        }
                        '-' | '_' | '0' | 'E' | 'O' => prepared.push(flag),
                        conversion => {
                            prepared.push(conversion);
                            break;
                        }
                    }
                }
            }
            '_' => prepared.push(EN_SPACE),
            ':' => prepared.push(RATIO),
            other => prepared.push(other),
        }
    }
    pattern::written(&prepared, at, words)
}

/// The note of a clock format.
pub(crate) fn note(message: &Message) -> Option<&'static str> {
    let index = FORMATS.iter().position(|format| format == message)?;
    Some(NOTES[index / 2])
}

#[cfg(test)]
mod tests {
    use atomos_gettext::{English, Message, Translation};
    use jiff::civil::date;

    use super::{FORMATS, Format, finished, note, written};
    use crate::Words;

    /// The format's identifier for the settings, in [`Format`]'s order.
    fn format(settings: [bool; 4]) -> &'static str {
        let [twelve_hours, weekday, date, seconds] = settings;
        Format {
            twelve_hours,
            weekday,
            date,
            seconds,
        }
        .message()
        .identifier
    }

    /// A catalogue that writes the period first, as Korean's does.
    struct PeriodFirst;

    impl Translation for PeriodFirst {
        fn text(&self, message: &Message) -> String {
            match message.identifier {
                "%l:%M %p" => "%p %l:%M".to_owned(),
                "AM" => "\u{c624}\u{c804}".to_owned(),
                "PM" => "\u{c624}\u{d6c4}".to_owned(),
                other => other.to_owned(),
            }
        }

        fn counted(&self, message: &Message, count: u64) -> String {
            message.english(Some(count)).to_owned()
        }
    }

    #[test]
    fn each_setting_chooses_gnome_desktop_s_format() {
        // The table of gnome_wall_clock_string_for_datetime.
        assert_eq!(format([false, true, true, true]), "%a %b %-e_%R:%S");
        assert_eq!(format([false, true, true, false]), "%a %b %-e_%R");
        assert_eq!(format([false, false, true, true]), "%b %-e_%R:%S");
        assert_eq!(format([false, false, true, false]), "%b %-e_%R");
        assert_eq!(format([false, true, false, true]), "%a %R:%S");
        assert_eq!(format([false, true, false, false]), "%a %R");
        assert_eq!(format([false, false, false, true]), "%R:%S");
        assert_eq!(format([false, false, false, false]), "%R");
        assert_eq!(format([true, true, true, true]), "%a %b %-e_%l:%M:%S %p");
        assert_eq!(format([true, true, true, false]), "%a %b %-e_%l:%M %p");
        assert_eq!(format([true, false, true, true]), "%b %-e_%l:%M:%S %p");
        assert_eq!(format([true, false, true, false]), "%b %-e_%l:%M %p");
        assert_eq!(format([true, true, false, true]), "%a %l:%M:%S %p");
        assert_eq!(format([true, true, false, false]), "%a %l:%M %p");
        assert_eq!(format([true, false, false, true]), "%l:%M:%S %p");
        assert_eq!(format([true, false, false, false]), "%l:%M %p");
        assert_eq!(Format::time_of_day(true).message().identifier, "%l:%M %p");
        assert_eq!(Format::time_of_day(false).message().identifier, "%R");
    }

    #[test]
    fn the_bar_writes_an_en_space_ratio_signs_and_an_unpadded_hour() {
        let words = Words::of(&English);
        let at = date(2024, 3, 5).at(9, 41, 7, 0);
        let every = Format {
            twelve_hours: true,
            weekday: true,
            date: true,
            seconds: true,
        };
        assert_eq!(
            written(every, at, &English, &words),
            "Tue Mar 5\u{2002}9\u{2236}41\u{2236}07 AM"
        );
        let day = Format {
            weekday: true,
            date: true,
            ..Format::default()
        };
        assert_eq!(
            written(day, at, &English, &words),
            "Tue Mar 5\u{2002}09\u{2236}41"
        );
        let seconds = Format {
            seconds: true,
            ..Format::default()
        };
        assert_eq!(
            written(seconds, at, &English, &words),
            "09\u{2236}41\u{2236}07"
        );
    }

    #[test]
    fn a_language_that_writes_the_period_first_is_followed() {
        let words = Words::of(&PeriodFirst);
        let at = date(2024, 3, 5).at(13, 1, 0, 0);
        assert_eq!(
            written(Format::time_of_day(true), at, &PeriodFirst, &words),
            "\u{c624}\u{d6c4} 1\u{2236}01"
        );
        // A counted message, which no layout holds, stays English.
        let days = Message::counted("%d day", "%d days");
        assert_eq!(PeriodFirst.counted(&days, 2), "%d days");
    }

    #[test]
    fn a_translator_s_ratio_sign_and_a_flag_s_underscore_are_kept() {
        let words = Words::of(&English);
        let at = date(2024, 3, 5).at(9, 41, 0, 0);
        assert_eq!(finished("%H\u{2236}%M", at, &words), "09\u{2236}41");
        assert_eq!(
            finished("%_e_%T", at, &words),
            "5\u{2002}09\u{2236}41\u{2236}00"
        );
        assert_eq!(finished("%-%", at, &words), "%");
        assert_eq!(finished("ends in %", at, &words), "ends in %");
        assert_eq!(finished("%A, %B %-d", at, &words), "Tuesday, March 5");
    }

    #[test]
    fn every_format_has_gnome_desktop_s_note() {
        assert!(FORMATS.iter().all(|format| note(format).is_some()));
        assert_eq!(note(&Message::new("%H")), None);
    }
}

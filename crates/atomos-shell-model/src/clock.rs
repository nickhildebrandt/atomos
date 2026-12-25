// SPDX-License-Identifier: GPL-3.0-or-later

//! The top bar's clock: which format it shows, and how the text formatted
//! is finished -- gnome-desktop's `GnomeWallClock`
//! (`libgnome-desktop/gnome-wall-clock.c`, 44.x, Debian's 44.1 in
//! `libgnome-desktop-4.so.2`), which gnome-shell's `DateMenuButton`
//! (`js/ui/dateMenu.js`) shows.
//!
//! The four settings of `org.gnome.desktop.interface` choose one of sixteen
//! `strftime` formats: `clock-format` (24 or 12 hours), `clock-show-weekday`,
//! `clock-show-date` and `clock-show-seconds`. The formats are
//! gnome-desktop's messages, which its translators reorder per language; an
//! underscore in one stands for the space between the date and the time.
//! The program formats the time in the locale with the translated format
//! (GLib's `g_date_time_format`, as upstream), after [`prepared`]; the text
//! is then [`finished`]: the underscore becomes an en space and each colon
//! the ratio sign, as upstream's `date_time_format` does in a UTF-8 locale.

use atomos_gettext::Message;

use crate::text;

/// The en space the underscore of a format becomes (U+2002).
pub(crate) const EN_SPACE: char = '\u{2002}';

/// The ratio sign a colon becomes (U+2236), which sits on the digits'
/// middle rather than on their baseline.
pub(crate) const RATIO: char = '\u{2236}';

/// What the clock shows: the desktop's four settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the four settings of org.gnome.desktop.interface, each a switch"
)]
pub struct Format {
    /// `clock-format` is `12h`.
    pub twelve_hours: bool,
    /// `clock-show-weekday`.
    pub weekday: bool,
    /// `clock-show-date`.
    pub date: bool,
    /// `clock-show-seconds`.
    pub seconds: bool,
}

impl Format {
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
        text::CLOCK_FORMATS[hours * 8 + shown * 2 + seconds]
    }

    /// How often the clock changes, in seconds: every second where it shows
    /// them, else every minute.
    #[must_use]
    pub const fn period(&self) -> i64 {
        if self.seconds { 1 } else { 60 }
    }
}

/// A translated format made ready for `strftime`: a ratio sign a translator
/// wrote is a colon again, which GLib's formatter reads as text.
#[must_use]
pub fn prepared(format: &str) -> String {
    format.replace(RATIO, ":")
}

/// The formatted time as the clock shows it: each underscore an en space,
/// each colon a ratio sign.
#[must_use]
pub fn finished(formatted: &str) -> String {
    formatted
        .chars()
        .map(|character| match character {
            '_' => EN_SPACE,
            ':' => RATIO,
            other => other,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Format, finished, prepared};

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
    }

    #[test]
    fn the_period_follows_the_seconds() {
        assert_eq!(Format::default().period(), 60);
        assert_eq!(
            Format {
                seconds: true,
                ..Format::default()
            }
            .period(),
            1
        );
    }

    #[test]
    fn the_text_is_finished_as_upstream_finishes_it() {
        assert_eq!(prepared("%a\u{2236}%R"), "%a:%R");
        assert_eq!(finished("Tue Mar 5_09:41"), "Tue Mar 5\u{2002}09\u{2236}41");
    }
}

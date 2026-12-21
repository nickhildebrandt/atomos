// SPDX-License-Identifier: GPL-3.0-or-later

//! The Date & Time page: GNOME Settings'
//! `panels/system/datetime/cc-datetime-page.blp`, made of what systemd's
//! `org.freedesktop.timedate1` says of the machine's time zone and of the
//! person's clock format, `org.gnome.desktop.interface`'s `clock-format`.
//!
//! On atomos the time zone is the configuration's (a site's or the
//! image's), and the clock is set by the time service alone, never by
//! hand (roadmap M22.18): so the date and the zone are shown, not edited,
//! and the time zone's row says where it comes from. The clock format is
//! the person's, and is chosen here as upstream chooses it. Upstream's
//! automatic time zone needs a location service, which atomos has none of
//! (the rulebook, R1.4); its automatic time row -- here the time's
//! synchronisation, read only, NTS's state -- waits for the time
//! service's interface (roadmap M22.128).

use atomos_gettext::Message;

use crate::text::Text;
use crate::view::{Group, Kind, Row, Toggle, View};

/// The window's stateful action the clock format's toggles stand for: the
/// setting's own values.
pub const CLOCK_FORMAT_ACTION: &str = "win.clock-format";

/// The page's messages: upstream's, and the port's own.
pub mod messages {
    use atomos_gettext::Message;

    /// The date and time's row.
    pub const DATE_TIME: Message = Message::new("Date &amp; _Time");
    /// The time zone's row.
    pub const TIME_ZONE: Message = Message::new("Time Z_one");
    /// Where the time zone comes from: the port's.
    pub const TIME_ZONE_LINE: Message = Message::new("Set by the system configuration");
    /// The time format's row.
    pub const TIME_FORMAT: Message = Message::new("Time _Format");
    /// The 24-hour clock.
    pub const HOURS_24: Message = Message::new("_24-hour");
    /// The 12-hour clock.
    pub const HOURS_12: Message = Message::new("AM / _PM");
    /// The date and time, on a 12-hour clock: a `strftime` format, as
    /// `GDateTime` reads it.
    pub const NOW_12: Message = Message::new("%e %B %Y, %l:%M %p");
    /// The date and time, on a 24-hour clock.
    pub const NOW_24: Message = Message::new("%e %B %Y, %R");
}

/// The clock format: `org.gnome.desktop.interface`'s `clock-format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClockFormat {
    /// `24h`, the schema's default.
    #[default]
    Hours24,
    /// `12h`.
    Hours12,
}

impl ClockFormat {
    /// The setting's word for it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Hours24 => "24h",
            Self::Hours12 => "12h",
        }
    }

    /// The format `now` is written in.
    #[must_use]
    pub const fn format(self) -> Message {
        match self {
            Self::Hours24 => messages::NOW_24,
            Self::Hours12 => messages::NOW_12,
        }
    }
}

/// What the page shows: `now` written in `format`'s
/// [`ClockFormat::format`], the machine's time zone where timedated says
/// one, and the time format, `format` active.
#[must_use]
pub fn view(now: &str, zone: Option<&str>, format: ClockFormat) -> View {
    let toggle = |format: ClockFormat, label: Message| Toggle {
        name: format.word().to_owned(),
        label,
    };
    View {
        groups: vec![
            Group {
                key: "date-time",
                title: None,
                description: None,
                rows: vec![
                    Row::new(
                        "now",
                        Text::of(messages::DATE_TIME),
                        Kind::Value(Some(Text::verbatim(now.trim()))),
                    ),
                    Row::new(
                        "zone",
                        Text::of(messages::TIME_ZONE),
                        Kind::Value(zone.map(Text::verbatim)),
                    )
                    .under(Text::of(messages::TIME_ZONE_LINE)),
                ],
            },
            // Upstream's row: a toggle group of the two formats at its end.
            Group {
                key: "time-format",
                title: None,
                description: None,
                rows: vec![Row::new(
                    "format",
                    Text::of(messages::TIME_FORMAT),
                    Kind::Toggles {
                        action: CLOCK_FORMAT_ACTION,
                        toggles: vec![
                            toggle(ClockFormat::Hours24, messages::HOURS_24),
                            toggle(ClockFormat::Hours12, messages::HOURS_12),
                        ],
                        active: format.word().to_owned(),
                    },
                )],
            },
        ],
        status: None,
    }
}

/// Every message the page can show.
#[must_use]
pub fn all() -> Vec<Message> {
    vec![
        messages::DATE_TIME,
        messages::TIME_ZONE,
        messages::TIME_ZONE_LINE,
        messages::TIME_FORMAT,
        messages::HOURS_24,
        messages::HOURS_12,
        messages::NOW_12,
        messages::NOW_24,
    ]
}

#[cfg(test)]
mod tests {
    use super::{CLOCK_FORMAT_ACTION, ClockFormat, all, messages, view};
    use crate::text::Text;
    use crate::view::{Kind, Toggle};

    #[test]
    fn the_date_and_zone_are_shown_and_the_clock_format_chosen() {
        let shown = view(
            " 21 December 2026, 09:30",
            Some("Europe/Berlin"),
            ClockFormat::Hours12,
        );
        assert_eq!(
            shown.row("date-time", "now").map(|row| row.kind.clone()),
            Some(Kind::Value(Some(Text::verbatim("21 December 2026, 09:30"))))
        );
        let zone = shown
            .row("date-time", "zone")
            .unwrap_or_else(|| panic!("no zone"));
        assert_eq!(
            zone.kind,
            Kind::Value(Some(Text::verbatim("Europe/Berlin")))
        );
        assert_eq!(zone.subtitle, Some(Text::of(messages::TIME_ZONE_LINE)));
        let format = shown
            .row("time-format", "format")
            .unwrap_or_else(|| panic!("no time format"));
        assert_eq!(format.title, Text::of(messages::TIME_FORMAT));
        assert_eq!(
            format.kind,
            Kind::Toggles {
                action: CLOCK_FORMAT_ACTION,
                toggles: vec![
                    Toggle {
                        name: String::from("24h"),
                        label: messages::HOURS_24
                    },
                    Toggle {
                        name: String::from("12h"),
                        label: messages::HOURS_12
                    },
                ],
                active: String::from("12h"),
            }
        );
    }

    #[test]
    fn a_zone_timedated_does_not_say_is_left_empty() {
        let shown = view("now", None, ClockFormat::Hours24);
        assert_eq!(
            shown.row("date-time", "zone").map(|row| row.kind.clone()),
            Some(Kind::Value(None))
        );
    }

    #[test]
    fn each_clock_format_has_its_word_and_format() {
        assert_eq!(ClockFormat::default(), ClockFormat::Hours24);
        assert_eq!(ClockFormat::Hours24.word(), "24h");
        assert_eq!(ClockFormat::Hours12.word(), "12h");
        assert_eq!(ClockFormat::Hours24.format(), messages::NOW_24);
        assert_eq!(ClockFormat::Hours12.format(), messages::NOW_12);
        assert_eq!(all().len(), 8);
    }
}

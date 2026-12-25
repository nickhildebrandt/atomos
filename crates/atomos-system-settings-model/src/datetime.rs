// SPDX-License-Identifier: GPL-3.0-or-later

//! The Date & Time page: GNOME Settings'
//! `panels/system/datetime/cc-datetime-page.blp`, made of the machine's time
//! zone, as the C library reads it (Q-043), the person's clock format,
//! `org.gnome.desktop.interface`'s `clock-format`, and the clock's
//! synchronisation, as the time service says it.
//!
//! On atomos the time zone is the configuration's (a site's or the
//! image's), and the clock is set by the time service alone, never by
//! hand (roadmap M22.18): so the date and the zone are shown, not edited,
//! and the time zone's row says where it comes from. The clock format is
//! the person's, and is chosen here as upstream chooses it. Upstream's
//! automatic time zone needs a location service, which atomos has none of
//! (the rulebook, R1.4).
//!
//! Upstream's automatic time row is a switch; here it says, read only,
//! whether the clock is synchronised (roadmap M22.128), as the time service
//! that alone sets the clock says it (decision 0207) over its interface,
//! `de.ts13.atomos.Time`: followed by `Watch`, which answers at once and
//! again at each change, as the owner decided programs learn the clock's
//! state -- through the time service's interface, never a file
//! (D-20261224-1329-4). Its line says the clock is kept over NTS, or that
//! nothing the machine reaches can set it, or, where the time service
//! does not answer or refuses this account, says so in the sentence every
//! page says it in (decision 0217). The time service's server refuses no
//! call: a connection over its account's share it ends unanswered, which
//! is said as no answer.

use atomos_gettext::Message;

use crate::text::Text;
use crate::view::{Group, Kind, Row, Toggle, View};
use crate::waiting;

/// The window's stateful action the clock format's toggles stand for: the
/// setting's own values.
pub(crate) const CLOCK_FORMAT_ACTION: &str = "win.clock-format";

/// The page's messages: upstream's, and the port's own.
pub mod messages {
    use atomos_gettext::Message;

    /// The date and time's row.
    pub(crate) const DATE_TIME: Message = Message::new("Date &amp; _Time");
    /// The time zone's row.
    pub(crate) const TIME_ZONE: Message = Message::new("Time Z_one");
    /// Where the time zone comes from: the port's.
    pub(crate) const TIME_ZONE_LINE: Message = Message::new("Set by the system configuration");
    /// The time format's row.
    pub(crate) const TIME_FORMAT: Message = Message::new("Time _Format");
    /// The 24-hour clock.
    pub(crate) const HOURS_24: Message = Message::new("_24-hour");
    /// The 12-hour clock.
    pub(crate) const HOURS_12: Message = Message::new("AM / _PM");
    /// The date and time, on a 12-hour clock: a `strftime` format, as
    /// `GDateTime` reads it.
    pub const NOW_12: Message = Message::new("%e %B %Y, %l:%M %p");
    /// The date and time, on a 24-hour clock.
    pub const NOW_24: Message = Message::new("%e %B %Y, %R");
    /// The synchronisation's row: upstream's switch's title.
    pub(crate) const AUTOMATIC: Message = Message::new("Automatic _Date &amp; Time");
    /// What keeps the clock: the port's.
    pub(crate) const AUTOMATIC_LINE: Message =
        Message::new("Kept by the time service, from time servers over NTS");
    /// The clock synchronised: the port's.
    pub const SYNCHRONISED: Message = Message::new("Synchronised");
    /// The clock not synchronised: the port's.
    pub(crate) const UNSYNCHRONISED: Message = Message::new("Not synchronised");
    /// Why the clock is not synchronised where nothing can set it -- no
    /// time server to ask, and no hypervisor's clock (decision 0207): the
    /// port's.
    pub(crate) const UNSETTABLE_LINE: Message =
        Message::new("Nothing this machine reaches can set the clock");
    /// The synchronisation not known: the time service does not answer,
    /// or refuses this account.
    pub const UNKNOWN: Message = Message::new("Unknown");
}

/// Whether the clock is synchronised, as the time service says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Synchronisation {
    /// Not answered yet: nothing is said.
    #[default]
    Asked,
    /// Synchronised: set from sources that met the quorum, and kept since.
    Synchronised,
    /// Not, or no longer: not set since the machine started, or running on
    /// as it was kept since its sources stopped agreeing.
    Unsynchronised,
    /// Not, and nothing the machine reaches can set it.
    Unsettable,
    /// The time service does not answer, or what it says cannot be read.
    Unreachable,
    /// The time service refuses this account.
    Denied,
}

impl Synchronisation {
    /// What the row says of it.
    #[must_use]
    pub(crate) const fn said(self) -> Option<Message> {
        match self {
            Self::Asked => None,
            Self::Synchronised => Some(messages::SYNCHRONISED),
            Self::Unsynchronised | Self::Unsettable => Some(messages::UNSYNCHRONISED),
            Self::Unreachable | Self::Denied => Some(messages::UNKNOWN),
        }
    }

    /// What the row's line says: what keeps the clock, that nothing can,
    /// or why the synchronisation is not known.
    #[must_use]
    pub(crate) const fn line(self) -> Message {
        match self {
            Self::Asked | Self::Synchronised | Self::Unsynchronised => messages::AUTOMATIC_LINE,
            Self::Unsettable => messages::UNSETTABLE_LINE,
            Self::Unreachable => waiting::UNREACHABLE,
            Self::Denied => waiting::DENIED,
        }
    }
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

/// What the page shows: whether the clock is synchronised, `now` written
/// in `format`'s [`ClockFormat::format`], the machine's time zone where it
/// has one, and the time format, `format` active.
#[must_use]
pub fn view(
    synchronisation: Synchronisation,
    now: &str,
    zone: Option<&str>,
    format: ClockFormat,
) -> View {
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
                header: Vec::new(),
                rows: vec![
                    Row::new(
                        "synchronisation",
                        Text::of(messages::AUTOMATIC),
                        Kind::Value(synchronisation.said().map(Text::of)),
                    )
                    .under(Text::of(synchronisation.line())),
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
                header: Vec::new(),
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
pub(crate) fn all() -> Vec<Message> {
    vec![
        messages::DATE_TIME,
        messages::TIME_ZONE,
        messages::TIME_ZONE_LINE,
        messages::TIME_FORMAT,
        messages::HOURS_24,
        messages::HOURS_12,
        messages::NOW_12,
        messages::NOW_24,
        messages::AUTOMATIC,
        messages::AUTOMATIC_LINE,
        messages::SYNCHRONISED,
        messages::UNSYNCHRONISED,
        messages::UNSETTABLE_LINE,
        messages::UNKNOWN,
    ]
}

#[cfg(test)]
mod tests {
    use super::{CLOCK_FORMAT_ACTION, ClockFormat, Synchronisation, all, messages, view};
    use crate::text::Text;
    use crate::view::{Kind, Toggle};
    use crate::waiting;

    #[test]
    fn the_date_and_zone_are_shown_and_the_clock_format_chosen() {
        let shown = view(
            Synchronisation::Synchronised,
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

    /// Verifies: Q-043. Technique: partition. Oracle: specification.
    #[test]
    fn a_zone_the_machine_does_not_name_is_left_empty() {
        let shown = view(Synchronisation::Asked, "now", None, ClockFormat::Hours24);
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
        assert_eq!(all().len(), 14);
    }

    /// Verifies: R22.4. Technique: partition. Oracle: specification.
    #[test]
    fn the_synchronisation_is_said_once_the_time_service_answers() {
        let said = |synchronisation| {
            view(synchronisation, "now", None, ClockFormat::Hours24)
                .row("date-time", "synchronisation")
                .map(|row| (row.kind.clone(), row.subtitle.clone()))
        };
        let line = Some(Text::of(messages::AUTOMATIC_LINE));
        assert_eq!(
            said(Synchronisation::Asked),
            Some((Kind::Value(None), line.clone()))
        );
        assert_eq!(
            said(Synchronisation::Synchronised),
            Some((
                Kind::Value(Some(Text::of(messages::SYNCHRONISED))),
                line.clone()
            ))
        );
        assert_eq!(
            said(Synchronisation::Unsynchronised),
            Some((
                Kind::Value(Some(Text::of(messages::UNSYNCHRONISED))),
                line.clone()
            ))
        );
        assert_eq!(
            said(Synchronisation::Unsettable),
            Some((
                Kind::Value(Some(Text::of(messages::UNSYNCHRONISED))),
                Some(Text::of(messages::UNSETTABLE_LINE))
            ))
        );
        let unknown = Kind::Value(Some(Text::of(messages::UNKNOWN)));
        assert_eq!(
            said(Synchronisation::Unreachable),
            Some((unknown.clone(), Some(Text::of(waiting::UNREACHABLE))))
        );
        assert_eq!(
            said(Synchronisation::Denied),
            Some((unknown, Some(Text::of(waiting::DENIED))))
        );
        assert_eq!(Synchronisation::default(), Synchronisation::Asked);
    }
}

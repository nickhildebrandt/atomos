// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/util.cpp`; ported to Rust, each message the desktop's
//! one message type.
//!
//! What the model says to a person: every message untranslated, as GNOME
//! System Monitor wrote it, so that its translations apply unchanged.
//!
//! The model translates nothing. A message is the desktop's one message
//! type, [`atomos_gettext::Message`] (CONTRIBUTING §5d rule 28): the `msgid`
//! upstream hands `gettext(3)` -- byte for byte -- with its plural form
//! where it is a plural. A [`Text`] is a message with the count that chooses
//! its form and the arguments that fill its `printf` placeholders in the
//! order they are written. The program looks the message up in its
//! catalogue and then fills it; [`Text`]'s `Display` fills the English
//! original, which is what a test or a person without a catalogue reads.
//! [`messages`] lists every message the crate can return, which the
//! program's tests hold against the translation template, and [`note`] the
//! note upstream gives its translators.

use std::fmt;

use atomos_gettext::Message;

use crate::{open_files, priority, proc, processes, signal};

/// A message to show, with what fills it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Text {
    /// The message, untranslated.
    pub message: Message,
    /// The count that chooses a plural message's form (`ngettext`'s `n`).
    pub count: Option<u64>,
    /// The arguments of the message's placeholders (`%s`, `%d`), in order.
    pub arguments: Vec<String>,
}

impl Text {
    /// `message` with nothing to fill.
    #[must_use]
    pub fn of(message: Message) -> Self {
        Self::with(message, &[])
    }

    /// `message` with its placeholders' arguments.
    #[must_use]
    pub fn with(message: Message, arguments: &[&str]) -> Self {
        Self {
            message,
            count: None,
            arguments: arguments
                .iter()
                .map(|argument| (*argument).to_owned())
                .collect(),
        }
    }

    /// `message` in the form `count` chooses, its one placeholder (`%d`)
    /// filled with the count.
    #[must_use]
    pub(crate) fn counting(message: Message, count: u64) -> Self {
        Self {
            message,
            count: Some(count),
            arguments: vec![count.to_string()],
        }
    }
}

impl fmt::Display for Text {
    /// The English original -- the plural where the count is not one, as
    /// English's catalogue chooses -- with its placeholders filled by the
    /// desktop's one filler, as a translation is filled.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_gettext::filled(
            self.message.english(self.count),
            &self.arguments,
        ))
    }
}

/// A duration of weeks and days (upstream's `src/util.cpp`,
/// `format_duration_for_display`).
pub(crate) const WEEKS: Message = Message::new("%uw%ud");
/// Of days and hours.
pub(crate) const DAYS: Message = Message::new("%ud%02uh");
/// Of hours, minutes and seconds.
pub(crate) const HOURS: Message = Message::new("%u:%02u:%02u");
/// Of minutes, seconds and centiseconds.
pub(crate) const MINUTES: Message = Message::new("%u:%02u.%02u");

/// `centiseconds` as upstream writes a process's processor time: in the
/// two largest units it has, down to the hundredth of a second under an
/// hour.
#[must_use]
pub fn duration(centiseconds: u64) -> Text {
    let seconds = centiseconds / 100;
    let (minutes, hours, days) = (seconds / 60, seconds / 3_600, seconds / 86_400);
    let (message, values) = match (days / 7, days, hours, minutes) {
        (weeks @ 1.., ..) => (WEEKS, [weeks, days % 7, 0]),
        (0, 1.., ..) => (DAYS, [days, hours % 24, 0]),
        (0, 0, 1.., _) => (HOURS, [hours, minutes % 60, seconds % 60]),
        _ => (MINUTES, [minutes, seconds % 60, centiseconds % 100]),
    };
    let count = if message == WEEKS || message == DAYS {
        2
    } else {
        3
    };
    let written: Vec<String> = values[..count].iter().map(u64::to_string).collect();
    let arguments: Vec<&str> = written.iter().map(String::as_str).collect();
    Text::with(message, &arguments)
}

/// Every message the crate can return: the confirmations and failures of
/// a signal, the columns' titles, the processes' statuses and priorities,
/// the open files' types and the durations.
#[must_use]
pub fn messages() -> Vec<Message> {
    let mut all = signal::messages();
    all.extend(processes::messages());
    all.extend(proc::stat::messages());
    all.extend(priority::messages());
    all.extend(open_files::messages());
    all.extend([WEEKS, DAYS, HOURS, MINUTES]);
    all
}

/// The note upstream gives its translators for `message`, where it gives
/// one (its `/* xgettext: ... */` comments).
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    Some(match message {
        WEEKS => "xgettext: weeks, days",
        DAYS => "xgettext: days, hours (0 -> 23)",
        HOURS => "xgettext: hours (0 -> 23), minutes, seconds",
        MINUTES => "xgettext: minutes, seconds, centiseconds",
        _ => return signal::note(message).or_else(|| processes::note(message)),
    })
}

#[cfg(test)]
mod tests {
    use atomos_gettext::Message;

    use super::{Text, duration, messages, note};
    use crate::{processes, signal};

    #[test]
    fn a_text_fills_the_english_form_its_count_chooses() {
        assert_eq!(
            Text::counting(signal::END_SELECTED, 1).to_string(),
            "End Selected Process?"
        );
        assert_eq!(
            Text::counting(signal::END_SELECTED, 3).to_string(),
            "End 3 Selected Processes?"
        );
        assert_eq!(
            Text::with(signal::END_ONE, &["bash"]).to_string(),
            "End bash?"
        );
        assert_eq!(
            Text::of(signal::CANNOT_KILL).to_string(),
            "Cannot Kill Process"
        );
        let plain = Message::in_context("menu", "Quit");
        assert_eq!(Text::of(plain).message.context, Some("menu"));
    }

    #[test]
    fn the_listing_holds_every_message_once_and_the_notes_are_upstream_s() {
        let all = messages();
        let mut sorted = all.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), all.len(), "a message is listed twice");
        assert!(all.contains(&signal::CANNOT_KILL));
        assert!(all.contains(&signal::KILL_FAILED));
        assert_eq!(
            note(signal::END_ONE),
            Some("xgettext: primary alert message for ending single process")
        );
        assert_eq!(note(signal::CANNOT_KILL), None);
        assert_eq!(
            note(processes::Column::WaitingChannel.title()),
            Some(
                "xgettext: combined noun, the function the process is waiting in, see wchan ps(1)"
            )
        );
        assert_eq!(note(super::DAYS), Some("xgettext: days, hours (0 -> 23)"));
        assert_eq!(note(super::WEEKS), Some("xgettext: weeks, days"));
        assert_eq!(
            note(super::HOURS),
            Some("xgettext: hours (0 -> 23), minutes, seconds")
        );
        assert_eq!(
            note(super::MINUTES),
            Some("xgettext: minutes, seconds, centiseconds")
        );
    }

    #[test]
    fn a_duration_is_written_in_its_two_largest_units_as_upstream() {
        for (centiseconds, written) in [
            (0, "0:00.00"),
            (4_207, "0:42.07"),
            (360_000 - 1, "59:59.99"),
            (360_000, "1:00:00"),
            (366_100, "1:01:01"),
            (8_640_000, "1d00h"),
            (8_640_000 * 6 + 360_000 * 5, "6d05h"),
            (8_640_000 * 7, "1w0d"),
            (8_640_000 * 23, "3w2d"),
        ] {
            assert_eq!(
                duration(centiseconds).to_string(),
                written,
                "{centiseconds}"
            );
        }
    }
}

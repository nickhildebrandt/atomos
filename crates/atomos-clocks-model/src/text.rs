// SPDX-License-Identifier: GPL-3.0-or-later

//! What the engine says to a person: every message untranslated, as GNOME
//! Clocks 51.0 wrote it, so that its translations apply unchanged.
//!
//! The engine translates nothing. A [`Message`] is the `msgid` GNOME Clocks
//! hands `gettext(3)` -- byte for byte -- with its `msgctxt` where it has
//! one and its plural form where it is a plural; a [`Text`] is a message
//! with its count and the values that fill its `printf` placeholders, each
//! a text itself, or a literal: a name a person typed, a number already
//! written. The program looks every message up in its catalogue and fills
//! it with [`Text::translated`]; [`Text`]'s `Display` fills the English
//! original, which is what a test or a person without a catalogue reads.
//!
//! [`messages`] lists every message the crate can return, which the
//! program's tests hold against its translation template, and [`note`]
//! gives each message upstream's comment for its translators. The messages
//! come from `src/utils.vala`, `src/world-item.vala`, `src/alarm-row.vala`,
//! `src/alarm-setup-dialog.vala`, `src/alarm-sound-model.vala`,
//! `data/ui/sound-chooser.ui` and `src/stopwatch-laps-row.vala` of 51.0, and
//! the duration's unit phrases from `src/utils.vala` of 49.0 (the porting
//! specification, section 2.5); two list patterns are new in the port.

use std::fmt;

/// A message as the catalogue knows it: its context, its identifier and,
/// for a plural, the identifier's plural form. Upstream's comment for its
/// translators, where it has one, is [`note`]'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Message {
    /// The `msgctxt` that tells two uses of one text apart.
    pub context: Option<&'static str>,
    /// The `msgid`: the English original, and the key it is looked up by.
    pub identifier: &'static str,
    /// The `msgid_plural`, for a message whose form depends on a count.
    pub plural: Option<&'static str>,
}

impl Message {
    /// A message without context or plural form.
    #[must_use]
    pub const fn new(identifier: &'static str) -> Self {
        Self {
            context: None,
            identifier,
            plural: None,
        }
    }

    /// A message with a context.
    #[must_use]
    pub const fn in_context(context: &'static str, identifier: &'static str) -> Self {
        Self {
            context: Some(context),
            identifier,
            plural: None,
        }
    }

    /// A message whose form depends on a count (`ngettext`).
    #[must_use]
    pub const fn counted(singular: &'static str, plural: &'static str) -> Self {
        Self {
            context: None,
            identifier: singular,
            plural: Some(plural),
        }
    }

    /// The English form for a count, as `ngettext` without a catalogue
    /// chooses it: the plural for every count but one.
    fn english(self, count: Option<u64>) -> &'static str {
        match (self.plural, count) {
            (Some(plural), Some(count)) if count != 1 => plural,
            _ => self.identifier,
        }
    }
}

/// A text to show: a message with what fills it, or a literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Text {
    /// Text that is shown as it is: a name a person gave, a number written,
    /// a list of the locale's own abbreviations.
    Literal(String),
    /// A message, translated where it is shown.
    Message {
        /// The message, untranslated.
        message: Message,
        /// The count that chooses a plural message's form (`ngettext`'s
        /// `n`).
        count: Option<u64>,
        /// The values of the message's placeholders (`%s`, `%1$s`), in
        /// order, each translated before it is filled in.
        values: Vec<Text>,
    },
}

impl Text {
    /// A message with nothing to fill.
    #[must_use]
    pub fn of(message: Message) -> Self {
        Self::Message {
            message,
            count: None,
            values: Vec::new(),
        }
    }

    /// A message with the values of its placeholders.
    #[must_use]
    pub fn with(message: Message, values: Vec<Text>) -> Self {
        Self::Message {
            message,
            count: None,
            values,
        }
    }

    /// A plural message, its form chosen by `count`, with the values of its
    /// placeholders.
    #[must_use]
    pub fn counted(message: Message, count: u64, values: Vec<Text>) -> Self {
        Self::Message {
            message,
            count: Some(count),
            values,
        }
    }

    /// The text in the reader's language: `lookup` answers a message's
    /// translation for a count -- the plural form the count chooses -- and
    /// each value is translated the same way before the desktop's one
    /// filler puts it in its placeholder.
    #[must_use]
    pub fn translated(&self, lookup: &dyn Fn(&Message, Option<u64>) -> String) -> String {
        match self {
            Self::Literal(text) => text.clone(),
            Self::Message {
                message,
                count,
                values,
            } => {
                let template = lookup(message, *count);
                let filling: Vec<String> = values
                    .iter()
                    .map(|value| value.translated(lookup))
                    .collect();
                atomos_gettext::filled(&template, &filling)
            }
        }
    }
}

impl fmt::Display for Text {
    /// The English original, filled as a translation is filled.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.translated(&|message, count| message.english(count).to_owned()))
    }
}

// The messages of src/utils.vala (51.0).

/// A place at the local offset.
pub const CURRENT_TIMEZONE: Message = Message::new("Current timezone");
/// A place whose clock is behind the local one, by `%s` hours.
pub const HOURS_BEHIND: Message = Message::counted("%s hour behind", "%s hours behind");
/// A place whose clock is ahead of the local one, by `%s` hours.
pub const HOURS_AHEAD: Message = Message::counted("%s hour ahead", "%s hours ahead");
/// The repeat toggle of Monday.
pub const MONDAY_SYMBOL: Message = Message::in_context("Alarm|Repeat-On|Monday", "M");
/// The repeat toggle of Tuesday.
pub const TUESDAY_SYMBOL: Message = Message::in_context("Alarm|Repeat-On|Tuesday", "T");
/// The repeat toggle of Wednesday.
pub const WEDNESDAY_SYMBOL: Message = Message::in_context("Alarm|Repeat-On|Wednesday", "W");
/// The repeat toggle of Thursday.
pub const THURSDAY_SYMBOL: Message = Message::in_context("Alarm|Repeat-On|Thursday", "T");
/// The repeat toggle of Friday.
pub const FRIDAY_SYMBOL: Message = Message::in_context("Alarm|Repeat-On|Friday", "F");
/// The repeat toggle of Saturday.
pub const SATURDAY_SYMBOL: Message = Message::in_context("Alarm|Repeat-On|Saturday", "S");
/// The repeat toggle of Sunday.
pub const SUNDAY_SYMBOL: Message = Message::in_context("Alarm|Repeat-On|Sunday", "S");
/// An alarm that repeats on Mondays alone.
pub const MONDAYS: Message = Message::new("Mondays");
/// An alarm that repeats on Tuesdays alone.
pub const TUESDAYS: Message = Message::new("Tuesdays");
/// An alarm that repeats on Wednesdays alone.
pub const WEDNESDAYS: Message = Message::new("Wednesdays");
/// An alarm that repeats on Thursdays alone.
pub const THURSDAYS: Message = Message::new("Thursdays");
/// An alarm that repeats on Fridays alone.
pub const FRIDAYS: Message = Message::new("Fridays");
/// An alarm that repeats on Saturdays alone.
pub const SATURDAYS: Message = Message::new("Saturdays");
/// An alarm that repeats on Sundays alone.
pub const SUNDAYS: Message = Message::new("Sundays");
/// An alarm that repeats on all seven days.
pub const EVERY_DAY: Message = Message::new("Every Day");
/// An alarm that repeats from Monday to Friday.
pub const WEEKDAYS: Message = Message::new("Weekdays");
/// An alarm that repeats on Saturday and Sunday.
pub const WEEKENDS: Message = Message::new("Weekends");

// The unit phrases of the duration, from src/utils.vala of 49.0, which 50
// replaced by ICU's; and the list patterns new in the port, which join them
// as ICU's English joins units (the porting specification, section 2.5).

/// A number of days.
pub const DAYS: Message = Message::counted("%s day", "%s days");
/// A number of hours.
pub const HOURS: Message = Message::counted("%s hour", "%s hours");
/// A number of minutes.
pub const MINUTES: Message = Message::counted("%s minute", "%s minutes");
/// Two units of a duration, the larger first.
pub const TWO_UNITS: Message = Message::in_context("Units of a duration", "%1$s, %2$s");
/// Three units of a duration, the largest first.
pub const THREE_UNITS: Message = Message::in_context("Units of a duration", "%1$s, %2$s, %3$s");

// The messages of src/world-item.vala.

/// A place whose date is a day after the local one.
pub const TOMORROW: Message = Message::new("Tomorrow");
/// A place whose date is a day before the local one.
pub const YESTERDAY: Message = Message::new("Yesterday");

// The messages of src/alarm-row.vala.

/// A named alarm, snoozed until a time.
pub const SNOOZED_NAMED: Message = Message::new("%s: Snoozed until %s");
/// An unnamed alarm, snoozed until a time.
pub const SNOOZED: Message = Message::new("Snoozed until %s");
/// A named alarm that rang unanswered.
pub const MISSED_NAMED: Message = Message::new("Alarm %s was missed");
/// An unnamed alarm that rang unanswered.
pub const MISSED: Message = Message::new("Alarm was missed");

// The ring and snooze durations of src/alarm-setup-dialog.vala.

/// One minute.
pub const ONE_MINUTE: Message = Message::new("1 minute");
/// Five minutes.
pub const FIVE_MINUTES: Message = Message::new("5 minutes");
/// Ten minutes.
pub const TEN_MINUTES: Message = Message::new("10 minutes");
/// Fifteen minutes.
pub const FIFTEEN_MINUTES: Message = Message::new("15 minutes");
/// Twenty minutes.
pub const TWENTY_MINUTES: Message = Message::new("20 minutes");
/// Thirty minutes.
pub const THIRTY_MINUTES: Message = Message::new("30 minutes");

// The sounds of src/alarm-sound-model.vala and data/ui/sound-chooser.ui.

/// No sound.
pub const SILENT: Message = Message::new("Silent");
/// The sound `beep-beep`.
pub const BEEP_BEEP: Message = Message::new("Beep-Beep");
/// The sound `bird`.
pub const BIRD: Message = Message::new("Bird");
/// The sound `bonfire`.
pub const BONFIRE: Message = Message::new("Bonfire");
/// The sound `boudoir`.
pub const BOUDOIR: Message = Message::new("Boudoir");
/// The sound `bouncing`.
pub const BOUNCING: Message = Message::new("Bouncing");
/// The sound `cautious-steps`.
pub const CAUTIOUS_STEPS: Message = Message::new("Cautious Steps");
/// The sound `chirping`.
pub const CHIRPING: Message = Message::new("Chirping");
/// The sound `class-act`.
pub const CLASS_ACT: Message = Message::new("Class Act");
/// The sound `crossing-bell`.
pub const CROSSING_BELL: Message = Message::new("Crossing Bell");
/// The sound `daydreaming`.
pub const DAYDREAMING: Message = Message::new("Daydreaming");
/// The sound `digitone`.
pub const DIGITONE: Message = Message::new("Digitone");
/// The sound `enchanting`.
pub const ENCHANTING: Message = Message::new("Enchanting");
/// The sound `glass-bell`.
pub const GLASS_BELL: Message = Message::new("Glass Bell");
/// The sound `guitar`.
pub const GUITAR: Message = Message::new("Guitar");
/// The sound `jolly`.
pub const JOLLY: Message = Message::new("Jolly");
/// The sound `mystery`.
pub const MYSTERY: Message = Message::new("Mystery");
/// The sound `ping-ping`.
pub const PING_PING: Message = Message::new("Ping Ping");
/// The sound `school-bell`.
pub const SCHOOL_BELL: Message = Message::new("School Bell");
/// The sound `sonar`.
pub const SONAR: Message = Message::new("Sonar");
/// The sound `sparkling`.
pub const SPARKLING: Message = Message::new("Sparkling");
/// The sound `tingling`.
pub const TINGLING: Message = Message::new("Tingling");
/// The sound `toys`.
pub const TOYS: Message = Message::new("Toys");

// The message of src/stopwatch-laps-row.vala.

/// A lap's number.
pub const LAP: Message = Message::new("Lap %i");

/// The comment for translators of upstream's sounds.
const SOUND_NOTE: &str = "Translators: An alarm sound name";

/// Every message the crate can return, in the order written above, each
/// with upstream's comment for its translators where it has one.
const CATALOGUE: &[(Message, Option<&str>)] = &[
    (
        CURRENT_TIMEZONE,
        Some("Translators: The time is the same as the local time"),
    ),
    (
        HOURS_BEHIND,
        Some(
            "Translators: The (possibly fractical) number hours in the past\n\
             (relative to local) the clock/location is",
        ),
    ),
    (
        HOURS_AHEAD,
        Some(
            "Translators: The (possibly fractical) number hours in the\n\
             future (relative to local) the clock/location is",
        ),
    ),
    (
        MONDAY_SYMBOL,
        Some("Translators: This is used in the repeat toggle for Monday"),
    ),
    (
        TUESDAY_SYMBOL,
        Some("Translators: This is used in the repeat toggle for Tuesday"),
    ),
    (
        WEDNESDAY_SYMBOL,
        Some("Translators: This is used in the repeat toggle for Wednesday"),
    ),
    (
        THURSDAY_SYMBOL,
        Some("Translators: This is used in the repeat toggle for Thursday"),
    ),
    (
        FRIDAY_SYMBOL,
        Some("Translators: This is used in the repeat toggle for Friday"),
    ),
    (
        SATURDAY_SYMBOL,
        Some("Translators: This is used in the repeat toggle for Saturday"),
    ),
    (
        SUNDAY_SYMBOL,
        Some("Translators: This is used in the repeat toggle for Sunday"),
    ),
    (MONDAYS, None),
    (TUESDAYS, None),
    (WEDNESDAYS, None),
    (THURSDAYS, None),
    (FRIDAYS, None),
    (SATURDAYS, None),
    (SUNDAYS, None),
    (EVERY_DAY, None),
    (WEEKDAYS, None),
    (WEEKENDS, None),
    (DAYS, None),
    (HOURS, None),
    (MINUTES, None),
    (
        TWO_UNITS,
        Some(
            "Translators: Two parts of the time until an alarm rings, each a\n\
             whole phrase such as \"2 hours\" or \"5 minutes\", the larger first;\n\
             write them as your language lists the units of a duration",
        ),
    ),
    (
        THREE_UNITS,
        Some(
            "Translators: Three parts of the time until an alarm rings, each a\n\
             whole phrase such as \"1 day\", \"2 hours\" or \"5 minutes\", the\n\
             largest first; write them as your language lists the units of a\n\
             duration",
        ),
    ),
    (TOMORROW, None),
    (YESTERDAY, None),
    (
        SNOOZED_NAMED,
        Some("Translators: The alarm for the time %s titled %s has been \"snoozed\""),
    ),
    (SNOOZED, Some("Translators: %s is a time")),
    (
        MISSED_NAMED,
        Some("Translators: The alarm titled %s was \"missed\""),
    ),
    (MISSED, None),
    (ONE_MINUTE, None),
    (FIVE_MINUTES, None),
    (TEN_MINUTES, None),
    (FIFTEEN_MINUTES, None),
    (TWENTY_MINUTES, None),
    (THIRTY_MINUTES, None),
    (
        SILENT,
        Some("Translators: An alarm or timer empty sound name"),
    ),
    (BEEP_BEEP, Some(SOUND_NOTE)),
    (BIRD, Some(SOUND_NOTE)),
    (BONFIRE, Some(SOUND_NOTE)),
    (BOUDOIR, Some(SOUND_NOTE)),
    (BOUNCING, Some(SOUND_NOTE)),
    (CAUTIOUS_STEPS, Some(SOUND_NOTE)),
    (CHIRPING, Some(SOUND_NOTE)),
    (CLASS_ACT, Some(SOUND_NOTE)),
    (CROSSING_BELL, Some(SOUND_NOTE)),
    (DAYDREAMING, Some(SOUND_NOTE)),
    (DIGITONE, Some(SOUND_NOTE)),
    (ENCHANTING, Some(SOUND_NOTE)),
    (GLASS_BELL, Some(SOUND_NOTE)),
    (GUITAR, Some(SOUND_NOTE)),
    (JOLLY, Some(SOUND_NOTE)),
    (MYSTERY, Some(SOUND_NOTE)),
    (PING_PING, Some(SOUND_NOTE)),
    (SCHOOL_BELL, Some(SOUND_NOTE)),
    (SONAR, Some(SOUND_NOTE)),
    (SPARKLING, Some(SOUND_NOTE)),
    (TINGLING, Some(SOUND_NOTE)),
    (TOYS, Some(SOUND_NOTE)),
    (LAP, None),
];

/// Every message the crate can return, each once, in a stable order: the
/// order of upstream's files above.
#[must_use]
pub fn messages() -> Vec<Message> {
    CATALOGUE.iter().map(|(message, _)| *message).collect()
}

/// Upstream's comment for the translators of a message -- its lines joined
/// by `\n`, as `xgettext` extracts them -- or `None` where upstream wrote
/// none or the message is not the crate's.
#[must_use]
pub fn note(message: &Message) -> Option<&'static str> {
    CATALOGUE
        .iter()
        .find(|(known, _)| known == message)
        .and_then(|(_, note)| *note)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{
        CATALOGUE, HOURS_BEHIND, LAP, MISSED, Message, SILENT, TOYS, TWO_UNITS, Text, messages,
        note,
    };

    #[test]
    fn a_message_is_made_of_its_context_identifier_and_plural() {
        let in_context = Message::in_context("Alarm|Repeat-On|Monday", "M");
        assert_eq!(
            (in_context.context, in_context.identifier, in_context.plural),
            (Some("Alarm|Repeat-On|Monday"), "M", None)
        );
        let counted = Message::counted("%s day", "%s days");
        assert_eq!(
            (counted.context, counted.identifier, counted.plural),
            (None, "%s day", Some("%s days"))
        );
    }

    #[test]
    fn a_message_is_written_in_english_without_a_catalogue() {
        assert_eq!(Text::of(MISSED).to_string(), "Alarm was missed");
        assert_eq!(
            Text::with(LAP, vec![Text::Literal("3".to_owned())]).to_string(),
            "Lap 3"
        );
        assert_eq!(Text::Literal("07:00".to_owned()).to_string(), "07:00");
    }

    #[test]
    fn a_count_chooses_the_english_plural_as_ngettext_does() {
        let hours =
            |count| Text::counted(HOURS_BEHIND, count, vec![Text::Literal(count.to_string())]);
        assert_eq!(hours(1).to_string(), "1 hour behind");
        assert_eq!(hours(0).to_string(), "0 hours behind");
        assert_eq!(hours(2).to_string(), "2 hours behind");
        assert_eq!(
            Text::with(HOURS_BEHIND, vec![Text::Literal("1".to_owned())]).to_string(),
            "1 hour behind",
            "no count, the singular"
        );
    }

    #[test]
    fn values_are_translated_before_they_are_filled_in() {
        let text = Text::with(
            TWO_UNITS,
            vec![
                Text::counted(HOURS_BEHIND, 2, vec![Text::Literal("2".to_owned())]),
                Text::of(TOYS),
            ],
        );
        let lookup = |message: &Message, count: Option<u64>| -> String {
            match (message.identifier, count) {
                ("%1$s, %2$s", _) => "%2$s / %1$s".to_owned(),
                ("%s hour behind", Some(2)) => "%s Stunden".to_owned(),
                ("Toys", None) => "Spielzeug".to_owned(),
                (other, _) => other.to_owned(),
            }
        };
        assert_eq!(text.translated(&lookup), "Spielzeug / 2 Stunden");
    }

    #[test]
    fn every_message_is_listed_once() {
        let listed = messages();
        let unique: HashSet<Message> = listed.iter().copied().collect();
        assert_eq!(unique.len(), listed.len());
        assert_eq!(listed.len(), CATALOGUE.len());
        assert_eq!(listed.first(), Some(&CATALOGUE[0].0));
    }

    #[test]
    fn a_note_is_upstream_s_comment_for_translators() {
        assert_eq!(
            note(&SILENT),
            Some("Translators: An alarm or timer empty sound name")
        );
        assert_eq!(note(&TOYS), Some("Translators: An alarm sound name"));
        assert_eq!(note(&MISSED), None, "upstream wrote none");
        assert_eq!(note(&Message::new("Not ours")), None);
        assert!(
            CATALOGUE
                .iter()
                .filter_map(|(_, note)| *note)
                .all(|note| note.starts_with("Translators: ")),
            "every note speaks to the translators"
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The locale's words a moment is written with: the periods before and
//! after noon, the weekdays' and the months' names and abbreviations.
//!
//! They are GLib's own messages, by context and identifier
//! (`glib/gdatetime.c`, the names GLib writes where the C library gives it
//! none), so that GLib's translations of them -- every language's
//! `glib20` catalogue -- are this domain's. A month has two forms, as GLib
//! and the C library keep them: the form that stands with a day's number
//! ("5 March", Polish "5 marca"), which `%B` and `%b` write, and the form
//! that stands alone ("March 2024", Polish "marzec"), which `%OB` and
//! `%Ob` write.

use atomos_gettext::{Message, Translation};
use jiff::civil::Weekday;

/// The period before noon, `%p` of 01:00.
const AM: Message = Message::in_context("GDateTime", "AM");

/// The period from noon on, `%p` of 13:00.
const PM: Message = Message::in_context("GDateTime", "PM");

/// The weekdays' names, Monday first.
const WEEKDAY_NAMES: [Message; 7] = days("full weekday name");

/// The weekdays' abbreviations, Monday first.
const WEEKDAY_ABBREVIATIONS: [Message; 7] = [
    Message::in_context("abbreviated weekday name", "Mon"),
    Message::in_context("abbreviated weekday name", "Tue"),
    Message::in_context("abbreviated weekday name", "Wed"),
    Message::in_context("abbreviated weekday name", "Thu"),
    Message::in_context("abbreviated weekday name", "Fri"),
    Message::in_context("abbreviated weekday name", "Sat"),
    Message::in_context("abbreviated weekday name", "Sun"),
];

/// The months' names where they stand with a day's number, January first.
const MONTH_NAMES: [Message; 12] = months("full month name with day");

/// The months' abbreviations where they stand with a day's number.
const MONTH_ABBREVIATIONS: [Message; 12] = abbreviations("abbreviated month name with day");

/// The months' names where they stand alone.
const ALONE_MONTH_NAMES: [Message; 12] = months("full month name");

/// The months' abbreviations where they stand alone.
const ALONE_MONTH_ABBREVIATIONS: [Message; 12] = abbreviations("abbreviated month name");

/// The weekdays' names in `context`, Monday first.
const fn days(context: &'static str) -> [Message; 7] {
    [
        Message::in_context(context, "Monday"),
        Message::in_context(context, "Tuesday"),
        Message::in_context(context, "Wednesday"),
        Message::in_context(context, "Thursday"),
        Message::in_context(context, "Friday"),
        Message::in_context(context, "Saturday"),
        Message::in_context(context, "Sunday"),
    ]
}

/// The months' names in `context`, January first.
const fn months(context: &'static str) -> [Message; 12] {
    [
        Message::in_context(context, "January"),
        Message::in_context(context, "February"),
        Message::in_context(context, "March"),
        Message::in_context(context, "April"),
        Message::in_context(context, "May"),
        Message::in_context(context, "June"),
        Message::in_context(context, "July"),
        Message::in_context(context, "August"),
        Message::in_context(context, "September"),
        Message::in_context(context, "October"),
        Message::in_context(context, "November"),
        Message::in_context(context, "December"),
    ]
}

/// The months' abbreviations in `context`, January first.
const fn abbreviations(context: &'static str) -> [Message; 12] {
    [
        Message::in_context(context, "Jan"),
        Message::in_context(context, "Feb"),
        Message::in_context(context, "Mar"),
        Message::in_context(context, "Apr"),
        Message::in_context(context, "May"),
        Message::in_context(context, "Jun"),
        Message::in_context(context, "Jul"),
        Message::in_context(context, "Aug"),
        Message::in_context(context, "Sep"),
        Message::in_context(context, "Oct"),
        Message::in_context(context, "Nov"),
        Message::in_context(context, "Dec"),
    ]
}

/// The words of a locale, as its catalogue translates them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Words {
    /// The periods before and after noon.
    periods: [String; 2],
    /// The weekdays' names, Monday first.
    weekday_names: [String; 7],
    /// The weekdays' abbreviations, Monday first.
    weekday_abbreviations: [String; 7],
    /// The months' names with a day, January first.
    month_names: [String; 12],
    /// The months' abbreviations with a day.
    month_abbreviations: [String; 12],
    /// The months' names alone.
    alone_month_names: [String; 12],
    /// The months' abbreviations alone.
    alone_month_abbreviations: [String; 12],
    /// The locale's digits, nought first, which `%O` writes a number in:
    /// the C library's `outdigit` of `LC_CTYPE`, which no catalogue holds.
    digits: [char; 10],
}

/// The digits a number is written in where the locale names none of its
/// own: ASCII's.
const ASCII_DIGITS: [char; 10] = ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'];

impl Words {
    /// The words `translation` says.
    #[must_use]
    pub fn of(translation: &dyn Translation) -> Self {
        Self {
            periods: [AM, PM].map(|message| translation.text(&message)),
            weekday_names: WEEKDAY_NAMES.map(|message| translation.text(&message)),
            weekday_abbreviations: WEEKDAY_ABBREVIATIONS.map(|message| translation.text(&message)),
            month_names: MONTH_NAMES.map(|message| translation.text(&message)),
            month_abbreviations: MONTH_ABBREVIATIONS.map(|message| translation.text(&message)),
            alone_month_names: ALONE_MONTH_NAMES.map(|message| translation.text(&message)),
            alone_month_abbreviations: ALONE_MONTH_ABBREVIATIONS
                .map(|message| translation.text(&message)),
            digits: ASCII_DIGITS,
        }
    }

    /// The words, a number written by `%O` in `digits` -- the locale's, as
    /// the C library says them (`_NL_CTYPE_OUTDIGIT0_MB` on), which the
    /// desktop's kit reads -- in place of ASCII's.
    #[must_use]
    pub fn with_digits(mut self, digits: [char; 10]) -> Self {
        self.digits = digits;
        self
    }

    /// The locale's digit of `value` (0 to 9).
    #[must_use]
    pub fn digit(&self, value: u32) -> char {
        self.digits[usize::try_from(value % 10).unwrap_or_default()]
    }

    /// The period an hour of the day (0 to 23) is in: before noon or from
    /// noon on.
    #[must_use]
    pub fn period(&self, hour: i8) -> &str {
        &self.periods[usize::from(hour >= 12)]
    }

    /// `weekday`'s name.
    #[must_use]
    pub fn weekday_name(&self, weekday: Weekday) -> &str {
        &self.weekday_names[weekday_index(weekday)]
    }

    /// `weekday`'s abbreviation.
    #[must_use]
    pub fn weekday_abbreviation(&self, weekday: Weekday) -> &str {
        &self.weekday_abbreviations[weekday_index(weekday)]
    }

    /// The name of `month` (1 to 12, read modulo 12), where it stands with
    /// a day's number when `with_day`, alone otherwise.
    #[must_use]
    pub fn month_name(&self, month: i8, with_day: bool) -> &str {
        let names = if with_day {
            &self.month_names
        } else {
            &self.alone_month_names
        };
        &names[month_index(month)]
    }

    /// The abbreviation of `month`, with a day's number when `with_day`.
    #[must_use]
    pub fn month_abbreviation(&self, month: i8, with_day: bool) -> &str {
        let abbreviations = if with_day {
            &self.month_abbreviations
        } else {
            &self.alone_month_abbreviations
        };
        &abbreviations[month_index(month)]
    }
}

/// `weekday`'s place, Monday nought.
fn weekday_index(weekday: Weekday) -> usize {
    usize::from(weekday.to_monday_zero_offset().unsigned_abs())
}

/// A month's place, January nought, of a month read modulo 12.
fn month_index(month: i8) -> usize {
    usize::from((i16::from(month) - 1).rem_euclid(12).unsigned_abs())
}

/// Every message of the words, in the order a template lists them.
pub(crate) fn messages() -> Vec<Message> {
    let mut all = vec![AM, PM];
    all.extend(WEEKDAY_NAMES);
    all.extend(WEEKDAY_ABBREVIATIONS);
    all.extend(MONTH_NAMES);
    all.extend(MONTH_ABBREVIATIONS);
    all.extend(ALONE_MONTH_NAMES);
    all.extend(ALONE_MONTH_ABBREVIATIONS);
    all
}

/// The note to translators of a word's message: what its context means.
pub(crate) fn note(message: &Message) -> Option<&'static str> {
    let note = match message.context? {
        "GDateTime" => "The period of a time on a 12-hour clock, as %p writes it.",
        "full weekday name" => "A weekday's name, as %A writes it.",
        "abbreviated weekday name" => "A weekday's abbreviation, as %a writes it.",
        "full month name with day" => {
            "A month's name where it stands with a day's number, as %B writes it: \"5 March\"."
        }
        "abbreviated month name with day" => {
            "A month's abbreviation where it stands with a day's number, as %b writes it: \
             \"5 Mar\"."
        }
        "full month name" => {
            "A month's name where it stands alone, as %OB writes it: \"March 2024\"."
        }
        "abbreviated month name" => {
            "A month's abbreviation where it stands alone, as %Ob writes it."
        }
        _ => return None,
    };
    Some(note)
}

#[cfg(test)]
mod tests {
    use atomos_gettext::{English, Message, Translation};
    use jiff::civil::Weekday;

    use super::{Words, abbreviations, days, messages, months, note};

    #[test]
    fn each_list_names_its_days_and_months_in_order_in_its_context() {
        // Requirement: a list's messages are the week's days from Monday
        // and the year's months from January, each in the list's context,
        // as GLib's catalogue holds them. Technique: each list made at run
        // time in a context of the test's. Oracle: the English names.
        let named = |messages: &[Message]| -> Vec<(Option<&str>, &str)> {
            messages
                .iter()
                .map(|message| (message.context, message.identifier))
                .collect()
        };
        let all = |context: &'static str, names: &[&'static str]| -> Vec<(Option<&str>, &str)> {
            names.iter().map(|name| (Some(context), *name)).collect()
        };
        assert_eq!(
            named(&days("c")),
            all(
                "c",
                &[
                    "Monday",
                    "Tuesday",
                    "Wednesday",
                    "Thursday",
                    "Friday",
                    "Saturday",
                    "Sunday"
                ]
            )
        );
        assert_eq!(
            named(&months("c")),
            all(
                "c",
                &[
                    "January",
                    "February",
                    "March",
                    "April",
                    "May",
                    "June",
                    "July",
                    "August",
                    "September",
                    "October",
                    "November",
                    "December"
                ]
            )
        );
        assert_eq!(
            named(&abbreviations("c")),
            all(
                "c",
                &[
                    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                    "Dec"
                ]
            )
        );
    }

    /// A translation that writes each message's context before it.
    struct Marked;

    impl Translation for Marked {
        fn text(&self, message: &Message) -> String {
            format!(
                "{}|{}",
                message.context.unwrap_or_default(),
                message.identifier
            )
        }

        fn counted(&self, message: &Message, count: u64) -> String {
            message.english(Some(count)).to_owned()
        }
    }

    #[test]
    fn english_words_are_glib_s_own() {
        let words = Words::of(&English);
        assert_eq!((words.period(0), words.period(11)), ("AM", "AM"));
        assert_eq!((words.period(12), words.period(23)), ("PM", "PM"));
        assert_eq!(words.weekday_name(Weekday::Monday), "Monday");
        assert_eq!(words.weekday_abbreviation(Weekday::Sunday), "Sun");
        assert_eq!(words.month_name(1, true), "January");
        assert_eq!(words.month_abbreviation(12, false), "Dec");
    }

    #[test]
    fn each_word_is_the_translation_of_its_context() {
        let words = Words::of(&Marked);
        assert_eq!(words.period(13), "GDateTime|PM");
        assert_eq!(
            words.weekday_name(Weekday::Wednesday),
            "full weekday name|Wednesday"
        );
        assert_eq!(
            words.weekday_abbreviation(Weekday::Saturday),
            "abbreviated weekday name|Sat"
        );
        assert_eq!(words.month_name(3, true), "full month name with day|March");
        assert_eq!(words.month_name(3, false), "full month name|March");
        assert_eq!(
            words.month_abbreviation(5, true),
            "abbreviated month name with day|May"
        );
        assert_eq!(
            words.month_abbreviation(5, false),
            "abbreviated month name|May"
        );
        // A counted message, which no word is, stays English.
        let days = Message::counted("%d day", "%d days");
        assert_eq!(Marked.counted(&days, 2), "%d days");
    }

    #[test]
    fn a_month_beyond_the_year_is_read_modulo_twelve() {
        let words = Words::of(&English);
        assert_eq!(words.month_name(13, true), "January");
        assert_eq!(words.month_name(0, true), "December");
        // -128 is 4 modulo 12.
        assert_eq!(words.month_name(i8::MIN, true), "April");
    }

    #[test]
    fn the_words_are_sixty_four_messages_each_with_its_note() {
        let all = messages();
        assert_eq!(all.len(), 64);
        assert!(all.iter().all(|message| note(message).is_some()));
        assert_eq!(note(&Message::new("May")), None);
        assert_eq!(note(&Message::in_context("elsewhere", "May")), None);
    }
}

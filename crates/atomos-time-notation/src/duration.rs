// SPDX-License-Identifier: Apache-2.0

//! A duration as a person reads it, in one of two forms (architecture
//! review r24, R24-7):
//!
//! - **a running face** ([`Face`]): what counts on a screen -- a
//!   stopwatch, a timer, a recording -- `M:SS` below an hour and `H:MM:SS`
//!   from an hour on, each colon the ratio sign as in the time of day
//!   ([`RATIO`]), and its tenth after the locale's radix where it counts in
//!   tenths: `0:20.5` for twenty and a half seconds. One layout for every
//!   face, so that a timer reads the same in the top bar and in the
//!   Clocks;
//! - **a span in words** ([`span`]): how long something took or will
//!   take -- `45 s`, `3 min 7 s`, `1 h 5 min`, `3 d 4 h` --, its two largest
//!   units: the days from a day on, the hours from an hour on, the seconds
//!   below it, each number and its unit's symbol joined by a
//!   no-break space; below a minute in tenths where the caller counts them
//!   (`4.2 s`).
//!
//! A face's and a span's parts are cut, never rounded: a face never shows
//! a second that has not passed. A lap's difference to the lap before
//! ([`difference`]) is a face with its sign: U+2212 MINUS SIGN where it is
//! shorter, `+` where it is longer, none where it is as long.

use std::cmp::Ordering;
use std::time::Duration;

use atomos_gettext::{Message, Translation, filled};

use crate::clock::RATIO;

/// A span of whole seconds below a minute, its number written already
/// (with its tenth where it has one).
const SECONDS: Message = Message::new("%s\u{a0}s");

/// A span of whole minutes below an hour.
const MINUTES: Message = Message::new("%d\u{a0}min");

/// A span of minutes and seconds below an hour.
const MINUTES_SECONDS: Message = Message::new("%1$d\u{a0}min %2$d\u{a0}s");

/// A span of whole hours.
const HOURS: Message = Message::new("%d\u{a0}h");

/// A span of hours and minutes.
const HOURS_MINUTES: Message = Message::new("%1$d\u{a0}h %2$d\u{a0}min");

/// A span of whole days.
const DAYS: Message = Message::new("%d\u{a0}d");

/// A span of days and hours.
const DAYS_HOURS: Message = Message::new("%1$d\u{a0}d %2$d\u{a0}h");

/// The messages of a span and their notes, in a template's order.
const NOTES: [(Message, &str); 7] = [
    (
        SECONDS,
        "A span below a minute: %s is its number of seconds, written already, perhaps with a \
         tenth. The unit is the SI symbol of the second; keep the no-break space before it.",
    ),
    (
        MINUTES,
        "A span of whole minutes below an hour: %d is its number of minutes. The unit is the \
         symbol of the minute; keep the no-break space before it.",
    ),
    (
        MINUTES_SECONDS,
        "A span below an hour: %1$d is its minutes, %2$d its seconds, \"3 min 7 s\".",
    ),
    (
        HOURS,
        "A span of whole hours: %d is its number of hours. The unit is the symbol of the hour; \
         keep the no-break space before it.",
    ),
    (
        HOURS_MINUTES,
        "A span of an hour or more: %1$d is its hours, %2$d its minutes, \"1 h 5 min\".",
    ),
    (
        DAYS,
        "A span of whole days: %d is its number of days. The unit is the symbol of the day; \
         keep the no-break space before it.",
    ),
    (
        DAYS_HOURS,
        "A span of a day or more: %1$d is its days, %2$d its hours, \"3 d 4 h\".",
    ),
];

/// The tenths of a second in a nanosecond count.
const TENTH: u32 = 100_000_000;

/// A sign of a shorter lap: U+2212 MINUS SIGN.
const MINUS: char = '\u{2212}';

/// How finely a duration is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precision {
    /// In whole seconds.
    Seconds,
    /// In tenths of a second.
    Tenths,
}

/// A running face's parts, each cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Face {
    /// Whole hours.
    pub hours: u64,
    /// Minutes of the hour.
    pub minutes: u8,
    /// Seconds of the minute.
    pub seconds: u8,
    /// The tenth of the second.
    pub tenths: u8,
}

impl Face {
    /// The face of `span`.
    #[must_use]
    pub fn of(span: Duration) -> Self {
        let seconds = span.as_secs();
        let part = |value: u64| u8::try_from(value % 60).unwrap_or_default();
        Self {
            hours: seconds / 3600,
            minutes: part(seconds / 60),
            seconds: part(seconds),
            tenths: u8::try_from(span.subsec_nanos() / TENTH).unwrap_or_default(),
        }
    }

    /// The face written: `M:SS` below an hour, `H:MM:SS` from an hour on,
    /// each colon the ratio sign, and in tenths its tenth after `radix`.
    #[must_use]
    pub fn written(&self, precision: Precision, radix: char) -> String {
        let mut text = if self.hours > 0 {
            format!(
                "{}{RATIO}{:02}{RATIO}{:02}",
                self.hours, self.minutes, self.seconds
            )
        } else {
            format!("{}{RATIO}{:02}", self.minutes, self.seconds)
        };
        if precision == Precision::Tenths {
            text.push(radix);
            text.push(char::from(b'0' + self.tenths % 10));
        }
        text
    }
}

/// `span` as a running face.
#[must_use]
pub fn running(span: Duration, precision: Precision, radix: char) -> String {
    Face::of(span).written(precision, radix)
}

/// A lap's difference to the lap before, `ordering` its own against the
/// one before's: a running face in tenths with its sign.
#[must_use]
pub fn difference(ordering: Ordering, span: Duration, radix: char) -> String {
    let face = running(span, Precision::Tenths, radix);
    match ordering {
        Ordering::Less => format!("{MINUS}{face}"),
        Ordering::Equal => face,
        Ordering::Greater => format!("+{face}"),
    }
}

/// `duration` as a span in words, its messages said by `translation`, its
/// tenths -- below a minute, where `precision` counts them -- after
/// `radix`.
#[must_use]
pub fn span(
    duration: Duration,
    precision: Precision,
    translation: &dyn Translation,
    radix: char,
) -> String {
    words(duration, precision, translation, radix, Largest::Days)
}

/// `duration` as the span between two clocks' times of day, in words: in
/// hours and minutes however long, as a time zone's offset is said --
/// "26 h", never "1 d 2 h" --, its messages said by `translation`.
#[must_use]
pub fn offset(duration: Duration, translation: &dyn Translation) -> String {
    words(
        duration,
        Precision::Seconds,
        translation,
        '.',
        Largest::Hours,
    )
}

/// The largest unit a span is said in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Largest {
    /// Days, from a day on.
    Days,
    /// Hours, however many.
    Hours,
}

/// `duration` in words, from `largest` down: [`span`] and [`offset`].
fn words(
    duration: Duration,
    precision: Precision,
    translation: &dyn Translation,
    radix: char,
    largest: Largest,
) -> String {
    let face = Face::of(duration);
    let (days, hours) = match largest {
        Largest::Days => (face.hours / 24, face.hours % 24),
        Largest::Hours => (0, face.hours),
    };
    if days > 0 {
        return if hours == 0 {
            filled(&translation.text(&DAYS), &[days.to_string()])
        } else {
            filled(
                &translation.text(&DAYS_HOURS),
                &[days.to_string(), hours.to_string()],
            )
        };
    }
    let minutes = u64::from(face.minutes);
    let seconds = u64::from(face.seconds);
    match (hours, minutes, seconds) {
        (0, 0, seconds) => {
            let mut number = seconds.to_string();
            if precision == Precision::Tenths {
                number.push(radix);
                number.push(char::from(b'0' + face.tenths % 10));
            }
            filled(&translation.text(&SECONDS), &[number])
        }
        (0, minutes, 0) => filled(&translation.text(&MINUTES), &[minutes.to_string()]),
        (0, minutes, seconds) => filled(
            &translation.text(&MINUTES_SECONDS),
            &[minutes.to_string(), seconds.to_string()],
        ),
        (hours, 0, _) => filled(&translation.text(&HOURS), &[hours.to_string()]),
        (hours, minutes, _) => filled(
            &translation.text(&HOURS_MINUTES),
            &[hours.to_string(), minutes.to_string()],
        ),
    }
}

/// Every message of a span, in the order a template lists them.
pub(crate) fn messages() -> Vec<Message> {
    NOTES.iter().map(|(message, _)| *message).collect()
}

/// The note of a message of a span.
pub(crate) fn note(message: &Message) -> Option<&'static str> {
    NOTES
        .iter()
        .find(|(noted, _)| noted == message)
        .map(|(_, note)| *note)
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;
    use std::time::Duration;

    use atomos_gettext::{English, Message, Translation};
    use proptest::prelude::*;

    use super::{Face, Precision, difference, messages, note, offset, running, span};

    /// A duration of `seconds` and `millis`.
    fn at(seconds: u64, millis: u64) -> Duration {
        Duration::from_secs(seconds) + Duration::from_millis(millis)
    }

    /// `duration` as a span in English, in whole seconds.
    fn words(duration: Duration) -> String {
        span(duration, Precision::Seconds, &English, '.')
    }

    /// A catalogue that writes the units German's way, with a comma.
    struct German;

    impl Translation for German {
        fn text(&self, message: &Message) -> String {
            message.identifier.replace("%1$d\u{a0}h", "%1$d\u{a0}Std.")
        }

        fn counted(&self, message: &Message, count: u64) -> String {
            message.english(Some(count)).to_owned()
        }
    }

    #[test]
    fn a_face_shows_its_hours_from_an_hour_on() {
        let cases = [
            (at(0, 0), "0\u{2236}00"),
            (at(59, 999), "0\u{2236}59"),
            (at(300, 0), "5\u{2236}00"),
            (at(3_599, 999), "59\u{2236}59"),
            (at(3_600, 0), "1\u{2236}00\u{2236}00"),
            (at(3_723, 0), "1\u{2236}02\u{2236}03"),
            (at(100 * 3_600 + 61, 0), "100\u{2236}01\u{2236}01"),
        ];
        for (duration, expected) in cases {
            assert_eq!(running(duration, Precision::Seconds, '.'), expected);
        }
    }

    #[test]
    fn a_face_in_tenths_writes_its_tenth_after_the_locale_s_radix() {
        assert_eq!(
            running(at(20, 500), Precision::Tenths, '.'),
            "0\u{2236}20.5"
        );
        assert_eq!(running(at(2, 599), Precision::Tenths, ','), "0\u{2236}02,5");
        assert_eq!(
            Face::of(Duration::new(3_723, 987_654_321)),
            Face {
                hours: 1,
                minutes: 2,
                seconds: 3,
                tenths: 9
            }
        );
    }

    #[test]
    fn a_lap_s_difference_carries_its_sign_and_none_where_equal() {
        assert_eq!(
            difference(Ordering::Less, at(5, 0), '.'),
            "\u{2212}0\u{2236}05.0"
        );
        assert_eq!(
            difference(Ordering::Greater, at(61, 250), ','),
            "+1\u{2236}01,2"
        );
        assert_eq!(difference(Ordering::Equal, at(0, 0), '.'), "0\u{2236}00.0");
    }

    #[test]
    fn a_span_says_its_largest_units_and_drops_a_nought() {
        let cases = [
            (at(0, 0), "0\u{a0}s"),
            (at(45, 900), "45\u{a0}s"),
            (at(60, 0), "1\u{a0}min"),
            (at(187, 0), "3\u{a0}min 7\u{a0}s"),
            (at(3_599, 0), "59\u{a0}min 59\u{a0}s"),
            (at(3_600, 0), "1\u{a0}h"),
            (at(3_659, 0), "1\u{a0}h"),
            (at(3_900, 0), "1\u{a0}h 5\u{a0}min"),
            (at(7_200, 0), "2\u{a0}h"),
            (at(125 * 60, 0), "2\u{a0}h 5\u{a0}min"),
            (at(86_399, 0), "23\u{a0}h 59\u{a0}min"),
            (at(86_400, 0), "1\u{a0}d"),
            (at(86_400 + 3_599, 0), "1\u{a0}d"),
            (at(3 * 86_400 + 4 * 3_600 + 59, 0), "3\u{a0}d 4\u{a0}h"),
            (at(400 * 86_400, 0), "400\u{a0}d"),
        ];
        for (duration, expected) in cases {
            assert_eq!(words(duration), expected, "{duration:?}");
        }
    }

    #[test]
    fn an_offset_is_said_in_hours_however_long() {
        let offset = |seconds| offset(at(seconds, 0), &English);
        assert_eq!(offset(0), "0\u{a0}s");
        assert_eq!(offset(45 * 60), "45\u{a0}min");
        assert_eq!(offset(4 * 3_600 + 45 * 60), "4\u{a0}h 45\u{a0}min");
        assert_eq!(offset(86_400), "24\u{a0}h");
        assert_eq!(offset(26 * 3_600), "26\u{a0}h");
    }

    #[test]
    fn a_span_below_a_minute_counts_its_tenths_where_asked() {
        let tenths = |duration| span(duration, Precision::Tenths, &English, ',');
        assert_eq!(tenths(at(0, 40)), "0,0\u{a0}s");
        assert_eq!(tenths(at(4, 250)), "4,2\u{a0}s");
        assert_eq!(tenths(at(59, 940)), "59,9\u{a0}s");
        assert_eq!(tenths(at(187, 500)), "3\u{a0}min 7\u{a0}s");
    }

    #[test]
    fn a_span_s_words_are_its_catalogue_s() {
        assert_eq!(
            span(at(3_900, 0), Precision::Seconds, &German, ','),
            "1\u{a0}Std. 5\u{a0}min"
        );
        // A counted message, which no span says, stays English.
        let days = Message::counted("%d day", "%d days");
        assert_eq!(German.counted(&days, 2), "%d days");
    }

    #[test]
    fn every_message_of_a_span_has_its_note() {
        assert_eq!(messages().len(), 7);
        assert!(messages().iter().all(|message| note(message).is_some()));
        assert_eq!(note(&Message::new("%d s")), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// A longer duration never shows an earlier face: the faces are
        /// in the order of their durations.
        #[test]
        fn the_face_is_monotonic_in_the_duration(
            first in 0_u64..400_000_000_000_000,
            second in 0_u64..400_000_000_000_000,
        ) {
            let (shorter, longer) = (first.min(second), first.max(second));
            let face = |nanoseconds| Face::of(Duration::from_nanos(nanoseconds));
            let key = |face: Face| (face.hours, face.minutes, face.seconds, face.tenths);
            prop_assert!(key(face(shorter)) <= key(face(longer)));
        }

        /// A face read back is its duration, cut to its tenth.
        #[test]
        fn a_face_read_back_is_its_duration_cut(nanoseconds in 0_u64..400_000_000_000_000) {
            let face = Face::of(Duration::from_nanos(nanoseconds));
            let tenths = ((face.hours * 60 + u64::from(face.minutes)) * 60
                + u64::from(face.seconds)) * 10 + u64::from(face.tenths);
            prop_assert_eq!(tenths, nanoseconds / 100_000_000);
        }
    }
}

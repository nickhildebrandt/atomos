// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/utils.vala`; ported to Rust, a number outside 1 to 7 refused.
//!
//! The days an alarm repeats on: `Utils.Weekdays` of
//! `src/utils.vala:234-452`.
//!
//! A set of the seven weekdays, written in a record as their ISO 8601
//! numbers (1 is Monday, 7 Sunday), as upstream serialised them. Its label
//! is upstream's: nothing for no day, "Mondays" for one, "Every Day",
//! "Weekdays" and "Weekends" for those sets, and otherwise the locale's
//! abbreviations from the first day of its week on, joined by ", ".
//!
//! A number outside 1 to 7 is refused, where upstream warned and skipped
//! it (`deserialize`, `src/utils.vala:440-451`): the port writes none, and
//! a record that holds one is not one it wrote, so it is left out whole
//! with the rest of what it says rather than read in part (the porting
//! specification, section 2.4).

use atomos_gettext::Message;
use jiff::civil::Weekday;

use crate::locale::Words;
use crate::record::Error;
use crate::text::{
    EVERY_DAY, FRIDAY_SYMBOL, FRIDAYS, MONDAY_SYMBOL, MONDAYS, SATURDAY_SYMBOL, SATURDAYS,
    SUNDAY_SYMBOL, SUNDAYS, THURSDAY_SYMBOL, THURSDAYS, TUESDAY_SYMBOL, TUESDAYS, Text,
    WEDNESDAY_SYMBOL, WEDNESDAYS, WEEKDAYS, WEEKENDS,
};

/// The week from Monday, as ISO 8601 numbers it.
const WEEK: [Weekday; 7] = [
    Weekday::Monday,
    Weekday::Tuesday,
    Weekday::Wednesday,
    Weekday::Thursday,
    Weekday::Friday,
    Weekday::Saturday,
    Weekday::Sunday,
];

/// A set of weekdays: Monday is the lowest bit, Sunday the seventh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Weekdays(u8);

impl Weekdays {
    /// No day: an alarm that rings once.
    pub const NONE: Self = Self(0);
    /// All seven days.
    pub const EVERY_DAY: Self = Self(0b111_1111);
    /// Monday to Friday.
    pub const WORKDAYS: Self = Self(0b001_1111);
    /// Saturday and Sunday.
    pub const WEEKEND: Self = Self(0b110_0000);

    /// The bit of a day.
    fn bit(day: Weekday) -> u8 {
        1 << day.to_monday_zero_offset()
    }

    /// Whether the set holds the day.
    #[must_use]
    pub fn contains(self, day: Weekday) -> bool {
        self.0 & Self::bit(day) != 0
    }

    /// The set with the day in it, or out of it.
    #[must_use]
    pub fn with(self, day: Weekday, on: bool) -> Self {
        if on {
            Self(self.0 | Self::bit(day))
        } else {
            Self(self.0 & !Self::bit(day))
        }
    }

    /// Whether the set holds no day.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether the two sets share a day.
    #[must_use]
    pub(crate) fn overlaps(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// The days' ISO 8601 numbers, ascending.
    #[must_use]
    pub fn iso_numbers(self) -> Vec<i64> {
        WEEK.iter()
            .filter(|day| self.contains(**day))
            .map(|day| i64::from(day.to_monday_one_offset()))
            .collect()
    }

    /// The set of the days the ISO 8601 numbers name; a number twice is the
    /// day once.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownDay`] for a number outside 1 to 7.
    pub fn from_iso_numbers(numbers: &[i64]) -> Result<Self, Error> {
        numbers.iter().try_fold(Self::NONE, |days, number| {
            i8::try_from(*number)
                .ok()
                .and_then(|offset| Weekday::from_monday_one_offset(offset).ok())
                .map(|day| days.with(day, true))
                .ok_or(Error::UnknownDay { day: *number })
        })
    }

    /// The label of the set, as an alarm's row shows it; `None` for no day.
    #[must_use]
    pub fn label(self, words: &Words) -> Option<Text> {
        const PLURALS: [Message; 7] = [
            MONDAYS, TUESDAYS, WEDNESDAYS, THURSDAYS, FRIDAYS, SATURDAYS, SUNDAYS,
        ];
        let count = self.0.count_ones();
        if count == 0 {
            return None;
        }
        let label = if count == 1 {
            let day = WEEK.iter().position(|day| self.contains(*day)).unwrap_or(0);
            Text::of(PLURALS[day])
        } else if self == Self::EVERY_DAY {
            Text::of(EVERY_DAY)
        } else if self == Self::WORKDAYS {
            Text::of(WEEKDAYS)
        } else if self == Self::WEEKEND {
            Text::of(WEEKENDS)
        } else {
            let abbreviations: Vec<&str> = Self::ordered(words)
                .into_iter()
                .filter(|day| self.contains(*day))
                .map(|day| {
                    words.abbreviations[usize::from(day.to_monday_zero_offset().unsigned_abs())]
                        .as_str()
                })
                .collect();
            Text::Literal(abbreviations.join(", "))
        };
        Some(label)
    }

    /// The week from the locale's first weekday on.
    #[must_use]
    pub fn ordered(words: &Words) -> [Weekday; 7] {
        let mut day = words.first_weekday;
        WEEK.map(|_| {
            let this = day;
            day = day.next();
            this
        })
    }

    /// The letter of a day's repeat toggle, in its context.
    #[must_use]
    pub fn symbol(day: Weekday) -> Message {
        match day {
            Weekday::Monday => MONDAY_SYMBOL,
            Weekday::Tuesday => TUESDAY_SYMBOL,
            Weekday::Wednesday => WEDNESDAY_SYMBOL,
            Weekday::Thursday => THURSDAY_SYMBOL,
            Weekday::Friday => FRIDAY_SYMBOL,
            Weekday::Saturday => SATURDAY_SYMBOL,
            Weekday::Sunday => SUNDAY_SYMBOL,
        }
    }
}

#[cfg(test)]
mod tests {
    use jiff::civil::Weekday;

    use super::Weekdays;
    use crate::locale::Words;
    use crate::record::Error;
    use crate::text::{MONDAY_SYMBOL, SUNDAY_SYMBOL};

    #[test]
    fn a_day_goes_in_and_out() {
        let days = Weekdays::NONE.with(Weekday::Tuesday, true);
        assert!(days.contains(Weekday::Tuesday));
        assert!(!days.contains(Weekday::Monday));
        assert!(days.with(Weekday::Tuesday, false).is_empty());
        assert!(Weekdays::default().is_empty());
        assert!(Weekdays::WORKDAYS.overlaps(days));
        assert!(!Weekdays::WEEKEND.overlaps(days));
    }

    #[test]
    fn numbers_are_iso_s() {
        assert_eq!(Weekdays::WEEKEND.iso_numbers(), vec![6, 7]);
        assert_eq!(
            Weekdays::from_iso_numbers(&[7, 1, 1]).ok(),
            Some(
                Weekdays::NONE
                    .with(Weekday::Monday, true)
                    .with(Weekday::Sunday, true)
            )
        );
        assert!(matches!(
            Weekdays::from_iso_numbers(&[0]),
            Err(Error::UnknownDay { day: 0 })
        ));
        assert!(matches!(
            Weekdays::from_iso_numbers(&[1, 300]),
            Err(Error::UnknownDay { day: 300 })
        ));
    }

    #[test]
    fn labels_follow_upstream() {
        let words = Words::english();
        let label = |days: Weekdays| days.label(&words).map(|text| text.to_string());
        assert_eq!(label(Weekdays::NONE), None);
        assert_eq!(
            label(Weekdays::NONE.with(Weekday::Wednesday, true)).as_deref(),
            Some("Wednesdays")
        );
        assert_eq!(label(Weekdays::EVERY_DAY).as_deref(), Some("Every Day"));
        assert_eq!(label(Weekdays::WORKDAYS).as_deref(), Some("Weekdays"));
        assert_eq!(label(Weekdays::WEEKEND).as_deref(), Some("Weekends"));
        assert_eq!(
            label(Weekdays::WEEKEND.with(Weekday::Monday, true)).as_deref(),
            Some("Sun, Mon, Sat"),
            "from the locale's first weekday, Sunday"
        );
    }

    #[test]
    fn the_week_starts_on_the_locale_s_day() {
        let mut words = Words::english();
        assert_eq!(Weekdays::ordered(&words)[0], Weekday::Sunday);
        words.first_weekday = Weekday::Monday;
        assert_eq!(Weekdays::ordered(&words)[6], Weekday::Sunday);
    }

    #[test]
    fn every_day_has_its_symbol() {
        assert_eq!(Weekdays::symbol(Weekday::Monday), MONDAY_SYMBOL);
        assert_eq!(Weekdays::symbol(Weekday::Sunday), SUNDAY_SYMBOL);
        assert_eq!(Weekdays::symbol(Weekday::Thursday).identifier, "T");
        assert_eq!(
            Weekdays::symbol(Weekday::Saturday).context,
            Some("Alarm|Repeat-On|Saturday")
        );
        let words = Words::english();
        for (index, day) in Weekdays::ordered(&words).into_iter().enumerate() {
            let context = Weekdays::symbol(day).context.unwrap_or_default();
            assert!(
                context.ends_with(
                    &words.names[usize::from(day.to_monday_zero_offset().unsigned_abs())]
                ),
                "day {index}: {context}"
            );
        }
    }
}

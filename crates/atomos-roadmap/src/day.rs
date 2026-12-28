// SPDX-License-Identifier: Apache-2.0

//! The reader of a day as the repository's tables, roadmap and registers
//! write one, `YYYY-MM-DD`: a roadmap row's mark, a list's debt's last day
//! ([`crate::Debt`]) and the day the technology register says a choice was
//! looked at (`atomos_conformance::Day`) are each read by [`written`].
//!
//! atomos-recipe's `Day` (`atomos_recipe::value::Day`) reads the day a
//! recipe's page was read in the same form, from 1970, by the same calendar
//! (jiff): no crate lies below both, so both readers stay and each names
//! the other (the coordinator, 2026-12-31 08:18).
//!
//! It reaches no other module, so that the schedule's code, which reads a
//! checkout's register of technology choices by it, holds this file alone
//! as its own ([`SOURCE`]; `atomos_ci::schedule::CODE`).

use jiff::civil::Date;

/// This file, as the crate was built from it: what a program that reads
/// a checkout's days by it holds, to say whether a checkout's reader is the
/// one it was built from (`atomos_ci::schedule::CODE`).
pub const SOURCE: &[u8] = include_bytes!("day.rs");

/// The day `text` writes, `YYYY-MM-DD` -- four digits, a hyphen, two, a
/// hyphen, two -- where it is a day of the proleptic Gregorian calendar in
/// the years 0000 to 9999: the one way the repository writes a day, which
/// anything else is not.
#[must_use]
pub fn written(text: &str) -> Option<Date> {
    let bytes = text.as_bytes();
    let form = bytes.len() == 10
        && bytes.iter().enumerate().all(|(at, byte)| {
            if at == 4 || at == 7 {
                *byte == b'-'
            } else {
                byte.is_ascii_digit()
            }
        });
    if !form {
        return None;
    }
    let year = text.get(0..4)?.parse::<i16>().ok()?;
    let month = text.get(5..7)?.parse::<i8>().ok()?;
    let day = text.get(8..10)?.parse::<i8>().ok()?;
    Date::new(year, month, day).ok()
}

#[cfg(test)]
mod tests {
    use jiff::civil::date;
    use proptest::prelude::*;

    use super::written;

    /// Verifies: REQ-CI-615. Technique: partition and boundary over a
    /// day's text -- a day, the leap days the rules of 4, 100 and 400 make
    /// or refuse, the ends of the years the form holds, a day the calendar
    /// lacks, another length, another separator, a sign, a letter.
    /// Oracle: specification (the repository writes a day `YYYY-MM-DD`,
    /// ISO 8601's calendar date in its extended form; the Gregorian
    /// calendar itself).
    #[test]
    fn a_day_is_written_yyyy_mm_dd_and_is_one_of_the_calendar() {
        assert_eq!(written("2027-01-31"), Some(date(2027, 1, 31)));
        assert_eq!(written("0000-01-01"), Some(date(0, 1, 1)));
        assert_eq!(written("9999-12-31"), Some(date(9999, 12, 31)));
        for leap in ["2024-02-29", "2000-02-29", "0000-02-29"] {
            assert_eq!(
                written(leap).map(|day| day.to_string()).as_deref(),
                Some(leap)
            );
        }
        for none in [
            "1900-02-29",
            "2027-02-30",
            "2026-13-01",
            "2026-00-10",
            "2026-04-31",
            "2026-01-00",
            "2027-1-31",
            "2027/01/31",
            "2027-01/31",
            "+2027-01-31",
            "2027-01-3x",
            "20270131",
            "2027-001-31",
            "2027-01-31 ",
            "",
        ] {
            assert_eq!(written(none), None, "{none:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-615. Technique: property over every day of the
        /// years the form holds, and over any text of a day's length.
        /// Oracle: jiff's own writing of a date, which is the form (a day
        /// written reads back as itself), and jiff's own reading of one,
        /// which the form narrows (what is read is what jiff reads).
        #[test]
        fn a_day_written_reads_back_and_nothing_else_reads(
            days in 0i32..3_652_425,
            text in "[0-9+-]{10}",
        ) {
            let first = date(0, 1, 1);
            let day = first
                .checked_add(jiff::Span::new().days(days))
                .unwrap_or(first);
            prop_assert_eq!(written(&day.to_string()), Some(day));
            if let Some(read) = written(&text) {
                prop_assert_eq!(read.to_string(), text.clone());
                prop_assert_eq!(text.parse::<jiff::civil::Date>().ok(), Some(read));
            }
        }
    }
}

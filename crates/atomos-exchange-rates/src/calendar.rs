// SPDX-License-Identifier: Apache-2.0

//! The days the European Central Bank publishes its reference rates on, and
//! the moment it publishes them at -- by which the fetcher knows, from the
//! machine's clock alone, whether the rates it holds are the newest there
//! are, and so whether the ECB is asked at all (decision 0369).
//!
//! **A working day** is a day TARGET, the Eurosystem's payment system, is
//! open: Monday to Friday, but New Year's Day, Good Friday, Easter Monday,
//! 1 May, Christmas Day and 26 December -- the closing days the ECB has
//! published for every year since 2002 and keeps for T2, TARGET's
//! successor of March 2023. The ECB publishes its reference rates on these
//! days alone, "usually at around 16:00 CET" (the ECB's page of the euro
//! foreign exchange reference rates).
//!
//! **Easter** is the Gregorian calendar's, by the anonymous Gregorian
//! algorithm (Meeus, *Astronomical Algorithms*, 2nd edition, chapter 8),
//! which holds for every year of that calendar.
//!
//! **The moment** is 16:00 of the working day in Frankfurt am Main, where
//! the ECB is: Central European Time, and Central European Summer Time from
//! 01:00 UTC of the last Sunday of March to 01:00 UTC of the last Sunday of
//! October (Directive 2000/84/EC, articles 2 and 3), computed here rather
//! than read from the machine's time zone database, so that neither the
//! machine's zone nor a database the image may not carry moves it.

use jiff::Timestamp;
use jiff::civil::{Date, DateTime, Time, Weekday};
use jiff::tz::{Offset, TimeZone};

/// The time of day the ECB publishes at, in Frankfurt.
pub const PUBLISHED_AT: Time = jiff::civil::time(16, 0, 0, 0);

/// Central European Time: one hour ahead of UTC.
const CENTRAL_EUROPEAN: Offset = Offset::constant(1);

/// Central European Summer Time: two hours ahead of UTC.
const CENTRAL_EUROPEAN_SUMMER: Offset = Offset::constant(2);

/// Whether TARGET is open on `date`, and so whether the ECB publishes its
/// reference rates on it.
#[must_use]
pub fn is_working_day(date: Date) -> bool {
    if matches!(date.weekday(), Weekday::Saturday | Weekday::Sunday) {
        return false;
    }
    let (month, day) = (date.month(), date.day());
    if matches!((month, day), (1 | 5, 1) | (12, 25 | 26)) {
        return false;
    }
    let easter = easter_ordinal(date);
    let ordinal = date.day_of_year();
    // Good Friday and Easter Monday.
    ordinal != easter - 2 && ordinal != easter + 1
}

/// Easter Sunday of `year` in the Gregorian calendar, as its month and its
/// day: the anonymous Gregorian algorithm (Meeus, chapter 8).
#[must_use]
pub fn easter_sunday(year: i16) -> (i8, i8) {
    // Meeus's letters, each named for what it counts.
    let year = i32::from(year);
    // a: the year's place in the Metonic cycle of 19 years.
    let golden = year.rem_euclid(19);
    // b and c: the century, and the year within it.
    let century = year.div_euclid(100);
    let within = year.rem_euclid(100);
    // d and e: the century's leap centuries, and what is left.
    let leap_centuries = century.div_euclid(4);
    let century_rest = century.rem_euclid(4);
    // f and g: the Moon's correction of the century.
    let lunar = (century + 8).div_euclid(25);
    let correction = (century - lunar + 1).div_euclid(3);
    // h: the days from the equinox to the full moon, the epact.
    let epact = (19 * golden + century - leap_centuries - correction + 15).rem_euclid(30);
    // i and k: the century's leap years so far, and what is left.
    let leap_years = within.div_euclid(4);
    let year_rest = within.rem_euclid(4);
    // l: the days from the full moon to the Sunday after it.
    let to_sunday = (32 + 2 * century_rest + 2 * leap_years - epact - year_rest).rem_euclid(7);
    // m: the shift of the rare years when the full moon falls late.
    let shift = (golden + 11 * epact + 22 * to_sunday).div_euclid(451);
    let days = epact + to_sunday - 7 * shift + 114;
    let month = days.div_euclid(31);
    let day = days.rem_euclid(31) + 1;
    // A month of 3 or 4 and a day of 1 to 31, by the algorithm's ranges.
    (narrow(month), narrow(day))
}

/// `value`, which the algorithm keeps within a month's days, as a month or
/// a day is written.
fn narrow(value: i32) -> i8 {
    i8::try_from(value).unwrap_or(i8::MAX)
}

/// The day of its year that Easter Sunday of `date`'s year is.
fn easter_ordinal(date: Date) -> i16 {
    let (month, day) = easter_sunday(date.year());
    let before_march = 59 + i16::from(date.in_leap_year());
    let before_month = if month == 3 {
        before_march
    } else {
        before_march + 31
    };
    before_month + i16::from(day)
}

/// The last Sunday of `month` -- March or October, months of 31 days -- of
/// `year`.
fn last_sunday(year: i16, month: i8) -> Date {
    let last = jiff::civil::date(year, month, 31);
    let back = last.weekday().to_sunday_zero_offset();
    jiff::civil::date(year, month, 31 - back)
}

/// Frankfurt's offset from UTC at `now`: summer time from 01:00 UTC of the
/// last Sunday of March to 01:00 UTC of the last Sunday of October.
#[must_use]
pub fn frankfurt_offset(now: Timestamp) -> Offset {
    let universal = now.to_zoned_datetime(TimeZone::UTC).datetime();
    let year = universal.year();
    let begins: DateTime = last_sunday(year, 3).at(1, 0, 0, 0);
    let ends: DateTime = last_sunday(year, 10).at(1, 0, 0, 0);
    if begins <= universal && universal < ends {
        CENTRAL_EUROPEAN_SUMMER
    } else {
        CENTRAL_EUROPEAN
    }
}

/// The day it is in Frankfurt at `now`: no rates of a later day can have
/// been published.
#[must_use]
pub fn today(now: Timestamp) -> Date {
    frankfurt(now).date()
}

/// The day and time in Frankfurt at `now`.
fn frankfurt(now: Timestamp) -> DateTime {
    now.to_zoned_datetime(TimeZone::fixed(frankfurt_offset(now)))
        .datetime()
}

/// The newest reference rates published at `now`: the date of the latest
/// working day whose [`PUBLISHED_AT`] in Frankfurt is `now` or before it;
/// the first day of the calendar where none is.
#[must_use]
pub fn newest(now: Timestamp) -> Date {
    let frankfurt = frankfurt(now);
    let mut day = frankfurt.date();
    // Before the moment, the day's own rates are not out yet.
    let mut early = frankfurt.time() < PUBLISHED_AT;
    loop {
        if !early && is_working_day(day) {
            return day;
        }
        early = false;
        match day.yesterday() {
            Ok(yesterday) => day = yesterday,
            Err(_) => return day,
        }
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use jiff::civil::{Date, date};
    use jiff::tz::Offset;
    use proptest::prelude::*;

    use super::{PUBLISHED_AT, easter_sunday, frankfurt_offset, is_working_day, newest};

    /// The instant `text` writes, in RFC 3339.
    fn at(text: &str) -> Timestamp {
        text.parse().expect("an instant")
    }

    /// Verifies: REQ-RATES-2. Technique: boundary, Easter's earliest and
    /// latest dates and the years around the tests' present. Oracle:
    /// reference, the dates of Easter Sunday as the U.S. Naval
    /// Observatory's and Meeus's tables give them.
    #[test]
    fn easter_falls_on_the_dates_the_published_tables_give() {
        for (year, month, day) in [
            // Meeus's own examples.
            (1991, 3, 31),
            (1992, 4, 19),
            (1993, 4, 11),
            (1954, 4, 18),
            (2000, 4, 23),
            (1818, 3, 22),
            // The earliest date there is, and the latest.
            (2285, 3, 22),
            (2038, 4, 25),
            (1943, 4, 25),
            // The years around the tests' present.
            (2024, 3, 31),
            (2025, 4, 20),
            (2026, 4, 5),
            (2027, 3, 28),
            (2028, 4, 16),
        ] {
            assert_eq!(easter_sunday(year), (month, day), "{year}");
        }
    }

    /// Verifies: REQ-RATES-2. Technique: decision table, each rule of the
    /// TARGET calendar once, with the working day next to it. Oracle:
    /// specification, the ECB's TARGET closing days.
    #[test]
    fn target_closes_on_weekends_and_its_six_holidays_alone() {
        for (day, working) in [
            // A week of 2026: Thursday, Friday, Saturday, Sunday, Monday.
            (date(2026, 12, 17), true),
            (date(2026, 12, 18), true),
            (date(2026, 12, 19), false),
            (date(2026, 12, 20), false),
            (date(2026, 12, 21), true),
            // The holidays of 2026 on working weekdays, each with the day
            // before it.
            (date(2026, 1, 1), false),
            (date(2025, 12, 31), true),
            (date(2026, 4, 3), false),
            (date(2026, 4, 2), true),
            (date(2026, 4, 6), false),
            (date(2026, 4, 7), true),
            (date(2026, 5, 1), false),
            (date(2026, 4, 30), true),
            (date(2026, 12, 25), false),
            (date(2026, 12, 24), true),
            (date(2026, 12, 28), true),
            (date(2027, 12, 24), true),
            (date(2027, 12, 27), true),
            // 26 December on a working day (a Tuesday of 2028).
            (date(2028, 12, 26), false),
            (date(2028, 12, 27), true),
            // Holidays of the other national calendars are working days:
            // Whit Monday 2026, German Unity Day 2028 (a Tuesday).
            (date(2026, 5, 25), true),
            (date(2028, 10, 3), true),
            // Easter in March (2027) and in a leap year (2024).
            (date(2027, 3, 26), false),
            (date(2027, 3, 29), false),
            (date(2024, 3, 29), false),
            (date(2024, 4, 1), false),
            (date(2024, 3, 28), true),
            (date(2024, 4, 2), true),
        ] {
            assert_eq!(is_working_day(day), working, "{day}");
        }
    }

    /// Verifies: REQ-RATES-3. Technique: boundary, the last Sundays of
    /// March and October at 01:00 UTC and a moment either side. Oracle:
    /// specification, Directive 2000/84/EC.
    #[test]
    fn frankfurt_keeps_summer_time_between_the_directive_s_two_moments() {
        for (instant, hours) in [
            ("2026-03-29T00:59:59Z", 1),
            ("2026-03-29T01:00:00Z", 2),
            ("2026-10-25T00:59:59Z", 2),
            ("2026-10-25T01:00:00Z", 1),
            ("2026-07-01T12:00:00Z", 2),
            ("2026-12-25T12:00:00Z", 1),
            // A year whose last Sunday of March is the 31st.
            ("2024-03-31T00:59:59Z", 1),
            ("2024-03-31T01:00:00Z", 2),
        ] {
            assert_eq!(
                frankfurt_offset(at(instant)),
                Offset::constant(hours),
                "{instant}"
            );
        }
    }

    /// Verifies: REQ-RATES-3. Technique: boundary, a second before 16:00
    /// in Frankfurt and 16:00 itself, in winter and in summer, and across
    /// weekends and holidays. Oracle: specification, the ECB's moment and
    /// the TARGET calendar.
    #[test]
    fn the_newest_rates_are_the_last_working_day_s_from_its_sixteen_hundred() {
        for (instant, published) in [
            // Winter: 16:00 in Frankfurt is 15:00 UTC.
            ("2026-12-23T14:59:59Z", date(2026, 12, 22)),
            ("2026-12-23T15:00:00Z", date(2026, 12, 23)),
            // Summer: 16:00 in Frankfurt is 14:00 UTC.
            ("2026-07-01T13:59:59Z", date(2026, 6, 30)),
            ("2026-07-01T14:00:00Z", date(2026, 7, 1)),
            // Christmas: 24 December's rates hold until 28 December's.
            ("2026-12-25T12:00:00Z", date(2026, 12, 24)),
            ("2026-12-26T23:00:00Z", date(2026, 12, 24)),
            ("2026-12-28T14:59:59Z", date(2026, 12, 24)),
            ("2026-12-28T15:00:00Z", date(2026, 12, 28)),
            // A Monday morning: Friday's.
            ("2026-12-21T08:00:00Z", date(2026, 12, 18)),
            // Easter 2026: Thursday's hold over Friday to Monday.
            ("2026-04-07T13:59:59Z", date(2026, 4, 2)),
            ("2026-04-07T14:00:00Z", date(2026, 4, 7)),
            // After midnight in Frankfurt and before it in UTC: the new
            // day's moment has not come.
            ("2026-12-22T23:30:00Z", date(2026, 12, 22)),
            // New Year: the last day of the year's.
            ("2027-01-01T18:00:00Z", date(2026, 12, 31)),
        ] {
            assert_eq!(newest(at(instant)), published, "{instant}");
        }
        assert_eq!(PUBLISHED_AT, jiff::civil::time(16, 0, 0, 0));
    }

    /// Verifies: REQ-RATES-3. Technique: boundary, the first instant the
    /// calendar has, before 16:00 of a day after a holiday with no day
    /// before it. Oracle: invariant, the walk back ends.
    #[test]
    fn the_walk_back_ends_at_the_first_day_of_the_calendar() {
        assert!(!is_working_day(Date::MIN));
        assert_eq!(newest(Timestamp::MIN), Date::MIN);
    }

    /// Verifies: REQ-RATES-3. Technique: differential, every hour of the
    /// years 1996 to 2100, the years the directive's rule holds for in the
    /// time zone database. Oracle: differential, the IANA time zone
    /// database's Europe/Berlin, as Debian's tzdata ships it, pinned
    /// (decision 0077).
    #[test]
    #[ignore = "an oracle: needs the pinned /usr/share/zoneinfo/Europe/Berlin, and the mechanism stage runs it"]
    fn tzdata_s_frankfurt_keeps_the_offsets_the_calendar_computes() {
        let zone = atomos_testkit_oracles::oracle::path("/usr/share/zoneinfo/Europe/Berlin");
        let zone = std::fs::read(&zone).expect("the zone's file");
        let berlin = jiff::tz::TimeZone::tzif("Europe/Berlin", &zone)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let first = at("1996-01-01T00:00:00Z").as_second();
        let last = at("2101-01-01T00:00:00Z").as_second();
        for second in (first..last).step_by(3600) {
            let now = Timestamp::from_second(second).expect("an instant");
            assert_eq!(frankfurt_offset(now), berlin.to_offset(now), "{now}");
        }
        // Each side of a change: the second before it and the second of
        // it.
        for change in ["2026-03-29T01:00:00Z", "2026-10-25T01:00:00Z"] {
            let before = Timestamp::from_second(at(change).as_second() - 1).expect("a moment");
            for now in [before, at(change)] {
                assert_eq!(frankfurt_offset(now), berlin.to_offset(now), "{now}");
            }
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-RATES-2, REQ-RATES-3. Technique: property, any
        /// instant of the years 1970 to 2200. Oracle: invariant, the newest
        /// rates are of a working day whose moment has come, and no working
        /// day's moment between theirs and the instant was passed over.
        #[test]
        fn no_working_day_s_rates_are_passed_over(second in 0_i64..7_258_118_400) {
            let now = Timestamp::from_second(second).expect("an instant");
            let published = newest(now);
            prop_assert!(is_working_day(published));
            let moment = |day: Date| {
                day.at(16, 0, 0, 0)
                    .to_zoned_datetime(jiff::tz::TimeZone::UTC)
                    .expect("a moment")
                    .timestamp()
            };
            let local = |day: Date| {
                // Its 16:00 in Frankfurt, an hour or two before it in UTC.
                let utc = moment(day);
                let offset = frankfurt_offset(utc);
                utc.checked_sub(jiff::SignedDuration::from_secs(i64::from(offset.seconds())))
                    .expect("a moment")
            };
            prop_assert!(local(published) <= now);
            let mut later = published.tomorrow().expect("a day");
            while local(later) <= now {
                prop_assert!(!is_working_day(later), "{later} passed over at {now}");
                later = later.tomorrow().expect("a day");
            }
        }

        /// Verifies: REQ-RATES-3. Technique: property, two instants in
        /// order. Oracle: invariant, the newest rates never go back in time.
        #[test]
        fn the_newest_rates_never_go_back_as_time_goes_on(
            first in 0_i64..7_258_118_400,
            step in 0_i64..1_000_000,
        ) {
            let earlier = Timestamp::from_second(first).expect("an instant");
            let later = Timestamp::from_second(first + step).expect("an instant");
            prop_assert!(newest(earlier) <= newest(later));
        }
    }
}

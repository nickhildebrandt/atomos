// SPDX-License-Identifier: GPL-3.0-or-later

//! The date menu's month calendar: gnome-shell's `Calendar` of
//! `js/ui/calendar.js` (main at 9f080c59), its grid, its days' kinds and
//! its week numbers.
//!
//! The grid is always six weeks (`_rebuildCalendar`), so that the menu
//! keeps its height: a month that starts on the first day of the week is
//! padded by a week before it, and the weeks after it fill the rest. The
//! first day of the week is the locale's, which gnome-shell asks
//! `Shell.util_get_week_start` for -- the translation of
//! `calendar:week_start:0` in GTK's domain, [`week_start`] here. A week's
//! number is the ISO week of its Thursday, as upstream labels a row by the
//! `%V` of the day it meets with `getDay() === 4`. The days off are the
//! translation of `06` in the context `calendar-no-work` (`_isWorkDay`).

use jiff::civil::{Date, Weekday};

use crate::text;

/// How many weeks the grid shows.
pub const WEEKS: usize = 6;

/// The first day of the week a translation of `calendar:week_start:0`
/// names: `calendar:week_start:N`, `N` from 0 (Sunday) to 6; none where the
/// translation says something else, and the program keeps Sunday, as GTK
/// does.
#[must_use]
pub fn week_start(translated: &str) -> Option<Weekday> {
    let day = translated.strip_prefix("calendar:week_start:")?;
    match day {
        "0" => Some(Weekday::Sunday),
        "1" => Some(Weekday::Monday),
        "2" => Some(Weekday::Tuesday),
        "3" => Some(Weekday::Wednesday),
        "4" => Some(Weekday::Thursday),
        "5" => Some(Weekday::Friday),
        "6" => Some(Weekday::Saturday),
        _ => None,
    }
}

/// The days off a translation of `06` in the context `calendar-no-work`
/// names: each digit 0 (Sunday) to 6 one day; other characters are
/// ignored, as upstream's `includes` ignores them.
#[must_use]
pub fn days_off(translated: &str) -> Vec<Weekday> {
    translated
        .chars()
        .filter_map(|digit| digit.to_digit(10))
        .filter(|digit| *digit <= 6)
        .map(|digit| Weekday::Sunday.wrapping_add(i64::from(digit)))
        .collect()
}

/// One day of the grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Day {
    /// The date.
    pub date: Date,
    /// Whether it is today.
    pub today: bool,
    /// Whether it is of the month before or after the one shown.
    pub other_month: bool,
    /// Whether it is a day off.
    pub day_off: bool,
}

/// A month shown: six weeks of seven days, and the weeks' numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Month {
    /// The month's first day.
    pub first: Date,
    /// The days, a week after another, from the first day of the week.
    pub days: Vec<Day>,
    /// Each week's ISO number.
    pub weeks: [i8; WEEKS],
}

/// The grid of the month of `first` (any day of it), the week from
/// `start`, `today` marked and the `days_off` set apart.
#[must_use]
pub fn month(shown: Date, start: Weekday, today: Date, days_off: &[Weekday]) -> Month {
    let first = shown.first_of_month();
    let to_week_start = i64::from(first.weekday().since(start));
    let padding = if to_week_start == 0 { 7 } else { 0 };
    let begin = first.saturating_sub(jiff::Span::new().days(padding + to_week_start));
    let mut days = Vec::with_capacity(WEEKS * 7);
    let mut weeks = [0; WEEKS];
    let mut date = begin;
    for week in &mut weeks {
        for _ in 0..7 {
            if date.weekday() == Weekday::Thursday {
                *week = date.iso_week_date().week();
            }
            days.push(Day {
                date,
                today: date == today,
                other_month: date.year() != first.year() || date.month() != first.month(),
                day_off: days_off.contains(&date.weekday()),
            });
            date = date.tomorrow().unwrap_or(date);
        }
    }
    Month { first, days, weeks }
}

/// The weekdays in the grid's order, from `start`.
#[must_use]
pub fn weekdays(start: Weekday) -> [Weekday; 7] {
    let mut days = [start; 7];
    for (offset, day) in (0_i64..).zip(days.iter_mut()) {
        *day = start.wrapping_add(offset);
    }
    days
}

/// The month after the one of `shown`, its first day; the same where none
/// is after it.
#[must_use]
pub fn next(shown: Date) -> Date {
    let first = shown.first_of_month();
    first.last_of_month().tomorrow().unwrap_or(first)
}

/// The month before the one of `shown`, its first day; the same where none
/// is before it.
#[must_use]
pub fn previous(shown: Date) -> Date {
    let first = shown.first_of_month();
    first.yesterday().map_or(first, Date::first_of_month)
}

/// The heading's format of the month of `shown`: the month alone in this
/// year, with the year in another (`_update`).
#[must_use]
pub fn heading(shown: Date, today: Date) -> atomos_gettext::Message {
    if shown.year() == today.year() {
        text::MONTH
    } else {
        text::MONTH_YEAR
    }
}

/// The grid's abbreviation of `day`: upstream's one letter, by its
/// context (`_getCalendarDayAbbreviation`).
#[must_use]
pub const fn abbreviation(day: Weekday) -> atomos_gettext::Message {
    text::GRID_DAYS[day.to_sunday_zero_offset().unsigned_abs() as usize]
}

#[cfg(test)]
mod tests {
    use jiff::civil::{Date, Weekday, date};

    use super::{abbreviation, days_off, heading, month, next, previous, week_start, weekdays};
    use crate::text;

    #[test]
    fn the_week_starts_where_the_translation_says() {
        assert_eq!(week_start("calendar:week_start:0"), Some(Weekday::Sunday));
        assert_eq!(week_start("calendar:week_start:1"), Some(Weekday::Monday));
        assert_eq!(week_start("calendar:week_start:2"), Some(Weekday::Tuesday));
        assert_eq!(
            week_start("calendar:week_start:3"),
            Some(Weekday::Wednesday)
        );
        assert_eq!(week_start("calendar:week_start:4"), Some(Weekday::Thursday));
        assert_eq!(week_start("calendar:week_start:5"), Some(Weekday::Friday));
        assert_eq!(week_start("calendar:week_start:6"), Some(Weekday::Saturday));
        assert_eq!(week_start("calendar:week_start:7"), None);
        assert_eq!(week_start("calendar:week_start:"), None);
        assert_eq!(week_start("1"), None);
    }

    #[test]
    fn the_days_off_are_the_digits_named() {
        assert_eq!(days_off("06"), vec![Weekday::Sunday, Weekday::Saturday]);
        assert_eq!(days_off("5,6 9"), vec![Weekday::Friday, Weekday::Saturday]);
        assert_eq!(days_off(""), Vec::<Weekday>::new());
    }

    /// The first day of the grid and whether each row is held to six weeks.
    fn shape(shown: Date, start: Weekday) -> (Date, usize) {
        let grid = month(shown, start, date(2000, 1, 1), &[]);
        (grid.days[0].date, grid.days.len())
    }

    #[test]
    fn six_weeks_by_upstream_s_four_cases() {
        // The cases of `_rebuildCalendar`'s comment, a Sunday week.
        // December 2012 has six weeks: no padding.
        assert_eq!(
            shape(date(2012, 12, 5), Weekday::Sunday),
            (date(2012, 11, 25), 42)
        );
        // April 2012 has five and starts on the week's start: a week before.
        assert_eq!(
            shape(date(2012, 4, 30), Weekday::Sunday),
            (date(2012, 3, 25), 42)
        );
        // November 2012 has five and starts mid-week: a week after.
        assert_eq!(
            shape(date(2012, 11, 1), Weekday::Sunday),
            (date(2012, 10, 28), 42)
        );
        // February 2010 has four in a Monday week: a week before and one
        // after.
        let grid = month(date(2010, 2, 14), Weekday::Monday, date(2000, 1, 1), &[]);
        assert_eq!(grid.days[0].date, date(2010, 1, 25));
        assert_eq!(grid.days[41].date, date(2010, 3, 7));
        // A Monday week moves the grid by its start.
        assert_eq!(
            shape(date(2012, 12, 5), Weekday::Monday),
            (date(2012, 11, 26), 42)
        );
    }

    #[test]
    fn today_other_months_days_off_and_week_numbers() {
        let grid = month(
            date(2024, 3, 5),
            Weekday::Monday,
            date(2024, 3, 5),
            &days_off("06"),
        );
        assert_eq!(grid.first, date(2024, 3, 1));
        assert_eq!(grid.days[0].date, date(2024, 2, 26));
        assert!(grid.days[0].other_month);
        let today: Vec<Date> = grid
            .days
            .iter()
            .filter(|day| day.today)
            .map(|day| day.date)
            .collect();
        assert_eq!(today, vec![date(2024, 3, 5)]);
        assert!(grid.days[5].day_off && grid.days[6].day_off && !grid.days[4].day_off);
        assert_eq!(grid.weeks, [9, 10, 11, 12, 13, 14]);
        // Across a year, the Thursday decides: 2020-12-28 starts ISO week 53.
        let grid = month(date(2021, 1, 1), Weekday::Monday, date(2000, 1, 1), &[]);
        assert_eq!(grid.weeks[0], 53);
    }

    #[test]
    fn the_weekdays_follow_the_week_s_start() {
        assert_eq!(
            weekdays(Weekday::Saturday),
            [
                Weekday::Saturday,
                Weekday::Sunday,
                Weekday::Monday,
                Weekday::Tuesday,
                Weekday::Wednesday,
                Weekday::Thursday,
                Weekday::Friday,
            ]
        );
        assert_eq!(abbreviation(Weekday::Sunday), text::GRID_DAYS[0]);
        assert_eq!(
            abbreviation(Weekday::Saturday).context,
            Some("grid saturday")
        );
    }

    #[test]
    fn months_are_paged_and_the_heading_names_another_year() {
        assert_eq!(next(date(2024, 12, 31)), date(2025, 1, 1));
        assert_eq!(previous(date(2024, 1, 31)), date(2023, 12, 1));
        assert_eq!(next(date(9999, 12, 3)), date(9999, 12, 1));
        assert_eq!(previous(date(-9999, 1, 3)), date(-9999, 1, 1));
        assert_eq!(heading(date(2024, 5, 1), date(2024, 1, 1)), text::MONTH);
        assert_eq!(
            heading(date(2025, 5, 1), date(2024, 1, 1)),
            text::MONTH_YEAR
        );
    }
}

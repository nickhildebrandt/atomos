// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-sidebar-item.c`, `src/editor-utils.c`; ported to
//! Rust, when a document was used shown and its age counted in calendar days.
//!
//! A recent document, as the open popover lists it: a file used before, or
//! a draft that is open (GNOME Text Editor's `EditorSidebarItem`,
//! `src/editor-sidebar-item.c`, and the age it was shown with,
//! `_editor_date_time_format` in `src/editor-utils.c`).
//!
//! The item is a `ViewModel` (R4.2): the session makes one per document and
//! keeps them in its list, in its order; the item derives what a row shows
//! -- the directory written short, how long ago the document was used, the
//! key the row's remove button forgets -- and makes its title and directory
//! into the search's keywords once, which the model crate ranks
//! ([`atomos_text_editor_model::search`]).
//!
//! Upstream asked the file system for a file's time of change each time an
//! item was made and showed nothing of it: the row's age was hidden. Here
//! the session hands in when the document was last used, and the row shows
//! it. Upstream's words for an age counted any time under two days as
//! "Yesterday", so a document used this morning was "Yesterday" by noon;
//! here the days are the calendar's, in local time, and a document used
//! earlier the same day is "Today". A path inside the document portal is
//! not translated to its host path: the program runs outside a sandbox and
//! is handed host paths, and upstream asked the portal synchronously on the
//! main thread for every such row.

mod imp;

use atomos_gettext::Message;
use atomos_text_editor_model::path;
use atomos_text_editor_model::search::Keywords;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::messages::{self, counted, translated};

/// A document used the same calendar day, more than an hour and a half
/// before (new in the port: upstream called it "Yesterday").
pub const TODAY: Message = Message::new("Today");

/// The messages this module shows that `messages` does not hold.
#[must_use]
pub(crate) fn messages() -> Vec<Message> {
    vec![TODAY]
}

glib::wrapper! {
    /// A recent document, an item of the session's list.
    pub struct Recent(ObjectSubclass<imp::Recent>);
}

impl Recent {
    /// The recent document of `file`, last used at `used` where known; its
    /// title is the file's name.
    #[must_use]
    pub fn new(file: &gio::File, used: Option<&glib::DateTime>) -> Self {
        let recent: Self = glib::Object::builder().property("file", file).build();
        recent.set_title(name_of(file));
        recent.set_used(used);
        recent
    }

    /// The open draft `draft_id`, titled `title`.
    #[must_use]
    pub fn draft(draft_id: &str, title: &str) -> Self {
        let recent: Self = glib::Object::new();
        recent.set_draft_id(Some(draft_id));
        recent.set_title(title);
        recent
    }

    /// The document's title and directory as the search matches them:
    /// made once, and again after the title changed.
    #[must_use]
    pub fn keywords(&self) -> Keywords {
        let imp = self.imp();
        if let Some(keywords) = imp.keywords.borrow().as_ref() {
            return keywords.clone();
        }
        let keywords = Keywords::new(&imp.title.borrow(), &imp.directory.borrow());
        imp.keywords.replace(Some(keywords.clone()));
        keywords
    }
}

/// The name of `file` as a person reads it: its base name in UTF-8, or its
/// URI where it has none.
fn name_of(file: &gio::File) -> String {
    file.basename().map_or_else(
        || file.uri().to_string(),
        |name| glib::filename_display_name(name).to_string(),
    )
}

/// The directory `file` is in, as the row shows it: a local one with the
/// home directory written as `~`, another one as its URI, nothing where the
/// file is a root.
fn directory_of(file: &gio::File) -> String {
    let Some(parent) = file.parent() else {
        return String::new();
    };
    match parent.path() {
        Some(directory) if parent.is_native() => path::collapse(
            &glib::filename_display_name(&directory),
            &glib::filename_display_name(glib::home_dir()),
        ),
        _ => parent.uri().to_string(),
    }
}

/// Where `file` is, whole: its path where it is local, else its URI.
fn location_of(file: &gio::File) -> String {
    match file.path() {
        Some(path) if file.is_native() => glib::filename_display_name(path).to_string(),
        _ => file.uri().to_string(),
    }
}

/// How long ago `used` was, in words, now; empty where it is not known or
/// lies ahead of the clock.
fn age_text(used: Option<&glib::DateTime>) -> String {
    let (Some(used), Ok(now)) = (used, glib::DateTime::now_local()) else {
        return String::new();
    };
    age_at(used, &now)
}

/// How long before `now` a document was last used, in words: what
/// [`Recent`]'s `age` says, with the clock passed in so that every age
/// is held at any hour.
#[must_use]
pub fn age_at(used: &glib::DateTime, now: &glib::DateTime) -> String {
    let used = used.to_local().ok();
    // Each local date as the one calendar has it (decision 0107): GLib's
    // years 1 to 9999 are all jiff's, and the days between two dates are
    // whole, whatever a day's length in hours.
    let date = |at: &glib::DateTime| {
        let (year, month, day) = at.ymd();
        let (year, month, day) = (
            i16::try_from(year).ok()?,
            i8::try_from(month).ok()?,
            i8::try_from(day).ok()?,
        );
        jiff::civil::Date::new(year, month, day).ok()
    };
    let days = used
        .as_ref()
        .and_then(|used| Some(i64::from((date(now)? - date(used)?).get_days())));
    let (Some(used), Some(days)) = (used, days) else {
        return String::new();
    };
    let seconds = now.difference(&used).as_seconds();
    let formatted = |format: &str| {
        used.format(format)
            .map_or_else(|_| String::new(), |text| text.to_string())
    };
    match Age::of(seconds, days) {
        Age::Unknown => String::new(),
        Age::JustNow => translated(messages::JUST_NOW),
        Age::AnHour => translated(messages::AN_HOUR_AGO),
        Age::Today => translated(TODAY),
        Age::Yesterday => translated(messages::YESTERDAY),
        Age::Weekday => formatted("%A"),
        Age::Month => formatted("%OB"),
        Age::AboutAYear => translated(messages::A_YEAR_AGO),
        Age::Years(years) => {
            let count = years.to_string();
            counted(messages::YEARS_AGO, u64::from(years), &[&count])
        }
    }
}

/// The seconds in a minute.
const MINUTE: i64 = 60;
/// The seconds in a day.
const DAY: i64 = 24 * 60 * MINUTE;
/// The seconds in a year of upstream's count, 365 days.
const YEAR: i64 = 365 * DAY;

/// How long ago a document was used, as the row words it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Age {
    /// Ahead of the clock: no words.
    Unknown,
    /// Less than three quarters of an hour before.
    JustNow,
    /// Less than an hour and a half before.
    AnHour,
    /// Earlier the same calendar day.
    Today,
    /// The calendar day before.
    Yesterday,
    /// Within the week: the day's name.
    Weekday,
    /// Within the year: the month's name.
    Month,
    /// Less than a year and a half before.
    AboutAYear,
    /// So many years before, two or more.
    Years(u32),
}

impl Age {
    /// The age of a use `seconds` before now, `days` calendar days before
    /// today (upstream's steps, the day's by the calendar).
    fn of(seconds: i64, days: i64) -> Self {
        if seconds < 0 {
            Self::Unknown
        } else if seconds < 45 * MINUTE {
            Self::JustNow
        } else if seconds < 90 * MINUTE {
            Self::AnHour
        } else if days <= 0 {
            Self::Today
        } else if days == 1 {
            Self::Yesterday
        } else if days < 7 {
            Self::Weekday
        } else if seconds < YEAR {
            Self::Month
        } else if seconds < YEAR + YEAR / 2 {
            Self::AboutAYear
        } else {
            Self::Years(u32::try_from((seconds / YEAR).max(2)).unwrap_or(u32::MAX))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Age, DAY, MINUTE, YEAR, age_at};
    use crate::messages::{self, translated};

    /// Boundary: the night across the 29th of February the Gregorian rule
    /// keeps (2024) and the one it drops (2100), each four hours from
    /// 22:00 to 02:00 local time. The days are counted on the calendar: one
    /// night is yesterday, and the night before the leap day two days, a
    /// weekday. The oracle is the Gregorian calendar.
    #[test]
    fn the_days_are_counted_on_the_calendar_across_a_leap_day() {
        let at = |year, month, day, hour| {
            glib::DateTime::from_local(year, month, day, hour, 0, 0.0).expect("a time GLib places")
        };
        assert_eq!(
            age_at(&at(2024, 2, 29, 22), &at(2024, 3, 1, 2)),
            translated(messages::YESTERDAY)
        );
        assert_eq!(
            age_at(&at(2100, 2, 28, 22), &at(2100, 3, 1, 2)),
            translated(messages::YESTERDAY)
        );
        let before = at(2024, 2, 28, 22);
        assert_eq!(
            Some(age_at(&before, &at(2024, 3, 1, 2))),
            before.format("%A").ok().map(String::from)
        );
    }

    #[test]
    fn an_age_ahead_of_the_clock_has_no_words() {
        assert_eq!(Age::of(-1, 0), Age::Unknown);
    }

    #[test]
    fn the_first_three_quarters_of_an_hour_are_just_now() {
        assert_eq!(Age::of(0, 0), Age::JustNow);
        assert_eq!(Age::of(45 * MINUTE - 1, 1), Age::JustNow);
    }

    #[test]
    fn up_to_an_hour_and_a_half_is_an_hour() {
        assert_eq!(Age::of(45 * MINUTE, 0), Age::AnHour);
        assert_eq!(Age::of(90 * MINUTE - 1, 1), Age::AnHour);
    }

    #[test]
    fn later_the_same_day_is_today_not_yesterday() {
        assert_eq!(Age::of(5 * 60 * MINUTE, 0), Age::Today);
    }

    #[test]
    fn the_calendar_day_before_is_yesterday() {
        assert_eq!(Age::of(2 * 60 * MINUTE, 1), Age::Yesterday);
        assert_eq!(Age::of(DAY + DAY / 2, 1), Age::Yesterday);
    }

    #[test]
    fn the_rest_of_the_week_is_a_weekday() {
        assert_eq!(Age::of(2 * DAY, 2), Age::Weekday);
        assert_eq!(Age::of(6 * DAY, 6), Age::Weekday);
    }

    #[test]
    fn the_rest_of_the_year_is_a_month() {
        assert_eq!(Age::of(7 * DAY, 7), Age::Month);
        assert_eq!(Age::of(YEAR - 1, 364), Age::Month);
    }

    #[test]
    fn up_to_a_year_and_a_half_is_about_a_year() {
        assert_eq!(Age::of(YEAR, 365), Age::AboutAYear);
        assert_eq!(Age::of(YEAR + YEAR / 2 - 1, 547), Age::AboutAYear);
    }

    #[test]
    fn later_ages_count_two_years_or_more() {
        assert_eq!(Age::of(YEAR + YEAR / 2, 548), Age::Years(2));
        assert_eq!(Age::of(5 * YEAR, 1826), Age::Years(5));
    }
}

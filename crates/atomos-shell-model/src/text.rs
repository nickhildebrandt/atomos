// SPDX-License-Identifier: GPL-3.0-or-later

//! What the engine says: gnome-shell's own messages,
//! with their contexts, so that their translations apply (the rulebook,
//! R5.4 and R9.5). The program looks them up in the shell's domain,
//! `atomos-shell`; [`messages`] lists them for its template, [`note`] is
//! each one's comment to translators, upstream's.

use atomos_gettext::Message;

/// The calendar grid's one-letter weekdays, Sunday first
/// (`js/ui/calendar.js`, `_getCalendarDayAbbreviation`).
pub const GRID_DAYS: [Message; 7] = [
    Message::in_context("grid sunday", "S"),
    Message::in_context("grid monday", "M"),
    Message::in_context("grid tuesday", "T"),
    Message::in_context("grid wednesday", "W"),
    Message::in_context("grid thursday", "T"),
    Message::in_context("grid friday", "F"),
    Message::in_context("grid saturday", "S"),
];

/// The calendar's days off (`js/ui/calendar.js`, `_isWorkDay`).
pub const DAYS_OFF: Message = Message::in_context("calendar-no-work", "06");

/// The calendar's heading of a month of this year (`Calendar`'s
/// `_headerFormatWithoutYear`).
pub const MONTH: Message = Message::new("%OB");

/// The calendar's heading of a month of another year (`_headerFormat`).
pub const MONTH_YEAR: Message = Message::new("%OB %Y");

/// The date under the weekday at the top of the date menu
/// (`js/ui/dateMenu.js`, `TodayButton.setDate`).
pub const TODAY_DATE: Message = Message::new("%B %-d %Y");

/// The accessible name of the date at the top of the date menu.
pub const TODAY_NAME: Message = Message::new("%A %B %e %Y");

/// The accessible name of a week's number (`_rebuildCalendar`).
pub const WEEK: Message = Message::new("Week %V");

/// A day's number in the calendar's grid (`_rebuildCalendar`), written
/// unpadded whatever the catalogue's padding, as every day's number
/// (roadmap M22.352).
pub const DAY_NUMBER: Message = Message::in_context("date day number format", "%d");

/// Every message the engine says, in the order of the modules that say
/// them.
#[must_use]
pub fn messages() -> Vec<Message> {
    let mut all = GRID_DAYS.to_vec();
    all.extend([
        DAYS_OFF, MONTH, MONTH_YEAR, TODAY_DATE, TODAY_NAME, WEEK, DAY_NUMBER,
    ]);
    all
}

/// Upstream's comment to translators of `message`, where it has one.
#[must_use]
pub fn note(message: &Message) -> Option<&'static str> {
    if message == &GRID_DAYS[0] {
        return Some(
            "Translators: Calendar grid abbreviation for Sunday.\n\
             \n\
             NOTE: These grid abbreviations are always shown together\n\
             and in order, e.g. \"S M T W T F S\".",
        );
    }
    let day = GRID_DAYS.iter().position(|day| day == message);
    if let Some(day) = day {
        return Some(GRID_NOTES[day - 1]);
    }
    NOTES
        .iter()
        .find(|(noted, _)| noted == message)
        .map(|(_, note)| *note)
}

/// gnome-shell's comments of the grid's other days.
const GRID_NOTES: [&str; 6] = [
    "Translators: Calendar grid abbreviation for Monday",
    "Translators: Calendar grid abbreviation for Tuesday",
    "Translators: Calendar grid abbreviation for Wednesday",
    "Translators: Calendar grid abbreviation for Thursday",
    "Translators: Calendar grid abbreviation for Friday",
    "Translators: Calendar grid abbreviation for Saturday",
];

/// gnome-shell's comments of the other messages.
const NOTES: [(Message, &str); 5] = [
    (
        DAYS_OFF,
        "Translators: Enter 0-6 (Sunday-Saturday) for non-work days. Examples: \"0\" (Sunday) \"6\" (Saturday) \"06\" (Sunday and Saturday).",
    ),
    (
        MONTH,
        "Translators: The header displaying just the month name\n\
         standalone, when this is a month of the current year.\n\
         \"%OB\" is the new format specifier introduced in glibc 2.27,\n\
         in most cases you should not change it.",
    ),
    (
        MONTH_YEAR,
        "Translators: The header displaying the month name and the year\n\
         number, when this is a month of a different year.  You can\n\
         reorder the format specifiers or add other modifications\n\
         according to the requirements of your language.\n\
         \"%OB\" is the new format specifier introduced in glibc 2.27,\n\
         in most cases you should not use the old \"%B\" here unless you\n\
         absolutely know what you are doing.",
    ),
    (
        TODAY_DATE,
        "Translators: This is the date format to use when the calendar popup is\n\
         shown - it is shown just below the time in the top bar (e.g.,\n\
         \"Tue 9:29 AM\").  The string itself should become a full date, e.g.,\n\
         \"February 17 2015\".",
    ),
    (
        TODAY_NAME,
        "Translators: This is the accessible name of the date button shown\n\
         below the time in the shell; it should combine the weekday and the\n\
         date, e.g. \"Tuesday February 17 2015\".",
    ),
];

#[cfg(test)]
mod tests {
    use super::{GRID_DAYS, WEEK, messages, note};

    #[test]
    fn every_message_is_listed_once() {
        let all = messages();
        assert_eq!(all.len(), 7 + 7);
        for (index, message) in all.iter().enumerate() {
            assert!(!all[..index].contains(message), "{message:?} twice");
        }
    }

    #[test]
    fn notes_are_upstream_s() {
        assert!(note(&GRID_DAYS[0]).is_some_and(|note| note.contains("Sunday")));
        assert!(note(&GRID_DAYS[6]).is_some_and(|note| note.contains("Saturday")));
        assert!(
            messages()[7..12]
                .iter()
                .all(|message| note(message).is_some())
        );
        assert_eq!(note(&WEEK), None);
    }
}

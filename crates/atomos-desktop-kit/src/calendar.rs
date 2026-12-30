// SPDX-License-Identifier: Apache-2.0

//! The locale's calendar: the day its weeks start on, as the C library
//! holds it and GTK and gnome-shell read it -- `_NL_TIME_FIRST_WEEKDAY`
//! counted from `_NL_TIME_WEEK_1STDAY` (`gtkcalendar.c`,
//! `shell_util_get_week_start`) -- read once for the program by
//! `atomos-textdomain` (decision 0331); and the words a time is written
//! with, by the desktop's one writer of times, `atomos-time-notation`, in
//! its own domain (roadmap M22.352). The person's 12- or 24-hour choice
//! is the caller's to give: the kit reads no settings of it.

use atomos_textdomain::Weekday;

/// The day the locale's weeks start on in a calendar: Monday in Germany,
/// Sunday in the United States, Saturday in Egypt.
#[must_use]
pub fn first_weekday() -> Weekday {
    crate::conventions::read().first_weekday
}

/// The clock an app writes its times on where the person's 12- or 24-hour
/// choice does not reach it: gnome-desktop's default, the 24-hour clock.
/// The choice is read only where it was before -- the shell's top bar,
/// the Clocks, the Weather --; the settings store that hands it to every
/// app is the UI library's requirement (roadmap M22.352).
pub const TWELVE_HOURS_BY_DEFAULT: bool = false;

/// The messages of the desktop's one writer of times
/// (`atomos-time-notation`), looked up in its own domain, which
/// [`crate::translation::bind`] binds beside every app's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Notation;

impl atomos_gettext::Translation for Notation {
    fn text(&self, message: &atomos_gettext::Message) -> String {
        crate::translation::message(atomos_time_notation::DOMAIN, message)
    }

    fn counted(&self, message: &atomos_gettext::Message, count: u64) -> String {
        crate::translation::counted(atomos_time_notation::DOMAIN, message, count)
    }
}

/// The locale's words a time is written with -- its periods, weekdays and
/// months -- as the notation's catalogue says them, and its digits, which
/// `%O` writes a number in, as the C library says them: read once per thread
/// and kept, 64 lookups of the C library's that a list's every row would
/// make again, and read anew after the domains are bound again -- another
/// language, in a test.
#[must_use]
pub fn words() -> std::rc::Rc<atomos_time_notation::Words> {
    thread_local! {
        static READ: std::cell::RefCell<Option<(u64, std::rc::Rc<atomos_time_notation::Words>)>> =
            const { std::cell::RefCell::new(None) };
    }
    let bindings = crate::translation::bindings();
    READ.with_borrow_mut(|read| match read {
        Some((at, words)) if *at == bindings => std::rc::Rc::clone(words),
        _ => {
            let words = std::rc::Rc::new(
                atomos_time_notation::Words::of(&Notation)
                    .with_digits(crate::conventions::read().digits),
            );
            *read = Some((bindings, std::rc::Rc::clone(&words)));
            words
        }
    })
}

/// `then` written relative to `now` by the desktop's one scheme of ages
/// (`atomos_time_notation::age`), both read in `zone`, on the 12-hour
/// clock where `twelve_hours`: what a list's column (`Detail::Day`) or a
/// detail (`Detail::Time`) says of a file's, a recording's or a process's
/// moment.
#[must_use]
pub fn aged(
    then: jiff::Timestamp,
    now: jiff::Timestamp,
    zone: &jiff::tz::TimeZone,
    detail: atomos_time_notation::age::Detail,
    twelve_hours: bool,
) -> String {
    atomos_time_notation::age::written(
        then.to_zoned_datetime(zone.clone()).datetime(),
        now.to_zoned_datetime(zone.clone()).datetime(),
        detail,
        twelve_hours,
        &Notation,
        &words(),
    )
}

/// `at` as a person keeps it -- a version of a file -- by the desktop's one
/// scheme (`atomos_time_notation::age::kept`): its date and time of day in
/// `zone`, on the 12-hour clock where `twelve_hours`, beside `named`, the
/// moment as the command line names it.
#[must_use]
pub fn kept(
    at: jiff::Timestamp,
    named: &str,
    zone: &jiff::tz::TimeZone,
    twelve_hours: bool,
) -> String {
    atomos_time_notation::age::kept(at, named, zone, twelve_hours, &Notation, &words())
}

/// The day of `at` in `zone`, named by itself
/// (`atomos_time_notation::age::kept_day`): what a day of kept moments is
/// titled.
#[must_use]
pub fn kept_day(at: jiff::Timestamp, zone: &jiff::tz::TimeZone) -> String {
    atomos_time_notation::age::kept_day(
        at.to_zoned_datetime(zone.clone()).datetime(),
        &Notation,
        &words(),
    )
}

/// The time of day of `at` in `zone`, on the 12-hour clock where
/// `twelve_hours`, in the layout gnome-desktop writes it
/// (`atomos_time_notation::clock`).
#[must_use]
pub fn time_of_day(at: jiff::Timestamp, zone: &jiff::tz::TimeZone, twelve_hours: bool) -> String {
    atomos_time_notation::clock::written(
        atomos_time_notation::clock::Format::time_of_day(twelve_hours),
        at.to_zoned_datetime(zone.clone()).datetime(),
        &Notation,
        &words(),
    )
}

#[cfg(test)]
mod tests {
    use atomos_gettext::{English, Message, Translation};
    use atomos_time_notation::age::Detail;

    use super::{Notation, aged, kept, kept_day, time_of_day};

    /// Requirement: the kit writes a moment by the desktop's one writer of
    /// times in the zone it is handed and in the notation's words: its age,
    /// a kept moment and its day, and its time of day on either clock
    /// (roadmap M22.352). Technique: one moment, 23:30 UTC on 2026-12-19,
    /// which is already the 20th an hour ahead, as in Berlin -- yesterday
    /// at noon on the 21st there, two days before in UTC. Oracle: the leaf's English forms
    /// of the moment, the ratio colon between hour and minute.
    #[test]
    fn a_moment_is_written_in_the_zone_it_is_handed() {
        // Berlin's offset in December.
        let berlin = jiff::tz::TimeZone::fixed(jiff::tz::offset(1));
        let then = jiff::Timestamp::constant(1_797_723_000, 0);
        let now = jiff::Timestamp::constant(1_797_854_400, 0);
        assert_eq!(
            aged(then, now, &berlin, Detail::Time, false),
            "Yesterday, 00\u{2236}30"
        );
        assert_eq!(aged(then, now, &berlin, Detail::Day, false), "Yesterday");
        assert_eq!(
            aged(then, now, &jiff::tz::TimeZone::UTC, Detail::Day, false),
            "Saturday"
        );
        assert_eq!(
            kept(then, "20261219T233000Z", &berlin, false),
            "December 20 2026, 00\u{2236}30 (20261219T233000Z)"
        );
        assert_eq!(kept_day(then, &berlin), "December 20 2026");
        assert_eq!(time_of_day(then, &berlin, false), "00\u{2236}30");
        assert_eq!(time_of_day(then, &berlin, true), "12\u{2236}30 AM");
    }

    #[test]
    fn the_notation_s_lookup_says_english_where_no_catalogue_is_bound() {
        // Requirement: the kit's lookup in the notation's domain answers
        // each form as the one lookup's English does where the C library
        // has no catalogue of the domain (roadmap M22.352). Technique: a
        // message alone and a plural at the counts of both its forms.
        // Oracle: atomos-gettext's English.
        let alone = Message::new("Yesterday");
        assert_eq!(Notation.text(&alone), English.text(&alone));
        let minutes = Message::counted("%s minute", "%s minutes");
        for count in [1, 2] {
            assert_eq!(
                Notation.counted(&minutes, count),
                English.counted(&minutes, count)
            );
        }
    }
}

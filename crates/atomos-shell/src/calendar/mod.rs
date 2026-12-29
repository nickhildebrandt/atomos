// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/calendar.js`, `js/ui/dateMenu.js`; ported to Rust as a
//! `ViewModel` over the engine's month, the days not interactive.
//!
//! The date menu's `ViewModel`: the month shown and its six weeks, today's
//! weekday and date above it (gnome-shell's `Calendar` of
//! `js/ui/calendar.js` and `TodayButton` of `js/ui/dateMenu.js`). The
//! engine lays the month out; this writes each cell in the locale's words,
//! with GLib's `strftime`, as upstream's `formatDateWithCFormatString`
//! does.
//!
//! Upstream's day buttons react only where an event source is set; the
//! atomos Desktop has no calendar server yet, so the days are text, as
//! upstream's are without one, and the month is paged by the header's
//! buttons.

mod imp;

use atomos_desktop_kit::translation;
use atomos_gettext::Message;
use atomos_shell_model::{Date, Weekday, calendar, text};
use glib::subclass::prelude::*;

use crate::day_item::DayItem;
use crate::messages::DOMAIN;

glib::wrapper! {
    /// The date menu's calendar.
    pub struct Calendar(ObjectSubclass<imp::Calendar>);
}

impl Default for Calendar {
    /// What a template holds before its owner sets one.
    fn default() -> Self {
        glib::Object::new()
    }
}

impl Calendar {
    /// The calendar of `today`'s month, its weeks from `start`, the
    /// `days_off` set apart.
    #[must_use]
    pub fn new(today: Date, start: Weekday, days_off: Vec<Weekday>) -> Self {
        let calendar: Self = glib::Object::new();
        let imp = calendar.imp();
        imp.start.set(start);
        imp.days_off.replace(days_off);
        imp.today.set(today);
        imp.shown.set(today);
        calendar.rebuild();
        calendar
    }

    /// The month shown, a day of it.
    #[must_use]
    pub fn shown(&self) -> Date {
        self.imp().shown.get()
    }

    /// Today is `today` from now on: the grid marks it, and today's
    /// heading shows it.
    pub fn set_today(&self, today: Date) {
        if self.imp().today.replace(today) != today {
            self.rebuild();
        }
    }

    /// Shows the month after.
    pub fn next(&self) {
        self.imp().shown.set(calendar::next(self.shown()));
        self.rebuild();
    }

    /// Shows the month before.
    pub fn previous(&self) {
        self.imp().shown.set(calendar::previous(self.shown()));
        self.rebuild();
    }

    /// Shows today's month again (`TodayButton`'s click).
    pub fn show_today(&self) {
        self.imp().shown.set(self.imp().today.get());
        self.rebuild();
    }

    /// Every cell and heading written again.
    fn rebuild(&self) {
        let imp = self.imp();
        let today = imp.today.get();
        let shown = self.shown();
        let month = calendar::month(shown, imp.start.get(), today, &imp.days_off.borrow());
        let heading = formatted(shown, &calendar::heading(shown, today));
        set(&imp.heading, heading, || self.notify_heading());
        set(&imp.weekday, written(today, "%A"), || self.notify_weekday());
        set(&imp.date, formatted(today, &text::TODAY_DATE), || {
            self.notify_date();
        });
        set(&imp.date_name, formatted(today, &text::TODAY_NAME), || {
            self.notify_date_name();
        });
        // The headings are of the first week's days, which run from the
        // week's first day.
        let headings: Vec<DayItem> = month.days[..7]
            .iter()
            .map(|day| {
                let abbreviation =
                    translation::message(DOMAIN, &calendar::abbreviation(day.date.weekday()));
                DayItem::new(
                    &abbreviation,
                    &written(day.date, "%A"),
                    &["calendar-day-heading"],
                )
            })
            .collect();
        let days: Vec<DayItem> = month
            .days
            .iter()
            .map(|day| {
                let mut classes = vec!["calendar-day"];
                classes.push(if day.day_off {
                    "calendar-weekend"
                } else {
                    "calendar-weekday"
                });
                if day.today {
                    classes.push("calendar-today");
                } else if day.other_month {
                    classes.push("calendar-other-month");
                }
                DayItem::new(
                    &formatted(day.date, &text::DAY_NUMBER),
                    &formatted(day.date, &text::TODAY_NAME),
                    &classes,
                )
            })
            .collect();
        let weeks: Vec<DayItem> = month
            .weeks
            .iter()
            .zip(month.days.chunks(7))
            .map(|(week, days)| {
                let thursday = days
                    .iter()
                    .find(|day| day.date.weekday() == Weekday::Thursday)
                    .map_or(days[0].date, |day| day.date);
                let name = formatted(thursday, &text::WEEK);
                DayItem::new(&week.to_string(), &name, &["calendar-week-number"])
            })
            .collect();
        for (store, items) in [
            (&imp.headings, headings),
            (&imp.days, days),
            (&imp.weeks, weeks),
        ] {
            store.remove_all();
            store.extend_from_slice(&items);
        }
    }
}

/// Replaces `cell`'s text with `value`, and calls `notify` where it changed.
fn set(cell: &std::cell::RefCell<String>, value: String, notify: impl FnOnce()) {
    if *cell.borrow() != value {
        cell.replace(value);
        notify();
    }
}

/// `date` in the translated format of `message`.
fn formatted(date: Date, message: &Message) -> String {
    written(date, &translation::message(DOMAIN, message))
}

/// `date` at noon, written by GLib's `strftime` with `format`; empty where
/// GLib cannot hold the date.
#[must_use]
pub fn written(date: Date, format: &str) -> String {
    glib::DateTime::from_local(
        i32::from(date.year()),
        i32::from(date.month()),
        i32::from(date.day()),
        12,
        0,
        0.0,
    )
    .ok()
    .and_then(|noon| noon.format(format).ok())
    .map_or_default(String::from)
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The calendar's subclass.

use std::cell::{Cell, RefCell};

use atomos_shell_model::{Date, Weekday};
use glib::prelude::*;
use glib::subclass::prelude::*;

use crate::day_item::DayItem;

/// The calendar's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::Calendar)]
pub struct Calendar {
    /// The month shown, as its heading writes it.
    #[property(get)]
    pub(super) heading: RefCell<String>,
    /// Today's weekday.
    #[property(get)]
    pub(super) weekday: RefCell<String>,
    /// Today's date.
    #[property(get)]
    pub(super) date: RefCell<String>,
    /// Today's weekday and date, as a screen reader says them.
    #[property(get)]
    pub(super) date_name: RefCell<String>,
    /// Whether the weeks' numbers are shown (`org.gnome.desktop.calendar
    /// show-weekdate`).
    #[property(get, set)]
    pub(super) show_weeks: Cell<bool>,
    /// The weekdays' headings, from the first day of the week.
    #[property(get)]
    pub(super) headings: gio::ListStore,
    /// The six weeks' days.
    #[property(get)]
    pub(super) days: gio::ListStore,
    /// The six weeks' numbers.
    #[property(get)]
    pub(super) weeks: gio::ListStore,
    /// A day of the month shown.
    pub(super) shown: Cell<Date>,
    /// Today.
    pub(super) today: Cell<Date>,
    /// The first day of the week.
    pub(super) start: Cell<Weekday>,
    /// The days off.
    pub(super) days_off: RefCell<Vec<Weekday>>,
}

impl Default for Calendar {
    fn default() -> Self {
        Self {
            heading: RefCell::default(),
            weekday: RefCell::default(),
            date: RefCell::default(),
            date_name: RefCell::default(),
            show_weeks: Cell::new(false),
            headings: gio::ListStore::new::<DayItem>(),
            days: gio::ListStore::new::<DayItem>(),
            weeks: gio::ListStore::new::<DayItem>(),
            shown: Cell::new(Date::default()),
            today: Cell::new(Date::default()),
            start: Cell::new(Weekday::Sunday),
            days_off: RefCell::default(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Calendar {
    const NAME: &'static str = "AtomosShellCalendar";
    type Type = super::Calendar;
}

#[glib::derived_properties]
impl ObjectImpl for Calendar {}

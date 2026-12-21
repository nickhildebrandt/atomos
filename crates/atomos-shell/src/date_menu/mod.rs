// SPDX-License-Identifier: GPL-3.0-or-later

//! The date menu the top bar's clock opens: today's weekday and date, and
//! the month's calendar (gnome-shell's `DateMenuButton`, `TodayButton` and
//! `Calendar`, `js/ui/dateMenu.js` and `js/ui/calendar.js`, main at
//! 9f080c59). Its commands are actions (R4.4): `date-menu.previous` and
//! `date-menu.next` page the month, `date-menu.today` shows today's again.

mod imp;

use gtk::prelude::*;

use crate::calendar::Calendar;
use crate::day_item::DayItem;

glib::wrapper! {
    /// The date menu.
    pub struct DateMenu(ObjectSubclass<imp::DateMenu>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

impl DateMenu {
    /// The date menu of `calendar`.
    #[must_use]
    pub fn new(calendar: &Calendar) -> Self {
        glib::Object::builder()
            .property("calendar", calendar)
            .build()
    }
}

/// The widget of a calendar's cell: its text, styled by its classes, named
/// for a screen reader by its name, which neither the pointer nor the
/// keyboard reaches -- upstream's days react only with an event source.
/// The calendar's stores hold nothing but [`DayItem`]s; an object of another
/// type gets an empty cell rather than a panic.
#[must_use]
pub fn cell(item: &glib::Object) -> gtk::Widget {
    let Some(item) = item.downcast_ref::<DayItem>() else {
        return gtk::FlowBoxChild::new().upcast();
    };
    let owned = item.classes();
    let classes: Vec<&str> = owned.iter().map(String::as_str).collect();
    let label = gtk::Label::builder()
        .label(item.label())
        .css_classes(classes)
        .build();
    label.update_property(&[gtk::accessible::Property::Label(&item.name())]);
    let child = gtk::FlowBoxChild::builder()
        .child(&label)
        .can_focus(false)
        .can_target(false)
        .accessible_role(gtk::AccessibleRole::Presentation)
        .build();
    child.upcast()
}

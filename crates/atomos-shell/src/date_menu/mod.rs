// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/dateMenu.js`, `js/ui/calendar.js`; ported to Rust and GTK 4,
//! the commands actions, the world clocks and weather the providers' entries.
//!
//! The date menu the top bar's clock opens: today's weekday and date, and
//! the month's calendar (gnome-shell's `DateMenuButton`, `TodayButton` and
//! `Calendar`, `js/ui/dateMenu.js` and `js/ui/calendar.js`). Its commands
//! are actions (R4.4): `date-menu.previous` and `date-menu.next` page the
//! month, `date-menu.today` shows today's again, and `date-menu.open-entry`
//! runs a provider's entry's own action. Under the calendar are the
//! providers' entries (decision 0262) -- the world clocks, each its city and
//! its time, and the weather -- in the place of upstream's World Clocks and
//! Weather sections, which read the Clocks' settings and ran libgweather in
//! the shell itself.

mod imp;

use gtk::prelude::*;

use crate::calendar::Calendar;
use crate::day_item::DayItem;
use crate::provided::Provided;
use crate::provided_item::ProvidedItem;

glib::wrapper! {
    /// The date menu.
    pub struct DateMenu(ObjectSubclass<imp::DateMenu>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

impl DateMenu {
    /// The date menu of `calendar`, with the entries of `provided`.
    #[must_use]
    pub fn new(calendar: &Calendar, provided: &Provided) -> Self {
        glib::Object::builder()
            .property("calendar", calendar)
            .property("provided", provided)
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

/// The action an entry's row runs: its position in the list, `u`.
pub const OPEN_ENTRY: &str = "date-menu.open-entry";

/// The row of a provider's entry at `position`, where the list has it: its
/// icon, its title over its line more, and its time at the end -- a
/// clock's time in its zone; a row of an entry with an action of its own
/// runs [`OPEN_ENTRY`]. The list holds nothing but [`ProvidedItem`]s; an
/// object of another type gets an empty row rather than a panic.
#[must_use]
pub fn entry(item: &glib::Object, position: Option<u32>) -> gtk::Widget {
    let Some(item) = item.downcast_ref::<ProvidedItem>() else {
        return gtk::ListBoxRow::new().upcast();
    };
    let content = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    if let Some(icon) = item.icon() {
        content.append(&gtk::Image::from_gicon(&icon));
    }
    let words = gtk::Box::new(gtk::Orientation::Vertical, 2);
    words.set_hexpand(true);
    words.append(
        &gtk::Label::builder()
            .label(item.title())
            .xalign(0.0)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .max_width_chars(24)
            .css_classes(["datemenu-entry-title"])
            .build(),
    );
    if !item.subtitle().is_empty() {
        words.append(
            &gtk::Label::builder()
                .label(item.subtitle())
                .xalign(0.0)
                .ellipsize(gtk::pango::EllipsizeMode::End)
                .max_width_chars(24)
                .css_classes(["dim-label"])
                .build(),
        );
    }
    content.append(&words);
    let time = gtk::Label::builder().css_classes(["numeric"]).build();
    item.bind_property("text", &time, "label")
        .sync_create()
        .build();
    content.append(&time);
    let row = gtk::ListBoxRow::builder().child(&content).build();
    match (item.item().action, position) {
        (Some(_), Some(position)) => {
            row.set_action_name(Some(OPEN_ENTRY));
            row.set_action_target_value(Some(&position.to_variant()));
        }
        _ => row.set_activatable(false),
    }
    row.upcast()
}

/// Runs the own action of the entry at `position` in `provided`:
/// [`OPEN_ENTRY`]'s handler. A position no longer there runs nothing.
pub fn open_entry(provided: &Provided, position: u32) {
    if let Some(item) = provided
        .date_entries()
        .item(position)
        .and_downcast::<ProvidedItem>()
    {
        provided.activate(&item, None);
    }
}

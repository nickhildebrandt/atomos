// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/alarm-day-picker-row.vala`,
//! `data/ui/alarm-day-picker-row.ui`; ported to Rust as gtk-rs's subclass.
//!
//! The day picker's subclass.

use std::cell::{Cell, RefCell};
use std::sync::LazyLock;

use adw::subclass::prelude::*;
use atomos_clocks_model::Weekday;
use atomos_clocks_model::weekdays::Weekdays;
use glib::subclass::Signal;

/// The day picker's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/day_picker_row.ui")]
pub struct DayPickerRow {
    /// The box of the toggles.
    #[template_child]
    pub(super) days_box: TemplateChild<gtk::Box>,
    /// The toggles and their days, from the locale's first weekday on.
    pub(super) toggles: RefCell<Vec<(Weekday, gtk::ToggleButton)>>,
    /// The days chosen.
    pub(super) days: Cell<Weekdays>,
}

#[glib::object_subclass]
impl ObjectSubclass for DayPickerRow {
    const NAME: &'static str = "AtomosClocksDayPickerRow";
    type Type = super::DayPickerRow;
    type ParentType = adw::PreferencesRow;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for DayPickerRow {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> =
            LazyLock::new(|| vec![Signal::builder("days-changed").build()]);
        SIGNALS.as_ref()
    }
}

impl WidgetImpl for DayPickerRow {}
impl ListBoxRowImpl for DayPickerRow {}
impl PreferencesRowImpl for DayPickerRow {}

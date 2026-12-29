// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/dailyForecast.ts`, `data/day-entry.ui`; ported to Rust as the
//! template's subclass.
//!
//! The day row's subclass.

use std::cell::RefCell;

use glib::prelude::*;
use gtk::subclass::prelude::*;

use crate::day_item::DayItem;
use crate::range_bar::RangeBar;

/// The day row's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::DayRow)]
#[template(file = "../../data/ui/day_row.ui")]
pub struct DayRow {
    /// The button of the parts' popover.
    #[template_child]
    pub(super) parts_button: TemplateChild<gtk::MenuButton>,
    /// The popover of the day's parts.
    #[template_child]
    pub(super) parts_popover: TemplateChild<gtk::Popover>,
    /// The night's picture.
    #[template_child]
    pub(super) night_image: TemplateChild<gtk::Image>,
    /// The morning's picture.
    #[template_child]
    pub(super) morning_image: TemplateChild<gtk::Image>,
    /// The afternoon's picture.
    #[template_child]
    pub(super) afternoon_image: TemplateChild<gtk::Image>,
    /// The evening's picture.
    #[template_child]
    pub(super) evening_image: TemplateChild<gtk::Image>,
    /// The day.
    // An option, not a cell set once: the template's bindings read it
    // before the construct properties are set.
    #[property(get, set, construct_only, nullable)]
    pub(super) item: RefCell<Option<DayItem>>,
}

#[glib::object_subclass]
impl ObjectSubclass for DayRow {
    const NAME: &'static str = "AtomosWeatherDayRow";
    type Type = super::DayRow;
    type ParentType = gtk::ListBoxRow;

    fn class_init(class: &mut Self::Class) {
        DayItem::ensure_type();
        RangeBar::ensure_type();
        class.bind_template();
        class.install_action(super::SHOW_PARTS, None, |row, _, _| row.show_parts());
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for DayRow {
    fn constructed(&self) {
        self.parent_constructed();
        atomos_desktop_kit::accessible::name_toggle(&self.parts_button);
    }
}

impl WidgetImpl for DayRow {}
impl ListBoxRowImpl for DayRow {}

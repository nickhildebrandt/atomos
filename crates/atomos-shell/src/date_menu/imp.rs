// SPDX-License-Identifier: GPL-3.0-or-later

//! The date menu's subclass.

use std::cell::RefCell;

use glib::prelude::*;
use glib::subclass::prelude::*;
use gtk::subclass::prelude::*;

use crate::calendar::Calendar;

/// The date menu's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[template(file = "../../data/ui/date_menu.ui")]
#[properties(wrapper_type = super::DateMenu)]
pub struct DateMenu {
    /// What it shows.
    #[property(get, construct_only)]
    pub(super) calendar: RefCell<Calendar>,
    /// The weekdays' headings.
    #[template_child]
    pub(super) headings: gtk::TemplateChild<gtk::FlowBox>,
    /// The days.
    #[template_child]
    pub(super) days: gtk::TemplateChild<gtk::FlowBox>,
    /// The weeks' numbers.
    #[template_child]
    pub(super) weeks: gtk::TemplateChild<gtk::FlowBox>,
}

#[glib::object_subclass]
impl ObjectSubclass for DateMenu {
    const NAME: &'static str = "AtomosShellDateMenu";
    type Type = super::DateMenu;
    type ParentType = gtk::Box;

    fn class_init(class: &mut Self::Class) {
        Calendar::ensure_type();
        crate::day_item::DayItem::ensure_type();
        class.bind_template();
        class.install_action("date-menu.previous", None, |menu, _, _| {
            menu.calendar().previous();
        });
        class.install_action("date-menu.next", None, |menu, _, _| {
            menu.calendar().next();
        });
        class.install_action("date-menu.today", None, |menu, _, _| {
            menu.calendar().show_today();
        });
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for DateMenu {
    fn constructed(&self) {
        self.parent_constructed();
        let calendar = self.obj().calendar();
        for (grid, cells) in [
            (&*self.headings, calendar.headings()),
            (&*self.days, calendar.days()),
            (&*self.weeks, calendar.weeks()),
        ] {
            grid.bind_model(Some(&cells), super::cell);
        }
    }
}

impl WidgetImpl for DateMenu {}

impl BoxImpl for DateMenu {}

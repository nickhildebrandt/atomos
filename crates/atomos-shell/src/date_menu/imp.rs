// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The date menu's subclass.

use std::cell::RefCell;

use glib::prelude::*;
use glib::subclass::prelude::*;
use gtk::subclass::prelude::*;

use crate::calendar::Calendar;
use crate::provided::Provided;

/// The date menu's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[template(file = "../../data/ui/date_menu.ui")]
#[properties(wrapper_type = super::DateMenu)]
pub struct DateMenu {
    /// What it shows.
    #[property(get, construct_only)]
    pub(super) calendar: RefCell<Calendar>,
    /// The providers' entries it shows.
    #[property(get, construct_only)]
    pub(super) provided: RefCell<Provided>,
    /// The providers' entries.
    #[template_child]
    pub(super) entries: gtk::TemplateChild<gtk::ListBox>,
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
        Provided::ensure_type();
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
        class.install_action(
            super::OPEN_ENTRY,
            Some(&u32::static_variant_type()),
            // GTK hands the action no target of another type; were it to,
            // the place of no entry opens nothing, as one no longer shown.
            |menu, _, target| {
                let position = target.and_then(glib::Variant::get::<u32>);
                super::open_entry(&menu.provided(), position.unwrap_or(u32::MAX));
            },
        );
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
        let entries = self.obj().provided().date_entries();
        self.entries.bind_model(
            Some(&entries),
            glib::clone!(
                #[weak]
                entries,
                #[upgrade_or_else]
                || gtk::ListBoxRow::new().upcast(),
                move |item| super::entry(item, entries.find(item))
            ),
        );
    }
}

impl WidgetImpl for DateMenu {}

impl BoxImpl for DateMenu {}

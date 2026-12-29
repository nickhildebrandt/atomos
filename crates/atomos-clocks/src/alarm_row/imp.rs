// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/alarm-row.vala`, `data/ui/alarm-row.ui`; ported to Rust as
//! gtk-rs's subclass, in the one row shape of the four lists.
//!
//! The alarm row's subclass.

use std::cell::RefCell;

use glib::prelude::*;
use gtk::subclass::prelude::*;

use crate::alarm_item::AlarmItem;

/// The alarm row's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::AlarmRow)]
#[template(file = "../../data/ui/alarm_row.ui")]
pub struct AlarmRow {
    /// What the row shows, which carries its colour.
    #[template_child]
    pub(super) content: TemplateChild<gtk::Box>,
    /// The check that selects the alarm, shown while its face selects.
    #[template_child]
    pub(super) select_check: TemplateChild<gtk::CheckButton>,
    /// The swatch of the alarm's colour, shown where it has one.
    #[template_child]
    pub(super) swatch: TemplateChild<gtk::Box>,
    /// The title: the name, snoozed or missed.
    #[template_child]
    pub(super) title: TemplateChild<gtk::Label>,
    /// The switch that turns the alarm on and off.
    #[template_child]
    pub(super) toggle: TemplateChild<gtk::Switch>,
    /// The button that removes the alarm.
    #[template_child]
    pub(super) delete_button: TemplateChild<gtk::Button>,
    /// The alarm the row shows.
    ///
    /// A row a template builds has none while the template binds; a row
    /// made without one shows nothing.
    #[property(get, set, construct_only, nullable)]
    pub(super) item: RefCell<Option<AlarmItem>>,
    /// The row's handlers on its alarm, which go with the row.
    pub(super) handlers: RefCell<Vec<glib::SignalHandlerId>>,
}

#[glib::object_subclass]
impl ObjectSubclass for AlarmRow {
    const NAME: &'static str = "AtomosClocksAlarmRow";
    type Type = super::AlarmRow;
    type ParentType = gtk::ListBoxRow;

    fn class_init(class: &mut Self::Class) {
        AlarmItem::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for AlarmRow {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().bind();
    }

    fn dispose(&self) {
        if let Some(item) = self.item.borrow().as_ref() {
            for handler in self.handlers.take() {
                item.disconnect(handler);
            }
        }
    }
}

impl WidgetImpl for AlarmRow {}
impl ListBoxRowImpl for AlarmRow {}

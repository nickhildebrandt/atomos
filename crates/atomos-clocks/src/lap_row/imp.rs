// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/stopwatch-laps-row.vala`, `data/ui/stopwatch-laps-row.ui`;
//! ported to Rust as gtk-rs's subclass.
//!
//! The lap row's subclass.

use std::cell::RefCell;

use glib::prelude::*;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::lap_item::LapItem;

/// The lap row's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::LapRow)]
#[template(file = "../../data/ui/lap_row.ui")]
pub struct LapRow {
    /// The difference to the lap before.
    #[template_child]
    pub(super) difference_label: TemplateChild<gtk::Label>,
    /// The lap the row shows; none only while the template is built, whose
    /// bindings read it before the row's properties are set.
    #[property(get, set, construct_only, nullable)]
    pub(super) item: RefCell<Option<LapItem>>,
}

#[glib::object_subclass]
impl ObjectSubclass for LapRow {
    const NAME: &'static str = "AtomosClocksLapRow";
    type Type = super::LapRow;
    type ParentType = gtk::ListBoxRow;

    fn class_init(class: &mut Self::Class) {
        LapItem::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for LapRow {
    fn constructed(&self) {
        self.parent_constructed();
        let class = self.obj().item().map(|item| item.delta_class());
        if let Some(class) = class.filter(|class| !class.is_empty()) {
            self.difference_label.add_css_class(&class);
        }
    }
}

impl WidgetImpl for LapRow {}
impl ListBoxRowImpl for LapRow {}

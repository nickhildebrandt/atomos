// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/world-row.vala`, `data/ui/world-row.ui`; ported to Rust as
//! gtk-rs's subclass, in the one row shape of the four lists.
//!
//! The world clock row's subclass.

use std::cell::RefCell;

use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::world_item::WorldItem;

/// The world clock row's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::WorldRow)]
#[template(file = "../../data/ui/world_row.ui")]
pub struct WorldRow {
    /// The check that selects the clock, shown while its face selects.
    #[template_child]
    pub(super) select_check: TemplateChild<gtk::CheckButton>,
    /// The place's name.
    #[template_child]
    pub(super) title_label: TemplateChild<gtk::Label>,
    /// The time there.
    #[template_child]
    pub(super) time_label: TemplateChild<gtk::Label>,
    /// The day there and the difference to the local time.
    #[template_child]
    pub(super) subtitle_label: TemplateChild<gtk::Label>,
    /// The button that removes the clock.
    #[template_child]
    pub(super) delete_button: TemplateChild<gtk::Button>,
    /// The clock the row shows.
    // An option, not a cell set once: the template's bindings read it
    // before the construct properties are set.
    #[property(get, set, construct_only, nullable)]
    pub(super) item: RefCell<Option<WorldItem>>,
}

#[glib::object_subclass]
impl ObjectSubclass for WorldRow {
    const NAME: &'static str = "AtomosClocksWorldRow";
    type Type = super::WorldRow;
    type ParentType = gtk::ListBoxRow;

    fn class_init(class: &mut Self::Class) {
        WorldItem::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for WorldRow {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().bind();
    }
}

impl WidgetImpl for WorldRow {}
impl ListBoxRowImpl for WorldRow {}

// SPDX-License-Identifier: Apache-2.0

//! The sidebar row's subclass.

use std::cell::OnceCell;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::sidebar::SidebarItem;

/// The row's subclass: its template's parts and the item it shows.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[template(file = "../../../data/ui/sidebar_row.ui")]
#[properties(wrapper_type = super::Row)]
pub struct Row {
    /// The item's icon.
    #[template_child]
    pub(super) icon: TemplateChild<gtk::Image>,
    /// Its title.
    #[template_child]
    pub(super) title: TemplateChild<gtk::Label>,
    /// Its subtitle.
    #[template_child]
    pub(super) subtitle: TemplateChild<gtk::Label>,
    /// Where its suffix goes.
    #[template_child]
    pub(super) suffix: TemplateChild<adw::Bin>,
    /// The item it shows.
    #[property(get, construct_only)]
    item: OnceCell<SidebarItem>,
}

#[glib::object_subclass]
impl ObjectSubclass for Row {
    const NAME: &'static str = "AtomosKitSidebarRow";
    type Type = super::Row;
    type ParentType = gtk::ListBoxRow;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Row {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().bound();
    }
}
impl WidgetImpl for Row {}
impl ListBoxRowImpl for Row {}

// SPDX-License-Identifier: Apache-2.0

//! The page row's subclass.

use std::cell::OnceCell;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::sidebar::SidebarItem;

/// The row's subclass: its template's parts and the item it shows.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[template(file = "../../../data/ui/sidebar_page_row.ui")]
#[properties(wrapper_type = super::PageRow)]
pub struct PageRow {
    /// The item's icon.
    #[template_child]
    pub(super) icon: TemplateChild<gtk::Image>,
    /// Where its suffix goes, before the arrow.
    #[template_child]
    pub(super) suffix: TemplateChild<adw::Bin>,
    /// The item it shows.
    #[property(get, construct_only)]
    item: OnceCell<SidebarItem>,
}

#[glib::object_subclass]
impl ObjectSubclass for PageRow {
    const NAME: &'static str = "AtomosKitSidebarPageRow";
    type Type = super::PageRow;
    type ParentType = adw::ActionRow;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for PageRow {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().bound();
    }
}
impl WidgetImpl for PageRow {}
impl ListBoxRowImpl for PageRow {}
impl PreferencesRowImpl for PageRow {}
impl ActionRowImpl for PageRow {}

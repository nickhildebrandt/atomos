// SPDX-License-Identifier: Apache-2.0

//! The sidebar section's subclass.

use std::cell::RefCell;

use glib::prelude::*;
use glib::subclass::prelude::*;

use crate::sidebar::{Sidebar, SidebarItem, replaced};

/// The section's subclass: its title, its items and where it is.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::SidebarSection)]
pub struct SidebarSection {
    /// The title over the section's items; none puts a separator before
    /// it instead, or only space in page mode.
    #[property(get, set = Self::set_title, explicit_notify, nullable)]
    title: RefCell<Option<String>>,
    /// The context menu of the section's items, which takes the place of
    /// the sidebar's.
    #[property(get, set = Self::set_menu_model, explicit_notify, nullable)]
    menu_model: RefCell<Option<gio::MenuModel>>,
    /// The items, in order.
    #[property(name = "items", get = Self::items_model, type = gio::ListModel)]
    pub(super) items: gio::ListStore,
    /// The sidebar the section is in.
    #[property(get)]
    pub(super) sidebar: glib::WeakRef<Sidebar>,
    /// The model the items follow, and the handler that follows it.
    pub(super) bound: RefCell<Option<(gio::ListModel, glib::SignalHandlerId)>>,
}

impl Default for SidebarSection {
    fn default() -> Self {
        Self {
            title: RefCell::default(),
            menu_model: RefCell::default(),
            items: gio::ListStore::new::<SidebarItem>(),
            sidebar: glib::WeakRef::new(),
            bound: RefCell::default(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for SidebarSection {
    const NAME: &'static str = "AtomosKitSidebarSection";
    type Type = super::SidebarSection;
}

#[glib::derived_properties]
impl ObjectImpl for SidebarSection {
    fn dispose(&self) {
        if let Some((model, handler)) = self.bound.take() {
            model.disconnect(handler);
        }
    }
}

impl SidebarSection {
    /// Sets the title, said where it changed, and redraws the sidebar's
    /// headers.
    fn set_title(&self, title: Option<String>) {
        if replaced(&self.title, title) {
            let section = self.obj();
            section.notify_title();
            if let Some(sidebar) = section.sidebar() {
                sidebar.headers_changed();
            }
        }
    }

    /// Sets the context menu, said where it changed, and marks the rows
    /// again.
    fn set_menu_model(&self, menu_model: Option<gio::MenuModel>) {
        if replaced(&self.menu_model, menu_model) {
            let section = self.obj();
            section.notify_menu_model();
            if let Some(sidebar) = section.sidebar() {
                sidebar.menus_changed();
            }
        }
    }

    /// The items as a list model.
    fn items_model(&self) -> gio::ListModel {
        self.items.clone().upcast()
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The items model's subclass.

use gio::subclass::prelude::*;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::sidebar::SidebarItem;

/// The model's subclass: each section's items, and every item with the one
/// selected.
#[derive(Debug)]
pub struct Listing {
    /// Each section's items, in the sections' order.
    pub(super) models: gio::ListStore,
    /// Every item, flattened, and the one selected: none, or one.
    pub(super) selection: gtk::SingleSelection,
}

impl Default for Listing {
    fn default() -> Self {
        let models = gio::ListStore::new::<gio::ListModel>();
        let selection = gtk::SingleSelection::builder()
            .model(&gtk::FlattenListModel::new(Some(models.clone())))
            .autoselect(false)
            .can_unselect(true)
            .build();
        Self { models, selection }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Listing {
    const NAME: &'static str = "AtomosKitSidebarListing";
    type Type = super::Listing;
    type Interfaces = (gio::ListModel, gtk::SectionModel, gtk::SelectionModel);
}

impl ObjectImpl for Listing {
    fn constructed(&self) {
        self.parent_constructed();
        let items = self.obj();
        self.selection.connect_items_changed(glib::clone!(
            #[weak]
            items,
            move |_, position, removed, added| items.items_changed(position, removed, added)
        ));
        self.selection.connect_selection_changed(glib::clone!(
            #[weak]
            items,
            move |_, position, count| items.selection_changed(position, count)
        ));
    }
}

impl ListModelImpl for Listing {
    fn item_type(&self) -> glib::Type {
        SidebarItem::static_type()
    }

    fn n_items(&self) -> u32 {
        self.selection.n_items()
    }

    fn item(&self, position: u32) -> Option<glib::Object> {
        self.selection.item(position)
    }
}

impl SectionModelImpl for Listing {
    fn section(&self, position: u32) -> (u32, u32) {
        self.selection.section(position)
    }
}

impl SelectionModelImpl for Listing {
    fn selection_in_range(&self, position: u32, n_items: u32) -> gtk::Bitset {
        self.selection.selection_in_range(position, n_items)
    }

    fn is_selected(&self, position: u32) -> bool {
        self.selection.is_selected(position)
    }

    fn select_item(&self, position: u32, unselect_rest: bool) -> bool {
        self.selection.select_item(position, unselect_rest)
    }

    fn unselect_item(&self, position: u32) -> bool {
        self.selection.unselect_item(position)
    }
}

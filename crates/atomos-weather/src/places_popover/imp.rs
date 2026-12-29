// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/world.ts`, `src/app/entry.ts`, `data/places-popover.ui`;
//! ported to Rust as the template's subclass, the search over `atomos-places`' table.
//!
//! The places popover's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{OnceCell, RefCell};

use atomos_desktop_kit::search::Search;
use glib::prelude::*;
use gtk::subclass::prelude::*;

use crate::place_item::PlaceItem;

/// The places popover's subclass.
#[derive(Debug, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::PlacesPopover)]
#[template(file = "../../data/ui/places_popover.ui")]
pub struct PlacesPopover {
    /// The search.
    #[template_child]
    pub(super) search_entry: TemplateChild<gtk::SearchEntry>,
    /// The places list, the results and "No Results": states of one view,
    /// which crossfade.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
    /// The current location and the places kept.
    #[template_child]
    pub(super) places_list: TemplateChild<gtk::ListBox>,
    /// The places found.
    #[template_child]
    pub(super) results_list: TemplateChild<gtk::ListBox>,
    /// The current location's row and the places kept, the window's.
    #[property(get, set = Self::set_places, nullable)]
    pub(super) places: RefCell<Option<gio::ListStore>>,
    /// The places found.
    pub(super) results: gio::ListStore,
    /// The search entry joined to the table's search.
    pub(super) search: OnceCell<Search>,
}

impl Default for PlacesPopover {
    fn default() -> Self {
        Self {
            search_entry: TemplateChild::default(),
            stack: TemplateChild::default(),
            places_list: TemplateChild::default(),
            results_list: TemplateChild::default(),
            places: RefCell::default(),
            results: gio::ListStore::new::<PlaceItem>(),
            search: OnceCell::new(),
        }
    }
}

impl PlacesPopover {
    /// Lists the places.
    fn set_places(&self, places: Option<gio::ListStore>) {
        self.obj().list_places(places.as_ref());
        self.places.replace(places);
    }
}

#[glib::object_subclass]
impl ObjectSubclass for PlacesPopover {
    const NAME: &'static str = "AtomosWeatherPlacesPopover";
    type Type = super::PlacesPopover;
    type ParentType = gtk::Popover;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for PlacesPopover {
    fn constructed(&self) {
        self.parent_constructed();
        atomos_desktop_kit::motion::content(&self.stack);
        self.obj().wire();
    }
}

impl WidgetImpl for PlacesPopover {}
impl PopoverImpl for PlacesPopover {}

// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/world.ts`, `src/app/entry.ts`, `data/places-popover.ui`;
//! ported to Rust, the search over `atomos-places`' table and every place kept removable.
//!
//! The places popover (GNOME Weather's `WorldContentView`,
//! `src/app/world.ts`, `data/places-popover.ui`): the search for a city
//! over `atomos-places`' table, the current location's row with its
//! switch, and the places kept, each removable (gw#291: upstream could not
//! remove the place shown).
//!
//! What a row does is the window's actions': a place kept, or the current
//! location, is shown with `win.show-place` (its identifier, empty for the
//! current location); a place found is kept and shown with
//! `win.add-place`; Enter in the search picks the first place found, as
//! upstream's entry did (`src/app/entry.ts`). A search shows only places
//! with a position: a named zone has no weather. The search runs as the
//! Clocks' does, on the main thread over the table's folded names, and
//! never reaches the network: nothing leaves the machine while a person
//! types (decision 0206 point 8).

mod imp;

use atomos_desktop_kit::search::Search;
use atomos_places::SEARCH_LIMIT;
use glib::prelude::*;
use glib::subclass::prelude::*;
use gtk::prelude::*;

use crate::messages;
use crate::place_item::PlaceItem;
use crate::place_row::PlaceRow;
use crate::places;

glib::wrapper! {
    /// The places popover.
    pub struct PlacesPopover(ObjectSubclass<imp::PlacesPopover>)
        @extends gtk::Popover, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Native,
            gtk::ShortcutManager;
}

/// The action that shows a place kept, or the current location.
pub const SHOW_PLACE: &str = "win.show-place";

/// The action that keeps a place found and shows it.
pub const ADD_PLACE: &str = "win.add-place";

impl PlacesPopover {
    /// Connects the search and the lists (from `constructed`).
    fn wire(&self) {
        let imp = self.imp();
        // Enter picks the first place of what is typed, though GTK says the
        // text changed a moment later (R23.4).
        self.searched().on_enter(glib::clone!(
            #[weak(rename_to = popover)]
            self,
            move || popover.pick_first()
        ));
        imp.results_list
            .bind_model(Some(&imp.results), |item| PlaceRow::of(item).upcast());
        imp.results_list.connect_row_activated(glib::clone!(
            #[weak(rename_to = popover)]
            self,
            move |_, row| popover.chosen(row, ADD_PLACE)
        ));
        imp.places_list.connect_row_activated(glib::clone!(
            #[weak(rename_to = popover)]
            self,
            move |_, row| popover.chosen(row, SHOW_PLACE)
        ));
        self.connect_show(|popover| {
            // The entry takes the focus where the popover can give it.
            let _ = popover.imp().search_entry.grab_focus();
        });
        self.connect_closed(|popover| popover.imp().search_entry.set_text(""));
    }

    /// Lists `places`: the current location's row and the places kept.
    fn list_places(&self, places: Option<&gio::ListStore>) {
        self.imp()
            .places_list
            .bind_model(places, |item| PlaceRow::of(item).upcast());
    }

    /// Searches the table for `text`: the places list where it is empty,
    /// the places found, or "No Results".
    pub fn search(&self, text: &str) {
        let imp = self.imp();
        imp.results.remove_all();
        if text.trim().is_empty() {
            imp.stack.set_visible_child_name("places");
            return;
        }
        let found: Vec<PlaceItem> = places::table()
            .map_or_default(|table| table.search(text, &messages::place_name, SEARCH_LIMIT))
            .into_iter()
            .filter(|place| place.coordinates.is_some())
            .map(|place| PlaceItem::of_place(place, false))
            .collect();
        imp.results.extend_from_slice(&found);
        imp.stack
            .set_visible_child_name(if found.is_empty() { "none" } else { "results" });
    }

    /// The search entry joined to the table's search, joined once.
    fn searched(&self) -> &Search {
        self.imp().search.get_or_init(|| {
            Search::new(
                &self.imp().search_entry,
                glib::clone!(
                    #[weak(rename_to = popover)]
                    self,
                    move |text: &str| popover.search(text)
                ),
            )
        })
    }

    /// Opens the popover with `text` searched, as the shell's search asks
    /// (`app.show-search`).
    pub fn search_for(&self, text: &str) {
        self.popup();
        self.imp().search_entry.set_text(text);
        self.searched().search_typed();
    }

    /// The places found, in their rank.
    #[must_use]
    pub fn results(&self) -> Vec<PlaceItem> {
        self.imp().results.iter::<PlaceItem>().flatten().collect()
    }

    /// The page shown: `places`, `results` or `none`.
    #[must_use]
    pub fn page(&self) -> Option<glib::GString> {
        self.imp().stack.visible_child_name()
    }

    /// The search entry.
    #[must_use]
    pub fn entry(&self) -> gtk::SearchEntry {
        self.imp().search_entry.get()
    }

    /// Keeps and shows the first place found (Enter in the search).
    pub fn pick_first(&self) {
        if let Some(row) = self.imp().results_list.row_at_index(0) {
            self.chosen(&row, ADD_PLACE);
        }
    }

    /// `row` chosen: its place shown by `action`, and the popover closed.
    fn chosen(&self, row: &gtk::ListBoxRow, action: &str) {
        if let Some(item) = row.downcast_ref::<PlaceRow>().and_then(PlaceRow::item) {
            let identifier = item.identifier();
            self.popdown();
            // The actions are the window's, which every popover of it
            // reaches; a popover outside a window has none to activate.
            let _ = self.activate_action(action, Some(&identifier.to_variant()));
        }
    }
}

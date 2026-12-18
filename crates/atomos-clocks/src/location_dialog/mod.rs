// SPDX-License-Identifier: GPL-3.0-or-later

//! The dialog that adds a world clock (GNOME Clocks 51.0's
//! `World.LocationDialog`, `src/world-location-dialog.vala`,
//! `data/ui/world-location-dialog.ui`): a search entry over the table of
//! places, at most twelve results, one of which is chosen and added.
//!
//! The results are the model's ranked search (F9, F10, D32), named in the
//! user's language. A place that has a clock already is marked and cannot
//! be chosen a second time (F11); upstream let it be toggled and added
//! again. Escape does not close the search bar, as upstream; it closes the
//! dialog.

mod imp;

use atomos_clocks_model::locations::SEARCH_LIMIT;
use glib::prelude::*;
use glib::subclass::prelude::*;
use gtk::prelude::*;

use crate::clock::Clock;
use crate::location_item::LocationItem;
use crate::location_row::LocationRow;
use crate::world_face::WorldFace;
use crate::zones::{self, Located};
use crate::{binding, messages, places};

glib::wrapper! {
    /// The dialog that adds a world clock.
    pub struct LocationDialog(ObjectSubclass<imp::LocationDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl LocationDialog {
    /// The dialog for `face`, its differences read at `clock`'s time.
    #[must_use]
    pub fn new(face: &WorldFace, clock: &Clock) -> Self {
        glib::Object::builder()
            .property("face", face)
            .property("clock", clock)
            .build()
    }

    /// Connects the entry, the bar and the list (from `constructed`).
    fn wire(&self) {
        let imp = self.imp();
        imp.listbox.bind_model(Some(self.results_store()), |item| {
            binding::row_of(item, LocationRow::new)
        });
        // Typing anywhere in the dialog goes to the entry (upstream's
        // capture on the dialog, so that Tab keeps the input).
        imp.location_entry.set_key_capture_widget(Some(self));
        imp.location_entry.connect_search_changed(glib::clone!(
            #[weak(rename_to = dialog)]
            self,
            move |entry| dialog.search(&entry.text())
        ));
        // Escape would close the search bar; it is kept open.
        imp.search_bar.connect_search_mode_enabled_notify(|bar| {
            if !bar.is_search_mode() {
                bar.set_search_mode(true);
            }
        });
        imp.listbox.connect_row_activated(glib::clone!(
            #[weak(rename_to = dialog)]
            self,
            move |_, row| {
                if let Some(item) = row
                    .downcast_ref::<LocationRow>()
                    .and_then(LocationRow::item)
                {
                    dialog.choose(&item);
                }
            }
        ));
        self.set_chosen(None);
    }

    /// The store of the results.
    fn results_store(&self) -> &gio::ListStore {
        self.imp()
            .results
            .get_or_init(gio::ListStore::new::<LocationItem>)
    }

    /// The results: the places the search found, in their rank.
    #[must_use]
    pub fn results(&self) -> Vec<LocationItem> {
        self.results_store()
            .iter::<LocationItem>()
            .flatten()
            .collect()
    }

    /// The result chosen, if any.
    #[must_use]
    pub fn chosen(&self) -> Option<LocationItem> {
        self.imp().chosen.borrow().clone()
    }

    /// The name of the page shown: `empty`, `none` or `results`.
    #[must_use]
    pub fn page(&self) -> Option<glib::GString> {
        self.imp().stack.visible_child_name()
    }

    /// Searches for `text`, as typed into the entry; nothing is chosen
    /// afterwards. The results are shown once their zones are read, off the
    /// main thread (R12.4); a search typed over is aborted (R12.3).
    pub fn search(&self, text: &str) {
        let imp = self.imp();
        self.set_chosen(None);
        let found = places::table()
            .map_or_default(|table| table.search(text, &messages::place_name, SEARCH_LIMIT));
        let empty = text.is_empty();
        let searching = zones::read(
            found,
            glib::clone!(
                #[weak(rename_to = dialog)]
                self,
                move |located| dialog.found(empty, &located)
            ),
        );
        if let Some(earlier) = imp.searching.replace(Some(searching)) {
            earlier.abort();
        }
    }

    /// Shows the results of a search, their zones read: the empty page for
    /// no text, the page that says none were found, or the results.
    fn found(&self, empty: bool, located: &[Located]) {
        let imp = self.imp();
        let (clock, face) = (self.clock(), self.face());
        let items: Vec<LocationItem> = located
            .iter()
            .map(|(place, zone)| {
                LocationItem::new(place, zone.as_ref(), &clock, face.contains(place))
            })
            .collect();
        let results = self.results_store();
        results.splice(0, results.n_items(), &items);
        let page = if empty {
            "empty"
        } else if items.is_empty() {
            "none"
        } else {
            "results"
        };
        imp.stack.set_visible_child_name(page);
        imp.searching.replace(None);
    }

    /// Whether a search is under way: its results' zones being read.
    #[must_use]
    pub fn is_searching(&self) -> bool {
        self.imp().searching.borrow().is_some()
    }

    /// Chooses `item`, or unchooses it when it is chosen already; a place
    /// that has a clock cannot be chosen.
    pub fn choose(&self, item: &LocationItem) {
        if item.added() {
            return;
        }
        let chosen = self.chosen();
        if let Some(chosen) = &chosen {
            chosen.set_selected(false);
        }
        if chosen.as_ref() == Some(item) {
            self.set_chosen(None);
        } else {
            item.set_selected(true);
            self.set_chosen(Some(item.clone()));
        }
    }

    /// Keeps the chosen result, and "Add" sensitive only with one.
    fn set_chosen(&self, item: Option<LocationItem>) {
        self.action_set_enabled("location.add", item.is_some());
        self.imp().chosen.replace(item);
    }

    /// Adds the chosen result, where there is one: says so with its
    /// identifier (`location.add`, which is enabled only with a choice).
    pub fn add(&self) {
        if let Some(item) = self.chosen() {
            self.emit_by_name::<()>("location-added", &[&item.identifier()]);
        }
    }

    /// Calls `then` with the identifier of each place added.
    pub fn connect_location_added<F: Fn(&Self, String) + 'static>(
        &self,
        then: F,
    ) -> glib::SignalHandlerId {
        self.connect_closure(
            "location-added",
            false,
            glib::closure_local!(move |dialog: &Self, identifier: String| then(dialog, identifier)),
        )
    }
}

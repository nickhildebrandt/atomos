// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/world-location-dialog.vala`,
//! `data/ui/world-location-dialog.ui`; ported to Rust, the results ranked and folded and a
//! result chosen added at once.
//!
//! The dialog that adds a world clock (GNOME Clocks'
//! `World.LocationDialog`, `src/world-location-dialog.vala`,
//! `data/ui/world-location-dialog.ui`): a search entry over the table of
//! places, the dialog's whole width, and at most twelve results; the one a
//! person activates is added, and the dialog closes, as the owner's brief
//! asks after GNOME Clocks main, whose sources this port did not read
//! (decision 0267) -- the release followed chose a row first and added it by an Add button
//! in the header, beside Cancel.
//!
//! The results are `atomos-places`' ranked search (F9, F10, D32), named
//! in the user's language. A place that has a clock already is marked and cannot
//! be chosen a second time (F11); upstream let it be toggled and added
//! again. Escape closes the dialog.

mod imp;

use adw::prelude::*;
use atomos_desktop_kit::search::Search;
use atomos_places::SEARCH_LIMIT;
use glib::subclass::prelude::*;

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
        // Escape in the entry stops its search, which closes the dialog.
        imp.location_entry.connect_stop_search(glib::clone!(
            #[weak(rename_to = dialog)]
            self,
            move |_| {
                dialog.close();
            }
        ));
        Search::new(
            &imp.location_entry,
            glib::clone!(
                #[weak(rename_to = dialog)]
                self,
                move |text: &str| dialog.search(text)
            ),
        );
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

    /// The name of the page shown: `empty`, `none` or `results`.
    #[must_use]
    pub fn page(&self) -> Option<glib::GString> {
        self.imp().stack.visible_child_name()
    }

    /// Searches for `text`, as typed into the entry. The results are shown
    /// once their zones are read, off the main thread (R12.4); a search
    /// typed over is aborted (R12.3).
    pub fn search(&self, text: &str) {
        let imp = self.imp();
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

    /// Chooses `item`: says it is to be added, with its identifier; a
    /// place that has a clock cannot be chosen.
    pub fn choose(&self, item: &LocationItem) {
        if !item.added() {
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

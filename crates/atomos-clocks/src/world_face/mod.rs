// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/world-face.vala`, `data/ui/world-face.ui`; ported to Rust,
//! sorted by the offset in force, kept by identifier, without the automatic clock.
//!
//! The world clocks (GNOME Clocks' `World.Face`,
//! `src/world-face.vala`): a row for each place, sorted by its offset from
//! UTC, kept in the settings by the places' identifiers, and the dialog
//! that adds one.
//!
//! Upstream matched a stored place to `GWeather`'s database loosely, so that
//! London could be added twice and a place came back as another after a
//! restart (F11); here a place is its identifier. Upstream's automatic
//! "current location" clock, from `GeoClue`, is not ported (R1.4: no
//! location service).
//!
//! The list has the one shape of the four (decision 0267,
//! [`crate::overview`]): without a clock, the kit's empty state, as every
//! list's -- the owner, 2026-12-22, in place of the machine's own time this
//! page showed before; activating a row shows its clock on the standalone
//! page, or selects it while the face selects; clocks deleted come back by
//! the toast's Undo where they were.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_journal::Priority;
use atomos_journal::message::clocks::CLOCKS_WORLD_CLOCK_LEFT_OUT;
use atomos_places::Place;

use crate::clock::Clock;
use crate::location_dialog::LocationDialog;
use crate::selection::Selection;
use crate::settings::{self, keys};
use crate::world_item::WorldItem;
use crate::world_row::WorldRow;
use crate::zones::{self, Located};
use crate::{binding, messages, overview, places};

glib::wrapper! {
    /// The world clocks.
    pub struct WorldFace(ObjectSubclass<imp::WorldFace>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl WorldFace {
    /// Reads the clocks from `settings` at `clock`'s time, shows them, and
    /// keeps them in the settings from now on.
    pub fn attach(&self, clock: &Clock, settings: &gio::Settings) {
        let imp = self.imp();
        let clocks = gio::ListStore::new::<WorldItem>();
        let _ = imp.clock.set(clock.clone());
        let sorter = gtk::NumericSorter::new(Some(gtk::PropertyExpression::new(
            WorldItem::static_type(),
            None::<&gtk::Expression>,
            "offset",
        )));
        let ordered = gtk::SortListModel::new(Some(clocks.clone()), Some(sorter));
        let selection = imp.selection.clone();
        imp.listbox.bind_model(Some(&ordered), move |item| {
            binding::row_of(item, |item: &WorldItem| {
                let row = WorldRow::new(item);
                selection.join(item, &row.select_check(), &row.delete_button());
                row
            })
        });
        imp.listbox.connect_row_activated(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |_, row| {
                if let Some(item) = row.downcast_ref::<WorldRow>().and_then(WorldRow::item) {
                    face.imp()
                        .selection
                        .activated(&item, || face.show(&item.identifier()));
                }
            }
        ));
        self.imp().selection.follow(&clocks);
        clocks
            .bind_property("n-items", &*imp.stack, "visible-child-name")
            .transform_to(|_, count: u32| Some(if count == 0 { "empty" } else { "clocks" }))
            .sync_create()
            .build();
        let places: Vec<&'static Place> = settings
            .strv(keys::WORLD_CLOCKS)
            .iter()
            .filter_map(|identifier| known(identifier.as_str()))
            .collect();
        // The zones are files: read off the main thread, and the clocks
        // shown once they are (R12.4).
        imp.pending.set(1);
        let reading = zones::read(
            places,
            glib::clone!(
                #[weak(rename_to = face)]
                self,
                #[strong]
                clock,
                #[strong]
                settings,
                move |located| face.loaded(&clocks, &clock, &settings, located)
            ),
        );
        imp.reading.borrow_mut().push(reading);
        clock.connect_tick(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |clock| face.update(clock)
        ));
    }

    /// The clocks kept in the settings, their zones read: shown, and kept in
    /// the settings from now on.
    fn loaded(
        &self,
        clocks: &gio::ListStore,
        clock: &Clock,
        settings: &gio::Settings,
        located: Vec<Located>,
    ) {
        let items: Vec<WorldItem> = located
            .into_iter()
            .filter_map(|located| made(located, clock))
            .collect();
        clocks.extend_from_slice(&items);
        let imp = self.imp();
        let _ = imp.clocks.set(clocks.clone());
        imp.pending.set(imp.pending.get().saturating_sub(1));
        if let Some(asked) = imp.asked.take() {
            self.locate(&asked);
        }
        clocks.connect_items_changed(glib::clone!(
            #[weak(rename_to = face)]
            self,
            #[weak]
            settings,
            move |_, _, _, _| face.save(&settings)
        ));
    }

    /// Whether the clocks kept in the settings, and every clock added
    /// since, are read and shown: their zones are read off the main thread
    /// first.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        let imp = self.imp();
        imp.clocks.get().is_some() && imp.pending.get() == 0
    }

    /// The clocks, in the order they were added.
    #[must_use]
    pub fn clocks(&self) -> Vec<WorldItem> {
        self.imp()
            .clocks
            .get()
            .map_or_default(|clocks| clocks.iter::<WorldItem>().filter_map(Result::ok).collect())
    }

    /// The clock of the place `identifier`, where there is one.
    #[must_use]
    pub fn item(&self, identifier: &str) -> Option<WorldItem> {
        self.clocks()
            .into_iter()
            .find(|item| item.identifier() == identifier)
    }

    /// Whether there is a clock of `place`.
    #[must_use]
    pub fn contains(&self, place: &Place) -> bool {
        self.clocks().iter().any(|item| item.is_of(place))
    }

    /// Adds a clock of the place `identifier`, unless there is one, once its
    /// zone is read off the main thread; nothing before the face is ready.
    pub fn add(&self, identifier: &str) {
        self.added(identifier, false);
    }

    /// Shows the clock of the place `identifier` on the standalone page,
    /// added first where the face has none -- upstream's `app.add-location`,
    /// which its search provider ran, and what a result of the shell's
    /// search opens (decision 0262, [`crate::search_provider`]). Asked
    /// before the clocks kept are read, it is done once they are; a place
    /// the table does not hold shows nothing.
    pub fn locate(&self, identifier: &str) {
        let imp = self.imp();
        if imp.clocks.get().is_none() {
            imp.asked.replace(Some(identifier.to_owned()));
        } else if self.item(identifier).is_some() {
            self.show(identifier);
        } else {
            self.added(identifier, true);
        }
    }

    /// Adds a clock of the place `identifier`, unless there is one, once its
    /// zone is read, and shows it where `shown`.
    fn added(&self, identifier: &str, shown: bool) {
        let imp = self.imp();
        let (Some(clocks), Some(clock)) = (imp.clocks.get().cloned(), imp.clock.get().cloned())
        else {
            return;
        };
        let Some(place) = known(identifier).filter(|_| self.item(identifier).is_none()) else {
            return;
        };
        imp.pending.set(imp.pending.get() + 1);
        let reading = zones::read(
            vec![place],
            glib::clone!(
                #[weak(rename_to = face)]
                self,
                move |located| {
                    let pending = &face.imp().pending;
                    pending.set(pending.get().saturating_sub(1));
                    for item in located
                        .into_iter()
                        .filter_map(|located| made(located, &clock))
                    {
                        // Added twice while the zone was read: once.
                        if face.item(&item.identifier()).is_none() {
                            clocks.append(&item);
                        }
                        if shown {
                            face.show(&item.identifier());
                        }
                    }
                }
            ),
        );
        imp.reading.borrow_mut().push(reading);
    }

    /// Shows the clock of the place `identifier` on the standalone page
    /// (`world.show`, or activating its row), where there is one.
    pub fn show(&self, identifier: &str) {
        if let Some(item) = self.item(identifier) {
            self.emit_by_name::<()>("show-standalone", &[&item]);
        }
    }

    /// Removes the clock of the place `identifier` (its row's delete
    /// button).
    pub fn remove(&self, identifier: &str) {
        if let Some(item) = self.item(identifier) {
            drop(self.delete(&[item]));
        }
    }

    /// Deletes `items`, in a toast that offers Undo while it shows, which
    /// brings them back where they were -- but a place added again since,
    /// which a place is not twice (F11); the toast, where the face is in a
    /// window.
    #[must_use]
    pub fn delete(&self, items: &[WorldItem]) -> Option<adw::Toast> {
        let clocks = self.imp().clocks.get()?.clone();
        let taken = overview::take_out(&clocks, items);
        if taken.is_empty() {
            return None;
        }
        overview::offer_undo(
            self,
            messages::WORLD_CLOCKS_DELETED,
            taken.len(),
            glib::clone!(
                #[weak]
                clocks,
                move || overview::put_back(&clocks, &absent(&clocks, &taken))
            ),
            || {},
        )
    }

    /// Deletes the clocks selected.
    pub fn delete_selected(&self) {
        let selected = self.imp().clocks.get().map_or_default(overview::selected);
        drop(self.delete(&selected));
    }

    /// Whether it selects, and how many of its items are selected.
    #[must_use]
    pub fn selection(&self) -> Selection {
        self.imp().selection.clone()
    }

    /// The store the face selects in; none before it is ready.
    #[must_use]
    pub fn store(&self) -> Option<gio::ListStore> {
        self.imp().clocks.get().cloned()
    }

    /// Writes the clocks' places to the settings, in the order they were
    /// added.
    fn save(&self, settings: &gio::Settings) {
        let identifiers: Vec<String> = self.clocks().iter().map(WorldItem::identifier).collect();
        settings::written(settings.set_strv(keys::WORLD_CLOCKS, identifiers));
    }

    /// Reads every clock at `clock`'s time.
    fn update(&self, clock: &Clock) {
        for item in self.clocks() {
            item.update(clock);
        }
    }

    /// Opens the dialog that adds a clock (`win.new`); none before the
    /// face is attached.
    #[must_use]
    pub fn activate_new(&self) -> Option<LocationDialog> {
        let clock = self.imp().clock.get()?;
        let dialog = LocationDialog::new(self, clock);
        dialog.connect_location_added(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |dialog, identifier| {
                face.add(&identifier);
                dialog.force_close();
            }
        ));
        dialog.present(Some(self));
        Some(dialog)
    }
}

/// The place `identifier` of the table; none, said to the journal, where the
/// table has no such place.
fn known(identifier: &str) -> Option<&'static Place> {
    let place = places::place(identifier);
    if place.is_none() {
        atomos_journal::say(
            Priority::Warning,
            &CLOCKS_WORLD_CLOCK_LEFT_OUT,
            format_args!("the world clock of {identifier} is left out: no such place is known"),
        );
    }
    place
}

/// The clock of a place in its zone, read at `clock`'s time; none, said to
/// the journal, where the system's tz database has no such zone.
fn made((place, zone): Located, clock: &Clock) -> Option<WorldItem> {
    zone.map(|zone| WorldItem::new(place, zone, clock))
        .inspect_err(|error| {
            atomos_journal::say(
                Priority::Warning,
                &CLOCKS_WORLD_CLOCK_LEFT_OUT,
                format_args!(
                    "the world clock of {} is left out: {}",
                    place.identifier,
                    atomos_error::said(error)
                ),
            );
        })
        .ok()
}

/// The clocks of `taken` whose places `clocks` holds none of.
fn absent(clocks: &gio::ListStore, taken: &[(u32, WorldItem)]) -> Vec<(u32, WorldItem)> {
    taken
        .iter()
        .filter(|(_, item)| {
            clocks
                .iter::<WorldItem>()
                .flatten()
                .all(|clock| clock.identifier() != item.identifier())
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_clocks_model::alarm::Identifiers;
    use atomos_clocks_model::locale::Words;
    use atomos_clocks_model::{TimeZone, Timestamp};
    use atomos_places::{Kind, Name, Place, UnknownZone};

    use super::{known, made};
    use crate::clock::Clock;

    #[test]
    fn a_place_whose_zone_is_unknown_is_left_out() {
        let clock = Clock::fixed(
            Timestamp::UNIX_EPOCH,
            TimeZone::UTC,
            Duration::ZERO,
            Words::english(),
            Identifiers::drawn().expect("the kernel's randomness"),
        );
        let atlantis: &'static Place = Box::leak(Box::new(Place {
            identifier: "XX/Atlantis",
            kind: Kind::City,
            name: Name {
                english: "Atlantis",
                context: None,
            },
            state: None,
            country: None,
            country_code: None,
            zone: "Nowhere/Atlantis",
            coordinates: None,
        }));
        let source = TimeZone::get(atlantis.zone).expect_err("Nowhere/Atlantis is a zone");
        let unknown = UnknownZone {
            zone: atlantis.zone,
            source,
        };
        assert!(made((atlantis, Err(unknown)), &clock).is_none());
        let made = made((atlantis, Ok(TimeZone::UTC)), &clock);
        assert_eq!(
            made.map(|item| item.identifier()).as_deref(),
            Some("XX/Atlantis")
        );
        assert!(known("XX/Atlantis").is_none(), "not a place of the table");
        assert!(known("@UTC").is_some());
    }
}

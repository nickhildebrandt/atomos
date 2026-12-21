// SPDX-License-Identifier: GPL-3.0-or-later

//! The world clocks (GNOME Clocks 51.0's `World.Face`,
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
//! Without it, upstream's page with no clock shows a globe and the button
//! that adds one, and nothing of the time: the automatic clock was the
//! one that showed the time here. The machine's own time needs no location
//! service -- its zone is the clock's -- so the empty page says it: the
//! time, in the user's format, as its title, and the day of the week as its
//! description, both read anew at every tick of the clock (a departure,
//! the porting specification's section 8).

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_clocks_model::clock_face;
use atomos_clocks_model::locations::Place;
use atomos_desktop_kit::journal;
use atomos_journal::Priority;

use crate::clock::Clock;
use crate::location_dialog::LocationDialog;
use crate::settings::{self, keys};
use crate::world_item::WorldItem;
use crate::world_row::WorldRow;
use crate::zones::{self, Located};
use crate::{binding, places};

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
        imp.listbox
            .bind_model(Some(&ordered), |item| binding::row_of(item, WorldRow::new));
        self.show_local(clock);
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
                    }
                }
            ),
        );
        imp.reading.borrow_mut().push(reading);
    }

    /// Removes the clock of the place `identifier`.
    pub fn remove(&self, identifier: &str) {
        if let Some(clocks) = self.imp().clocks.get() {
            clocks.retain(|item| {
                item.downcast_ref::<WorldItem>()
                    .is_none_or(|item| item.identifier() != identifier)
            });
        }
    }

    /// Writes the clocks' places to the settings, in the order they were
    /// added.
    fn save(&self, settings: &gio::Settings) {
        let identifiers: Vec<String> = self.clocks().iter().map(WorldItem::identifier).collect();
        settings::written(settings.set_strv(keys::WORLD_CLOCKS, identifiers));
    }

    /// Reads every clock at `clock`'s time, and the machine's own.
    fn update(&self, clock: &Clock) {
        self.show_local(clock);
        for item in self.clocks() {
            item.update(clock);
        }
    }

    /// Writes the machine's own time at `clock`'s on the empty page: the
    /// time as its title, the day of the week as its description.
    fn show_local(&self, clock: &Clock) {
        let (time, day) = local(clock);
        let page = &self.imp().empty_view;
        if page.title() != time {
            page.set_title(&time);
        }
        if page.description().as_deref() != Some(day.as_str()) {
            page.set_description(Some(&day));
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

/// The machine's own time at `clock`'s, as the empty page writes it: the
/// time in the user's format, without its seconds, and the name of the day
/// of the week in the locale's words.
fn local(clock: &Clock) -> (String, String) {
    let now = clock.now();
    let words = clock.words();
    let time = clock_face::written(now.time(), clock.format(), false, &words);
    let day =
        words.names[usize::from(now.weekday().to_monday_zero_offset().unsigned_abs())].clone();
    (time, day)
}

/// The place `identifier` of the table; none, said to the journal, where the
/// table has no such place.
fn known(identifier: &str) -> Option<&'static Place> {
    let place = places::place(identifier);
    if place.is_none() {
        journal::say(
            Priority::Warning,
            &format!("the world clock of {identifier} is left out: no such place is known"),
        );
    }
    place
}

/// The clock of a place in its zone, read at `clock`'s time; none, said to
/// the journal, where the system's tz database has no such zone.
fn made((place, zone): Located, clock: &Clock) -> Option<WorldItem> {
    zone.map(|zone| WorldItem::new(place, zone, clock))
        .inspect_err(|error| {
            journal::failed(
                Priority::Warning,
                &format!("the world clock of {} is left out", place.identifier),
                error,
            );
        })
        .ok()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_clocks_model::locale::Words;
    use atomos_clocks_model::locations::{Kind, Name, Place, UnknownZone};
    use atomos_clocks_model::{TimeZone, Timestamp};

    use super::{known, made};
    use crate::clock::Clock;

    #[test]
    fn a_place_whose_zone_is_unknown_is_left_out() {
        let clock = Clock::fixed(
            Timestamp::UNIX_EPOCH,
            TimeZone::UTC,
            Duration::ZERO,
            Words::english(),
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

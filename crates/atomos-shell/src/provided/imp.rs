// SPDX-License-Identifier: GPL-3.0-or-later

//! The providers' `ViewModel`'s subclass.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use atomos_shell_model::provided::Item;
use atomos_shell_model::search::Search;
use glib::prelude::*;
use glib::subclass::prelude::*;

use super::BootClock;
use crate::provided_item::ProvidedItem;
use crate::providers::Declared;
use crate::search_section::SearchSection;
use crate::wall_clock::WallClock;

/// The providers' `ViewModel`'s subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::Provided)]
pub struct Provided {
    /// The top bar's live items.
    #[property(get)]
    pub(super) live_items: gio::ListStore,
    /// The date menu's entries.
    #[property(get)]
    pub(super) date_entries: gio::ListStore,
    /// The search's providers' sections, in the providers' order.
    #[property(get)]
    pub(super) sections: gio::ListStore,
    /// Whether any live item is held.
    #[property(get)]
    pub(super) has_live_items: Cell<bool>,
    /// Whether any date-menu entry is held.
    #[property(get)]
    pub(super) has_date_entries: Cell<bool>,
    /// Whether a search provider still owes its answer to the text
    /// searched last: each is waited for at most the providers' deadline,
    /// for its results and again for their descriptions.
    #[property(get)]
    pub(super) answering: Cell<bool>,
    /// How many providers owe their answer to the text searched last.
    pub(super) owed: Cell<usize>,
    /// The providers declared.
    pub(super) providers: RefCell<Vec<Declared>>,
    /// The session bus, once reached.
    pub(super) bus: RefCell<Option<gio::DBusConnection>>,
    /// Each provider's live items, by its bus name.
    pub(super) live: RefCell<BTreeMap<String, Vec<Item>>>,
    /// Each provider's date-menu entries, by its bus name: the last told,
    /// kept when it leaves the bus.
    pub(super) dated: RefCell<BTreeMap<String, Vec<Item>>>,
    /// The watches of the providers' names and their signals.
    pub(super) following: RefCell<Vec<super::Following>>,
    /// Each followed provider's name's owner, its unique name, while it
    /// has one, and how many times the name changed owner: an answer is
    /// taken of the owner the name has as it comes alone.
    pub(super) owners: RefCell<BTreeMap<String, (Option<String>, u64)>>,
    /// The wake of the next second a count shows.
    pub(super) wake: RefCell<Option<glib::SourceId>>,
    /// The clock the clocks of the date menu are shown by.
    pub(super) clock: RefCell<Option<WallClock>>,
    /// What `CLOCK_BOOTTIME` says now.
    pub(super) boot_clock: Cell<BootClock>,
    /// The search: its query shown, each provider's last answer and the
    /// providers of the sections shown, in their order.
    pub(super) search: RefCell<Search>,
}

impl Default for Provided {
    fn default() -> Self {
        Self {
            live_items: gio::ListStore::new::<ProvidedItem>(),
            date_entries: gio::ListStore::new::<ProvidedItem>(),
            sections: gio::ListStore::new::<SearchSection>(),
            has_live_items: Cell::new(false),
            has_date_entries: Cell::new(false),
            answering: Cell::new(false),
            owed: Cell::new(0),
            providers: RefCell::default(),
            bus: RefCell::default(),
            live: RefCell::default(),
            dated: RefCell::default(),
            following: RefCell::default(),
            owners: RefCell::default(),
            wake: RefCell::default(),
            clock: RefCell::default(),
            boot_clock: Cell::new(super::boot_time),
            search: RefCell::default(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Provided {
    const NAME: &'static str = "AtomosShellProvided";
    type Type = super::Provided;
}

#[glib::derived_properties]
impl ObjectImpl for Provided {
    fn dispose(&self) {
        if let Some(wake) = self.wake.take() {
            wake.remove();
        }
    }
}

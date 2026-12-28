// SPDX-License-Identifier: GPL-3.0-or-later

//! The stopwatch item's subclass.

use std::cell::{Cell, OnceCell, RefCell};
use std::sync::LazyLock;

use atomos_clocks_model::record::NAME_LIMIT;
use atomos_clocks_model::stopwatch::Stopwatch;
use atomos_palette::Accent;
use glib::prelude::*;
use glib::subclass::Signal;
use glib::subclass::prelude::*;

use crate::clock::Clock;

/// The stopwatch item's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::StopwatchItem)]
pub struct StopwatchItem {
    /// The stopwatch.
    pub(super) stopwatch: RefCell<Stopwatch>,
    /// How many times it was started from zero or set back to it: a
    /// reset's Undo restores only while this is what the reset left
    /// ([`super::Reset`]).
    pub(super) runs: Cell<u64>,
    /// The clock it counts by.
    #[property(get, set, construct_only)]
    pub(super) clock: OnceCell<Clock>,
    /// The identifier that tells it from every other stopwatch.
    #[property(get)]
    pub(super) identifier: RefCell<String>,
    /// Its name, possibly empty.
    #[property(get, set = Self::set_name)]
    pub(super) name: RefCell<String>,
    /// Its name, or "Stopwatch" for one without: the title of its page.
    #[property(get)]
    pub(super) title: RefCell<String>,
    /// The hours shown.
    #[property(get)]
    pub(super) hours: RefCell<String>,
    /// The minutes shown.
    #[property(get)]
    pub(super) minutes: RefCell<String>,
    /// The seconds shown.
    #[property(get)]
    pub(super) seconds: RefCell<String>,
    /// The tenth shown.
    #[property(get)]
    pub(super) tenths: RefCell<String>,
    /// The time counted as its row writes it.
    #[property(get)]
    pub(super) time: RefCell<String>,
    /// How many laps it took, as its row writes it; empty without any.
    #[property(get)]
    pub(super) laps_label: RefCell<String>,
    /// Whether it counts.
    #[property(get)]
    pub(super) running: Cell<bool>,
    /// Whether it is stopped part way.
    #[property(get)]
    pub(super) paused: Cell<bool>,
    /// Its colour's word, empty for none ([`atomos_palette::Accent`]).
    #[property(get, set = Self::set_colour)]
    pub(super) colour: RefCell<String>,
    /// Whether it is selected, while its face selects.
    #[property(get, set)]
    pub(super) selected: Cell<bool>,
    /// The laps' items, the newest first.
    pub(super) laps: OnceCell<gio::ListStore>,
}

impl StopwatchItem {
    /// Renames the stopwatch: the name cut to the record's limit, which a
    /// longer one would not read back from.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the property's setter takes its value as glib::Properties hands it"
    )]
    fn set_name(&self, name: String) {
        let name: String = name.chars().take(NAME_LIMIT).collect();
        if *self.name.borrow() == name {
            return;
        }
        self.name.replace(name);
        let item = self.obj();
        item.notify_name();
        item.retitle();
        item.emit_by_name::<()>("changed", &[]);
    }

    /// Colours the stopwatch: a colour's word, or none for any other.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the property's setter takes its value as glib::Properties hands it"
    )]
    fn set_colour(&self, word: String) {
        let word = Accent::of_word(&word).map_or_default(|colour| colour.word().to_owned());
        if *self.colour.borrow() == word {
            return;
        }
        self.colour.replace(word);
        let item = self.obj();
        item.notify_colour();
        item.emit_by_name::<()>("changed", &[]);
    }
}

#[glib::object_subclass]
impl ObjectSubclass for StopwatchItem {
    const NAME: &'static str = "AtomosClocksStopwatchItem";
    type Type = super::StopwatchItem;
}

#[glib::derived_properties]
impl ObjectImpl for StopwatchItem {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> = LazyLock::new(|| {
            // It changed -- its state, its laps, its name or its colour --
            // and is to be
            // kept.
            vec![Signal::builder("changed").build()]
        });
        SIGNALS.as_ref()
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/world-item.vala`; ported to Rust as gtk-rs's subclass, the
//! place one of `atomos-places`.
//!
//! The world clock's subclass: its place, its zone and the view state the
//! rows and the standalone page bind to.

use std::cell::{Cell, OnceCell, RefCell};

use atomos_places::Place;
use atomos_places::sun::Day;
use glib::prelude::*;
use glib::subclass::prelude::*;
use jiff::civil::Date;
use jiff::tz::TimeZone;

/// The world clock's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::WorldItem)]
pub struct WorldItem {
    /// The place's identifier, as the settings keep it.
    #[property(get)]
    pub(super) identifier: RefCell<String>,
    /// The place's name, in the user's language.
    #[property(get)]
    pub(super) name: RefCell<String>,
    /// The name of its state, where it has one.
    #[property(get, nullable)]
    pub(super) state_name: RefCell<Option<String>>,
    /// The name of its country, where it has one.
    #[property(get, nullable)]
    pub(super) country_name: RefCell<Option<String>>,
    /// The standalone page's title: the name, and the state's after a comma.
    #[property(get)]
    pub(super) title: RefCell<String>,
    /// The time there, to the minute.
    #[property(get)]
    pub(super) time_label: RefCell<String>,
    /// The time there, to the second.
    #[property(get)]
    pub(super) time_label_seconds: RefCell<String>,
    /// "Tomorrow" or "Yesterday" where the day there is not today's; empty
    /// otherwise.
    #[property(get)]
    pub(super) day_label: RefCell<String>,
    /// The row's subtitle: the day where it differs, and the difference to
    /// the local time.
    #[property(get)]
    pub(super) subtitle: RefCell<String>,
    /// The style class of the sun's state there (`day`, `civil`, `naut`,
    /// `astro`, `night`, `none`).
    #[property(get)]
    pub(super) sun_state: RefCell<String>,
    /// The time of the sunrise there today, or `-`.
    #[property(get)]
    pub(super) sunrise_label: RefCell<String>,
    /// The time of the sunset there today, or `-`.
    #[property(get)]
    pub(super) sunset_label: RefCell<String>,
    /// The place's offset from UTC now, in seconds, which the list is sorted
    /// by.
    #[property(get)]
    pub(super) offset: Cell<i64>,
    /// The place and its zone.
    pub(super) located: OnceCell<(&'static Place, TimeZone)>,
    /// Whether it is selected, while its face selects.
    #[property(get, set)]
    pub(super) selected: Cell<bool>,
    /// The sunrise and sunset of the day they were computed for, computed
    /// once a day (F4).
    pub(super) sun_day: RefCell<Option<(Date, Day)>>,
}

#[glib::object_subclass]
impl ObjectSubclass for WorldItem {
    const NAME: &'static str = "AtomosClocksWorldItem";
    type Type = super::WorldItem;
}

#[glib::derived_properties]
impl ObjectImpl for WorldItem {}

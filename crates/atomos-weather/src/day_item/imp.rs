// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/dailyForecast.ts`; ported to Rust as the view model's
//! subclass.
//!
//! The day item's subclass.

use std::cell::{Cell, RefCell};

use glib::prelude::*;
use glib::subclass::prelude::*;

/// The day item's subclass: every text its row and its popover show.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::DayItem)]
pub struct DayItem {
    /// The weekday's name, abbreviated.
    #[property(get)]
    pub(super) weekday: RefCell<String>,
    /// The day and the month.
    #[property(get)]
    pub(super) date: RefCell<String>,
    /// The day's small picture.
    #[property(get, nullable)]
    pub(super) icon: RefCell<Option<String>>,
    /// What the row says to the accessibility tree: the date, the
    /// condition, the low and the high, in words.
    #[property(get)]
    pub(super) description: RefCell<String>,
    /// The lowest temperature.
    #[property(get)]
    pub(super) low: RefCell<String>,
    /// The highest temperature.
    #[property(get)]
    pub(super) high: RefCell<String>,
    /// What falls, with its probability.
    #[property(get)]
    pub(super) precipitation: RefCell<String>,
    /// Where the low lies on the week's scale, 0 to 1.
    #[property(get)]
    pub(super) low_fraction: Cell<f64>,
    /// Where the high lies on the week's scale, 0 to 1.
    #[property(get)]
    pub(super) high_fraction: Cell<f64>,
    /// The night's picture.
    #[property(get, nullable)]
    pub(super) night_icon: RefCell<Option<String>>,
    /// The night's condition, the name of its picture; none where MET
    /// gives none.
    #[property(get, nullable)]
    pub(super) night_condition: RefCell<Option<String>>,
    /// The night's temperature.
    #[property(get)]
    pub(super) night_temperature: RefCell<String>,
    /// The night's humidity.
    #[property(get)]
    pub(super) night_humidity: RefCell<String>,
    /// The night's wind.
    #[property(get)]
    pub(super) night_wind: RefCell<String>,
    /// The morning's picture.
    #[property(get, nullable)]
    pub(super) morning_icon: RefCell<Option<String>>,
    /// The morning's condition, the name of its picture; none where MET
    /// gives none.
    #[property(get, nullable)]
    pub(super) morning_condition: RefCell<Option<String>>,
    /// The morning's temperature.
    #[property(get)]
    pub(super) morning_temperature: RefCell<String>,
    /// The morning's humidity.
    #[property(get)]
    pub(super) morning_humidity: RefCell<String>,
    /// The morning's wind.
    #[property(get)]
    pub(super) morning_wind: RefCell<String>,
    /// The afternoon's picture.
    #[property(get, nullable)]
    pub(super) afternoon_icon: RefCell<Option<String>>,
    /// The afternoon's condition, the name of its picture; none where MET
    /// gives none.
    #[property(get, nullable)]
    pub(super) afternoon_condition: RefCell<Option<String>>,
    /// The afternoon's temperature.
    #[property(get)]
    pub(super) afternoon_temperature: RefCell<String>,
    /// The afternoon's humidity.
    #[property(get)]
    pub(super) afternoon_humidity: RefCell<String>,
    /// The afternoon's wind.
    #[property(get)]
    pub(super) afternoon_wind: RefCell<String>,
    /// The evening's picture.
    #[property(get, nullable)]
    pub(super) evening_icon: RefCell<Option<String>>,
    /// The evening's condition, the name of its picture; none where MET
    /// gives none.
    #[property(get, nullable)]
    pub(super) evening_condition: RefCell<Option<String>>,
    /// The evening's temperature.
    #[property(get)]
    pub(super) evening_temperature: RefCell<String>,
    /// The evening's humidity.
    #[property(get)]
    pub(super) evening_humidity: RefCell<String>,
    /// The evening's wind.
    #[property(get)]
    pub(super) evening_wind: RefCell<String>,
}

#[glib::object_subclass]
impl ObjectSubclass for DayItem {
    const NAME: &'static str = "AtomosWeatherDayItem";
    type Type = super::DayItem;
}

#[glib::derived_properties]
impl ObjectImpl for DayItem {}

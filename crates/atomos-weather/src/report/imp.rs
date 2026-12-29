// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/city.ts`; ported to Rust as the view model's subclass.
//!
//! The report's subclass.

use std::cell::{Cell, OnceCell, RefCell};

use atomos_weather_model::hours::Hours;
use atomos_weather_model::text;
use atomos_weather_model::units::Units;
use glib::prelude::*;
use glib::subclass::prelude::*;
use jiff::Timestamp;

/// The report's subclass: every text the place's page shows, and what the
/// hourly graph draws.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::Report)]
pub struct Report {
    /// The place's name and country.
    #[property(get)]
    pub(super) place: RefCell<String>,
    /// The condition's large picture; none without one.
    #[property(get, nullable)]
    pub(super) icon: RefCell<Option<String>>,
    /// The temperature, in whole degrees.
    #[property(get)]
    pub(super) temperature: RefCell<String>,
    /// "Feels like", where it reads otherwise than the temperature.
    #[property(get)]
    pub(super) apparent: RefCell<String>,
    /// The condition's text.
    #[property(get)]
    pub(super) condition: RefCell<String>,
    /// Today's low and high.
    #[property(get)]
    pub(super) range: RefCell<String>,
    /// The wind.
    #[property(get)]
    pub(super) wind: RefCell<String>,
    /// The relative humidity.
    #[property(get)]
    pub(super) humidity: RefCell<String>,
    /// The air pressure at sea level.
    #[property(get)]
    pub(super) pressure: RefCell<String>,
    /// The dew point.
    #[property(get)]
    pub(super) dew_point: RefCell<String>,
    /// The ultraviolet index of a clear sky.
    #[property(get)]
    pub(super) ultraviolet: RefCell<String>,
    /// The fraction of fog.
    #[property(get)]
    pub(super) fog: RefCell<String>,
    /// Today's sunrise.
    #[property(get)]
    pub(super) sunrise: RefCell<String>,
    /// Today's sunset.
    #[property(get)]
    pub(super) sunset: RefCell<String>,
    /// How long ago the service fetched the forecast.
    #[property(get)]
    pub(super) updated: RefCell<String>,
    /// Whether a forecast with steps is held: none where the service gave
    /// none, or gave one without a step.
    #[property(get)]
    pub(super) held: Cell<bool>,
    /// Whether the service gave a forecast without a step: the page says
    /// there is none for the place (R23.6), and shows no empty views.
    #[property(get)]
    pub(super) stepless: Cell<bool>,
    /// Whether the graph has hours to draw.
    #[property(get)]
    pub(super) hourly: Cell<bool>,
    /// Whether a forecast is held whose step in force has no hour of its
    /// own -- a held forecast near the end of MET's hourly range: the
    /// hourly view says so, and the daily view still shows the days.
    #[property(get)]
    pub(super) hourless: Cell<bool>,
    /// Whether there is a trend to show.
    #[property(get)]
    pub(super) trending: Cell<bool>,
    /// The trends' texts.
    #[property(get, nullable)]
    pub(super) trends: RefCell<Option<gtk::StringList>>,
    /// The days.
    #[property(get, nullable)]
    pub(super) days: RefCell<Option<gio::ListStore>>,
    /// When the service fetched the forecast; none without one.
    pub(super) fetched: Cell<Option<Timestamp>>,
    /// The hours the graph draws.
    pub(super) hours: OnceCell<Hours>,
    /// What the report was made of; none for a report without a forecast.
    pub(super) reading: OnceCell<super::Reading>,
    /// The clock format the hours are labelled in.
    pub(super) clock: OnceCell<text::Clock>,
    /// The units the values are written in.
    pub(super) units: OnceCell<Units>,
}

#[glib::object_subclass]
impl ObjectSubclass for Report {
    const NAME: &'static str = "AtomosWeatherReport";
    type Type = super::Report;
}

#[glib::derived_properties]
impl ObjectImpl for Report {}

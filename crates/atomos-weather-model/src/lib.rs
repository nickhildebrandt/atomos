// SPDX-License-Identifier: GPL-3.0-or-later

//! The Weather's engine, without a screen: GNOME Weather 50.0's days,
//! hours, conditions, units, kept places and search ported to Rust over MET
//! Norway's forecasts as the forecast service answers them, with the
//! current conditions and the forecast's trends (decision 0206).
//!
//! Upstream (`src/` of GNOME Weather) asked libgweather for each place's
//! weather from inside its process, read MET's classic XML through it with
//! every symbol a period late, split days in the reader's zone rather than
//! the place's, began the daily view tomorrow, and showed 0° where a value
//! was missing. Here nothing fetches and nothing draws: the program
//! (`atomos-weather`) asks the forecast service over Varlink, hands its
//! answer in with the time and the place's zone, and shows what comes
//! back. The crate translates nothing either: every message is GNOME
//! Weather's or libgweather's untranslated `msgid`, or one new in the port,
//! each with the catalogue it is looked up in ([`text`]).
//!
//! The modules, from the answer read to what a window shows:
//!
//! - [`forecast`] reads the service's answer into a typed, bounded
//!   forecast and finds the step in force at an instant;
//! - [`condition`] is MET's 41 symbols, their icons and their texts;
//!   [`units`] the measurement system and every value written in it;
//! - [`current`] is what the top of the window shows now, [`hours`] the
//!   hourly graph, [`days`] the daily view, [`trends`] what changes, and
//!   [`updated`] how long ago the forecast was fetched;
//! - [`kept`] is the places a person keeps, [`search`] the search
//!   provider's matching;
//! - [`text`] is what the crate says;
//! - [`command_line`] is what the program is started with, and how.
//!
//! Everything takes the time and the place's zone as values: no clock, no
//! environment, no thread; every computation is bounded by the forecast's
//! [`forecast::STEPS`] and the kept places' [`kept::LIMIT`] (rules R4.6).
//! Upstream has no tests of its engine; every test of this crate is the
//! port's own, its rows naming the upstream line they derive from. The
//! upstream files each module ports are named in its documentation and in
//! `ATTRIBUTION.md` beside the manifest.

#![forbid(unsafe_code)]

pub mod command_line;
pub mod condition;
pub mod current;
pub mod days;
pub mod forecast;
pub mod hours;
pub mod kept;
pub mod search;
pub mod text;
pub mod trends;
pub mod units;
pub mod updated;

// The instants, dates, times and zones of the public signatures are jiff's
// (decision 0107): re-exported once, here, so that a caller names the very
// types this crate was built against.
// Dates and times of day: a day's date, an hour's local time.
pub use jiff::civil::{Date, Time};
// A place's zone: a caller hands it to the days, the hours and the trends.
pub use jiff::tz::TimeZone;
// Instants: a forecast's times, and the program's `now`.
pub use jiff::{Timestamp, ZonedDateTime};
// The service's answer, as atomos-varlink hands its parameters on.
pub use serde_json::Value;

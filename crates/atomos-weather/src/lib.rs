// SPDX-License-Identifier: GPL-3.0-or-later

//! The Weather of the atomos Desktop: GNOME Weather 50.0's window, places,
//! forecasts and search provider, ported to Rust on GTK 4 and libadwaita
//! (decision 0206). The engine underneath -- the forecast read, the
//! conditions, units, days, hours, trends, the places kept and the search
//! -- is `atomos-weather-model`; the forecasts are the machine's forecast
//! service's (`atomos-forecasts`), asked over Varlink, and the places
//! `atomos-places`' table.
//!
//! The program is `src/main.rs`, which only runs [`application::run`]. The
//! rest is a library so that the UI tests in `tests/` (a `harness = false`
//! target on a headless display) build the same widgets the program does.
//!
//! Every type follows the rulebook's model, view-model and view split (R4):
//! the model crate decides, the `*_item` and [`report::Report`] `GObject`s
//! hold its values written as the reader reads them, and the templates in
//! `data/ui/` bind to them.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod application;
pub mod clock;
pub mod date_menu;
pub mod day_item;
pub mod day_row;
pub mod forecasts;
pub mod hourly_graph;
pub mod keys;
pub mod locale;
pub mod menu_button;
pub mod messages;
pub mod place_item;
pub mod place_row;
pub mod places;
pub mod places_popover;
pub mod portal;
pub mod range_bar;
pub mod report;
pub mod resources;
pub mod search_provider;
pub mod settings;
pub mod window;

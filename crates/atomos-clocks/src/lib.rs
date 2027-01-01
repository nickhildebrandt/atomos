// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Clocks of the atomos Desktop: GNOME Clocks' window, world
//! clocks, alarms, stopwatch and timers, their settings, translations and
//! command line, ported to Rust on GTK 4 and libadwaita. The engine
//! underneath -- the places, the times, the state machines -- is
//! `atomos-clocks-model`.
//!
//! The program is `src/main.rs`, which only runs [`application::run`]. The
//! rest is a library so that the UI tests in `tests/` (a `harness = false`
//! target on a headless display) build the same widgets the program does.
//!
//! Every type follows the rulebook's model, view-model and view split (R4): the
//! model crate decides, the `*_item` `GObject`s hold a model value and expose
//! it as properties, and the templates in `data/ui/` bind to them.

#![forbid(unsafe_code)]

pub mod alarm_face;
pub mod alarm_item;
pub mod alarm_row;
pub mod alarm_service;
pub mod alarm_setup;
pub mod application;
pub mod bell;
pub mod binding;
pub mod clock;
pub mod colour;
pub mod day_picker_row;
pub mod journal;
pub mod keys;
pub mod lap_item;
pub mod lap_row;
pub mod locale;
pub mod location_dialog;
pub mod location_item;
pub mod location_row;
pub mod messages;
pub mod overview;
pub mod panel;
pub mod places;
pub mod provider;
pub mod resources;
pub mod ringing_panel;
pub mod search_provider;
pub mod selection;
pub mod settings;
pub mod sound_chooser;
pub mod sound_item;
pub mod sound_row;
pub mod stopwatch_face;
pub mod stopwatch_item;
pub mod stopwatch_page;
pub mod stopwatch_row;
pub mod stopwatch_setup_dialog;
pub mod stopwatches;
pub mod timer_face;
pub mod timer_item;
pub mod timer_row;
pub mod timer_setup;
pub mod timer_setup_dialog;
pub mod window;
pub mod world_face;
pub mod world_item;
pub mod world_row;
pub mod world_standalone;
pub mod zones;

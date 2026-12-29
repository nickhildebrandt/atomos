// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Calculator of the atomos Desktop: GNOME Calculator's window,
//! panels, dialogs, settings, translations and command line, ported to Rust
//! on GTK 4 and libadwaita. The engine underneath -- the language, the
//! numbers, the units -- is `atomos-calculator-model`.
//!
//! The program is `src/main.rs`, which only runs [`application::run`]. The
//! rest is a library so that the UI tests in `tests/` (each a `harness =
//! false` target on a headless display) build the same widgets the program
//! does.

#![forbid(unsafe_code)]

pub mod advanced_panel;
pub mod application;
mod button_actions;
pub mod command_line;
pub mod completion_proposal;
pub mod completion_provider;
pub mod conversion_panel;
pub mod converter;
pub mod display;
mod engine;
pub mod equation;
pub mod financial_panel;
pub mod function_popover;
mod gap;
pub mod history;
pub mod history_entry;
pub mod history_item;
pub mod history_view;
pub mod keypad;
pub mod keys;
pub mod messages;
pub mod name_item;
pub mod names;
mod panel;
pub mod popover;
pub mod preferences;
pub mod programming_panel;
pub mod resources;
pub mod search_provider;
pub mod session;
pub mod settings;
pub mod sheet;
mod task;
pub mod unit_item;
pub mod variable_popover;
pub mod window;

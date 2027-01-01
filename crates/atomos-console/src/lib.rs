// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Console of the atomos Desktop: GNOME Console's window, tabs,
//! terminal, preferences and translations, ported to Rust on GTK 4,
//! libadwaita and VTE. What it decides without a screen -- titles,
//! directories, links, status, zoom, paste, search, the command line --
//! is `atomos-console-model`; the shell is started outside the app's
//! sandbox by `atomos-console-host`, which hands the app the terminal.
//!
//! The program is `src/main.rs`, which only runs [`application::run`].
//! The rest is a library so that the UI tests in `tests/window.rs` (a
//! `harness = false` target on a headless display) build the same widgets
//! the program does.

#![forbid(unsafe_code)]

pub mod application;
pub mod host;
pub mod journal;
pub mod keys;
pub mod messages;
pub mod palette;
pub mod preferences;
pub mod resources;
pub mod settings;
pub mod tab;
pub mod window;

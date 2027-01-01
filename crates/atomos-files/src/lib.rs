// SPDX-License-Identifier: GPL-3.0-or-later

//! Files of the atomos Desktop: GNOME Files 52.alpha's window, sidebar,
//! views, dialogs, settings, translations and command line, ported to Rust
//! on GTK 4 and libadwaita. The engine underneath -- folders listed and
//! searched, files copied, moved, renamed and put in the trash, and a
//! thumbnail asked of the decode helper -- is `atomos-files-model`.
//!
//! The program is `src/main.rs`, which only runs [`application::run`]. The
//! rest is a library so that the window tests in `tests/` (a `harness =
//! false` target on a headless display) build the same widgets the program
//! does.

#![forbid(unsafe_code)]

pub mod application;
pub mod browser;
pub mod file_actions;
pub mod format;
pub mod grid_cell;
pub mod history;
pub mod icon;
pub mod item;
pub mod journal;
pub mod keys;
pub mod launcher;
pub mod messages;
pub mod name_dialog;
pub mod places;
pub mod settings;
pub mod slot;
pub mod thumbnails;
pub mod versions_dialog;
pub mod window;

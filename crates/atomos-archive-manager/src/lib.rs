// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Archive Manager of the atomos Desktop: File Roller's window,
//! dialogs, settings, translations and command line, ported to Rust on GTK
//! 4 and libadwaita. The engine underneath -- the archives read, listed,
//! extracted and written -- is `atomos-archive-manager-model`.
//!
//! The program is `src/main.rs`, which only runs [`application::run`]. The
//! rest is a library so that the UI tests in `tests/` (a `harness = false`
//! target on a headless display) build the same widgets the program does.

#![forbid(unsafe_code)]

pub mod answer;
pub mod application;
pub mod batch;
pub mod clock;
pub mod delete_dialog;
pub mod extract_dialog;
pub mod item;
pub mod journal;
pub mod keys;
pub mod messages;
pub mod new_archive;
pub mod properties;
pub mod session;
pub mod settings;
pub mod window;

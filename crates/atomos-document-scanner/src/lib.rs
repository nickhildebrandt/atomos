// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Document Scanner of the atomos Desktop: GNOME Document Scanner's
//! window, its pages, their rotation and crop, its scans and its saving,
//! ported to Rust on GTK 4 and libadwaita. What it decides without a
//! screen -- the pages and the files saved -- is
//! `atomos-document-scanner-model`, and the scan service's client
//! `atomos-scanner-interface`. It scans through the scan service alone
//! (`de.ts13.atomos.Scanner`, decision 0224): no SANE, no driver, and no
//! post-processing script.
//!
//! The program is `src/main.rs`, which only runs [`application::run`]. The
//! rest is a library so that the UI tests in `tests/window.rs` (a
//! `harness = false` target on a headless display) build the same widgets
//! the program does, against a scan service of their own;
//! `tests/translations.rs` links it too, for the messages.

#![forbid(unsafe_code)]

pub mod application;
pub mod drafting;
pub mod jpeg;
pub mod keys;
pub mod messages;
pub mod page_item;
pub mod page_view;
pub mod preferences;
pub mod scanning;
pub mod settings;
pub mod window;

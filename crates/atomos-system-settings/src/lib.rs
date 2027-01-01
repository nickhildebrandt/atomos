// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Settings of the atomos Desktop: GNOME Settings' window, sidebar,
//! search and pages, ported to Rust on GTK 4 and libadwaita, each page read
//! and written through the one service that owns its setting (decision
//! 0217). What it decides without a screen -- the panels, their search and
//! what each page shows -- is `atomos-system-settings-model`.
//!
//! The program is `src/main.rs`, which only runs [`application::run`]. The
//! rest is a library so that the UI tests in `tests/window.rs` (a
//! `harness = false` target on a headless display) build the same widgets
//! the program does, and `tests/translations.rs` reads its messages.

#![forbid(unsafe_code)]

pub mod application;
pub mod feeds;
pub mod journal;
pub mod keys;
pub mod messages;
pub mod page;
pub mod portrait;
pub mod pulse;
pub mod resources;
pub mod row_item;
pub mod search_provider;
pub mod settings;
pub mod sources;
pub mod speaker_test;
pub mod varlink;
pub mod window;

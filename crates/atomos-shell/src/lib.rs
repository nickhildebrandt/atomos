// SPDX-License-Identifier: GPL-3.0-or-later

//! The atomos Desktop's shell: gnome-shell's top bar, activities overview,
//! dock and window switcher (main at 9f080c59, and 48.7 as Debian ships
//! it), each a GTK 4 process the compositor starts with its role,
//! `atomos-shell panel|overview|switcher`, ported to Rust on GTK 4 and
//! libadwaita. What they decide without a screen -- the protocol's state,
//! the dock's items, the calendar, the clock's format -- is
//! `atomos-shell-model`.
//!
//! The program is `src/main.rs`, which only runs [`application::run`]. The
//! rest is a library so that the window tests in `tests/` (a `harness =
//! false` target on a headless display) build the same windows the program
//! does (the rulebook, R3.3).
//!
//! The split is the rulebook's (R4): [`state::State`] is the `ViewModel` of
//! all three components, fed by [`connection`] a group of the compositor's
//! at a time; the items ([`app_item`], [`caption_item`],
//! [`workspace_item`], [`day_item`]) are what its lists hold; the windows
//! ([`panel`], [`overview`], [`switcher`]) and the date menu
//! ([`date_menu`], over [`calendar`]) bind to them in their templates.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod app_item;
pub mod application;
pub mod calendar;
pub mod caption_item;
pub mod connection;
pub mod date_menu;
pub mod day_item;
pub mod launch;
pub mod launcher_entry;
pub mod messages;
pub mod overview;
pub mod panel;
pub mod role;
pub mod state;
pub mod switcher;
pub mod wall_clock;
pub mod workspace_dots;
pub mod workspace_item;

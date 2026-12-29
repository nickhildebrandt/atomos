// SPDX-License-Identifier: GPL-3.0-or-later

//! The desktop shell of the atomos Desktop: gnome-shell's top bar,
//! activities overview, dock, window switcher and close dialog (main at
//! 9f080c59, and 48.7 as Debian ships it), each a GTK 4 process of a
//! system unit of its own that starts it with its role,
//! `atomos-shell panel|overview|switcher|close-dialog`, ported to Rust on
//! GTK 4 and libadwaita. What they decide without a screen -- the
//! protocol's state, the dock's items, the calendar, the clock's format --
//! is `atomos-shell-model`.
//!
//! The program is `src/main.rs`, which only runs [`application::run`]. The
//! rest is a library so that the window tests in `tests/` (a `harness =
//! false` target on a headless display) build the same windows the program
//! does (the rulebook, R3.3).
//!
//! The split is the rulebook's (R4): [`state::State`] is the `ViewModel` of
//! all four components, fed by [`connection`] a group of the compositor's
//! at a time; the items ([`app_item`], [`caption_item`],
//! [`workspace_item`], [`day_item`]) are what its lists hold; the windows
//! ([`panel`], [`overview`], [`switcher`], [`close_dialog`]) and the date
//! menu ([`date_menu`], over [`calendar`]) bind to them in their
//! templates.
//! What apps provide the shell (decision 0262) -- live items, date-menu
//! entries, search results -- is [`provided`]'s, read from the
//! [`providers`] the desktop entries declare, its items
//! [`provided_item`]s and the search's [`search_section`]s. The quick
//! settings the top bar's system area opens are [`quick_settings`]'s, each
//! from its owner on the buses, shown by [`quick_settings_menu`]; the
//! shell's own icons, which Adwaita has not, are [`resources`]'.
//! The person's settings and bus its unit handed it are judged as it
//! starts, by the objects mounted there, and not used where they are not
//! hers ([`handed`]).

#![forbid(unsafe_code)]

pub mod app_item;
pub mod application;
pub mod calendar;
pub mod caption;
pub mod caption_item;
pub mod close_dialog;
pub mod command_line;
pub mod connection;
pub mod date_menu;
pub mod day_item;
pub mod handed;
pub mod journal;
pub mod launch;
pub mod launcher_entry;
pub mod messages;
pub mod overview;
pub mod panel;
pub mod provided;
pub mod provided_item;
pub mod providers;
pub mod quick_menu_toggle;
pub mod quick_settings;
pub mod quick_settings_menu;
pub mod resources;
pub mod role;
pub mod search_section;
pub mod state;
pub mod switcher;
pub mod wall_clock;
pub mod workspace_dots;
pub mod workspace_item;

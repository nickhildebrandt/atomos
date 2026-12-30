// SPDX-License-Identifier: GPL-3.0-or-later

//! The desktop shell's engine, without a screen: what gnome-shell's
//! top bar, activities overview, dock and window switcher decide, ported
//! from gnome-shell (main at 9f080c59, and 48.7 as Debian ships it) and,
//! for the clock's formats, gnome-desktop's `GnomeWallClock`.
//!
//! gnome-shell read the desktop from Mutter's objects in its own process;
//! the desktop shell is three processes, each a unit of the
//! person's session --
//! the top bar, the overview and the window switcher -- each told the
//! desktop over the compositor's private protocol, `atomos_desktop_shell_v1`. The
//! modules:
//!
//! - [`desktop`] is the protocol's state on the client's side, applied a
//!   group at a time, and what the components derive from it;
//! - [`dock`] the dock's items, [`launcher`] the launcher entries' progress
//!   and counts under them;
//! - [`calendar`] the date menu's month, [`clock`] the top bar clock's
//!   format, [`workspaces`] the Activities button's dots and whether the
//!   overview shows its strip, [`overview`] where the overview lays its
//!   parts and how large the dash draws its icons;
//! - [`provided`] what apps provide the shell -- the kinds a desktop
//!   entry declares, each provider by its name and path, live items and
//!   date-menu entries, the search's results (decision 0262);
//! - [`search`] the overview's search over the providers: what each is
//!   asked as the person types, the answers taken and the sections' order;
//! - [`commands`] what an app answers the shell's search with over the
//!   commands of its active window (decision 0262 as amended on
//!   2026-12-26);
//! - [`file_action`] the actions apps offer on files, which Files and the
//!   viewers show (decision 0329): their declarations read, and what a
//!   menu shows of them for a selection;
//! - [`quick_settings`] the quick settings menu the system area opens: its
//!   items and grid, the brightness, the battery and the sound the settings
//!   daemon publishes, the power menu's actions and a toggle another
//!   process owns;
//! - [`text`] every message the engine names, gnome-shell's and
//!   gnome-desktop's own.
//!
//! Nothing here draws, translates or reads a clock: the program hands in
//! the time, the locale's translations and the apps installed, and shows
//! what comes back (the rulebook, R4.1).

#![forbid(unsafe_code)]

pub mod calendar;
pub mod clock;
pub mod commands;
pub mod desktop;
pub mod dock;
pub mod file_action;
pub mod launcher;
pub mod overview;
pub mod provided;
pub mod quick_settings;
pub mod search;
pub mod text;
pub mod workspaces;

// The dates of the calendar's signatures are jiff's: re-exported once, so
// that a caller names the very types this crate was built against.
pub use jiff::civil::{Date, Weekday};

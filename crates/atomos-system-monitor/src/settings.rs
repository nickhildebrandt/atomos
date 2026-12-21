// SPDX-License-Identifier: GPL-3.0-or-later

//! The System Monitor's settings: the schema's identifier and keys
//! (`data/de.ts13.atomos.SystemMonitor.gschema.xml`, ported from GNOME
//! System Monitor's `src/org.gnome.gnome-system-monitor.gschema.xml.in`).
//!
//! Two of upstream's keys are kept: the page shown, `current-tab`, which
//! the window's stack is bound to, and whose processes are shown,
//! `show-whose-processes`, which the window's stateful action writes and
//! whose words are the model's (`Shown::word`). The
//! window's size and whether it is maximised are the kit's keys
//! (`atomos_desktop_kit::window_state`). Upstream's other keys belong to
//! what the port does not have yet -- its preferences, its columns, its
//! colours -- and come with it.

/// The schema's identifier: the application's.
pub const SCHEMA: &str = "de.ts13.atomos.SystemMonitor";

/// The keys of the schema.
pub mod keys {
    /// The page shown: `resources`, `processes` or `disks`.
    pub const CURRENT_TAB: &str = "current-tab";
    /// Whose processes the Processes page shows: `all`, `user` or `active`.
    pub const SHOW_WHOSE_PROCESSES: &str = "show-whose-processes";
}

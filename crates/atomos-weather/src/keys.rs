// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/application.ts`; the accelerators ported to Rust as one table
//! the shortcuts dialog is built from, actions upstream never had dropped, Ctrl+F and F10 added.
//!
//! The Weather's keys: one table of what each does, the keys it takes, and
//! the section and title the shortcuts dialog shows it under, in the kit's
//! type (GNOME Weather's accelerators, `src/app/application.ts`
//! `vfunc_startup`). The kit sets the application's accelerators from it
//! and builds the shortcuts dialog from it, so that neither can name a key
//! the other does not (the rulebook, R7.3), after the kit's common rows --
//! the shortcuts, the manual, the main menu, closing and quitting -- which
//! it does not restate (`shortcuts::common`, R23.9); its rows join the
//! kit's section.
//!
//! Upstream set F5 and Ctrl+R for Refresh (49.0, gw#345) and showed no
//! shortcuts dialog. It set Escape and Ctrl+A for actions it never had
//! (`win.selection-mode`, `win.select-all`), which go. Ctrl+F opens the
//! places search (gw#137, D6) and F10 the primary menu (gw#136), which
//! upstream lacked.

use atomos_desktop_kit::shortcuts::Shortcut;
use atomos_desktop_kit::translation::SECTION_GENERAL;

use crate::messages;

/// The Weather's own keys, in the order of the shortcuts dialog, after the
/// kit's common rows.
pub const TABLE: [Shortcut; 2] = [
    Shortcut::action(
        SECTION_GENERAL,
        messages::REFRESH,
        "win.refresh",
        &["F5", "<Control>r"],
    ),
    Shortcut::action(
        SECTION_GENERAL,
        messages::SEARCH_CITY,
        "win.search",
        &["<Control>f"],
    ),
];

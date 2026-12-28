// SPDX-License-Identifier: GPL-3.0-or-later

//! The Document Scanner's keys: one table of the kit's [`Shortcut`]s --
//! what each does, the keys it takes, and the section and title the
//! shortcuts dialog shows it under (upstream's accelerators in
//! `src/app-window.vala` and its `data/ui/shortcuts-dialog.ui`). The kit
//! sets the application's accelerators from it and builds the shortcuts
//! dialog from it after the kit's common rows -- the manual, the main
//! menu, the preferences, the shortcuts, closing and quitting
//! (`shortcuts::common`) -- so that neither names a key the other does not
//! (the rulebook, R7.3).
//!
//! Upstream's keys of what the port does not have yet -- email, print,
//! copying a page -- are not in the table: a key that does nothing is not
//! offered.
//!
//! Three of upstream's keys gave way to the desktop's one key table (R23.9,
//! `atomos_desktop_vocabulary::table`): the feeder's scan takes `Ctrl+2`
//! beside the single page's `Ctrl+1`, as `Ctrl+F` finds; saving, which
//! always asks for a place, is Save As on `Shift+Ctrl+S`; and a new
//! document has no key, as `Ctrl+N` opens a new window.

use atomos_desktop_kit::shortcuts::Shortcut;
use atomos_desktop_vocabulary::acts;
use atomos_desktop_vocabulary::key::Key;

use crate::messages;

/// The Document Scanner's own keys, in the order of the shortcuts dialog,
/// after the kit's common rows.
pub static TABLE: [Shortcut; 10] = [
    Shortcut::action(
        messages::SECTION_SCANNING,
        messages::SHORTCUT_SCAN,
        "win.scan::single",
        &[Key::named("1").control()],
    ),
    Shortcut::action(
        messages::SECTION_SCANNING,
        messages::SHORTCUT_SCAN_ALL,
        "win.scan::adf",
        &[Key::named("2").control()],
    ),
    Shortcut::action(
        messages::SECTION_SCANNING,
        messages::SHORTCUT_SCAN_BATCH,
        "win.scan::batch",
        &[Key::named("m").control()],
    ),
    Shortcut::action(
        messages::SECTION_SCANNING,
        messages::SHORTCUT_STOP,
        "win.stop",
        &[Key::named("Escape")],
    ),
    Shortcut::action(
        messages::SECTION_MODIFICATION,
        messages::SHORTCUT_MOVE_LEFT,
        "win.move-left",
        &[Key::named("less")],
    ),
    Shortcut::action(
        messages::SECTION_MODIFICATION,
        messages::SHORTCUT_MOVE_RIGHT,
        "win.move-right",
        &[Key::named("greater")],
    ),
    Shortcut::action(
        messages::SECTION_MODIFICATION,
        messages::SHORTCUT_ROTATE_LEFT,
        "win.rotate-left",
        &[Key::named("bracketleft")],
    ),
    Shortcut::action(
        messages::SECTION_MODIFICATION,
        messages::SHORTCUT_ROTATE_RIGHT,
        "win.rotate-right",
        &[Key::named("bracketright")],
    ),
    Shortcut::action(
        messages::SECTION_MODIFICATION,
        messages::SHORTCUT_DELETE,
        "win.delete-page",
        &[Key::named("Delete")],
    ),
    Shortcut::action(
        messages::SECTION_MANAGEMENT,
        messages::SHORTCUT_SAVE,
        "win.save",
        acts::SAVE_AS.keys,
    ),
];

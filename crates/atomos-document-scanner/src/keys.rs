// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `simple-scan`: `src/app-window.vala`, `data/ui/shortcuts-dialog.ui`; ported to Rust as
//! the one table the kit sets the accelerators and builds its shortcuts dialog from, without the
//! keys of what the port does not do.
//!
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

use atomos_desktop_kit::shortcuts::Shortcut;

use crate::messages;

/// The Document Scanner's own keys, in the order of the shortcuts dialog,
/// after the kit's common rows.
pub static TABLE: [Shortcut; 11] = [
    Shortcut::action(
        messages::SECTION_SCANNING,
        messages::SHORTCUT_SCAN,
        "win.scan::single",
        &["<Control>1"],
    ),
    Shortcut::action(
        messages::SECTION_SCANNING,
        messages::SHORTCUT_SCAN_ALL,
        "win.scan::adf",
        &["<Control>f"],
    ),
    Shortcut::action(
        messages::SECTION_SCANNING,
        messages::SHORTCUT_SCAN_BATCH,
        "win.scan::batch",
        &["<Control>m"],
    ),
    Shortcut::action(
        messages::SECTION_SCANNING,
        messages::SHORTCUT_STOP,
        "win.stop",
        &["Escape"],
    ),
    Shortcut::action(
        messages::SECTION_MODIFICATION,
        messages::SHORTCUT_MOVE_LEFT,
        "win.move-left",
        &["less"],
    ),
    Shortcut::action(
        messages::SECTION_MODIFICATION,
        messages::SHORTCUT_MOVE_RIGHT,
        "win.move-right",
        &["greater"],
    ),
    Shortcut::action(
        messages::SECTION_MODIFICATION,
        messages::SHORTCUT_ROTATE_LEFT,
        "win.rotate-left",
        &["bracketleft"],
    ),
    Shortcut::action(
        messages::SECTION_MODIFICATION,
        messages::SHORTCUT_ROTATE_RIGHT,
        "win.rotate-right",
        &["bracketright"],
    ),
    Shortcut::action(
        messages::SECTION_MODIFICATION,
        messages::SHORTCUT_DELETE,
        "win.delete-page",
        &["Delete"],
    ),
    Shortcut::action(
        messages::SECTION_MANAGEMENT,
        messages::SHORTCUT_NEW,
        "win.new-document",
        &["<Control>n"],
    ),
    Shortcut::action(
        messages::SECTION_MANAGEMENT,
        messages::SHORTCUT_SAVE,
        "win.save",
        &["<Control>s"],
    ),
];

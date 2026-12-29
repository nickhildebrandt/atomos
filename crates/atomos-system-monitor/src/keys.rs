// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/application.cpp`, `data/shortcuts-dialog.ui`; ported
//! to Rust as one table the kit builds the accelerators and the shortcuts dialog from.
//!
//! The System Monitor's keys: one table of the kit's [`Shortcut`]s -- what
//! each does, the keys it takes, and the section and title the shortcuts
//! dialog shows it under (upstream's accelerators in `src/application.cpp`
//! and its `data/shortcuts-dialog.ui`). The kit sets the application's
//! accelerators from it and builds the shortcuts dialog from it, so that
//! neither can name a key the other does not (the rulebook, R7.3), after
//! the kit's common rows -- the shortcuts, the manual, the main menu, the
//! preferences, closing and quitting -- which it does not restate
//! (`shortcuts::common`). One key is the process list's own, not the application's: Resume's Ctrl+C,
//! which the search's copy keeps.
//!
//! Upstream's key of what the port does not have yet -- Set Affinity's
//! Alt+S, which waits for the system call it needs -- is not in the
//! table: a key that does nothing is not offered.

use atomos_desktop_kit::shortcuts::Shortcut;

use crate::messages;

/// The System Monitor's own keys, in the order of the shortcuts dialog,
/// after the kit's common rows.
pub static TABLE: [Shortcut; 13] = [
    Shortcut::action(
        messages::SECTION_PROCESSES,
        messages::SHORTCUT_SEARCH,
        "win.search",
        &["<Control>f"],
    ),
    Shortcut::action(
        messages::SECTION_PROCESSES,
        messages::SHORTCUT_REFRESH,
        "win.refresh",
        &["<Control>r"],
    ),
    Shortcut::action(
        messages::SECTION_PROCESSES,
        messages::SHORTCUT_DEPENDENCIES,
        "win.show-dependencies",
        &["<Control>d"],
    ),
    Shortcut::action(
        messages::SECTION_PROCESSES,
        messages::SHORTCUT_PROPERTIES,
        "win.process-properties",
        &["<Alt>Return"],
    ),
    Shortcut::action(
        messages::SECTION_PROCESSES,
        messages::SHORTCUT_MEMORY_MAPS,
        "win.memory-maps",
        &["<Control>m"],
    ),
    Shortcut::action(
        messages::SECTION_PROCESSES,
        messages::SHORTCUT_OPEN_FILES,
        "win.open-files",
        &["<Control>o"],
    ),
    Shortcut::action(
        messages::SECTION_PROCESSES,
        messages::SHORTCUT_STOP,
        "win.send-signal::pause",
        &["<Control>s"],
    ),
    // Upstream's key for Resume, which is copy everywhere text is
    // selected: it is no application accelerator -- GTK runs those in the
    // window's capture phase, before the focused entry's own Ctrl+C -- but
    // a shortcut of the process list's own (`data/ui/processes_page.ui`),
    // bound on the host around it, reached only while the list or its
    // context menu has the focus, and shown in that menu.
    Shortcut::focused(
        messages::SECTION_PROCESSES,
        messages::SHORTCUT_CONTINUE,
        &["<Control>c"],
    ),
    Shortcut::action(
        messages::SECTION_PROCESSES,
        messages::SHORTCUT_TERMINATE,
        "win.send-signal::end",
        &["<Control>t"],
    ),
    Shortcut::action(
        messages::SECTION_PROCESSES,
        messages::SHORTCUT_KILL,
        "win.send-signal::force-stop",
        &["<Control>k"],
    ),
    Shortcut::action(
        messages::SECTION_VIEWS,
        messages::SHORTCUT_RESOURCES,
        "win.show-page::resources",
        &["<Alt>1"],
    ),
    Shortcut::action(
        messages::SECTION_VIEWS,
        messages::SHORTCUT_PROCESSES,
        "win.show-page::processes",
        &["<Alt>2"],
    ),
    Shortcut::action(
        messages::SECTION_VIEWS,
        messages::SHORTCUT_FILE_SYSTEMS,
        "win.show-page::disks",
        &["<Alt>3"],
    ),
];

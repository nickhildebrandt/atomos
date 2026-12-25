// SPDX-License-Identifier: GPL-3.0-or-later

//! The System Monitor's keys: one table of the kit's [`Shortcut`]s -- what
//! each does, the keys it takes, and the section and title the shortcuts
//! dialog shows it under (upstream's accelerators in `src/application.cpp`
//! and its `data/shortcuts-dialog.ui`). The kit sets the application's
//! accelerators from it and builds the shortcuts dialog from it, so that
//! neither can name a key the other does not (the rulebook, R7.3). One
//! key is the process list's own, not the application's: Resume's Ctrl+C,
//! which the search's copy keeps.
//!
//! Upstream's key of what the port does not have yet -- Set Affinity's
//! Alt+S, which waits for the system call it needs -- is not in the
//! table: a key that does nothing is not offered.

use atomos_desktop_kit::shortcuts::Shortcut;

use crate::messages;

/// Every key of the System Monitor, in the order of the shortcuts dialog.
pub static TABLE: [Shortcut; 20] = [
    Shortcut {
        action: Some("win.search"),
        keys: &["<Control>f"],
        section: messages::SECTION_PROCESSES,
        title: messages::SHORTCUT_SEARCH,
    },
    Shortcut {
        action: Some("win.refresh"),
        keys: &["<Control>r"],
        section: messages::SECTION_PROCESSES,
        title: messages::SHORTCUT_REFRESH,
    },
    Shortcut {
        action: Some("win.show-dependencies"),
        keys: &["<Control>d"],
        section: messages::SECTION_PROCESSES,
        title: messages::SHORTCUT_DEPENDENCIES,
    },
    Shortcut {
        action: Some("win.process-properties"),
        keys: &["<Alt>Return"],
        section: messages::SECTION_PROCESSES,
        title: messages::SHORTCUT_PROPERTIES,
    },
    Shortcut {
        action: Some("win.memory-maps"),
        keys: &["<Control>m"],
        section: messages::SECTION_PROCESSES,
        title: messages::SHORTCUT_MEMORY_MAPS,
    },
    Shortcut {
        action: Some("win.open-files"),
        keys: &["<Control>o"],
        section: messages::SECTION_PROCESSES,
        title: messages::SHORTCUT_OPEN_FILES,
    },
    Shortcut {
        action: Some("win.send-signal::pause"),
        keys: &["<Control>s"],
        section: messages::SECTION_PROCESSES,
        title: messages::SHORTCUT_STOP,
    },
    // Upstream's key for Resume, which is copy everywhere text is
    // selected: it is no application accelerator -- GTK runs those in the
    // window's capture phase, before the focused entry's own Ctrl+C -- but
    // a shortcut of the process list's own (`data/ui/processes_page.ui`),
    // reached only while the list has the focus.
    Shortcut {
        action: None,
        keys: &["<Control>c"],
        section: messages::SECTION_PROCESSES,
        title: messages::SHORTCUT_CONTINUE,
    },
    Shortcut {
        action: Some("win.send-signal::end"),
        keys: &["<Control>t"],
        section: messages::SECTION_PROCESSES,
        title: messages::SHORTCUT_TERMINATE,
    },
    Shortcut {
        action: Some("win.send-signal::force-stop"),
        keys: &["<Control>k"],
        section: messages::SECTION_PROCESSES,
        title: messages::SHORTCUT_KILL,
    },
    Shortcut {
        action: Some("win.show-page::resources"),
        keys: &["<Alt>1"],
        section: messages::SECTION_VIEWS,
        title: messages::SHORTCUT_RESOURCES,
    },
    Shortcut {
        action: Some("win.show-page::processes"),
        keys: &["<Alt>2"],
        section: messages::SECTION_VIEWS,
        title: messages::SHORTCUT_PROCESSES,
    },
    Shortcut {
        action: Some("win.show-page::disks"),
        keys: &["<Alt>3"],
        section: messages::SECTION_VIEWS,
        title: messages::SHORTCUT_FILE_SYSTEMS,
    },
    Shortcut {
        action: None,
        keys: &["F10"],
        section: messages::SECTION_APP,
        title: messages::SHORTCUT_MENU,
    },
    Shortcut {
        action: Some("app.preferences"),
        keys: &["<Control>comma"],
        section: messages::SECTION_APP,
        title: messages::SHORTCUT_PREFERENCES,
    },
    Shortcut {
        action: Some("app.shortcuts"),
        keys: &["<Control>question"],
        section: messages::SECTION_APP,
        title: messages::SHORTCUT_SHORTCUTS,
    },
    Shortcut {
        action: Some("app.commands"),
        keys: &[atomos_desktop_kit::commands::KEY],
        section: messages::SECTION_APP,
        title: atomos_desktop_kit::translation::COMMANDS,
    },
    Shortcut {
        action: Some("app.help"),
        keys: &["F1"],
        section: messages::SECTION_APP,
        title: messages::SHORTCUT_HELP,
    },
    Shortcut {
        action: Some("window.close"),
        keys: &["<Control>w"],
        section: messages::SECTION_APP,
        title: messages::SHORTCUT_CLOSE_WINDOW,
    },
    Shortcut {
        action: Some("app.quit"),
        keys: &["<Control>q"],
        section: messages::SECTION_APP,
        title: messages::SHORTCUT_QUIT,
    },
];

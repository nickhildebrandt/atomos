// SPDX-License-Identifier: GPL-3.0-or-later

//! The Document Scanner's keys: one table of the kit's [`Shortcut`]s --
//! what each does, the keys it takes, and the section and title the
//! shortcuts dialog shows it under (upstream's accelerators in
//! `src/app-window.vala` and its `data/ui/shortcuts-dialog.ui`). The kit
//! sets the application's accelerators from it and builds the shortcuts
//! dialog from it, so that neither names a key the other does not (the
//! rulebook, R7.3).
//!
//! Upstream's keys of what the port does not have yet -- email, print,
//! copying a page -- are not in the table: a key that does nothing is not
//! offered.

use atomos_desktop_kit::shortcuts::Shortcut;

use crate::messages;

/// Every key of the Document Scanner, in the order of the shortcuts dialog.
pub static TABLE: [Shortcut; 18] = [
    Shortcut {
        action: Some("app.help"),
        keys: &["F1"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_HELP,
    },
    Shortcut {
        action: None,
        keys: &["F10"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_MENU,
    },
    Shortcut {
        action: Some("app.preferences"),
        keys: &["<Control>comma"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_PREFERENCES,
    },
    Shortcut {
        action: Some("app.shortcuts"),
        keys: &["<Control>question"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_SHORTCUTS,
    },
    Shortcut {
        action: Some("app.commands"),
        keys: &[atomos_desktop_kit::commands::KEY],
        section: messages::SECTION_GENERAL,
        title: atomos_desktop_kit::translation::COMMANDS,
    },
    Shortcut {
        action: Some("window.close"),
        keys: &["<Control>w"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_CLOSE_WINDOW,
    },
    Shortcut {
        action: Some("app.quit"),
        keys: &["<Control>q"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_QUIT,
    },
    Shortcut {
        action: Some("win.scan::single"),
        keys: &["<Control>1"],
        section: messages::SECTION_SCANNING,
        title: messages::SHORTCUT_SCAN,
    },
    Shortcut {
        action: Some("win.scan::adf"),
        keys: &["<Control>f"],
        section: messages::SECTION_SCANNING,
        title: messages::SHORTCUT_SCAN_ALL,
    },
    Shortcut {
        action: Some("win.scan::batch"),
        keys: &["<Control>m"],
        section: messages::SECTION_SCANNING,
        title: messages::SHORTCUT_SCAN_BATCH,
    },
    Shortcut {
        action: Some("win.stop"),
        keys: &["Escape"],
        section: messages::SECTION_SCANNING,
        title: messages::SHORTCUT_STOP,
    },
    Shortcut {
        action: Some("win.move-left"),
        keys: &["less"],
        section: messages::SECTION_MODIFICATION,
        title: messages::SHORTCUT_MOVE_LEFT,
    },
    Shortcut {
        action: Some("win.move-right"),
        keys: &["greater"],
        section: messages::SECTION_MODIFICATION,
        title: messages::SHORTCUT_MOVE_RIGHT,
    },
    Shortcut {
        action: Some("win.rotate-left"),
        keys: &["bracketleft"],
        section: messages::SECTION_MODIFICATION,
        title: messages::SHORTCUT_ROTATE_LEFT,
    },
    Shortcut {
        action: Some("win.rotate-right"),
        keys: &["bracketright"],
        section: messages::SECTION_MODIFICATION,
        title: messages::SHORTCUT_ROTATE_RIGHT,
    },
    Shortcut {
        action: Some("win.delete-page"),
        keys: &["Delete"],
        section: messages::SECTION_MODIFICATION,
        title: messages::SHORTCUT_DELETE,
    },
    Shortcut {
        action: Some("win.new-document"),
        keys: &["<Control>n"],
        section: messages::SECTION_MANAGEMENT,
        title: messages::SHORTCUT_NEW,
    },
    Shortcut {
        action: Some("win.save"),
        keys: &["<Control>s"],
        section: messages::SECTION_MANAGEMENT,
        title: messages::SHORTCUT_SAVE,
    },
];

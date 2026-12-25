// SPDX-License-Identifier: GPL-3.0-or-later

//! The Settings' keys: one table of the kit's [`Shortcut`]s -- what each
//! does, the keys it takes, and the section and title the shortcuts dialog
//! shows it under (upstream's `shell/shortcuts-dialog.blp`). It is the
//! program's `keys`: the kit sets the application's accelerators from it
//! and builds the shortcuts dialog from it (the rulebook, R7.3).
//!
//! Alt+Left goes back from a subpage, as libadwaita's navigation view
//! gives it, and Escape ends a search, as GTK's search bar gives it: rows
//! without an action, which the widgets handle themselves. Upstream lists
//! Alt+Right for right-to-left languages as a second row; the navigation
//! view swaps the keys itself there.

use atomos_desktop_kit::shortcuts::Shortcut;

use crate::messages;

/// Every key of the Settings, in the order of the shortcuts dialog.
pub static TABLE: [Shortcut; 8] = [
    Shortcut {
        action: Some("app.quit"),
        keys: &["<Control>q"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_QUIT,
    },
    Shortcut {
        action: Some("window.close"),
        keys: &["<Control>w"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_CLOSE_WINDOW,
    },
    Shortcut {
        action: Some("win.search"),
        keys: &["<Control>f"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_SEARCH,
    },
    Shortcut {
        action: Some("app.help"),
        keys: &["F1"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_HELP,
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
        action: None,
        keys: &["<Alt>Left"],
        section: messages::SECTION_PANELS,
        title: messages::SHORTCUT_BACK,
    },
    Shortcut {
        action: None,
        keys: &["Escape"],
        section: messages::SECTION_SEARCH,
        title: messages::SHORTCUT_CANCEL_SEARCH,
    },
];

// SPDX-License-Identifier: GPL-3.0-or-later

//! The Console's keys: one table of the kit's [`Shortcut`]s -- what each
//! does, the keys it takes, and the section and title the shortcuts
//! dialog shows it under (upstream's accelerators in
//! `src/kgx-application.c` and its `src/shortcuts-dialog.ui`). The kit sets
//! the application's accelerators from it and builds the shortcuts dialog
//! from it (R7.3).
//!
//! A terminal's keys are written as GNOME Console writes them: every key a
//! program in the terminal reads is the program's, so the app's own keys
//! take Shift with Ctrl (the kit's [`Keyboard::Terminal`], R7.1). The tab
//! keys are libadwaita's tab view's own, which it handles itself; they are
//! rows without an action, listed so that the dialog shows them.
//! Upstream's dialog left out the zoom, the preferences and quitting
//! (upstream's item 39); here every key is in it.
//!
//! [`Keyboard::Terminal`]: atomos_desktop_kit::program::Keyboard::Terminal

use atomos_desktop_kit::shortcuts::Shortcut;

use crate::messages;

/// Every key of the Console, in the order of the shortcuts dialog.
pub static TABLE: [Shortcut; 21] = [
    Shortcut {
        action: Some("win.new-window"),
        keys: &["<Shift><Control>n"],
        section: messages::SECTION_APPLICATION,
        title: messages::SHORTCUT_NEW_WINDOW,
    },
    Shortcut {
        action: Some("app.preferences"),
        keys: &["<Control>comma"],
        section: messages::SECTION_APPLICATION,
        title: messages::SHORTCUT_PREFERENCES,
    },
    Shortcut {
        action: Some("app.shortcuts"),
        keys: &["<Control>question"],
        section: messages::SECTION_APPLICATION,
        title: messages::SHORTCUT_SHORTCUTS,
    },
    Shortcut {
        action: Some("app.commands"),
        keys: &[atomos_desktop_kit::commands::KEY],
        section: messages::SECTION_APPLICATION,
        title: atomos_desktop_kit::translation::COMMANDS,
    },
    Shortcut {
        action: Some("app.quit"),
        keys: &["<Shift><Control>q"],
        section: messages::SECTION_APPLICATION,
        title: messages::SHORTCUT_QUIT,
    },
    Shortcut {
        action: Some("win.find"),
        keys: &["<Shift><Control>f"],
        section: messages::SECTION_TERMINAL,
        title: messages::SHORTCUT_FIND,
    },
    Shortcut {
        action: Some("term.copy"),
        keys: &["<Shift><Control>c"],
        section: messages::SECTION_TERMINAL,
        title: messages::SHORTCUT_COPY,
    },
    Shortcut {
        action: Some("term.paste"),
        keys: &["<Shift><Control>v"],
        section: messages::SECTION_TERMINAL,
        title: messages::SHORTCUT_PASTE,
    },
    Shortcut {
        action: Some("app.zoom-in"),
        keys: &["<Control>plus", "<Control>equal", "<Control>KP_Add"],
        section: messages::SECTION_TERMINAL,
        title: messages::SHORTCUT_ZOOM_IN,
    },
    Shortcut {
        action: Some("app.zoom-out"),
        keys: &["<Control>minus", "<Control>KP_Subtract"],
        section: messages::SECTION_TERMINAL,
        title: messages::SHORTCUT_ZOOM_OUT,
    },
    Shortcut {
        action: Some("app.zoom-normal"),
        keys: &["<Control>0", "<Control>KP_0"],
        section: messages::SECTION_TERMINAL,
        title: messages::SHORTCUT_ZOOM_NORMAL,
    },
    Shortcut {
        action: Some("win.new-tab"),
        keys: &["<Shift><Control>t"],
        section: messages::SECTION_TABS,
        title: messages::SHORTCUT_NEW_TAB,
    },
    Shortcut {
        action: Some(CLOSE_TAB),
        keys: &["<Shift><Control>w"],
        section: messages::SECTION_TABS,
        title: messages::SHORTCUT_CLOSE_TAB,
    },
    Shortcut {
        action: Some("overview.open"),
        keys: &["<Shift><Control>o"],
        section: messages::SECTION_TABS,
        title: messages::SHORTCUT_SHOW_ALL_TABS,
    },
    Shortcut {
        action: None,
        keys: &["<Control>Page_Down", "<Control>Tab"],
        section: messages::SECTION_TABS,
        title: messages::SHORTCUT_NEXT_TAB,
    },
    Shortcut {
        action: None,
        keys: &["<Control>Page_Up", "<Shift><Control>Tab"],
        section: messages::SECTION_TABS,
        title: messages::SHORTCUT_PREVIOUS_TAB,
    },
    Shortcut {
        action: None,
        keys: &["<Shift><Control>Page_Up"],
        section: messages::SECTION_TABS,
        title: messages::SHORTCUT_MOVE_LEFT,
    },
    Shortcut {
        action: None,
        keys: &["<Shift><Control>Page_Down"],
        section: messages::SECTION_TABS,
        title: messages::SHORTCUT_MOVE_RIGHT,
    },
    Shortcut {
        action: None,
        keys: &[
            "<Alt>1", "<Alt>2", "<Alt>3", "<Alt>4", "<Alt>5", "<Alt>6", "<Alt>7", "<Alt>8",
            "<Alt>9",
        ],
        section: messages::SECTION_TABS,
        title: messages::SHORTCUT_SWITCH_TAB,
    },
    Shortcut {
        action: None,
        keys: &["<Alt>0"],
        section: messages::SECTION_TABS,
        title: messages::SHORTCUT_SWITCH_TAB_10,
    },
    Shortcut {
        action: Some("win.toggle-fullscreen"),
        keys: &["<Shift><Control>F11"],
        section: messages::SECTION_WINDOW,
        title: messages::SHORTCUT_FULLSCREEN,
    },
];

/// The action that closes the selected tab, and the window with its last
/// (the program's `close`).
pub const CLOSE_TAB: &str = "win.close-tab";

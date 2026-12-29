// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `console`: `src/kgx-application.c`, `src/shortcuts-dialog.ui`; ported to Rust, one
//! table the kit sets the accelerators and builds the dialog from, every key in it.
//!
//! The Console's keys: one table of the kit's [`Shortcut`]s -- what each
//! does, the keys it takes, and the section and title the shortcuts
//! dialog shows it under (upstream's accelerators in
//! `src/kgx-application.c` and its `src/shortcuts-dialog.ui`). The kit sets
//! the application's accelerators from it and builds the shortcuts dialog
//! from it (R7.3), after the kit's common rows -- the shortcuts, the manual
//! (`Ctrl+F1`), the main menu, the preferences, closing the tab and
//! quitting -- which it does not restate (`shortcuts::common`).
//!
//! A terminal's keys are written as GNOME Console writes them: every key a
//! program in the terminal reads is the program's, so the app's own keys
//! take Shift with Ctrl, and the manual opens with `Ctrl+F1`, which leaves
//! F1, the program's help, to the program (the kit's
//! [`Keyboard::Terminal`], R7.1; the owner's decision of 2026-12-22). The
//! tab keys are libadwaita's tab view's own, which it handles itself; they
//! are rows without an action, listed so that the dialog shows them.
//! Upstream's dialog left out the zoom, the preferences and quitting
//! (upstream's item 39); here every key is in it.
//!
//! [`Keyboard::Terminal`]: atomos_desktop_kit::program::Keyboard::Terminal

use atomos_desktop_kit::shortcuts::Shortcut;

use crate::messages;

/// The Console's own keys, in the order of the shortcuts dialog, after the
/// kit's common rows.
pub static TABLE: [Shortcut; 16] = [
    Shortcut::action(
        messages::SECTION_APPLICATION,
        messages::SHORTCUT_NEW_WINDOW,
        "win.new-window",
        &["<Shift><Control>n"],
    ),
    Shortcut::action(
        messages::SECTION_TERMINAL,
        messages::SHORTCUT_FIND,
        "win.find",
        &["<Shift><Control>f"],
    ),
    Shortcut::action(
        messages::SECTION_TERMINAL,
        messages::SHORTCUT_COPY,
        "term.copy",
        &["<Shift><Control>c"],
    ),
    Shortcut::action(
        messages::SECTION_TERMINAL,
        messages::SHORTCUT_PASTE,
        "term.paste",
        &["<Shift><Control>v"],
    ),
    Shortcut::action(
        messages::SECTION_TERMINAL,
        messages::SHORTCUT_ZOOM_IN,
        "app.zoom-in",
        &["<Control>plus", "<Control>equal", "<Control>KP_Add"],
    ),
    Shortcut::action(
        messages::SECTION_TERMINAL,
        messages::SHORTCUT_ZOOM_OUT,
        "app.zoom-out",
        &["<Control>minus", "<Control>KP_Subtract"],
    ),
    Shortcut::action(
        messages::SECTION_TERMINAL,
        messages::SHORTCUT_ZOOM_NORMAL,
        "app.zoom-normal",
        &["<Control>0", "<Control>KP_0"],
    ),
    Shortcut::action(
        messages::SECTION_TABS,
        messages::SHORTCUT_NEW_TAB,
        "win.new-tab",
        &["<Shift><Control>t"],
    ),
    Shortcut::action(
        messages::SECTION_TABS,
        messages::SHORTCUT_SHOW_ALL_TABS,
        "overview.open",
        &["<Shift><Control>o"],
    ),
    Shortcut::focused(
        messages::SECTION_TABS,
        messages::SHORTCUT_NEXT_TAB,
        &["<Control>Page_Down", "<Control>Tab"],
    ),
    Shortcut::focused(
        messages::SECTION_TABS,
        messages::SHORTCUT_PREVIOUS_TAB,
        &["<Control>Page_Up", "<Shift><Control>Tab"],
    ),
    Shortcut::focused(
        messages::SECTION_TABS,
        messages::SHORTCUT_MOVE_LEFT,
        &["<Shift><Control>Page_Up"],
    ),
    Shortcut::focused(
        messages::SECTION_TABS,
        messages::SHORTCUT_MOVE_RIGHT,
        &["<Shift><Control>Page_Down"],
    ),
    Shortcut::focused(
        messages::SECTION_TABS,
        messages::SHORTCUT_SWITCH_TAB,
        &[
            "<Alt>1", "<Alt>2", "<Alt>3", "<Alt>4", "<Alt>5", "<Alt>6", "<Alt>7", "<Alt>8",
            "<Alt>9",
        ],
    ),
    Shortcut::focused(
        messages::SECTION_TABS,
        messages::SHORTCUT_SWITCH_TAB_10,
        &["<Alt>0"],
    ),
    Shortcut::action(
        messages::SECTION_WINDOW,
        messages::SHORTCUT_FULLSCREEN,
        "win.toggle-fullscreen",
        &["<Shift><Control>F11"],
    ),
];

/// The action that closes the selected tab, and the window with its last
/// (the program's `close`).
pub const CLOSE_TAB: &str = "win.close-tab";

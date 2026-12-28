// SPDX-License-Identifier: GPL-3.0-or-later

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
use atomos_desktop_vocabulary::acts;
use atomos_desktop_vocabulary::key::Key;

use crate::messages;

/// The Console's own keys, in the order of the shortcuts dialog, after the
/// kit's common rows.
pub static TABLE: [Shortcut; 16] = [
    Shortcut::action(
        messages::SECTION_APPLICATION,
        messages::SHORTCUT_NEW_WINDOW,
        "win.new-window",
        &[Key::named("n").control().shift()],
    ),
    Shortcut::action(
        messages::SECTION_TERMINAL,
        messages::SHORTCUT_FIND,
        "win.find",
        &[Key::named("f").control().shift()],
    ),
    Shortcut::action(
        messages::SECTION_TERMINAL,
        messages::SHORTCUT_COPY,
        "term.copy",
        &[Key::named("c").control().shift()],
    ),
    Shortcut::action(
        messages::SECTION_TERMINAL,
        messages::SHORTCUT_PASTE,
        "term.paste",
        &[Key::named("v").control().shift()],
    ),
    Shortcut::action(
        messages::SECTION_TERMINAL,
        messages::SHORTCUT_ZOOM_IN,
        "app.zoom-in",
        acts::ZOOM_IN.keys,
    ),
    Shortcut::action(
        messages::SECTION_TERMINAL,
        messages::SHORTCUT_ZOOM_OUT,
        "app.zoom-out",
        acts::ZOOM_OUT.keys,
    ),
    Shortcut::action(
        messages::SECTION_TERMINAL,
        messages::SHORTCUT_ZOOM_NORMAL,
        "app.zoom-normal",
        acts::RESET_ZOOM.keys,
    ),
    Shortcut::action(
        messages::SECTION_TABS,
        messages::SHORTCUT_NEW_TAB,
        "win.new-tab",
        &[Key::named("t").control().shift()],
    ),
    Shortcut::action(
        messages::SECTION_TABS,
        messages::SHORTCUT_SHOW_ALL_TABS,
        "overview.open",
        &[Key::named("o").control().shift()],
    ),
    Shortcut::focused(
        messages::SECTION_TABS,
        messages::SHORTCUT_NEXT_TAB,
        &[
            Key::named("Page_Down").control(),
            Key::named("Tab").control(),
        ],
    ),
    Shortcut::focused(
        messages::SECTION_TABS,
        messages::SHORTCUT_PREVIOUS_TAB,
        &[
            Key::named("Page_Up").control(),
            Key::named("Tab").control().shift(),
        ],
    ),
    Shortcut::focused(
        messages::SECTION_TABS,
        messages::SHORTCUT_MOVE_LEFT,
        &[Key::named("Page_Up").control().shift()],
    ),
    Shortcut::focused(
        messages::SECTION_TABS,
        messages::SHORTCUT_MOVE_RIGHT,
        &[Key::named("Page_Down").control().shift()],
    ),
    Shortcut::focused(
        messages::SECTION_TABS,
        messages::SHORTCUT_SWITCH_TAB,
        &[
            Key::named("1").alt(),
            Key::named("2").alt(),
            Key::named("3").alt(),
            Key::named("4").alt(),
            Key::named("5").alt(),
            Key::named("6").alt(),
            Key::named("7").alt(),
            Key::named("8").alt(),
            Key::named("9").alt(),
        ],
    ),
    Shortcut::focused(
        messages::SECTION_TABS,
        messages::SHORTCUT_SWITCH_TAB_10,
        &[Key::named("0").alt()],
    ),
    Shortcut::action(
        messages::SECTION_WINDOW,
        messages::SHORTCUT_FULLSCREEN,
        "win.toggle-fullscreen",
        &[Key::named("F11").control().shift()],
    ),
];

/// The action that closes the selected tab, and the window with its last
/// (the program's `close`).
pub const CLOSE_TAB: &str = "win.close-tab";

// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-application.c`, `src/nautilus-window.c`,
//! `src/nautilus-window-slot.c`, `src/nautilus-toolbar.c`,
//! `src/nautilus-files-view.c`, `src/resources/ui/shortcuts-dialog.blp`; the
//! accelerators ported to Rust as one table the shortcuts dialog is built from.
//!
//! Files's keys: one table of what each does, the keys it takes, and the
//! section and title the shortcuts dialog shows it under (GNOME Files's
//! accelerators, `src/nautilus-application.c`,
//! `src/nautilus-window.c`, `src/nautilus-window-slot.c`,
//! `src/nautilus-toolbar.c` and `src/nautilus-files-view.c`, and
//! `src/resources/ui/shortcuts-dialog.blp`). The kit sets the
//! application's accelerators from it and builds the shortcuts dialog of
//! it (the rulebook, R7.3), after the kit's common rows -- the shortcuts,
//! the manual, the main menu, closing and quitting -- which it does not
//! restate (`shortcuts::common`, R23.9).
//!
//! A key that means something only where the focus is in a view -- the
//! clipboard's, Delete, F2, Return and Ctrl+Return and Shift+Return
//! (Open in New Tab and Window), the context menu's, Select All -- is
//! the views' own ([`VIEW_KEYS`]), as upstream binds it to its view, so
//! that a text entry keeps its own meaning of it: its row names no action.
//! `/` and `~` open the location entry from a view. The tabs' moves --
//! Ctrl+Page Up and Down, Shift+Ctrl+Page Up and Down, Ctrl+Tab and
//! Shift+Ctrl+Tab, Alt with a digit -- are libadwaita's tab view's own
//! (`AdwTabViewShortcuts`): their rows name no action either. Its
//! Ctrl+Home and Ctrl+End, with Shift or without, are taken from it
//! (R23.3): they are the grid's and the list's, to the first item and the
//! last, and the location entry's, as GTK binds them.

use atomos_desktop_kit::shortcuts::Shortcut;

use crate::messages;

/// Files's own keys, in the order of the shortcuts dialog, after the kit's
/// common rows: its windows and tabs, then its actions, its views, its
/// selection, its navigation and its search, as upstream's dialog has them.
pub const TABLE: [Shortcut; 35] = [
    Shortcut::action(
        messages::SECTION_WINDOWS,
        messages::SHORTCUT_NEW_WINDOW,
        "app.new-window",
        &["<Control>n"],
    ),
    Shortcut::action(
        messages::SECTION_WINDOWS,
        messages::SHORTCUT_NEW_TAB,
        "win.new-tab",
        &["<Control>t"],
    ),
    Shortcut::action(
        messages::SECTION_WINDOWS,
        messages::SHORTCUT_ALL_TABS,
        "overview.open",
        &["<Shift><Control>o"],
    ),
    Shortcut::action(
        messages::SECTION_WINDOWS,
        messages::SHORTCUT_RESTORE_TAB,
        "win.reopen-tab",
        &["<Shift><Control>t"],
    ),
    Shortcut::focused(
        messages::SECTION_WINDOWS,
        messages::SHORTCUT_PREVIOUS_TAB,
        &["<Control>Page_Up"],
    ),
    Shortcut::focused(
        messages::SECTION_WINDOWS,
        messages::SHORTCUT_NEXT_TAB,
        &["<Control>Page_Down"],
    ),
    Shortcut::focused(
        messages::SECTION_WINDOWS,
        messages::SHORTCUT_OPEN_TAB,
        &[
            "<Alt>1", "<Alt>2", "<Alt>3", "<Alt>4", "<Alt>5", "<Alt>6", "<Alt>7", "<Alt>8",
            "<Alt>9", "<Alt>0",
        ],
    ),
    Shortcut::focused(
        messages::SECTION_WINDOWS,
        messages::SHORTCUT_MOVE_TAB_LEFT,
        &["<Shift><Control>Page_Up"],
    ),
    Shortcut::focused(
        messages::SECTION_WINDOWS,
        messages::SHORTCUT_MOVE_TAB_RIGHT,
        &["<Shift><Control>Page_Down"],
    ),
    Shortcut::focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_OPEN,
        &["Return", "<Control>o"],
    ),
    Shortcut::focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_OPEN_IN_NEW_TAB,
        &["<Control>Return"],
    ),
    Shortcut::focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_OPEN_IN_NEW_WINDOW,
        &["<Shift>Return"],
    ),
    Shortcut::focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_CONTEXT_MENU,
        &["<Shift>F10", "Menu"],
    ),
    Shortcut::action(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_NEW_FOLDER,
        "win.new-folder",
        &["<Shift><Control>n"],
    ),
    Shortcut::focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_CUT,
        &["<Control>x"],
    ),
    Shortcut::focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_COPY,
        &["<Control>c"],
    ),
    Shortcut::focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_PASTE,
        &["<Control>v"],
    ),
    Shortcut::focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_RENAME,
        &["F2"],
    ),
    Shortcut::action(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_UNDO,
        "win.undo",
        &["<Control>z"],
    ),
    Shortcut::action(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_REDO,
        "win.redo",
        &["<Shift><Control>z"],
    ),
    Shortcut::focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_TRASH,
        &["Delete"],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_LIST,
        "win.view::list-view",
        &["<Control>1"],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_GRID,
        "win.view::icon-view",
        &["<Control>2"],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_REFRESH,
        "win.reload",
        &["F5", "<Control>r"],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_HIDDEN,
        "win.show-hidden-files",
        &["<Control>h"],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_SIDEBAR,
        "win.show-sidebar",
        &["F9"],
    ),
    Shortcut::focused(
        messages::SECTION_SELECT,
        messages::SHORTCUT_SELECT_ALL,
        &["<Control>a"],
    ),
    Shortcut::action(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_BACK,
        "win.back",
        &["<Alt>Left"],
    ),
    Shortcut::action(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_FORWARD,
        "win.forward",
        &["<Alt>Right"],
    ),
    Shortcut::action(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_UP,
        "win.up",
        &["<Alt>Up"],
    ),
    Shortcut::action(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_HOME,
        "win.home",
        &["<Alt>Home"],
    ),
    Shortcut::action(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_LOCATION,
        "win.edit-location",
        &["<Control>l"],
    ),
    Shortcut::focused(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_ROOT,
        &["slash"],
    ),
    Shortcut::focused(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_TILDE,
        &["asciitilde"],
    ),
    Shortcut::action(
        messages::SECTION_SEARCH,
        messages::SHORTCUT_SEARCH,
        "win.search",
        &["<Control>f"],
    ),
];

/// The views' own keys and the window action each activates, where the
/// focus is in the grid or the list.
pub const VIEW_KEYS: [(&str, &str); 11] = [
    ("<Control>o", "win.open"),
    ("<Control>Return", "win.open-in-new-tab"),
    ("<Shift>Return", "win.open-in-new-window"),
    ("<Shift>F10", "win.context-menu"),
    ("Menu", "win.context-menu"),
    ("<Control>x", "win.cut"),
    ("<Control>c", "win.copy"),
    ("<Control>v", "win.paste"),
    ("F2", "win.rename"),
    ("Delete", "win.trash"),
    ("<Control>a", "win.select-all"),
];

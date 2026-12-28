// SPDX-License-Identifier: GPL-3.0-or-later

//! Files's keys: one table of what each does, the keys it takes, and the
//! section and title the shortcuts dialog shows it under (GNOME Files
//! 52.alpha's accelerators, `src/nautilus-application.c`,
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
use atomos_desktop_vocabulary::acts;
use atomos_desktop_vocabulary::key::Key;

use crate::messages;

/// Files's own keys, in the order of the shortcuts dialog, after the kit's
/// common rows: its windows and tabs, then its actions, its views, its
/// selection, its navigation and its search, as upstream's dialog has them.
pub const TABLE: [Shortcut; 35] = [
    Shortcut::action(
        messages::SECTION_WINDOWS,
        messages::SHORTCUT_NEW_WINDOW,
        "app.new-window",
        acts::NEW_WINDOW.keys,
    ),
    Shortcut::action(
        messages::SECTION_WINDOWS,
        messages::SHORTCUT_NEW_TAB,
        "win.new-tab",
        acts::NEW_TAB.keys,
    ),
    Shortcut::action(
        messages::SECTION_WINDOWS,
        messages::SHORTCUT_ALL_TABS,
        "overview.open",
        &[Key::named("o").control().shift()],
    ),
    Shortcut::action(
        messages::SECTION_WINDOWS,
        messages::SHORTCUT_REOPEN_TAB,
        "win.reopen-tab",
        acts::REOPEN_CLOSED_TAB.keys,
    ),
    Shortcut::focused(
        messages::SECTION_WINDOWS,
        messages::SHORTCUT_PREVIOUS_TAB,
        acts::PREVIOUS_TAB.keys,
    ),
    Shortcut::focused(
        messages::SECTION_WINDOWS,
        messages::SHORTCUT_NEXT_TAB,
        acts::NEXT_TAB.keys,
    ),
    Shortcut::focused(
        messages::SECTION_WINDOWS,
        messages::SHORTCUT_OPEN_TAB,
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
            Key::named("0").alt(),
        ],
    ),
    Shortcut::focused(
        messages::SECTION_WINDOWS,
        messages::SHORTCUT_MOVE_TAB_LEFT,
        &[Key::named("Page_Up").control().shift()],
    ),
    Shortcut::focused(
        messages::SECTION_WINDOWS,
        messages::SHORTCUT_MOVE_TAB_RIGHT,
        &[Key::named("Page_Down").control().shift()],
    ),
    Shortcut::focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_OPEN,
        &[Key::named("Return"), Key::named("o").control()],
    ),
    Shortcut::focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_OPEN_IN_NEW_TAB,
        &[Key::named("Return").control()],
    ),
    Shortcut::focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_OPEN_IN_NEW_WINDOW,
        &[Key::named("Return").shift()],
    ),
    Shortcut::focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_CONTEXT_MENU,
        &[Key::named("F10").shift(), Key::named("Menu")],
    ),
    Shortcut::action(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_NEW_FOLDER,
        "win.new-folder",
        acts::NEW_FOLDER.keys,
    ),
    Shortcut::focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_CUT,
        acts::CUT.keys,
    ),
    Shortcut::focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_COPY,
        acts::COPY.keys,
    ),
    Shortcut::focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_PASTE,
        acts::PASTE.keys,
    ),
    Shortcut::focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_RENAME,
        acts::RENAME.keys,
    ),
    Shortcut::action(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_UNDO,
        "win.undo",
        acts::UNDO.keys,
    ),
    Shortcut::action(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_REDO,
        "win.redo",
        acts::REDO.keys,
    ),
    Shortcut::focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_TRASH,
        &[Key::named("Delete")],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_LIST,
        "win.view::list-view",
        &[Key::named("1").control()],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_GRID,
        "win.view::icon-view",
        &[Key::named("2").control()],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_REFRESH,
        "win.reload",
        acts::REFRESH.keys,
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_HIDDEN,
        "win.show-hidden-files",
        acts::SHOW_HIDDEN_FILES.keys,
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_SIDEBAR,
        "win.show-sidebar",
        &[Key::named("F9")],
    ),
    Shortcut::focused(
        messages::SECTION_SELECT,
        messages::SHORTCUT_SELECT_ALL,
        acts::SELECT_ALL.keys,
    ),
    Shortcut::action(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_BACK,
        "win.back",
        acts::BACK.keys,
    ),
    Shortcut::action(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_FORWARD,
        "win.forward",
        acts::FORWARD.keys,
    ),
    Shortcut::action(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_UP,
        "win.up",
        acts::UP.keys,
    ),
    Shortcut::action(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_HOME,
        "win.home",
        acts::HOME.keys,
    ),
    Shortcut::action(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_LOCATION,
        "win.edit-location",
        acts::ENTER_LOCATION.keys,
    ),
    Shortcut::focused(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_ROOT,
        &[Key::named("slash")],
    ),
    Shortcut::focused(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_TILDE,
        &[Key::named("asciitilde")],
    ),
    Shortcut::action(
        messages::SECTION_SEARCH,
        messages::SHORTCUT_SEARCH,
        "win.search",
        acts::SEARCH.keys,
    ),
];

/// The views' own keys and the window action each activates, where the
/// focus is in the grid or the list.
pub const VIEW_KEYS: [(Key, &str); 11] = [
    (Key::named("o").control(), "win.open"),
    (Key::named("Return").control(), "win.open-in-new-tab"),
    (Key::named("Return").shift(), "win.open-in-new-window"),
    (Key::named("F10").shift(), "win.context-menu"),
    (Key::named("Menu"), "win.context-menu"),
    (Key::named("x").control(), "win.cut"),
    (Key::named("c").control(), "win.copy"),
    (Key::named("v").control(), "win.paste"),
    (Key::named("F2"), "win.rename"),
    (Key::named("Delete"), "win.trash"),
    (Key::named("a").control(), "win.select-all"),
];

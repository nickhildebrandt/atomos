// SPDX-License-Identifier: GPL-3.0-or-later

//! Files's keys: one table of what each does, the keys it takes, and the
//! section and title the shortcuts dialog shows it under (GNOME Files
//! 52.alpha's accelerators, `src/nautilus-application.c`,
//! `src/nautilus-window.c`, `src/nautilus-window-slot.c`,
//! `src/nautilus-toolbar.c` and `src/nautilus-files-view.c`, and
//! `src/resources/ui/shortcuts-dialog.blp`). The kit sets the
//! application's accelerators from it and builds the shortcuts dialog of
//! it (the rulebook, R7.3); it lists the kit's common keys too (R23.9).
//!
//! A key that means something only where the focus is in a view -- the
//! clipboard's, Delete, F2, Return, the context menu's, Select All -- is
//! the views' own ([`VIEW_KEYS`]), as upstream binds it to its view, so
//! that a text entry keeps its own meaning of it: its row names no action.
//! `/` and `~` open the location entry from a view, and F10 opens the
//! primary menu, GTK's.

use atomos_desktop_kit::shortcuts::Shortcut;
use atomos_gettext::Message;

use crate::messages;

/// A key an action carries.
const fn bound(
    section: Message,
    title: Message,
    action: &'static str,
    keys: &'static [&'static str],
) -> Shortcut {
    Shortcut {
        action: Some(action),
        keys,
        section,
        title,
    }
}

/// A key the window gives its meaning where the focus is.
const fn focused(section: Message, title: Message, keys: &'static [&'static str]) -> Shortcut {
    Shortcut {
        action: None,
        keys,
        section,
        title,
    }
}
/// Every key of Files, in the order of the shortcuts dialog.
pub const TABLE: [Shortcut; 31] = [
    bound(
        messages::SECTION_APP,
        messages::SHORTCUT_NEW_WINDOW,
        "app.new-window",
        &["<Control>n"],
    ),
    bound(
        messages::SECTION_APP,
        messages::SHORTCUT_CLOSE,
        "window.close",
        &["<Control>w"],
    ),
    bound(
        messages::SECTION_APP,
        messages::SHORTCUT_HELP,
        "app.help",
        &["F1"],
    ),
    bound(
        messages::SECTION_APP,
        messages::SHORTCUT_SHORTCUTS,
        "app.shortcuts",
        &["<Control>question"],
    ),
    bound(
        messages::SECTION_APP,
        atomos_desktop_kit::translation::COMMANDS,
        "app.commands",
        &[atomos_desktop_kit::commands::KEY],
    ),
    focused(messages::SECTION_APP, messages::SHORTCUT_MENU, &["F10"]),
    bound(
        messages::SECTION_APP,
        messages::SHORTCUT_QUIT,
        "app.quit",
        &["<Control>q"],
    ),
    focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_OPEN,
        &["Return", "<Control>o"],
    ),
    focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_CONTEXT_MENU,
        &["<Shift>F10", "Menu"],
    ),
    bound(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_NEW_FOLDER,
        "win.new-folder",
        &["<Shift><Control>n"],
    ),
    focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_CUT,
        &["<Control>x"],
    ),
    focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_COPY,
        &["<Control>c"],
    ),
    focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_PASTE,
        &["<Control>v"],
    ),
    focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_RENAME,
        &["F2"],
    ),
    bound(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_UNDO,
        "win.undo",
        &["<Control>z"],
    ),
    bound(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_REDO,
        "win.redo",
        &["<Shift><Control>z"],
    ),
    focused(
        messages::SECTION_ACTIONS,
        messages::SHORTCUT_TRASH,
        &["Delete"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_LIST,
        "win.view::list-view",
        &["<Control>1"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_GRID,
        "win.view::icon-view",
        &["<Control>2"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_REFRESH,
        "win.reload",
        &["F5", "<Control>r"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_HIDDEN,
        "win.show-hidden-files",
        &["<Control>h"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_SIDEBAR,
        "win.show-sidebar",
        &["F9"],
    ),
    focused(
        messages::SECTION_SELECT,
        messages::SHORTCUT_SELECT_ALL,
        &["<Control>a"],
    ),
    bound(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_BACK,
        "win.back",
        &["<Alt>Left"],
    ),
    bound(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_FORWARD,
        "win.forward",
        &["<Alt>Right"],
    ),
    bound(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_UP,
        "win.up",
        &["<Alt>Up"],
    ),
    bound(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_HOME,
        "win.home",
        &["<Alt>Home"],
    ),
    bound(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_LOCATION,
        "win.edit-location",
        &["<Control>l"],
    ),
    focused(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_ROOT,
        &["slash"],
    ),
    focused(
        messages::SECTION_NAVIGATION,
        messages::SHORTCUT_TILDE,
        &["asciitilde"],
    ),
    bound(
        messages::SECTION_SEARCH,
        messages::SHORTCUT_SEARCH,
        "win.search",
        &["<Control>f"],
    ),
];

/// The views' own keys and the window action each activates, where the
/// focus is in the grid or the list.
pub const VIEW_KEYS: [(&str, &str); 9] = [
    ("<Control>o", "win.open"),
    ("<Shift>F10", "win.context-menu"),
    ("Menu", "win.context-menu"),
    ("<Control>x", "win.cut"),
    ("<Control>c", "win.copy"),
    ("<Control>v", "win.paste"),
    ("F2", "win.rename"),
    ("Delete", "win.trash"),
    ("<Control>a", "win.select-all"),
];

#[cfg(test)]
mod tests {
    use super::{bound, focused};
    use crate::messages;

    /// A key bound names its action; a key the focus gives its meaning
    /// names none, and both keep their keys, section and title.
    #[test]
    fn a_bound_key_names_its_action_and_a_focused_one_none() {
        let keys: &[&str] = &["<Control>n"];
        let carried = bound(
            messages::SECTION_APP,
            messages::SHORTCUT_NEW_WINDOW,
            "app.new-window",
            keys,
        );
        assert_eq!(carried.action, Some("app.new-window"));
        assert_eq!(carried.keys, keys);
        assert_eq!(carried.section, messages::SECTION_APP);
        assert_eq!(carried.title, messages::SHORTCUT_NEW_WINDOW);
        let given = focused(messages::SECTION_APP, messages::SHORTCUT_NEW_WINDOW, keys);
        assert_eq!(given.action, None);
        assert_eq!(given.keys, keys);
    }
}

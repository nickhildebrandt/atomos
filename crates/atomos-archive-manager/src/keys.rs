// SPDX-License-Identifier: GPL-3.0-or-later

//! The Archive Manager's keys: one table of what each does, the keys it
//! takes, and the section and title the shortcuts dialog shows it under
//! (File Roller 44.8's accelerators in `src/fr-application-menu.c` and
//! `src/fr-window-actions-entries.h`, and `src/ui/help-overlay.ui`). The
//! kit sets the application's accelerators from it and builds the
//! shortcuts dialog of it, so that neither can name a key the other does
//! not (the rulebook, R7.3); it lists the kit's common keys too, with the
//! kit's keys, so that the dialog shows them (R23.9).
//!
//! A key an action carries names the action, and the dialog shows the keys
//! the application has for it at the time. A key the window or GTK handles
//! itself (`F10` on the primary menu, `Delete` on the list) is written
//! out. Escape is the path bar's, ending its search or its location entry,
//! and work running is cancelled in the operations indicator.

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

/// Every key of the Archive Manager, in the order of the shortcuts dialog.
pub const TABLE: [Shortcut; 27] = [
    bound(
        messages::SECTION_GENERAL,
        messages::SHORTCUT_HELP,
        "app.help",
        &["F1"],
    ),
    bound(
        messages::SECTION_GENERAL,
        messages::SHORTCUT_SHORTCUTS,
        "app.shortcuts",
        &["<Control>question"],
    ),
    bound(
        messages::SECTION_GENERAL,
        atomos_desktop_kit::translation::COMMANDS,
        "app.commands",
        &[atomos_desktop_kit::commands::KEY],
    ),
    // GTK opens the menu button marked primary on F10.
    Shortcut {
        action: None,
        keys: &["F10"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_MENU,
    },
    bound(
        messages::SECTION_GENERAL,
        messages::SHORTCUT_CLOSE,
        "window.close",
        &["<Control>w"],
    ),
    bound(
        messages::SECTION_GENERAL,
        messages::SHORTCUT_QUIT,
        "app.quit",
        &["<Control>q"],
    ),
    bound(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_NEW,
        "app.new",
        &["<Control>n"],
    ),
    bound(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_OPEN,
        "app.open",
        &["<Control>o"],
    ),
    bound(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_EXTRACT,
        "win.extract-files",
        &["<Control>e"],
    ),
    bound(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_ADD,
        "win.add-files",
        &["<Control>plus"],
    ),
    bound(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_SAVE_AS,
        "win.save-as",
        &["<Shift><Control>s"],
    ),
    bound(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_PROPERTIES,
        "win.view-properties",
        &["<Alt>Return"],
    ),
    bound(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_RENAME,
        "win.rename",
        &["F2"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_SIDEBAR,
        "win.view-sidebar",
        &["F9"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_FLAT,
        "win.list-mode::all-files",
        &["<Control>1"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_AS_FOLDER,
        "win.list-mode::as-folder",
        &["<Control>2"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_HIDDEN,
        "win.show-hidden",
        &["<Control>h"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_RELOAD,
        "win.reload",
        &["<Control>r"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_LOCATION,
        "win.focus-location",
        &["<Control>l"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_BACK,
        "win.go-back",
        &["<Alt>Left"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_FORWARD,
        "win.go-forward",
        &["<Alt>Right"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_UP,
        "win.go-up",
        &["<Alt>Up"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_HOME,
        "win.go-home",
        &["<Alt>Home"],
    ),
    bound(
        messages::SECTION_COMMON,
        messages::SHORTCUT_FIND,
        "win.find",
        &["<Control>f"],
    ),
    bound(
        messages::SECTION_COMMON,
        messages::SHORTCUT_SELECT_ALL,
        "win.select-all",
        &["<Control>a"],
    ),
    bound(
        messages::SECTION_COMMON,
        messages::SHORTCUT_DESELECT_ALL,
        "win.deselect-all",
        &["<Shift><Control>a"],
    ),
    // A key of the list, not an accelerator: an accelerator would take it
    // from every entry.
    Shortcut {
        action: None,
        keys: &["Delete"],
        section: messages::SECTION_COMMON,
        title: messages::SHORTCUT_DELETE,
    },
];

#[cfg(test)]
mod tests {
    use atomos_desktop_kit::shortcuts::Shortcut;

    use super::{TABLE, bound};
    use crate::messages;

    #[test]
    fn a_bound_key_names_its_action() {
        assert_eq!(
            bound(
                messages::SECTION_GENERAL,
                messages::SHORTCUT_HELP,
                "app.help",
                &["F1"],
            ),
            Shortcut {
                action: Some("app.help"),
                keys: &["F1"],
                section: messages::SECTION_GENERAL,
                title: messages::SHORTCUT_HELP,
            }
        );
        assert_eq!(TABLE[0].action, Some("app.help"));
    }
}

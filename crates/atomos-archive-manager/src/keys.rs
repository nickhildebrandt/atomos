// SPDX-License-Identifier: GPL-3.0-or-later

//! The Archive Manager's keys: one table of what each does, the keys it
//! takes, and the section and title the shortcuts dialog shows it under
//! (File Roller 44.8's accelerators in `src/fr-application-menu.c` and
//! `src/fr-window-actions-entries.h`, and `src/ui/help-overlay.ui`). The
//! kit sets the application's accelerators from it and builds the
//! shortcuts dialog of it, so that neither can name a key the other does
//! not (the rulebook, R7.3). The keys every app has -- the shortcuts, the
//! manual, the main menu, closing and quitting -- are the kit's common rows
//! (`shortcuts::common`), which the dialog lists first (R23.9).
//!
//! A key an action carries names the action, and the dialog shows the keys
//! the application has for it at the time. A key the window handles itself
//! (`Delete` on the list) is written out. Escape is the path bar's, ending
//! its search or its location entry, and work running is cancelled in the
//! operations indicator.

use atomos_desktop_kit::shortcuts::Shortcut;
use atomos_desktop_vocabulary::acts;
use atomos_desktop_vocabulary::key::Key;

use crate::messages;

/// The Archive Manager's own keys, in the order of the shortcuts dialog,
/// after the kit's common rows.
pub const TABLE: [Shortcut; 20] = [
    Shortcut::action(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_OPEN,
        "app.open",
        acts::OPEN.keys,
    ),
    Shortcut::action(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_EXTRACT,
        "win.extract-files",
        &[Key::named("e").control()],
    ),
    Shortcut::action(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_ADD,
        "win.add-files",
        &[Key::named("plus").control()],
    ),
    Shortcut::action(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_SAVE_AS,
        "win.save-as",
        acts::SAVE_AS.keys,
    ),
    Shortcut::action(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_PROPERTIES,
        "win.view-properties",
        acts::PROPERTIES.keys,
    ),
    Shortcut::action(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_RENAME,
        "win.rename",
        acts::RENAME.keys,
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_SIDEBAR,
        "win.view-sidebar",
        &[Key::named("F9")],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_FLAT,
        "win.list-mode::all-files",
        &[Key::named("1").control()],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_AS_FOLDER,
        "win.list-mode::as-folder",
        &[Key::named("2").control()],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_HIDDEN,
        "win.show-hidden",
        acts::SHOW_HIDDEN_FILES.keys,
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_RELOAD,
        "win.reload",
        acts::REFRESH.keys,
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_LOCATION,
        "win.focus-location",
        acts::ENTER_LOCATION.keys,
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_BACK,
        "win.go-back",
        acts::BACK.keys,
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_FORWARD,
        "win.go-forward",
        acts::FORWARD.keys,
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_UP,
        "win.go-up",
        acts::UP.keys,
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_HOME,
        "win.go-home",
        acts::HOME.keys,
    ),
    Shortcut::action(
        messages::SECTION_COMMON,
        messages::SHORTCUT_FIND,
        "win.find",
        acts::SEARCH.keys,
    ),
    Shortcut::action(
        messages::SECTION_COMMON,
        messages::SHORTCUT_SELECT_ALL,
        "win.select-all",
        acts::SELECT_ALL.keys,
    ),
    Shortcut::action(
        messages::SECTION_COMMON,
        messages::SHORTCUT_DESELECT_ALL,
        "win.deselect-all",
        acts::SELECT_NONE.keys,
    ),
    // A key of the list, not an accelerator: an accelerator would take it
    // from every entry.
    Shortcut::focused(
        messages::SECTION_COMMON,
        messages::SHORTCUT_DELETE,
        &[Key::named("Delete")],
    ),
];

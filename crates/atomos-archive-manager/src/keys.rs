// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/fr-application-menu.c`,
//! `src/fr-window-actions-entries.h`, `src/ui/help-overlay.ui`; ported to Rust
//! as one table from which the accelerators and the kit's shortcuts dialog are
//! both built.
//!
//! The Archive Manager's keys: one table of what each does, the keys it
//! takes, and the section and title the shortcuts dialog shows it under
//! (File Roller's accelerators in `src/fr-application-menu.c` and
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

use crate::messages;

/// The Archive Manager's own keys, in the order of the shortcuts dialog,
/// after the kit's common rows.
pub const TABLE: [Shortcut; 21] = [
    Shortcut::action(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_NEW,
        "app.new",
        &["<Control>n"],
    ),
    Shortcut::action(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_OPEN,
        "app.open",
        &["<Control>o"],
    ),
    Shortcut::action(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_EXTRACT,
        "win.extract-files",
        &["<Control>e"],
    ),
    Shortcut::action(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_ADD,
        "win.add-files",
        &["<Control>plus"],
    ),
    Shortcut::action(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_SAVE_AS,
        "win.save-as",
        &["<Shift><Control>s"],
    ),
    Shortcut::action(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_PROPERTIES,
        "win.view-properties",
        &["<Alt>Return"],
    ),
    Shortcut::action(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_RENAME,
        "win.rename",
        &["F2"],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_SIDEBAR,
        "win.view-sidebar",
        &["F9"],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_FLAT,
        "win.list-mode::all-files",
        &["<Control>1"],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_AS_FOLDER,
        "win.list-mode::as-folder",
        &["<Control>2"],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_HIDDEN,
        "win.show-hidden",
        &["<Control>h"],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_RELOAD,
        "win.reload",
        &["<Control>r"],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_LOCATION,
        "win.focus-location",
        &["<Control>l"],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_BACK,
        "win.go-back",
        &["<Alt>Left"],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_FORWARD,
        "win.go-forward",
        &["<Alt>Right"],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_UP,
        "win.go-up",
        &["<Alt>Up"],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_HOME,
        "win.go-home",
        &["<Alt>Home"],
    ),
    Shortcut::action(
        messages::SECTION_COMMON,
        messages::SHORTCUT_FIND,
        "win.find",
        &["<Control>f"],
    ),
    Shortcut::action(
        messages::SECTION_COMMON,
        messages::SHORTCUT_SELECT_ALL,
        "win.select-all",
        &["<Control>a"],
    ),
    Shortcut::action(
        messages::SECTION_COMMON,
        messages::SHORTCUT_DESELECT_ALL,
        "win.deselect-all",
        &["<Shift><Control>a"],
    ),
    // A key of the list, not an accelerator: an accelerator would take it
    // from every entry.
    Shortcut::focused(
        messages::SECTION_COMMON,
        messages::SHORTCUT_DELETE,
        &["Delete"],
    ),
];

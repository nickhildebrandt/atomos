// SPDX-License-Identifier: GPL-3.0-or-later

//! The Image Viewer's keys: one table of the kit's [`Shortcut`]s -- what
//! each does, the keys it takes, and the section and title the shortcuts
//! dialog shows it under (Loupe 48.1's `Action::keybindings` in
//! `src/widgets/image_window/actions.rs` and its
//! `data/resources/gtk/help-overlay.ui`). The kit sets the application's
//! accelerators from it and builds the shortcuts dialog from it after the
//! kit's common rows -- the manual, the main menu, the shortcuts, closing
//! and quitting (`shortcuts::common`) -- so that neither names a key the
//! other does not (the rulebook, R7.3).
//!
//! The arrow keys move to the picture on their side of the screen
//! (`win.image-left`, `win.image-right`), the previous one where text runs
//! left to right, as upstream's do. Upstream's keys of what the port does
//! not have yet -- the trash and deleting, opening with another app,
//! printing, the background, the properties, reloading, editing, a new
//! window and panning by the keyboard -- are not in the table: a key that
//! does nothing is not offered.

use atomos_desktop_kit::shortcuts::Shortcut;
use atomos_desktop_kit::translation::SECTION_GENERAL;

use crate::messages;

/// The Image Viewer's own keys, in the order of the shortcuts dialog,
/// after the kit's common rows.
pub static TABLE: [Shortcut; 15] = [
    Shortcut::action(
        SECTION_GENERAL,
        messages::SHORTCUT_OPEN,
        "win.open",
        &["<Control>o"],
    ),
    Shortcut::action(
        SECTION_GENERAL,
        messages::SHORTCUT_COPY,
        "win.copy-image",
        &["<Control>c"],
    ),
    Shortcut::action(
        messages::SECTION_NAVIGATE,
        messages::SHORTCUT_NEXT,
        "win.image-right",
        &["Right"],
    ),
    Shortcut::action(
        messages::SECTION_NAVIGATE,
        messages::SHORTCUT_PREVIOUS,
        "win.image-left",
        &["Left"],
    ),
    Shortcut::action(
        messages::SECTION_NAVIGATE,
        messages::SHORTCUT_FIRST,
        "win.first",
        &["Home"],
    ),
    Shortcut::action(
        messages::SECTION_NAVIGATE,
        messages::SHORTCUT_LAST,
        "win.last",
        &["End"],
    ),
    Shortcut::action(
        messages::SECTION_ROTATE,
        messages::SHORTCUT_ROTATE_CW,
        "win.rotate-cw",
        &["<Control>r"],
    ),
    Shortcut::action(
        messages::SECTION_ROTATE,
        messages::SHORTCUT_ROTATE_CCW,
        "win.rotate-ccw",
        &["<Shift><Control>r"],
    ),
    Shortcut::action(
        messages::SECTION_ZOOM,
        messages::SHORTCUT_ZOOM_IN,
        "win.zoom-in",
        &[
            "<Control>plus",
            "plus",
            "<Control>equal",
            "equal",
            "<Control>KP_Add",
            "KP_Add",
        ],
    ),
    Shortcut::action(
        messages::SECTION_ZOOM,
        messages::SHORTCUT_ZOOM_OUT,
        "win.zoom-out",
        &[
            "<Control>minus",
            "minus",
            "<Control>KP_Subtract",
            "KP_Subtract",
        ],
    ),
    Shortcut::action(
        messages::SECTION_ZOOM,
        messages::SHORTCUT_BEST_FIT,
        "win.zoom-best-fit",
        &["<Control>0", "0", "<Control>KP_0", "KP_0"],
    ),
    Shortcut::action(
        messages::SECTION_ZOOM,
        messages::SHORTCUT_ORIGINAL,
        "win.zoom-to-exact-100",
        &["<Control>1", "1", "<Control>KP_1", "KP_1"],
    ),
    Shortcut::action(
        messages::SECTION_ZOOM,
        messages::SHORTCUT_DOUBLE,
        "win.zoom-to-exact-200",
        &["<Control>2", "2", "<Control>KP_2", "KP_2"],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_FULLSCREEN,
        "win.toggle-fullscreen",
        &["F11"],
    ),
    Shortcut::action(
        messages::SECTION_VIEW,
        messages::SHORTCUT_LEAVE_FULLSCREEN,
        "win.leave-fullscreen",
        &["Escape"],
    ),
];

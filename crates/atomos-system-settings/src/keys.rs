// SPDX-License-Identifier: GPL-3.0-or-later

//! The Settings' keys: one table of the kit's [`Shortcut`]s -- what each
//! does, the keys it takes, and the section and title the shortcuts dialog
//! shows it under (upstream's `shell/shortcuts-dialog.blp`). It is the
//! program's `keys`: the kit sets the application's accelerators from it
//! and builds the shortcuts dialog from it (the rulebook, R7.3), after the
//! kit's common rows -- the shortcuts, the manual, the main menu, closing
//! and quitting -- which it does not restate (`shortcuts::common`); its
//! general row joins the kit's section.
//!
//! Alt+Left goes back from a subpage, as libadwaita's navigation view
//! gives it, and Escape ends a search, as GTK's search bar gives it: rows
//! without an action, which the widgets handle themselves. Upstream lists
//! Alt+Right for right-to-left languages as a second row, which the
//! desktop, speaking none (D-20261227-2016), leaves out.

use atomos_desktop_kit::shortcuts::Shortcut;
use atomos_desktop_kit::translation::SECTION_GENERAL;
use atomos_desktop_vocabulary::acts;
use atomos_desktop_vocabulary::key::Key;

use crate::messages;

/// The Settings' own keys, in the order of the shortcuts dialog, after the
/// kit's common rows.
pub static TABLE: [Shortcut; 3] = [
    Shortcut::action(
        SECTION_GENERAL,
        messages::SHORTCUT_SEARCH,
        "win.search",
        acts::SEARCH.keys,
    ),
    Shortcut::focused(
        messages::SECTION_PANELS,
        messages::SHORTCUT_BACK,
        acts::BACK.keys,
    ),
    Shortcut::focused(
        messages::SECTION_SEARCH,
        messages::SHORTCUT_CANCEL_SEARCH,
        &[Key::named("Escape")],
    ),
];

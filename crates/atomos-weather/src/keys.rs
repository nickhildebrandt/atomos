// SPDX-License-Identifier: GPL-3.0-or-later

//! The Weather's keys: one table of what each does, the keys it takes, and
//! the section and title the shortcuts dialog shows it under, in the kit's
//! type (GNOME Weather 50.0's accelerators, `src/app/application.ts`
//! `vfunc_startup`). The kit sets the application's accelerators from it
//! and builds the shortcuts dialog from it, so that neither can name a key
//! the other does not (the rulebook, R7.3); it lists every common key the
//! kit gives, with the kit's key, so that the dialog shows them (R23.9).
//!
//! Upstream set F5 and Ctrl+R for Refresh (49.0, gw#345) and showed no
//! shortcuts dialog. It set Escape and Ctrl+A for actions it never had
//! (`win.selection-mode`, `win.select-all`), which go. Ctrl+F opens the
//! places search (gw#137, D6) and F10 the primary menu (gw#136), which
//! upstream lacked.

use atomos_desktop_kit::shortcuts::Shortcut;
use atomos_desktop_kit::translation;
use atomos_gettext::Message;

use crate::messages;

/// Every key of the Weather, in the order of the shortcuts dialog.
pub const TABLE: [Shortcut; 8] = [
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::REFRESH,
        action: Some("win.refresh"),
        keys: &["F5", "<Control>r"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SEARCH_CITY,
        action: Some("win.search"),
        keys: &["<Control>f"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_HELP,
        action: Some("app.help"),
        keys: &["F1"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_MENU,
        action: None,
        keys: &["F10"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        // The kit's own words for its dialog, translated with the kit's.
        title: Message::new(translation::SHORTCUTS),
        action: Some("app.shortcuts"),
        keys: &["<Control>question"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: atomos_desktop_kit::translation::COMMANDS,
        action: Some("app.commands"),
        keys: &[atomos_desktop_kit::commands::KEY],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_CLOSE,
        action: Some("window.close"),
        keys: &["<Control>w"],
    },
    Shortcut {
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_QUIT,
        action: Some("app.quit"),
        keys: &["<Control>q"],
    },
];

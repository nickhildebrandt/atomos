// SPDX-License-Identifier: GPL-3.0-or-later

//! The Camera's keys: one table of the kit's [`Shortcut`]s -- what each
//! does, the keys it takes, and the section and title the shortcuts dialog
//! shows it under (upstream's accelerators in `src/application.rs` and its
//! `data/resources/ui/shortcuts.ui`). The kit sets the application's
//! accelerators from it and builds the shortcuts dialog from it (the
//! rulebook, R7.3); the common keys are in it with the kit's keys
//! (`Program::common_keys`), so that the dialog shows them.
//!
//! Upstream's `T` takes a picture or starts and stops a recording, and `P`
//! and `R` choose the mode; F10 opens the main menu through the menu
//! button's own `primary` property. The gallery's and the guidelines' keys
//! come with them (roadmap M22.91); upstream's `Ctrl+,` opens preferences
//! the first slice does not have.

use atomos_desktop_kit::shortcuts::Shortcut;

use crate::messages;

/// Every key of the Camera, in the order of the shortcuts dialog.
pub static TABLE: [Shortcut; 8] = [
    Shortcut {
        action: Some("app.shortcuts"),
        keys: &["<Control>question"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_SHORTCUTS,
    },
    Shortcut {
        action: None,
        keys: &["F10"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_MENU,
    },
    Shortcut {
        action: Some("app.help"),
        keys: &["F1"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_HELP,
    },
    Shortcut {
        action: Some("window.close"),
        keys: &["<Control>w"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_CLOSE_WINDOW,
    },
    Shortcut {
        action: Some("app.quit"),
        keys: &["<Control>q"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_QUIT,
    },
    Shortcut {
        action: Some("win.mode::picture"),
        keys: &["p"],
        section: messages::SECTION_CAMERA,
        title: messages::SHORTCUT_PICTURE_MODE,
    },
    Shortcut {
        action: Some("win.mode::video"),
        keys: &["r"],
        section: messages::SECTION_CAMERA,
        title: messages::SHORTCUT_RECORDING_MODE,
    },
    Shortcut {
        action: Some("win.shutter"),
        keys: &["t"],
        section: messages::SECTION_CAMERA,
        title: messages::SHORTCUT_SHUTTER,
    },
];

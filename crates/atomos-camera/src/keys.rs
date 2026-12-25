// SPDX-License-Identifier: GPL-3.0-or-later

//! The Camera's keys: one table of the kit's [`Shortcut`]s -- what each
//! does, the keys it takes, and the section and title the shortcuts dialog
//! shows it under (upstream's accelerators in `src/application.rs` and its
//! `data/resources/ui/shortcuts.ui`). The kit sets the application's
//! accelerators from it and builds the shortcuts dialog from it (the
//! rulebook, R7.3); the common keys are in it with the kit's keys
//! (`Program::common_keys`), so that the dialog shows them.
//!
//! Upstream's `T` takes a picture or starts and stops a recording, and so
//! does Space here, as every camera app takes it (the port's D3, the
//! coordinator's 2026-12-22); `P` and `R` choose the mode, `C` shows or
//! hides the composition guidelines, `Ctrl+G` opens the last capture and
//! `Ctrl+,` the preferences; F10 opens the main menu through the menu
//! button's own `primary` property.
//!
//! The shutter's keys, [`SHUTTER`], are a row without an action, which the
//! window handles itself: an application's key is taken before the focused
//! widget, and Space is also the key that presses a focused button. The
//! window takes them for the shutter unless the person moved the focus to
//! another control by the keyboard, or a dialog has it; the key goes on to
//! the focused widget then ([`crate::window::Window::shutter_pressed`]),
//! as the Sound Recorder hands Space on. A key held down takes the shutter
//! once: its repeats are answered as the first press was until the key is
//! released, or the window loses the focus
//! ([`crate::window::Window::shutter_released`]).

use atomos_desktop_kit::shortcuts::Shortcut;

use crate::messages;

/// T and Space: a picture, or a recording started or stopped, as the
/// shutter's button does.
pub const SHUTTER: Shortcut = Shortcut {
    action: None,
    keys: &["t", "space"],
    section: messages::SECTION_CAMERA,
    title: messages::SHORTCUT_SHUTTER,
};

/// Every key of the Camera, in the order of the shortcuts dialog.
pub static TABLE: [Shortcut; 12] = [
    Shortcut {
        action: Some("app.shortcuts"),
        keys: &["<Control>question"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_SHORTCUTS,
    },
    Shortcut {
        action: Some("app.commands"),
        keys: &[atomos_desktop_kit::commands::KEY],
        section: messages::SECTION_GENERAL,
        title: atomos_desktop_kit::translation::COMMANDS,
    },
    Shortcut {
        action: None,
        keys: &["F10"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_MENU,
    },
    Shortcut {
        action: Some("app.preferences"),
        keys: &["<Control>comma"],
        section: messages::SECTION_GENERAL,
        title: messages::SHORTCUT_PREFERENCES,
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
    SHUTTER,
    Shortcut {
        action: Some("win.show-composition-guidelines"),
        keys: &["c"],
        section: messages::SECTION_CAMERA,
        title: messages::SHORTCUT_GUIDELINES,
    },
    Shortcut {
        action: Some("win.gallery"),
        keys: &["<Control>g"],
        section: messages::SECTION_GALLERY,
        title: messages::SHORTCUT_GALLERY,
    },
];

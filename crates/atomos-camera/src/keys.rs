// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `snapshot`: `src/application.rs`, `data/resources/ui/shortcuts.ui`; ported to Rust
//! as one table the kit builds the accelerators and the shortcuts dialog from.
//!
//! The Camera's keys: one table of the kit's [`Shortcut`]s -- what each
//! does, the keys it takes, and the section and title the shortcuts dialog
//! shows it under (upstream's accelerators in `src/application.rs` and its
//! `data/resources/ui/shortcuts.ui`). The kit sets the application's
//! accelerators from it and builds the shortcuts dialog from it (the
//! rulebook, R7.3), after the kit's common rows -- the shortcuts, the
//! manual, the main menu, the preferences, closing and quitting -- which
//! it does not restate (`shortcuts::common`).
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
pub const SHUTTER: Shortcut = Shortcut::focused(
    messages::SECTION_CAMERA,
    messages::SHORTCUT_SHUTTER,
    &["t", "space"],
);

/// The Camera's own keys, in the order of the shortcuts dialog, after the
/// kit's common rows.
pub static TABLE: [Shortcut; 5] = [
    Shortcut::action(
        messages::SECTION_CAMERA,
        messages::SHORTCUT_PICTURE_MODE,
        "win.mode::picture",
        &["p"],
    ),
    Shortcut::action(
        messages::SECTION_CAMERA,
        messages::SHORTCUT_RECORDING_MODE,
        "win.mode::video",
        &["r"],
    ),
    SHUTTER,
    Shortcut::action(
        messages::SECTION_CAMERA,
        messages::SHORTCUT_GUIDELINES,
        "win.show-composition-guidelines",
        &["c"],
    ),
    Shortcut::action(
        messages::SECTION_GALLERY,
        messages::SHORTCUT_GALLERY,
        "win.gallery",
        &["<Control>g"],
    ),
];

// SPDX-License-Identifier: GPL-3.0-or-later

//! The keyboards the tests' sessions read keys by.

use atomos_compositor::input::keyboard::Keyboard;
use atomos_compositor::input::layout::{ComposeKey, Layout};

/// The `keyboard` field's default, `us`.
pub(crate) fn us() -> Keyboard {
    keyboard("us")
}

/// A German keyboard, on which Y and Z change places, with the desktop's
/// compose key of a keyboard with a Menu key, as the machine's keyboard is
/// (`Keyboard::machine`).
pub(crate) fn de() -> Keyboard {
    keyboard("de")
}

fn keyboard(layout: &str) -> Keyboard {
    Keyboard::new(
        &Layout {
            layout: layout.to_owned(),
            ..Layout::default()
        }
        .with_compose_key(ComposeKey::Menu),
    )
    .expect("the keymap")
}

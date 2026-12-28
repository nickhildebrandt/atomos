// SPDX-License-Identifier: GPL-3.0-or-later

//! The keyboards the tests' sessions read keys by, their keys composed by
//! the compose table of the tests' locale, `C.UTF-8` -- `en_US.UTF-8`'s, as
//! every UTF-8 locale without one of its own.

use std::path::Path;

use atomos_compositor::input::composition::{self, ComposeTable};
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

/// A German keyboard and a US one, Alt and Shift together switching
/// between them.
pub(crate) fn de_and_us() -> Keyboard {
    with_options("de,us", "grp:alt_shift_toggle")
}

/// A keyboard of `layout` alone, with the desktop's compose key and the
/// tests' compose table, as the others.
pub(crate) fn of_layout(layout: &str) -> Keyboard {
    keyboard(layout)
}

fn keyboard(layout: &str) -> Keyboard {
    with_options(layout, "")
}

fn with_options(layout: &str, options: &str) -> Keyboard {
    Keyboard::new(
        &Layout {
            layout: layout.to_owned(),
            options: options.to_owned(),
            ..Layout::default()
        }
        .with_compose_key(ComposeKey::Menu),
    )
    .expect("the keymap")
    .with_compose_table(
        ComposeTable::for_locale(Path::new(composition::LOCALE_DATA), "C.UTF-8")
            .expect("the compose table"),
    )
}

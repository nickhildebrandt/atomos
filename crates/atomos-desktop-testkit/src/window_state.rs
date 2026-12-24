// SPDX-License-Identifier: Apache-2.0

//! An app's main window held to the desktop's rulebook, R23.13: a window
//! closed at a size, and the window opened after it, opens at that size --
//! the size the kit keeps in the app's settings, for every app whose
//! `WindowState` is `Settings` (`atomos_desktop_kit::program::application`).
//! The app's own window is opened and closed as a person opens and closes
//! it, so that an app whose main window the kit does not see fails.

use atomos_desktop_kit::{program, window_state};
use gtk::prelude::*;

use crate::picture;

/// The size the first window is closed at: neither the smallest nor any
/// app's template's own.
pub const CLOSED_AT: (i32, i32) = (731, 517);

/// What breaks R23.13 in `application`'s main window, which `open` opens,
/// with `settings` its settings, which the kit is given first: the first
/// window, presented and closed at [`CLOSED_AT`], leaves that size in the
/// settings, and the window opened next opens at it. One sentence each;
/// empty where nothing does. Both windows are destroyed.
///
/// # Panics
///
/// Where the display cannot draw the first window: no window can be
/// measured there.
pub fn reopened(
    application: &impl IsA<gtk::Application>,
    settings: &gtk::gio::Settings,
    open: impl Fn() -> gtk::Window,
) -> Vec<String> {
    program::set_settings(application.as_ref(), settings);
    let mut found = Vec::new();
    let first = open();
    picture::presented(&first).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    first.set_default_size(CLOSED_AT.0, CLOSED_AT.1);
    first.close();
    first.destroy();
    let kept = (
        settings.int(window_state::WIDTH),
        settings.int(window_state::HEIGHT),
    );
    if kept != CLOSED_AT {
        found.push(format!(
            "the window closed at {CLOSED_AT:?} left {kept:?} in the settings"
        ));
    }
    let second = open();
    let opened = second.default_size();
    if opened != CLOSED_AT {
        found.push(format!(
            "the window opened after one closed at {CLOSED_AT:?} opens at {opened:?}"
        ));
    }
    second.destroy();
    found
}

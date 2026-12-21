// SPDX-License-Identifier: GPL-3.0-or-later

//! The messages the program's code says, looked up in the shell's domain
//! (the rulebook, R9.3); the templates' own are gnome-shell's, in
//! `data/ui/`.

use atomos_desktop_kit::translation;
use atomos_gettext::Message;

/// The shell's translation domain.
pub const DOMAIN: &str = "atomos-shell";

/// A workspace's accessible name, its number counted from 1: new in the
/// port, where gnome-shell's thumbnails had none.
pub const WORKSPACE: Message = Message::new("Workspace %d");

/// Every message the program's code says; the templates' own are in
/// `data/ui/`.
pub const ALL: [Message; 1] = [WORKSPACE];

/// Upstream's comment to translators of `message`, or the port's.
#[must_use]
pub fn note(message: &Message) -> Option<&'static str> {
    (message == &WORKSPACE)
        .then_some("Translators: A workspace's name; %d is its number, counted from 1.")
}

/// `message` in the person's language.
#[must_use]
pub fn text(message: &Message) -> String {
    translation::message(DOMAIN, message)
}

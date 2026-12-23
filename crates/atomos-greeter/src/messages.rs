// SPDX-License-Identifier: GPL-3.0-or-later

//! The one way the greeter's messages are translated: looked up in the
//! program's domain. Every message is the model's
//! ([`atomos_greeter_model::text`]): gnome-shell's and gnome-desktop's
//! words, or the port's.

use atomos_desktop_kit::translation;
use atomos_gettext::Message;
use atomos_greeter_model::conversation::Shown;
use atomos_greeter_model::text;

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-greeter";

/// A message in the person's language.
#[must_use]
pub fn translated(message: Message) -> String {
    translation::message(DOMAIN, &message)
}

/// The words a line or a hint shows, in the person's language: a message
/// of the greeter's translated, PAM's own words as its module said them, a
/// wait with the time left filled in.
#[must_use]
pub fn worded(shown: &Shown) -> String {
    match shown {
        Shown::Message(message) => translated(*message),
        Shown::Said(text) => text.clone(),
        Shown::Waiting(seconds) => {
            atomos_gettext::filled(&translated(text::WAITING), &[text::time_left(*seconds)])
        }
    }
}

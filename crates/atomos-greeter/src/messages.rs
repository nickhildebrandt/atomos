// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The one way the greeter's messages are translated: looked up in the
//! program's domain. Every message is the model's
//! ([`atomos_greeter_model::text`]): gnome-shell's and gnome-desktop's
//! words, or the port's.

use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::translation;
use atomos_gettext::Message;
use atomos_greeter_model::conversation::Shown;
use atomos_greeter_model::text;

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-greeter";

/// The button that reveals an entry for a name not listed: the model's
/// words ([`text`]) as a label, as every label below.
pub const NOT_LISTED: Label = Label::of(text::NOT_LISTED);
/// The confirmation's button that cancels.
pub const CANCEL: Label = Label::of(text::CANCEL);
/// The power menu's item that asks to power the machine off.
pub const POWER_OFF_ITEM: Label = Label::of(text::POWER_OFF_ITEM);
/// The power menu's item that asks to restart the machine.
pub const RESTART_ITEM: Label = Label::of(text::RESTART_ITEM);
/// The confirmation's button that powers the machine off.
pub const POWER_OFF_BUTTON: Label = Label::of(text::POWER_OFF_BUTTON);
/// The confirmation's button that restarts the machine.
pub const RESTART_BUTTON: Label = Label::of(text::RESTART_BUTTON);
/// Every label of the greeter's, whose translations end in no ellipsis
/// (the desktop's rulebook, R23.6).
pub const LABELS: [Label; 6] = [
    NOT_LISTED,
    CANCEL,
    POWER_OFF_ITEM,
    RESTART_ITEM,
    POWER_OFF_BUTTON,
    RESTART_BUTTON,
];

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

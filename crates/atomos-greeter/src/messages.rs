// SPDX-License-Identifier: GPL-3.0-or-later

//! The one way the greeter's messages are translated: looked up in the
//! program's domain. Every message is the model's
//! ([`atomos_greeter_model::text`]): gnome-shell's and gnome-desktop's
//! words, or the port's.

use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::{calendar, numbers, translation};
use atomos_gettext::Message;
use atomos_greeter_model::conversation::Shown;
use atomos_greeter_model::text;
use atomos_time_notation::duration::Precision;

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-greeter";

/// The button that reveals an entry for a name not listed: the model's
/// words ([`text`]) as a label, as every label below.
pub const NOT_LISTED: Label = Label::of(text::NOT_LISTED);
/// The confirmation's button that cancels.
pub const CANCEL: Label = Label::of(text::CANCEL);
/// The accessibility menu's switch of larger text.
pub const LARGE_TEXT: Label = Label::of(text::LARGE_TEXT);
/// The accessibility menu's switch of the high-contrast style.
pub const HIGH_CONTRAST: Label = Label::of(text::HIGH_CONTRAST);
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
pub const LABELS: [Label; 8] = [
    NOT_LISTED,
    CANCEL,
    LARGE_TEXT,
    HIGH_CONTRAST,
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
            let left = atomos_time_notation::duration::span(
                std::time::Duration::from_secs(*seconds),
                Precision::Seconds,
                &calendar::Notation,
                numbers::radix(),
            );
            atomos_gettext::filled(&translated(text::WAITING), &[left])
        }
    }
}

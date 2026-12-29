// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The one way the agent's messages are translated: looked up in the
//! program's domain. Every message is the model's
//! ([`atomos_polkit_agent_model::text`]), GNOME Shell's words or the
//! port's.

use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::translation;
use atomos_gettext::Message;
use atomos_polkit_agent_model::conversation::Shown;
use atomos_polkit_agent_model::text;

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-polkit-agent";

/// The dialog's button that cancels: the model's words as a label.
pub const CANCEL: Label = Label::of(text::CANCEL);
/// The dialog's button that authenticates.
pub const AUTHENTICATE: Label = Label::of(text::AUTHENTICATE);
/// Every label of the agent's, marked so in its translations (the
/// desktop's rulebook, R23.6).
pub const LABELS: [Label; 2] = [CANCEL, AUTHENTICATE];

/// A message in the person's language.
#[must_use]
pub fn translated(message: Message) -> String {
    translation::message(DOMAIN, &message)
}

/// What a dialog's line shows, in the person's language: a message of the
/// agent's translated, PAM's own words as PAM's module said them.
#[must_use]
pub fn line(shown: &Shown) -> String {
    match shown {
        Shown::Message(message) => translated(*message),
        Shown::Said(text) => text.clone(),
    }
}

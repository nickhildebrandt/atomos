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

/// An app that could not be launched, by its name: gnome-shell's own
/// message, translated in its catalogue.
pub const LAUNCH_FAILED: Message = Message::new("Failed to launch “%s”");

/// Every message the program's code says; the templates' own are in
/// `data/ui/`.
pub const ALL: [Message; 2] = [WORKSPACE, LAUNCH_FAILED];

/// The port's comments to translators, by message: what a placeholder
/// stands for.
const NOTES: [(Message, &str); 2] = [
    (
        WORKSPACE,
        "Translators: A workspace's name; %d is its number, counted from 1.",
    ),
    (
        LAUNCH_FAILED,
        "Translators: Said in the overview when an app could not be started; %s is the app's name.",
    ),
];

/// Upstream's comment to translators of `message`, or the port's.
#[must_use]
pub fn note(message: &Message) -> Option<&'static str> {
    NOTES
        .iter()
        .find(|(noted, _)| noted == message)
        .map(|(_, note)| *note)
}

/// `message` in the person's language.
#[must_use]
pub fn text(message: &Message) -> String {
    translation::message(DOMAIN, message)
}

#[cfg(test)]
mod tests {
    use atomos_gettext::Message;

    use super::{ALL, note};

    #[test]
    fn every_message_with_a_placeholder_tells_translators_what_it_stands_for() {
        // Requirement: R9.2, a placeholder explained to translators.
        // Technique: every message of the program's, each of which has
        // one; oracle: its note names it, and a message not of the
        // program's has none.
        for message in ALL {
            let at = message
                .identifier
                .find('%')
                .expect("each has a placeholder");
            let placeholder = &message.identifier[at..at + 2];
            assert!(
                note(&message).is_some_and(|note| note.contains(placeholder)),
                "{message:?}"
            );
        }
        assert_eq!(note(&Message::new("Overview")), None);
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! What the agent says to a person: every message untranslated, as GNOME
//! Shell writes it (`js/ui/components/polkitAgent.js`, `main`), so that
//! GNOME Shell's translations apply unchanged, or as the port adds it.
//!
//! The model translates nothing. A message is the desktop's one message
//! type, [`atomos_gettext::Message`] (CONTRIBUTING §5d rule 28): the
//! `msgid` upstream hands `gettext(3)`, byte for byte, the curly
//! apostrophe included. [`messages`] lists every message, which the
//! program's tests hold against the translation template.

use atomos_gettext::Message;

/// The dialog's title.
pub const AUTHENTICATION_REQUIRED: Message = Message::new("Authentication Required");

/// The superuser's name in the dialog.
pub const ADMINISTRATOR: Message = Message::new("Administrator");

/// The button that ends the request unauthenticated.
pub const CANCEL: Message = Message::new("Cancel");

/// The button that gives the answer.
pub const AUTHENTICATE: Message = Message::new("Authenticate");

/// The entry's hint where PAM asks `Password:`, PAM's own word replaced so
/// that it is translated.
pub(crate) const PASSWORD: Message = Message::new("Password");

/// What the dialog says when an authentication failed without PAM saying
/// why.
pub const FAILED: Message = Message::new("Sorry, that didn\u{2019}t work. Please try again.");

/// What the dialog says when polkit's helper cannot be reached: polkit 127
/// or later with its socket is not on the machine, or the socket refused
/// the connection. New in the port: GNOME Shell starts the set-user-ID
/// helper instead, which atomos does not ship (decision 0244).
pub const UNAVAILABLE: Message =
    Message::new("Authentication is not available: the authentication service cannot be reached.");

/// What the dialog says of an answer the helper would cut or split: longer
/// than PAM takes, or with a line break. New in the port: GNOME Shell
/// writes it, and the helper reads its rest as the next answer.
pub const UNSENDABLE: Message =
    Message::new("This answer cannot be given: it is too long or holds a line break.");

/// The accessible name of the list of identities to authenticate as,
/// where more than one is offered. New in the port: GNOME Shell offers
/// one identity alone.
pub const IDENTITY: Message = Message::new("Identity");

/// Every message the model and the program can show.
#[must_use]
pub fn messages() -> Vec<Message> {
    vec![
        AUTHENTICATION_REQUIRED,
        ADMINISTRATOR,
        CANCEL,
        AUTHENTICATE,
        PASSWORD,
        FAILED,
        UNAVAILABLE,
        UNSENDABLE,
        IDENTITY,
    ]
}

/// What a message's translator is told, for the messages upstream tells
/// them of.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    (message == FAILED).then_some(
        "Translators: \"that didn't work\" refers to the fact that the requested authentication \
         was not gained; this can happen because of an authentication error (like invalid \
         password), for instance.",
    )
}

#[cfg(test)]
mod tests {
    use super::{FAILED, PASSWORD, messages, note};

    #[test]
    fn every_message_is_listed_once() {
        let listed = messages();
        for (index, message) in listed.iter().enumerate() {
            assert!(!listed[index + 1..].contains(message), "{message:?}");
        }
    }

    #[test]
    fn the_failure_carries_upstream_s_note_and_no_other_does() {
        assert!(note(FAILED).is_some_and(|note| note.starts_with("Translators:")));
        assert_eq!(note(PASSWORD), None);
    }
}

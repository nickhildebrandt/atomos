// SPDX-License-Identifier: GPL-3.0-or-later

//! What the model says to a person: every message untranslated, as GNOME
//! Sound Recorder wrote it, so that its translations apply unchanged, or as
//! the port adds it.
//!
//! The model translates nothing. A message is the desktop's one message
//! type, [`atomos_gettext::Message`] (CONTRIBUTING §5d rule 28): the `msgid`
//! upstream hands `gettext(3)` -- byte for byte, the curly quotes included
//! -- with its `msgctxt` where it has one. A [`Text`] is a message with the
//! arguments that fill its `printf` placeholders in the order they are
//! written; the model says no plural since its ages went to the desktop's
//! one scheme (roadmap M22.352). The program looks the message up in its catalogue and then
//! fills it; [`Text`]'s `Display` fills the English original, which is what
//! a test or a person without a catalogue reads. [`messages`] lists every
//! message the crate can return, which the program's tests hold against
//! the translation template.

use std::fmt;

use atomos_gettext::Message;

/// A message to show, with what fills it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Text {
    /// The message, untranslated.
    pub message: Message,
    /// The arguments of the message's placeholders (`%s`, `%d`), in order.
    pub arguments: Vec<String>,
}

impl Text {
    /// `message` with nothing to fill.
    #[must_use]
    pub fn of(message: Message) -> Self {
        Self::with(message, &[])
    }

    /// `message` with its placeholders' arguments.
    #[must_use]
    pub fn with(message: Message, arguments: &[&str]) -> Self {
        Self {
            message,
            arguments: arguments
                .iter()
                .map(|argument| (*argument).to_owned())
                .collect(),
        }
    }
}

impl fmt::Display for Text {
    /// The English original with its placeholders filled by the desktop's
    /// one filler, as a translation is filled.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_gettext::filled(
            self.message.english(None),
            &self.arguments,
        ))
    }
}

/// Every message the crate can return: the names' refusals.
#[must_use]
pub fn messages() -> Vec<Message> {
    crate::naming::messages()
}

#[cfg(test)]
mod tests {
    use atomos_gettext::Message;

    use super::{Text, messages};

    #[test]
    fn a_text_fills_the_english_original() {
        let named = Message::new("\u{201c}%s\u{201d} deleted");
        assert_eq!(
            Text::with(named, &["Recording 1"]).to_string(),
            "\u{201c}Recording 1\u{201d} deleted"
        );
        let plain = Message::in_context("shortcut window", "General");
        assert_eq!(Text::of(plain).message.context, Some("shortcut window"));
        assert_eq!(Text::of(plain).to_string(), "General");
    }

    #[test]
    fn the_listing_holds_every_message_once() {
        let all = messages();
        let mut sorted = all.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), all.len(), "a message is listed twice");
        assert!(all.contains(&crate::naming::EMPTY));
    }
}

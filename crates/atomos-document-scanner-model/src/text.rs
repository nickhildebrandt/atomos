// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What the model says to a person: every message untranslated, as GNOME
//! Document Scanner wrote it or as the port adds it, so that upstream's
//! translations apply unchanged where its message is kept.
//!
//! The model translates nothing. A message is the desktop's one message
//! type, [`atomos_gettext::Message`] (CONTRIBUTING §5d rule 28). A [`Text`]
//! is a message with the arguments that fill its `printf` placeholders in
//! the order they are written; the program looks the message up in its
//! catalogue and then fills it, and [`Text`]'s `Display` fills the English
//! original. [`messages`] lists every message the crate can return, which
//! the program's tests hold against the translation template, and [`note`]
//! what a translator is told of one.

use std::fmt;

use atomos_gettext::Message;

use crate::advice;

/// A message to show, with what fills it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Text {
    /// The message, untranslated.
    pub message: Message,
    /// The arguments of its placeholders (`%s`, `%d`), in order.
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

/// Every message the crate can return.
#[must_use]
pub fn messages() -> Vec<Message> {
    advice::messages()
}

/// What a translator is told of `message`, where there is something to
/// tell.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    advice::note(message)
}

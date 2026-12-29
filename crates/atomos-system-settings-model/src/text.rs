// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What the model says to a person: every message untranslated, as GNOME
//! Settings wrote it, so that its translations apply unchanged, or as the
//! port adds it.
//!
//! The model translates nothing. A message is the desktop's one message
//! type, [`atomos_gettext::Message`] (CONTRIBUTING §5d rule 28): the `msgid`
//! upstream hands `gettext(3)`, byte for byte, with its `msgctxt` where it
//! has one. A [`Text`] is a message with the arguments that fill its
//! `printf` placeholders in the order they are written; or, where a value
//! is no message at all -- a network's name, an address, a version -- the
//! value itself, which no catalogue translates. The program looks a
//! message up in its catalogue and then fills it; [`Text`]'s `Display`
//! fills the English original, which is what a test reads.

use std::fmt;

use atomos_gettext::Message;

/// A text to show: a message with what fills it, or a value shown as it
/// is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Text {
    /// A message, untranslated, and the arguments of its placeholders
    /// (`%s`, `%d`), in order.
    Message(Message, Vec<String>),
    /// A value that is no message: shown as it is, in every language.
    Verbatim(String),
}

impl Text {
    /// `message` with nothing to fill.
    #[must_use]
    pub fn of(message: Message) -> Self {
        Self::Message(message, Vec::new())
    }

    /// `message` with its placeholders' arguments.
    #[must_use]
    pub(crate) fn with(message: Message, arguments: &[&str]) -> Self {
        Self::Message(
            message,
            arguments
                .iter()
                .map(|argument| (*argument).to_owned())
                .collect(),
        )
    }

    /// `value`, shown as it is.
    #[must_use]
    pub fn verbatim(value: &str) -> Self {
        Self::Verbatim(value.to_owned())
    }
}

impl fmt::Display for Text {
    /// The English original with its placeholders filled by the desktop's
    /// one filler, as a translation is filled; a verbatim value as it is.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message(message, arguments) => {
                formatter.write_str(&atomos_gettext::filled(message.english(None), arguments))
            }
            Self::Verbatim(value) => formatter.write_str(value),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_gettext::Message;

    use super::Text;

    #[test]
    fn a_message_is_shown_filled_in_english() {
        let text = Text::with(Message::new("%s remaining"), &["1 hour"]);
        assert_eq!(text.to_string(), "1 hour remaining");
        assert_eq!(Text::of(Message::new("Charging")).to_string(), "Charging");
    }

    #[test]
    fn a_verbatim_value_is_shown_as_it_is() {
        assert_eq!(Text::verbatim("50 %s").to_string(), "50 %s");
    }
}

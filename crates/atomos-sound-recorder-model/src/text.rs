// SPDX-License-Identifier: GPL-3.0-or-later

//! What the model says to a person: every message untranslated, as GNOME
//! Sound Recorder wrote it, so that its translations apply unchanged, or as
//! the port adds it.
//!
//! The model translates nothing. A message is the `msgid` upstream hands
//! `gettext(3)` -- byte for byte, the curly quotes included -- with its
//! `msgctxt` where it has one and its plural form where it is a plural, and
//! a [`Text`] is a message with the count that chooses its form and the
//! arguments that fill its `printf` placeholders in the order they are
//! written. The program looks the message up in its catalogue and then
//! fills it; [`Text`]'s `Display` fills the English original, which is what
//! a test or a person without a catalogue reads. [`messages`] lists every
//! message the crate can return, which the program's tests hold against
//! the translation template.

use std::fmt;

/// A message as the catalogue knows it: its context, its identifier and,
/// for a plural, the identifier's plural form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Message {
    /// The `msgctxt` that tells two uses of one text apart.
    pub context: Option<&'static str>,
    /// The `msgid`: the English original, and the key it is looked up by.
    pub identifier: &'static str,
    /// The `msgid_plural`, for a message whose form depends on a count.
    pub plural: Option<&'static str>,
}

impl Message {
    /// A message without context or plural form.
    #[must_use]
    pub const fn new(identifier: &'static str) -> Self {
        Self {
            context: None,
            identifier,
            plural: None,
        }
    }

    /// A message with a context.
    #[must_use]
    pub const fn in_context(context: &'static str, identifier: &'static str) -> Self {
        Self {
            context: Some(context),
            identifier,
            plural: None,
        }
    }

    /// A message whose form depends on a count.
    #[must_use]
    pub const fn counted(identifier: &'static str, plural: &'static str) -> Self {
        Self {
            context: None,
            identifier,
            plural: Some(plural),
        }
    }

    /// The message with nothing to fill.
    #[must_use]
    pub fn text(self) -> Text {
        self.with(&[])
    }

    /// The message with its placeholders' arguments.
    #[must_use]
    pub fn with(self, arguments: &[&str]) -> Text {
        Text {
            message: self,
            count: None,
            arguments: arguments
                .iter()
                .map(|argument| (*argument).to_owned())
                .collect(),
        }
    }

    /// The message in the form `count` chooses, its one placeholder (`%d`)
    /// filled with the count.
    #[must_use]
    pub fn counting(self, count: u64) -> Text {
        Text {
            message: self,
            count: Some(count),
            arguments: vec![count.to_string()],
        }
    }
}

/// A message to show, with what fills it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Text {
    /// The message, untranslated.
    pub message: Message,
    /// The count that chooses a plural message's form (`ngettext`'s `n`).
    pub count: Option<u64>,
    /// The arguments of the message's placeholders (`%s`, `%d`), in order.
    pub arguments: Vec<String>,
}

impl Text {
    /// The message's English form: the plural where the count is not one,
    /// as English's catalogue chooses.
    fn english(&self) -> &'static str {
        match (self.message.plural, self.count) {
            (Some(plural), Some(count)) if count != 1 => plural,
            _ => self.message.identifier,
        }
    }
}

impl fmt::Display for Text {
    /// The English original with its placeholders filled by the desktop's
    /// one filler, as a translation is filled.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_gettext::filled(self.english(), &self.arguments))
    }
}

/// Every message the crate can return: the ages' and the names' refusals.
#[must_use]
pub fn messages() -> Vec<Message> {
    let mut all = crate::age::messages();
    all.extend(crate::naming::messages());
    all
}

#[cfg(test)]
mod tests {
    use super::{Message, messages};

    #[test]
    fn a_text_fills_the_english_form_its_count_chooses() {
        let days = Message::counted("%d day ago", "%d days ago");
        assert_eq!(days.counting(1).to_string(), "1 day ago");
        assert_eq!(days.counting(3).to_string(), "3 days ago");
        assert_eq!(days.counting(0).to_string(), "0 days ago");
        let named = Message::new("\u{201c}%s\u{201d} deleted");
        assert_eq!(
            named.with(&["Recording 1"]).to_string(),
            "\u{201c}Recording 1\u{201d} deleted"
        );
        let plain = Message::in_context("shortcut window", "General");
        assert_eq!(plain.context, Some("shortcut window"));
        assert_eq!(plain.text().to_string(), "General");
        // A plural without a count reads as its singular.
        assert_eq!(days.text().to_string(), "%d day ago");
    }

    #[test]
    fn the_listing_holds_every_message_once() {
        let all = messages();
        let mut sorted = all.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), all.len(), "a message is listed twice");
        assert!(all.contains(&crate::age::YESTERDAY));
        assert!(all.contains(&crate::naming::EMPTY));
    }
}

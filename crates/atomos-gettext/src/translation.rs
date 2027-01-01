// SPDX-License-Identifier: MIT OR Apache-2.0

//! How a program says a [`Message`] in the person's language: the one
//! lookup a shared library of the desktop is handed -- the writer of times,
//! the writer of quantities -- by the program that bound its domain, by a
//! test with a catalogue it read, or by the command line in English
//! (coretech-r9, R9-1).

use crate::{Catalogue, Entry, Message};

/// How a program says one of a domain's messages in the person's language.
pub trait Translation {
    /// `message` in the person's language: its translation, or the message
    /// itself where there is none.
    fn text(&self, message: &Message) -> String;

    /// The form of the plural `message` the person's language uses for
    /// `count`: its translation, or the English form for `count` where
    /// there is none.
    fn counted(&self, message: &Message, count: u64) -> String;
}

/// The messages as they are written, in English: the command line's
/// language, and a program's wherever its catalogue has no translation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct English;

impl Translation for English {
    fn text(&self, message: &Message) -> String {
        message.english(None).to_owned()
    }

    fn counted(&self, message: &Message, count: u64) -> String {
        message.english(Some(count)).to_owned()
    }
}

/// A catalogue read whole -- a test's, a tool's -- as a translation: a
/// message translated where its entry is, neither fuzzy nor empty, its
/// plural's form the one the header's plural rule chooses
/// ([`Catalogue::plural_form`]); else its English -- a plural's English
/// too where the header's rule does not read.
impl Translation for Catalogue {
    fn text(&self, message: &Message) -> String {
        translated(self, message)
            .and_then(|entry| entry.translations.first().cloned())
            .unwrap_or_else(|| message.english(None).to_owned())
    }

    fn counted(&self, message: &Message, count: u64) -> String {
        // An unreadable rule chooses no form: the C library's Germanic rule
        // in its place is not the language's.
        let Ok(form) = self.plural_form(count) else {
            return message.english(Some(count)).to_owned();
        };
        translated(self, message)
            .and_then(|entry| entry.translations.get(form?).cloned())
            .unwrap_or_else(|| message.english(Some(count)).to_owned())
    }
}

/// The entry of `catalogue` that translates `message` whole.
fn translated<'a>(catalogue: &'a Catalogue, message: &Message) -> Option<&'a Entry> {
    catalogue.entries.iter().find(|entry| {
        entry.identifier == message.identifier
            && entry.context.as_deref() == message.context
            && entry.plural.as_deref() == message.plural
            && entry.translated()
    })
}

#[cfg(test)]
mod tests {
    use super::{English, Translation};
    use crate::Message;

    const FILES: Message = Message::counted("%d file", "%d files");

    #[test]
    fn english_says_each_message_as_it_is_written() {
        assert_eq!(English.text(&Message::new("Open")), "Open");
        assert_eq!(English.counted(&FILES, 1), "%d file");
        assert_eq!(English.counted(&FILES, 0), "%d files");
    }

    #[test]
    fn a_catalogue_says_its_translation_and_its_language_s_form() {
        let catalogue = crate::read(
            "msgid \"\"\nmsgstr \"Plural-Forms: nplurals=3; plural=(n%10==1 && n%100!=11 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2);\\n\"\n\n\
             msgid \"Open\"\nmsgstr \"Otkryt'\"\n\n\
             msgid \"%d file\"\nmsgid_plural \"%d files\"\nmsgstr[0] \"%d fajl\"\nmsgstr[1] \"%d fajla\"\nmsgstr[2] \"%d fajlov\"\n\n\
             #, fuzzy\nmsgid \"Close\"\nmsgstr \"Zakryt'\"\n"
                .as_bytes(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(catalogue.text(&Message::new("Open")), "Otkryt'");
        assert_eq!(catalogue.text(&Message::new("Close")), "Close");
        assert_eq!(catalogue.text(&Message::new("Save")), "Save");
        assert_eq!(catalogue.counted(&FILES, 1), "%d fajl");
        assert_eq!(catalogue.counted(&FILES, 3), "%d fajla");
        assert_eq!(catalogue.counted(&FILES, 11), "%d fajlov");
        assert_eq!(catalogue.counted(&FILES, 21), "%d fajl");
        assert_eq!(crate::Catalogue::default().counted(&FILES, 3), "%d files");
        // A rule that does not read chooses no form: the English one.
        let unreadable = crate::read(
            "msgid \"\"\nmsgstr \"Plural-Forms: nplurals=3; plural=n%10=1 ? 0 : 1;\\n\"\n\n\
             msgid \"%d file\"\nmsgid_plural \"%d files\"\nmsgstr[0] \"%d fajl\"\nmsgstr[1] \"%d fajla\"\nmsgstr[2] \"%d fajlov\"\n"
                .as_bytes(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(unreadable.counted(&FILES, 1), "%d file");
        assert_eq!(unreadable.counted(&FILES, 3), "%d files");
    }
}

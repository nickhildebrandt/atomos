// SPDX-License-Identifier: MIT OR Apache-2.0

//! A message as the code names it: the `msgid` a program hands
//! `gettext(3)`, with its `msgctxt` and its plural form where it has them.
//! It is the one definition of the desktop (CONTRIBUTING §5d rule 28): a
//! model, a program and the kit name their messages with it, and an app's
//! translation template is made from the messages so named. A message read
//! from a catalogue, with its translations, is an [`Entry`](crate::Entry).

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

    /// A message whose form depends on a count (`ngettext`).
    #[must_use]
    pub const fn counted(singular: &'static str, plural: &'static str) -> Self {
        Self {
            context: None,
            identifier: singular,
            plural: Some(plural),
        }
    }

    /// The English form for `count`, as `ngettext` chooses it without a
    /// catalogue: the plural for every count but one, and the identifier
    /// where the message has no plural or no count is given.
    #[must_use]
    pub const fn english(self, count: Option<u64>) -> &'static str {
        match (self.plural, count) {
            (Some(plural), Some(count)) if count != 1 => plural,
            _ => self.identifier,
        }
    }

    /// The English form for `count` with its one placeholder filled with
    /// the count: "1 disk", "3 disks" -- the command line's counted word,
    /// one message per word (CONTRIBUTING §5d rule 55, coretech-r9 R9-2,
    /// coretech-r16), where a program that translates asks its
    /// [`Translation`](crate::Translation) for the form instead.
    #[must_use]
    pub fn english_counted(self, count: u64) -> String {
        crate::filled(self.english(Some(count)), &[count.to_string()])
    }
}

#[cfg(test)]
mod tests {
    use super::Message;

    #[test]
    fn a_counted_word_is_written_in_the_english_form_of_its_count() {
        let disks = Message::counted("%s disk", "%s disks");
        assert_eq!(disks.english_counted(1), "1 disk");
        assert_eq!(disks.english_counted(0), "0 disks");
        assert_eq!(disks.english_counted(3), "3 disks");
        assert_eq!(Message::new("%s left").english_counted(2), "2 left");
    }

    #[test]
    fn each_constructor_says_what_it_names() {
        assert_eq!(
            Message::new("Open"),
            Message {
                context: None,
                identifier: "Open",
                plural: None
            }
        );
        assert_eq!(
            Message::in_context("shortcut window", "Quit"),
            Message {
                context: Some("shortcut window"),
                identifier: "Quit",
                plural: None
            }
        );
        assert_eq!(
            Message::counted("%d file", "%d files"),
            Message {
                context: None,
                identifier: "%d file",
                plural: Some("%d files")
            }
        );
    }

    #[test]
    fn english_chooses_the_plural_for_every_count_but_one() {
        let files = Message::counted("%d file", "%d files");
        assert_eq!(files.english(Some(1)), "%d file");
        assert_eq!(files.english(Some(0)), "%d files");
        assert_eq!(files.english(Some(2)), "%d files");
        assert_eq!(files.english(None), "%d file");
        assert_eq!(Message::new("Open").english(Some(2)), "Open");
    }
}

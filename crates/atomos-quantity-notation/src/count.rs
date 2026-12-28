// SPDX-License-Identifier: Apache-2.0

//! A count for a person: its digits grouped by the locale ("12,345"), and
//! a count of items, the size of a container ("3 items"), in the
//! language's plural.

use atomos_gettext::Message;

use crate::figure::Figure;
use crate::{Notation, symbols};

/// A count of things: words, lines, files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Count(pub u64);

impl Count {
    /// The count in the locale's digit groups: "12,345", German "12.345".
    #[must_use]
    pub fn written(self, notation: &Notation<'_>) -> String {
        Figure::whole(self.0.into()).written(notation.numbers)
    }
}

/// `count` with its noun, by `message`, a plural message whose one
/// placeholder takes the count, in the form the language uses for the
/// count, the count in the locale's digit groups.
fn counted(message: &Message, count: u64, notation: &Notation<'_>) -> String {
    atomos_gettext::filled(
        &notation.translation.counted(message, count),
        &[Count(count).written(notation)],
    )
}

/// How many items a container holds -- a folder, an archive's folder --
/// written where a file shows its size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Items(pub u64);

impl Items {
    /// The count with its word, in the language's plural: "1 item", "3
    /// items".
    #[must_use]
    pub fn written(self, notation: &Notation<'_>) -> String {
        counted(&symbols::ITEMS, self.0, notation)
    }
}

#[cfg(test)]
mod tests {
    use atomos_gettext::Message;

    use super::{Count, Items, counted};
    use crate::{Notation, Numbers};

    #[test]
    fn a_count_is_grouped_by_the_locale() {
        let german = Notation {
            numbers: Numbers {
                radix: ',',
                group_separator: Some('.'),
            },
            ..Notation::ENGLISH
        };
        assert_eq!(Count(12_345).written(&german), "12.345");
        assert_eq!(Count(12_345).written(&Notation::ENGLISH), "12345");
        assert_eq!(Count(0).written(&german), "0");
    }

    #[test]
    fn a_count_takes_its_noun_in_its_plural() {
        let disks = Message::counted("%s disk", "%s disks");
        assert_eq!(counted(&disks, 1, &Notation::ENGLISH), "1 disk");
        assert_eq!(counted(&disks, 0, &Notation::ENGLISH), "0 disks");
        assert_eq!(counted(&disks, 12_345, &Notation::ENGLISH), "12345 disks");
    }

    #[test]
    fn a_count_of_items_takes_its_plural() {
        assert_eq!(Items(1).written(&Notation::ENGLISH), "1 item");
        assert_eq!(Items(0).written(&Notation::ENGLISH), "0 items");
        assert_eq!(Items(3).written(&Notation::ENGLISH), "3 items");
    }
}

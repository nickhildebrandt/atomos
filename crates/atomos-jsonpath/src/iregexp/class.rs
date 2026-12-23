// SPDX-License-Identifier: Apache-2.0

//! A character class: the characters one step of a regexp reads, as `.`,
//! a category escape or a class in brackets says them. A class is held as
//! its ranges, sorted and merged, and its distinct properties, so that
//! whether it holds a character takes a search among its ranges and a look
//! at each of at most 72 properties -- not a look at every item it was
//! written with, which a regexp's text alone bounds.

use super::category;

/// What a class is written with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Item {
    /// The characters from the first to the last, both included.
    Range(char, char),
    /// The characters of a General Category, or, negated, all others.
    Property {
        /// The property's name: a category, or a major class.
        name: &'static str,
        /// Whether it is `\P{..}`, every character but the property's.
        negated: bool,
    },
}

/// A class: the characters of its ranges and properties, or, negated,
/// every character none of them holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Class {
    /// Whether it is every character but its items'.
    negated: bool,
    /// Its ranges, by their first characters, none touching another.
    ranges: Vec<(char, char)>,
    /// Its properties, each once: a name and whether it is negated.
    properties: Vec<(&'static str, bool)>,
}

impl Class {
    /// The class `items` say, or, `negated`, every character they do not.
    pub(crate) fn of(negated: bool, items: &[Item]) -> Self {
        let mut written = Vec::new();
        let mut properties = Vec::new();
        for item in items {
            match *item {
                Item::Range(first, last) => written.push((first, last)),
                Item::Property { name, negated } => properties.push((name, negated)),
            }
        }
        written.sort_unstable();
        properties.sort_unstable();
        properties.dedup();
        let mut ranges: Vec<(char, char)> = Vec::with_capacity(written.len());
        for (first, last) in written {
            match ranges.last_mut() {
                Some((_, end)) if u32::from(first) <= u32::from(*end).saturating_add(1) => {
                    *end = (*end).max(last);
                }
                _ => ranges.push((first, last)),
            }
        }
        Self {
            negated,
            ranges,
            properties,
        }
    }

    /// `.`: every character but a line feed and a carriage return (RFC
    /// 9485, section 5.3; XML Schema Part 2, appendix F.1).
    pub(crate) fn dot() -> Self {
        Self::of(true, &[Item::Range('\n', '\n'), Item::Range('\r', '\r')])
    }

    /// Whether `character` is one of it.
    pub(crate) fn holds(&self, character: char) -> bool {
        // The last range that begins at or before the character, if any.
        let before = self
            .ranges
            .partition_point(|(first, _)| *first <= character);
        let ranged = before
            .checked_sub(1)
            .and_then(|index| self.ranges.get(index))
            .is_some_and(|(_, last)| character <= *last);
        let held = ranged
            || self
                .properties
                .iter()
                .any(|(name, negated)| category::holds(name, character) != *negated);
        held != self.negated
    }
}

#[cfg(test)]
mod tests {
    use super::{Class, Item};

    /// Equivalence partitioning over how ranges lie to each other --
    /// apart, touching, overlapping, one within another, written twice --
    /// oracle: the ranges merged by hand, and each character at an edge
    /// held or not as the ranges written say.
    #[test]
    fn a_class_merges_the_ranges_it_is_written_with_and_holds_their_characters() {
        let class = Class::of(
            false,
            &[
                Item::Range('x', 'z'),
                Item::Range('a', 'c'),
                Item::Range('d', 'f'),
                Item::Range('b', 'e'),
                Item::Range('m', 'p'),
                Item::Range('n', 'o'),
                Item::Range('x', 'z'),
            ],
        );
        assert_eq!(class.ranges, [('a', 'f'), ('m', 'p'), ('x', 'z')]);
        for (character, held) in [
            ('`', false),
            ('a', true),
            ('f', true),
            ('g', false),
            ('l', false),
            ('m', true),
            ('p', true),
            ('q', false),
            ('z', true),
            ('{', false),
        ] {
            assert_eq!(class.holds(character), held, "{character}");
        }
    }

    /// Equivalence partitioning over properties written once, twice and
    /// negated, and a class negated as a whole -- oracle: each property
    /// kept once, and the General Categories of the sample characters.
    #[test]
    fn a_class_keeps_each_property_once_and_a_negated_class_holds_the_rest() {
        let upper = Item::Property {
            name: "Lu",
            negated: false,
        };
        let not_letter = Item::Property {
            name: "L",
            negated: true,
        };
        let class = Class::of(true, &[upper, not_letter, upper, Item::Range('a', 'a')]);
        assert_eq!(class.properties, [("L", true), ("Lu", false)]);
        for (character, held) in [('A', false), ('1', false), ('a', false), ('b', true)] {
            assert_eq!(class.holds(character), held, "{character}");
        }
        let dot = Class::dot();
        assert!(dot.holds('a') && !dot.holds('\n') && !dot.holds('\r'));
    }
}

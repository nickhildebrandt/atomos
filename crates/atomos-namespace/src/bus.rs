// SPDX-License-Identifier: Apache-2.0

//! A bus name of the D-Bus specification ("Message Protocol", "Valid
//! Names", "Bus names", of the D-Bus Specification 0.43), its grammar held
//! once, which every reader of one asks -- the D-Bus client
//! (`atomos-dbus`) a name off the wire and a match rule's namespace, the
//! owned objects (`atomos-objects`) the name a module claims on a bus -- so
//! that a name one takes the other takes too (CONTRIBUTING.md §5d rule 28):
//!
//! - it is not empty, and at most [`LONGEST`] bytes long;
//! - it is two or more elements apart by `.`, none empty, each of ASCII
//!   letters, digits, `_` and `-`;
//! - a **unique name**, the one the bus gives a connection, begins with
//!   `:`, and its elements may begin with a digit (`:1.42`);
//! - a **well-known name**'s elements may not (`org.freedesktop.login1`);
//! - a **namespace** of well-known names, which a match rule's
//!   `arg0namespace` names, is a well-known name's grammar of one element
//!   or more (`com` holds `com.example.Service`).
//!
//! Where a text breaks more than one rule, the refusal is the first it
//! breaks, in that order, an element's before the next element's.
//!
//! ```
//! use atomos_namespace::bus::{self, Refusal};
//!
//! assert_eq!(bus::name(":1.42"), Ok(()));
//! assert_eq!(bus::well_known("org.freedesktop.login1"), Ok(()));
//! // The bus gives a unique name; none is claimed as a well-known one.
//! assert_eq!(bus::well_known(":1.42"), Err(Refusal::Character));
//! assert_eq!(bus::name("org.1x"), Err(Refusal::DigitFirst));
//! assert_eq!(bus::namespace("com"), Ok(()));
//! ```

use crate::LONGEST;

/// Why a text is no bus name of its form: the first rule of the grammar
/// it breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// It has no character.
    Empty,
    /// It is longer than [`LONGEST`] bytes.
    Long,
    /// An element between its dots is empty.
    EmptyElement,
    /// An element of a well-known name, or of a namespace of them, begins
    /// with a digit.
    DigitFirst,
    /// An element holds a character other than an ASCII letter, a digit,
    /// `_` and `-`.
    Character,
    /// It is one element, where its form takes two or more.
    OneElement,
}

impl Refusal {
    /// What the refusal says: the rule broken, as a reader's error carries
    /// it.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::Empty => "it is empty",
            Self::Long => "it is longer than the 255 bytes a name may have",
            Self::EmptyElement => "it has an empty element",
            Self::DigitFirst => "an element begins with a digit",
            Self::Character => "it holds a character no name may",
            Self::OneElement => "it has fewer than two elements",
        }
    }
}

/// Whether `text` is a bus name, unique or well-known: what a reader of a
/// name off the wire takes.
///
/// # Errors
///
/// The [`Refusal`] of the first rule `text` breaks.
pub fn name(text: &str) -> Result<(), Refusal> {
    bounded(text)?;
    match text.strip_prefix(':') {
        Some(unique) => elements(unique, 2, true),
        None => elements(text, 2, false),
    }
}

/// Whether `text` is a well-known bus name: what a program claims on a
/// bus, never a unique name, which the bus gives.
///
/// # Errors
///
/// The [`Refusal`] of the first rule `text` breaks; a unique name's `:`
/// is a [`Refusal::Character`].
pub fn well_known(text: &str) -> Result<(), Refusal> {
    bounded(text)?;
    elements(text, 2, false)
}

/// Whether `text` is a namespace of well-known names: a well-known name's
/// grammar, of one element or more.
///
/// # Errors
///
/// The [`Refusal`] of the first rule `text` breaks.
pub fn namespace(text: &str) -> Result<(), Refusal> {
    bounded(text)?;
    elements(text, 1, false)
}

/// `text` empty, or longer than [`LONGEST`], refused.
const fn bounded(text: &str) -> Result<(), Refusal> {
    if text.is_empty() {
        return Err(Refusal::Empty);
    }
    if text.len() > LONGEST {
        return Err(Refusal::Long);
    }
    Ok(())
}

/// Whether `byte` may stand in an element of a bus name.
const fn element_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

/// The elements of `part` apart by `.`, at least `fewest` of them, none
/// empty, each of the bytes [`element_byte`] admits; one beginning with a
/// digit refused unless `digit_first`.
fn elements(part: &str, fewest: usize, digit_first: bool) -> Result<(), Refusal> {
    let mut count = 0;
    for element in part.split('.') {
        count += 1;
        let Some(&first) = element.as_bytes().first() else {
            return Err(Refusal::EmptyElement);
        };
        if !digit_first && first.is_ascii_digit() {
            return Err(Refusal::DigitFirst);
        }
        if !element.bytes().all(element_byte) {
            return Err(Refusal::Character);
        }
    }
    if count < fewest {
        return Err(Refusal::OneElement);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Refusal, name, namespace, well_known};
    use crate::LONGEST;

    // Oracle of every test here: the D-Bus specification 0.43, "Message
    // Protocol", "Valid Names", "Bus names" -- its sentences, the cases
    // both readers of a bus name (`atomos-dbus`'s and `atomos-objects`')
    // held their copies to before the grammar came here.

    /// Technique: partition, each form's valid class, the cases of both
    /// readers.
    #[test]
    fn a_unique_and_a_well_known_name_are_bus_names() {
        for unique in [":1.42", ":1.0", ":1.2.3", ":abc.d-e_f"] {
            assert_eq!(name(unique), Ok(()), "{unique}");
        }
        for known in [
            "org.freedesktop.DBus",
            "org.freedesktop.login1",
            "de.ts13.atomos.vault",
            "com.example-service.a_b",
            "org.x-y._z",
            "_a.b",
            "a.b",
            "-a.b",
        ] {
            assert_eq!(name(known), Ok(()), "{known}");
            assert_eq!(well_known(known), Ok(()), "{known}");
            assert_eq!(namespace(known), Ok(()), "{known}");
        }
    }

    /// Technique: partition, every invalid class of a bus name once, the
    /// cases of both readers. The first rule broken is the refusal.
    #[test]
    fn each_rule_of_a_bus_name_refuses_its_own_class() {
        for (text, refusal) in [
            ("", Refusal::Empty),
            ("org", Refusal::OneElement),
            (":1", Refusal::OneElement),
            (":", Refusal::EmptyElement),
            ("org..x", Refusal::EmptyElement),
            (".org.x", Refusal::EmptyElement),
            ("org.x.", Refusal::EmptyElement),
            ("org.1x", Refusal::DigitFirst),
            ("1org.x", Refusal::DigitFirst),
            ("org.x y", Refusal::Character),
            ("org.x/y", Refusal::Character),
            ("org.x:y", Refusal::Character),
            ("org.\u{fc}.x", Refusal::Character),
            (":1.4 2", Refusal::Character),
            ("::1.2", Refusal::Character),
            // An earlier element's rule before a later one's.
            ("1x.y z", Refusal::DigitFirst),
            ("x y..z", Refusal::Character),
        ] {
            assert_eq!(name(text), Err(refusal), "{text:?}");
        }
    }

    /// Technique: boundary, the specification's 255 bytes, a unique name's
    /// `:` among them.
    #[test]
    fn a_bus_name_is_at_most_255_bytes() {
        let longest = format!("a.{}", "b".repeat(LONGEST - 2));
        let unique = format!(":1.{}", "2".repeat(LONGEST - 3));
        for text in [&longest, &unique] {
            assert_eq!(text.len(), LONGEST);
            assert_eq!(name(text), Ok(()), "{text}");
            assert_eq!(name(&format!("{text}3")), Err(Refusal::Long));
        }
        assert_eq!(well_known(&longest), Ok(()));
        assert_eq!(well_known(&format!("{longest}c")), Err(Refusal::Long));
        assert_eq!(namespace(&format!("{longest}c")), Err(Refusal::Long));
        // Too long and of one element: the length is said first.
        assert_eq!(name(&"a".repeat(LONGEST + 1)), Err(Refusal::Long));
    }

    /// Technique: partition, a unique name and a digit given where the bus
    /// gives the one and the grammar refuses the other.
    #[test]
    fn a_well_known_name_is_never_a_unique_name() {
        for (text, refusal) in [
            (":1.42", Refusal::Character),
            (":a.b", Refusal::Character),
            ("org.2x", Refusal::DigitFirst),
            ("org", Refusal::OneElement),
            ("", Refusal::Empty),
        ] {
            assert_eq!(well_known(text), Err(refusal), "{text:?}");
        }
        assert_eq!(name(":1.42"), Ok(()));
    }

    /// Technique: partition, a namespace of one element and of more, and
    /// its invalid classes.
    #[test]
    fn a_namespace_is_a_well_known_name_of_one_element_or_more() {
        assert_eq!(namespace("com"), Ok(()));
        assert_eq!(namespace("com.example-a"), Ok(()));
        for (text, refusal) in [
            ("com.", Refusal::EmptyElement),
            (":1.2", Refusal::Character),
            ("", Refusal::Empty),
            ("1com", Refusal::DigitFirst),
        ] {
            assert_eq!(namespace(text), Err(refusal), "{text:?}");
        }
    }

    /// Technique: exhaustive, every refusal. Oracle: the rule each names;
    /// the D-Bus client's error carries these words.
    #[test]
    fn each_refusal_of_a_bus_name_says_its_rule() {
        let said = [
            Refusal::Empty,
            Refusal::Long,
            Refusal::EmptyElement,
            Refusal::DigitFirst,
            Refusal::Character,
            Refusal::OneElement,
        ]
        .map(Refusal::said);
        assert_eq!(
            said,
            [
                "it is empty",
                "it is longer than the 255 bytes a name may have",
                "it has an empty element",
                "an element begins with a digit",
                "it holds a character no name may",
                "it has fewer than two elements",
            ]
        );
    }

    /// An element of a well-known name: a letter, `_` or `-`, then
    /// letters, digits, `_` and `-`.
    fn known_element() -> impl Strategy<Value = String> {
        "[A-Za-z_-][A-Za-z0-9_-]{0,15}"
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property, every well-known name of the grammar.
        /// Oracle: invariant, a name of two or more such elements is a bus
        /// name, a well-known one and a namespace.
        #[test]
        fn every_well_known_name_of_the_grammar_is_read(
            elements in prop::collection::vec(known_element(), 2..6)
        ) {
            let text = elements.join(".");
            prop_assert_eq!(name(&text), Ok(()));
            prop_assert_eq!(well_known(&text), Ok(()));
            prop_assert_eq!(namespace(&text), Ok(()));
        }

        /// Technique: property, every unique name of the grammar. Oracle:
        /// invariant, a unique name is a bus name and never a well-known
        /// one.
        #[test]
        fn every_unique_name_of_the_grammar_is_read_and_never_well_known(
            elements in prop::collection::vec("[A-Za-z0-9_-]{1,8}", 2..5)
        ) {
            let text = format!(":{}", elements.join("."));
            prop_assert_eq!(name(&text), Ok(()));
            prop_assert_eq!(well_known(&text), Err(Refusal::Character));
        }

        /// Technique: property, arbitrary text of the grammar's characters
        /// and others. Oracle: invariant, a name read is ASCII and at most
        /// 255 bytes, and a well-known name is a bus name and a namespace.
        #[test]
        fn a_text_read_is_never_a_panic_and_a_name_its_bound(text in "[:a-z0-9._ \u{fc}-]{0,24}") {
            if name(&text).is_ok() {
                prop_assert!(text.is_ascii() && text.len() <= LONGEST);
            }
            if well_known(&text).is_ok() {
                prop_assert!(name(&text).is_ok() && namespace(&text).is_ok());
            }
        }
    }
}

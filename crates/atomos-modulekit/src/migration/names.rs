// SPDX-License-Identifier: Apache-2.0

//! What a migration's declaration names: a [`Name`] for a component, a
//! migration, a claim or a role, an [`Identifier`] for what an upstream
//! names -- a table, a resource -- and a component's [`Generation`].
//!
//! Both are made only in their one spelling, so that a declaration cannot
//! write a name two ways or a generation that no order places: a name is
//! lower-case ASCII letters and digits, words joined by single hyphens --
//! the kebab-case every identifier of atomos is written in -- and a
//! generation is one to three numbers, `13`, `1.34`, `3.5.32`. A name or a
//! generation written as a constant that breaks its rule does not compile.
//! A generation is written as its upstream writes it: `13` and `13.0` are
//! two generations, and a component keeps to one of the spellings.

use std::fmt;

/// A name a declaration gives: a component, a migration, a claim, a role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(&'static str);

impl Name {
    /// The name `name`.
    ///
    /// # Panics
    ///
    /// At compile time, in a constant, for a name that is not lower-case
    /// ASCII letters and digits in words joined by single hyphens; at run
    /// time otherwise.
    #[must_use]
    pub const fn new(name: &'static str) -> Self {
        assert!(
            is_kebab(name.as_bytes()),
            "a name is lower-case letters and digits, words joined by single hyphens"
        );
        Self(name)
    }
}

impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

/// What an upstream names a thing a step acts on, as it spells it: a
/// table (`schema_migrations`), a Kubernetes resource
/// (`certificates.cert-manager.io`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Identifier(&'static str);

impl Identifier {
    /// The identifier `identifier`.
    ///
    /// # Panics
    ///
    /// At compile time, in a constant, for one that does not begin with a
    /// lower-case ASCII letter or holds anything but lower-case ASCII
    /// letters, digits, `_`, `-` and `.`; at run time otherwise.
    #[must_use]
    pub const fn new(identifier: &'static str) -> Self {
        assert!(
            is_upstream_identifier(identifier.as_bytes()),
            "an identifier begins with a lower-case letter and holds lower-case letters, digits, \
             '_', '-' and '.'"
        );
        Self(identifier)
    }
}

impl fmt::Display for Identifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

/// A share of a whole, from 0 to 100 per cent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Percent(u8);

impl Percent {
    /// `percent` per cent.
    ///
    /// # Panics
    ///
    /// At compile time, in a constant, above 100; at run time otherwise.
    #[must_use]
    pub const fn new(percent: u8) -> Self {
        assert!(percent <= 100, "a share is at most 100 per cent");
        Self(percent)
    }
}

impl fmt::Display for Percent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// Whether `bytes` begin with a lower-case ASCII letter and hold only
/// lower-case ASCII letters, digits, `_`, `-` and `.`.
const fn is_upstream_identifier(bytes: &[u8]) -> bool {
    let [first, ..] = bytes else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    let mut index = 1;
    while index < bytes.len() {
        let byte = bytes[index];
        if !(byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || byte == b'_'
            || byte == b'-'
            || byte == b'.')
        {
            return false;
        }
        index += 1;
    }
    true
}

/// Whether `bytes` are words of lower-case ASCII letters and digits joined
/// by single hyphens: not empty, no hyphen first, last or beside another.
const fn is_kebab(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let mut index = 0;
    let mut after_hyphen = true;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'-' {
            if after_hyphen {
                return false;
            }
            after_hyphen = true;
        } else if byte.is_ascii_lowercase() || byte.is_ascii_digit() {
            after_hyphen = false;
        } else {
            return false;
        }
        index += 1;
    }
    !after_hyphen
}

/// The most numbers a generation has: a major, a minor and a patch level.
const PARTS: usize = 3;

/// A component's state format version (atomos-migrations §2.2): monotone,
/// one to three numbers -- Debian's release `13`, a Kubernetes minor
/// `1.34`, an etcd patch level `3.5.32`.
///
/// Generations are ordered number by number, and a shorter one before the
/// longer ones it begins: `3.5` comes before `3.5.32`, which comes before
/// `3.6`, so that a floor at a patch level (`3.5.32`) compares with the
/// minors a component moves by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation {
    /// The numbers, the unused ones zero: zero sorts before every number,
    /// so a shorter generation comes before every longer one it begins.
    numbers: [u32; PARTS],
    /// How many of `numbers` the generation has.
    length: usize,
}

impl Generation {
    /// The generation of these numbers.
    ///
    /// # Panics
    ///
    /// At compile time, in a constant, for no number or more than three;
    /// at run time otherwise.
    #[must_use]
    pub const fn of(parts: &[u32]) -> Self {
        assert!(
            !parts.is_empty() && parts.len() <= PARTS,
            "a generation is one to three numbers"
        );
        let mut numbers = [0; PARTS];
        let mut index = 0;
        while index < parts.len() {
            numbers[index] = parts[index];
            index += 1;
        }
        Self {
            numbers,
            length: parts.len(),
        }
    }

    /// Its numbers, the major first.
    #[must_use]
    pub fn numbers(&self) -> &[u32] {
        &self.numbers[..self.length]
    }
}

impl fmt::Display for Generation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, number) in self.numbers().iter().enumerate() {
            if index > 0 {
                formatter.write_str(".")?;
            }
            write!(formatter, "{number}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{Generation, Identifier, Name, Percent, is_kebab, is_upstream_identifier};

    /// Verifies: REQ-MIGRATIONS-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_name_is_kebab_case_and_says_itself() {
        // Partition: a word, words, digits; each refused class once.
        for name in ["release", "atomos-release", "s3-store", "v2"] {
            assert!(is_kebab(name.as_bytes()), "{name}");
            assert_eq!(Name::new(name).to_string(), name);
        }
        for name in ["", "-a", "a-", "a--b", "A", "a_b", "a b", "a.b"] {
            assert!(!is_kebab(name.as_bytes()), "{name:?}");
        }
    }

    /// Verifies: REQ-MIGRATIONS-3. Technique: partition. Oracle: specification.
    #[test]
    #[should_panic(expected = "single hyphens")]
    fn a_name_of_another_spelling_does_not_construct() {
        let _ = Name::new(std::hint::black_box("Atomos_Release"));
    }

    /// Verifies: REQ-MIGRATIONS-3. Technique: partition. Oracle: specification.
    #[test]
    fn an_identifier_is_spelled_as_its_upstream_spells_it() {
        // Partition: a table, a qualified resource, a letter; each refused
        // class once -- empty, a digit or a mark first, upper case, a space.
        for identifier in [
            "schema_migrations",
            "certificates.cert-manager.io",
            "a",
            "flyway_schema_history2",
        ] {
            assert_eq!(Identifier::new(identifier).to_string(), identifier);
        }
        for identifier in ["", "2fa", "_x", ".x", "-x", "Schema", "a b", "a/b"] {
            assert!(
                !is_upstream_identifier(identifier.as_bytes()),
                "{identifier:?}"
            );
        }
    }

    /// Verifies: REQ-MIGRATIONS-3. Technique: boundary. Oracle: specification.
    #[test]
    fn a_share_is_said_up_to_the_whole() {
        assert_eq!(Percent::new(0).to_string(), "0");
        assert_eq!(Percent::new(100).to_string(), "100");
    }

    /// Verifies: REQ-MIGRATIONS-3. Technique: boundary. Oracle: specification.
    #[test]
    #[should_panic(expected = "at most 100 per cent")]
    fn a_share_beyond_the_whole_does_not_construct() {
        let _ = Percent::new(std::hint::black_box(101));
    }

    /// Verifies: REQ-MIGRATIONS-3. Technique: partition. Oracle: specification.
    #[test]
    #[should_panic(expected = "an identifier begins with a lower-case letter")]
    fn an_identifier_of_another_spelling_does_not_construct() {
        let _ = Identifier::new(std::hint::black_box("Schema Migrations"));
    }

    /// Verifies: REQ-MIGRATIONS-3. Technique: boundary. Oracle: specification.
    #[test]
    #[should_panic(expected = "one to three numbers")]
    fn a_generation_of_no_number_does_not_construct() {
        let _ = Generation::of(std::hint::black_box(&[]));
    }

    /// Verifies: REQ-MIGRATIONS-3. Technique: boundary. Oracle: specification.
    #[test]
    #[should_panic(expected = "one to three numbers")]
    fn a_generation_of_four_numbers_does_not_construct() {
        let _ = Generation::of(std::hint::black_box(&[1, 2, 3, 4]));
    }

    /// Verifies: REQ-MIGRATIONS-3. Technique: boundary. Oracle: specification.
    #[test]
    fn generations_are_said_with_dots_and_a_floor_sits_between_two_minors() {
        // Boundary: the floor of etcd 3.6 (3.5.32) between the minors 3.5
        // and 3.6 (update-compatibility section 3.1).
        let (minor, floor, next) = (
            Generation::of(&[3, 5]),
            Generation::of(&[3, 5, 32]),
            Generation::of(&[3, 6]),
        );
        assert_eq!(floor.to_string(), "3.5.32");
        assert_eq!(Generation::of(&[13]).to_string(), "13");
        assert!(minor < floor && floor < next);
        assert_eq!(floor.numbers(), [3, 5, 32]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-MIGRATIONS-3. Technique: property. Oracle: relation.
        #[test]
        fn generations_are_ordered_as_their_numbers_are(
            one in proptest::collection::vec(0_u32..4, 1..=3),
            other in proptest::collection::vec(0_u32..4, 1..=3),
        ) {
            // Oracle: lexicographic order of the number sequences, the
            // order a version's parts are compared in.
            let (a, b) = (Generation::of(&one), Generation::of(&other));
            prop_assert_eq!(a.cmp(&b), one.cmp(&other));
            prop_assert_eq!(a == b, one == other);
            prop_assert!(a.numbers() == one.as_slice());
        }
    }
}

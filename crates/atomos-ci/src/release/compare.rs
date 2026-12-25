// SPDX-License-Identifier: Apache-2.0

//! Two builders' lists of sums compared byte for byte (decision 0115, §2):
//! a release is signed only where two independent builders made the same
//! bytes.
//!
//! The comparison is the one way to an [`Agreed`] list: its constructor is
//! private to this module, and the signer takes nothing else
//! ([`crate::release::sign`]). So a list that was not compared, or compared
//! and found to differ, cannot be handed to the key: what is signed is, by
//! construction, the bytes both builders wrote. Where they differ, the
//! refusal names the first artefact, in the order of the names, that is
//! not the same on both sides -- the one `diffoscope` is asked about
//! ([`crate::release::evidence`]) -- or the list that could not be read.

use std::fmt;

use crate::release::sums::{Digest, Entry, Malformed, Sums};

/// Which of the two builders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The builder named first: the release VM's build.
    First,
    /// The builder named second: the independent rebuild.
    Second,
}

impl fmt::Display for Side {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::First => "the first builder",
            Self::Second => "the second builder",
        })
    }
}

/// The list both builders wrote, the same bytes on both sides: the one
/// thing the release key signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agreed {
    sums: Sums,
}

impl Agreed {
    /// The bytes both builders wrote.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        self.sums.bytes()
    }

    /// The artefacts both lists name, each with its SHA-256.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        self.sums.entries()
    }
}

/// Why two lists do not agree: a release that is not signed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Disagreement {
    /// One side's list is not a list of sums.
    #[error("{side}'s SHA256SUMS is not a list of sums")]
    Unread {
        /// Whose.
        side: Side,
        /// Why.
        #[source]
        why: Malformed,
    },
    /// An artefact both name, made to other bytes.
    #[error(
        "{name} differs: the first builder made SHA-256 {first}, the second {second}; it is not reproduced, and nothing is signed"
    )]
    Differs {
        /// The artefact.
        name: String,
        /// Its SHA-256 by the first builder.
        first: Digest,
        /// Its SHA-256 by the second builder.
        second: Digest,
    },
    /// An artefact one side made and the other did not.
    #[error("{name} was made by {side} alone: it is not reproduced, and nothing is signed")]
    Alone {
        /// The artefact.
        name: String,
        /// The side that made it.
        side: Side,
    },
}

impl Disagreement {
    /// The artefact the refusal names, where it names one.
    #[must_use]
    pub fn artefact(&self) -> Option<&str> {
        match self {
            Self::Unread { .. } => None,
            Self::Differs { name, .. } | Self::Alone { name, .. } => Some(name),
        }
    }
}

/// The first builder's list `first` and the second's `second` compared: the
/// list they agree on, or the first difference.
///
/// # Errors
///
/// The first difference, in the order of the names, or the list that is
/// not one.
pub fn compare(first: &[u8], second: &[u8]) -> Result<Agreed, Disagreement> {
    let read = |side, bytes| Sums::read(bytes).map_err(|why| Disagreement::Unread { side, why });
    let first = read(Side::First, first)?;
    let second = read(Side::Second, second)?;
    match first_difference(first.entries(), second.entries()) {
        Some(difference) => Err(difference),
        None => Ok(Agreed { sums: first }),
    }
}

/// The first artefact, in the order of the names, in which two ordered
/// lists differ; none where they are the same.
fn first_difference(first: &[Entry], second: &[Entry]) -> Option<Disagreement> {
    let (mut left, mut right) = (first.iter().peekable(), second.iter().peekable());
    loop {
        match (left.peek(), right.peek()) {
            (None, None) => return None,
            (Some(one), None) => return Some(alone(one, Side::First)),
            (None, Some(other)) => return Some(alone(other, Side::Second)),
            (Some(one), Some(other)) if one.name < other.name => {
                return Some(alone(one, Side::First));
            }
            (Some(one), Some(other)) if other.name < one.name => {
                return Some(alone(other, Side::Second));
            }
            (Some(one), Some(other)) if one.digest != other.digest => {
                return Some(Disagreement::Differs {
                    name: one.name.clone(),
                    first: one.digest.clone(),
                    second: other.digest.clone(),
                });
            }
            (Some(_), Some(_)) => {
                left.next();
                right.next();
            }
        }
    }
}

/// `entry`, made by `side` alone.
fn alone(entry: &Entry, side: Side) -> Disagreement {
    Disagreement::Alone {
        name: entry.name.clone(),
        side,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Strategy, prop, prop_assert, prop_assert_eq};
    use proptest::proptest;

    use super::{Disagreement, Side, compare};
    use crate::release::sums::{Digest, Entry, Malformed, Sums};

    /// An artefact's name: of the characters a name may hold.
    fn names() -> impl Strategy<Value = String> {
        "[A-Za-z0-9_+~][A-Za-z0-9._+~-]{0,20}"
    }

    /// A SHA-256 as a list writes it.
    fn digests() -> impl Strategy<Value = Digest> {
        "[0-9a-f]{64}".prop_map(|text| Digest::of_text(&text).expect("a digest"))
    }

    /// A list of sums, one to six artefacts.
    fn lists() -> impl Strategy<Value = Sums> {
        prop::collection::btree_map(names(), digests(), 1..6).prop_map(|map| {
            let entries: Vec<Entry> = map
                .into_iter()
                .map(|(name, digest)| Entry { name, digest })
                .collect();
            Sums::read(&written(entries)).expect("a list")
        })
    }

    /// `entries` in a list's form: in the order of their names.
    fn written(mut entries: Vec<Entry>) -> Vec<u8> {
        entries.sort();
        entries
            .iter()
            .flat_map(|entry| [entry.digest.as_str(), "  ", &entry.name, "\n"])
            .collect::<String>()
            .into_bytes()
    }

    const A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const B: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    fn list(entries: &[(&str, &str)]) -> Vec<u8> {
        written(
            entries
                .iter()
                .map(|(name, digest)| Entry {
                    name: (*name).to_owned(),
                    digest: Digest::of_text(digest).expect("a digest"),
                })
                .collect(),
        )
    }

    /// Verifies: REQ-SIGN-128. Technique: partition. Oracle: specification (the bytes compared).
    #[test]
    fn two_lists_of_the_same_bytes_agree_and_the_agreement_is_those_bytes() {
        let both = list(&[("atomos.deb", A), ("atomos.cdx.json", B)]);
        let agreed = compare(&both, &both).expect("agreed");
        assert_eq!(agreed.bytes(), both);
        assert_eq!(agreed.entries().len(), 2);
    }

    /// Verifies: REQ-SIGN-128, REQ-SIGN-129. Technique: partition. Oracle: specification.
    #[test]
    fn a_refusal_names_the_first_artefact_that_is_not_reproduced() {
        // Partition of the disagreements, each alone, and the first of two.
        let refused = |first: &[(&str, &str)], second: &[(&str, &str)]| {
            compare(&list(first), &list(second)).expect_err("refused")
        };
        assert_eq!(
            refused(&[("a", A), ("b", A)], &[("a", A), ("b", B)]),
            Disagreement::Differs {
                name: "b".to_owned(),
                first: Digest::of_text(A).expect("a digest"),
                second: Digest::of_text(B).expect("a digest"),
            }
        );
        assert_eq!(
            refused(&[("a", A), ("b", A)], &[("a", A)]).artefact(),
            Some("b")
        );
        assert_eq!(
            refused(&[("a", A)], &[("a", A), ("b", A)]),
            Disagreement::Alone {
                name: "b".to_owned(),
                side: Side::Second
            }
        );
        assert_eq!(
            refused(&[("b", A)], &[("a", A), ("b", A)]),
            Disagreement::Alone {
                name: "a".to_owned(),
                side: Side::Second
            }
        );
        assert_eq!(
            refused(&[("a", A), ("b", A)], &[("b", A)]),
            Disagreement::Alone {
                name: "a".to_owned(),
                side: Side::First
            }
        );
        // Two differences: the first in the order of the names is named.
        assert_eq!(
            refused(&[("a", A), ("c", A)], &[("a", B), ("b", A)]).artefact(),
            Some("a")
        );
        assert_eq!(
            atomos_error::said(&refused(&[("a", A)], &[("a", B)])),
            format!(
                "a differs: the first builder made SHA-256 {A}, the second {B}; it is not reproduced, and nothing is signed"
            )
        );
        assert_eq!(
            atomos_error::said(&refused(&[("a", A)], &[("b", A)])),
            "a was made by the first builder alone: it is not reproduced, and nothing is signed"
        );
    }

    /// Verifies: REQ-SIGN-128. Technique: partition. Oracle: specification.
    #[test]
    fn a_list_that_is_not_one_is_refused_naming_its_builder() {
        let good = list(&[("a", A)]);
        let refused = compare(&good, b"").expect_err("refused");
        assert_eq!(
            refused,
            Disagreement::Unread {
                side: Side::Second,
                why: Malformed::Empty
            }
        );
        assert_eq!(refused.artefact(), None);
        assert_eq!(
            atomos_error::said(&compare(b"x\n", &good).expect_err("refused")),
            "the first builder's SHA256SUMS is not a list of sums: line 1 is not a SHA-256 in \
             lower-case hexadecimal, two spaces and an artefact's file name"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SIGN-128. Technique: property. Oracle: invariant (agreement is byte
        /// equality).
        #[test]
        fn two_lists_agree_exactly_where_they_are_the_same_bytes(
            first in lists(),
            second in lists(),
        ) {
            // Invariant of decision 0115: agreement is byte equality, and
            // what is agreed is the compared bytes.
            let (first, second) = (first.bytes(), second.bytes());
            match compare(&first, &second) {
                Ok(agreed) => {
                    prop_assert_eq!(&first, &second);
                    prop_assert_eq!(agreed.bytes(), first);
                }
                Err(difference) => {
                    prop_assert!(first != second);
                    prop_assert!(difference.artefact().is_some());
                }
            }
        }

        /// Verifies: REQ-SIGN-128, REQ-SIGN-129. Technique: property, metamorphic.
        /// Oracle: relation.
        #[test]
        fn one_byte_changed_in_any_artefact_s_sum_is_refused_naming_that_artefact(
            entries in prop::collection::btree_map(names(), digests(), 1..6),
            pick in 0usize..6,
            position in 0usize..64,
        ) {
            // The same list with one digit of one sum changed
            // is refused, and the refusal names that artefact.
            let entries: Vec<Entry> = entries
                .into_iter()
                .map(|(name, digest)| Entry { name, digest })
                .collect();
            let original = written(entries.clone());
            let mut changed = entries;
            let index = pick % changed.len();
            let mut digits = changed[index].digest.as_str().as_bytes().to_vec();
            digits[position] = if digits[position] == b'0' { b'1' } else { b'0' };
            changed[index].digest =
                Digest::of_text(std::str::from_utf8(&digits).expect("ASCII")).expect("a digest");
            let name = changed[index].name.clone();
            let changed = written(changed);
            let refused = compare(&original, &changed).expect_err("refused");
            prop_assert_eq!(refused.artefact(), Some(name.as_str()));
            let refused = compare(&changed, &original).expect_err("refused");
            prop_assert_eq!(refused.artefact(), Some(name.as_str()));
        }

        /// Verifies: REQ-SIGN-128, REQ-SIGN-129. Technique: property, metamorphic.
        /// Oracle: relation.
        #[test]
        fn an_artefact_missing_on_one_side_is_refused_naming_it_and_the_side_that_made_it(
            list in lists().prop_filter("two artefacts at least", |list| list.entries().len() > 1),
            pick in 0usize..6,
        ) {
            let entries = list.entries().to_vec();
            let index = pick % entries.len();
            let mut fewer = entries.clone();
            let gone = fewer.remove(index);
            let fewer = written(fewer);
            prop_assert_eq!(
                compare(&list.bytes(), &fewer),
                Err(Disagreement::Alone { name: gone.name.clone(), side: Side::First })
            );
            prop_assert_eq!(
                compare(&fewer, &list.bytes()),
                Err(Disagreement::Alone { name: gone.name, side: Side::Second })
            );
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Two lists of named values compared, each in the order of its names: the
//! first name where they differ, a name both hold of other values or a
//! name one holds alone -- one walk of both lists side by side, as a merge
//! of two sorted runs walks them, never a table.
//!
//! The one comparison of two builds' results (decision 0115 as amended
//! 2026-12-24; the owner's D-20261225-0413-5): `release compare`'s two
//! lists of sums, a recipe's two builds by the variations harness, and an
//! image built twice -- each lists what it compares by name, and this says
//! where the lists part.

/// Which of the two lists compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The list given first.
    First,
    /// The list given second.
    Second,
}

/// The first place, in the order of the names, where two lists differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unlike<'a, N, V> {
    /// A name both lists hold, of other values.
    Differs {
        /// The name.
        name: &'a N,
        /// Its value in the first list.
        first: &'a V,
        /// Its value in the second.
        second: &'a V,
    },
    /// A name one list holds and the other does not.
    Alone {
        /// The name.
        name: &'a N,
        /// Its value, in the list that holds it.
        value: &'a V,
        /// The list that holds it.
        side: Side,
    },
}

impl<N, V> Unlike<'_, N, V> {
    /// The name where the lists part.
    #[must_use]
    pub fn name(&self) -> &N {
        match self {
            Self::Differs { name, .. } | Self::Alone { name, .. } => name,
        }
    }
}

/// The first name, in their order, where `first` and `second` differ: each
/// a list of names and their values in the order of the names, no name
/// twice. None where both hold the same names of the same values.
///
/// ```
/// use atomos_diff::{Side, Unlike, first_unlike};
///
/// fn pairs<'a>(list: &'a [(&'static str, u32)]) -> impl Iterator<Item = (&'a &'static str, &'a u32)> {
///     list.iter().map(|(name, value)| (name, value))
/// }
///
/// let first = [("a", 1), ("b", 2), ("c", 3)];
/// let second = [("a", 1), ("b", 5), ("c", 3)];
/// assert_eq!(
///     first_unlike(pairs(&first), pairs(&second)),
///     Some(Unlike::Differs { name: &"b", first: &2, second: &5 })
/// );
/// assert_eq!(
///     first_unlike(pairs(&first), pairs(&first[..2])),
///     Some(Unlike::Alone { name: &"c", value: &3, side: Side::First })
/// );
/// assert_eq!(first_unlike(pairs(&first), pairs(&first)), None);
/// ```
#[must_use]
pub fn first_unlike<'a, N: Ord, V: PartialEq>(
    first: impl IntoIterator<Item = (&'a N, &'a V)>,
    second: impl IntoIterator<Item = (&'a N, &'a V)>,
) -> Option<Unlike<'a, N, V>> {
    let (mut left, mut right) = (first.into_iter().peekable(), second.into_iter().peekable());
    loop {
        match (left.peek().copied(), right.peek().copied()) {
            (None, None) => return None,
            (Some((name, value)), None) => return Some(alone(name, value, Side::First)),
            (None, Some((name, value))) => return Some(alone(name, value, Side::Second)),
            (Some((one, value)), Some((other, _))) if one < other => {
                return Some(alone(one, value, Side::First));
            }
            (Some((one, _)), Some((other, value))) if other < one => {
                return Some(alone(other, value, Side::Second));
            }
            (Some((name, one)), Some((_, other))) if one != other => {
                return Some(Unlike::Differs {
                    name,
                    first: one,
                    second: other,
                });
            }
            (Some(_), Some(_)) => {
                left.next();
                right.next();
            }
        }
    }
}

/// `name` of `value`, held by `side` alone.
fn alone<'a, N, V>(name: &'a N, value: &'a V, side: Side) -> Unlike<'a, N, V> {
    Unlike::Alone { name, value, side }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Side, Unlike, first_unlike};

    /// Verifies: REQ-BUILD-725. Technique: partition -- a value changed,
    /// a name held by either list alone, a name of one list before the
    /// other's, two differences, and none. Oracle: the merge of two sorted
    /// runs: the first name in order where the lists part is named, and
    /// which list holds it.
    #[test]
    fn the_first_name_where_two_lists_part_is_named() {
        let unlike = |first: &[(u8, char)], second: &[(u8, char)]| -> Option<(u8, String)> {
            first_unlike(
                first.iter().map(|(name, value)| (name, value)),
                second.iter().map(|(name, value)| (name, value)),
            )
            .map(|unlike| {
                let said = match unlike {
                    Unlike::Differs { first, second, .. } => format!("{first}->{second}"),
                    Unlike::Alone { value, side, .. } => format!("{value} {side:?}"),
                };
                (*unlike.name(), said)
            })
        };
        assert_eq!(unlike(&[], &[]), None);
        assert_eq!(unlike(&[(1, 'a')], &[(1, 'a')]), None);
        assert_eq!(
            unlike(&[(1, 'a')], &[(1, 'b')]),
            Some((1, "a->b".to_owned()))
        );
        assert_eq!(unlike(&[(1, 'a')], &[]), Some((1, "a First".to_owned())));
        assert_eq!(unlike(&[], &[(1, 'a')]), Some((1, "a Second".to_owned())));
        assert_eq!(
            unlike(&[(2, 'a')], &[(1, 'z'), (2, 'a')]),
            Some((1, "z Second".to_owned()))
        );
        assert_eq!(
            unlike(&[(1, 'z'), (2, 'a')], &[(2, 'a')]),
            Some((1, "z First".to_owned()))
        );
        assert_eq!(
            unlike(&[(1, 'a'), (3, 'c')], &[(1, 'b'), (2, 'b')]),
            Some((1, "a->b".to_owned()))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BUILD-725. Technique: property -- any two maps.
        /// Oracle: the maps themselves: no difference exactly where they
        /// are equal, and otherwise the first name, in order, whose value
        /// in one is not its value in the other.
        #[test]
        fn two_lists_part_exactly_at_their_first_unequal_name(
            first in prop::collection::btree_map(0u8..16, 0u8..3, 0..8),
            second in prop::collection::btree_map(0u8..16, 0u8..3, 0..8),
        ) {
            let found = first_unlike(&first, &second);
            let names: std::collections::BTreeSet<&u8> = first.keys().chain(second.keys()).collect();
            let expected = names.into_iter().find(|name| first.get(name) != second.get(name));
            prop_assert_eq!(found.map(|unlike| *unlike.name()), expected.copied());
            match found {
                Some(Unlike::Differs { name, first: one, second: other }) => {
                    prop_assert_eq!(first.get(name), Some(one));
                    prop_assert_eq!(second.get(name), Some(other));
                }
                Some(Unlike::Alone { name, value, side: Side::First }) => {
                    prop_assert_eq!(first.get(name), Some(value));
                    prop_assert!(!second.contains_key(name));
                }
                Some(Unlike::Alone { name, value, side: Side::Second }) => {
                    prop_assert_eq!(second.get(name), Some(value));
                    prop_assert!(!first.contains_key(name));
                }
                None => prop_assert_eq!(&first, &second),
            }
        }
    }
}

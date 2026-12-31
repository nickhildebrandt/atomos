// SPDX-License-Identifier: Apache-2.0

//! The agreement of two coders who put the same items into categories:
//! the share they agree on, the share they would agree on by chance, and
//! Cohen's kappa between them.
//!
//! **Cohen's kappa** (Cohen, *Educational and Psychological Measurement*
//! 20(1), 1960) is the agreement beyond chance, as a share of what lies
//! beyond chance: `(p_o - p_e) / (1 - p_e)`, where `p_o` is the share of
//! the items both coders put into one category and `p_e` the share two
//! coders who kept each one's own frequencies but chose independently
//! would: the sum over the categories of the product of the two coders'
//! shares of it. It is one where they agree on every item, nought where
//! they agree as often as chance would, and below nought where less.
//!
//! **Its standard error** is Cohen's own large-sample approximation,
//! `sqrt(p_o (1 - p_o) / (n (1 - p_e)^2))` over `n` items (Cohen, 1960,
//! equation 9): the spread of `p_o` as a binomial share, scaled as kappa
//! scales it. It says how far a kappa of fifty items may lie from the
//! coders' agreement over every item they could code. It leaves out the
//! spread of `p_e` itself, which the asymptotic error of Fleiss, Cohen and
//! Everitt (*Psychological Bulletin* 72(5), 1969) takes in; where the two
//! coders' frequencies are alike, as in a second coding, that error is
//! smaller, so Cohen's is the conservative of the two.
//!
//! Where every item of both coders lies in one category, chance agrees on
//! every item, and kappa, a share of nothing, is undefined: none.

use std::collections::BTreeMap;

use crate::Refused;

/// What two coders' categories of the same items agree on.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Agreement {
    /// How many items both coded.
    items: usize,
    /// The share of the items both put into one category, `p_o`.
    observed: f64,
    /// The share they would agree on by chance, `p_e`.
    by_chance: f64,
}

impl Agreement {
    /// The agreement of the pairs `pairs`, each an item's category by the
    /// first coder and by the second; refused for no item.
    ///
    /// # Errors
    ///
    /// [`Refused::Empty`] where `pairs` is empty.
    pub fn of<T: Ord>(pairs: &[(T, T)]) -> Result<Self, Refused> {
        if pairs.is_empty() {
            return Err(Refused::Empty);
        }
        let items = pairs.len();
        let mut first: BTreeMap<&T, usize> = BTreeMap::new();
        let mut second: BTreeMap<&T, usize> = BTreeMap::new();
        let mut agreed = 0_usize;
        for (one, other) in pairs {
            *first.entry(one).or_default() += 1;
            *second.entry(other).or_default() += 1;
            agreed += usize::from(one == other);
        }
        let share = |count: usize| counted(count) / counted(items);
        let by_chance = first
            .iter()
            .map(|(category, count)| {
                share(*count) * share(second.get(category).copied().unwrap_or(0))
            })
            .sum();
        Ok(Self {
            items,
            observed: share(agreed),
            by_chance,
        })
    }

    /// How many items both coded.
    #[must_use]
    pub fn items(&self) -> usize {
        self.items
    }

    /// The share of the items both put into one category, `p_o`.
    #[must_use]
    pub fn observed(&self) -> f64 {
        self.observed
    }

    /// The share two coders of the same frequencies would agree on by
    /// chance, `p_e`.
    #[must_use]
    pub fn by_chance(&self) -> f64 {
        self.by_chance
    }

    /// Cohen's kappa, `(p_o - p_e) / (1 - p_e)`; none where chance agrees
    /// on every item.
    #[must_use]
    pub fn kappa(&self) -> Option<f64> {
        let beyond = 1.0 - self.by_chance;
        (beyond > f64::EPSILON).then_some((self.observed - self.by_chance) / beyond)
    }

    /// Kappa's standard error by Cohen's approximation,
    /// `sqrt(p_o (1 - p_o) / (n (1 - p_e)^2))`; none where kappa is none.
    #[must_use]
    pub fn standard_error(&self) -> Option<f64> {
        self.kappa()?;
        let beyond = 1.0 - self.by_chance;
        Some(
            (self.observed * (1.0 - self.observed) / (counted(self.items) * beyond * beyond))
                .sqrt(),
        )
    }
}

/// A count of items as a double, exact: every count of items held in
/// memory lies far below 2^53, where a double holds every integer.
fn counted(count: usize) -> f64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a count of items held in memory, far below 2^53, where a double holds every \
                  integer"
    )]
    let counted = count as f64;
    counted
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::Agreement;
    use crate::Refused;

    /// `value` and `expected` equal within a millionth.
    fn near(value: Option<f64>, expected: f64) -> bool {
        value.is_some_and(|value| (value - expected).abs() < 1e-6)
    }

    /// Verifies: REQ-CI-6234. Technique: partition -- two categories,
    /// counted by hand: of fifty items, twenty agreed yes, fifteen agreed
    /// no, five and ten apart. Oracle: specification (Cohen, 1960): `p_o`
    /// 0.7, `p_e` 0.5 * 0.6 + 0.5 * 0.4 = 0.5, kappa 0.4, its standard
    /// error sqrt(0.7 * 0.3 / (50 * 0.25)).
    #[test]
    fn two_coders_of_fifty_items_agree_as_counted_by_hand() {
        let pairs: Vec<(&str, &str)> = [
            (("yes", "yes"), 20),
            (("yes", "no"), 5),
            (("no", "yes"), 10),
            (("no", "no"), 15),
        ]
        .into_iter()
        .flat_map(|(pair, count)| std::iter::repeat_n(pair, count))
        .collect();
        let agreement = Agreement::of(&pairs).expect("fifty items");
        assert_eq!(agreement.items(), 50);
        assert!(near(Some(agreement.observed()), 0.7));
        assert!(near(Some(agreement.by_chance()), 0.5));
        assert!(near(agreement.kappa(), 0.4));
        assert!(near(agreement.standard_error(), (0.21_f64 / 12.5).sqrt()));
    }

    /// Verifies: REQ-CI-6234. Technique: partition -- no item; every item
    /// of both coders in one category; a category only one coder used;
    /// agreement below chance. Oracle: specification.
    #[test]
    fn no_item_is_refused_and_one_category_everywhere_has_no_kappa() {
        assert_eq!(Agreement::of::<u8>(&[]), Err(Refused::Empty));
        let one = Agreement::of(&[("a", "a"), ("a", "a")]).expect("two items");
        assert!(near(Some(one.observed()), 1.0));
        assert_eq!((one.kappa(), one.standard_error()), (None, None));
        // The second coder's `c` is no category of the first's: it adds
        // nothing to chance.
        let apart = Agreement::of(&[("a", "a"), ("b", "c")]).expect("two items");
        assert!(near(Some(apart.by_chance()), 0.25));
        assert!(near(apart.kappa(), (0.5 - 0.25) / 0.75));
        // Always apart, each coder's two categories half and half.
        let crossed = Agreement::of(&[("a", "b"), ("b", "a")]).expect("two items");
        assert!(near(crossed.kappa(), -1.0));
        assert!(near(crossed.standard_error(), 0.0));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6234. Technique: property. Oracle: relation --
        /// kappa is the same with the coders swapped and with the
        /// categories renamed, one where both agree on every item of two
        /// categories or more, and at most one.
        #[test]
        fn kappa_is_symmetric_unchanged_by_names_and_one_at_full_agreement(
            pairs in proptest::collection::vec((0_u8..4, 0_u8..4), 1..60),
        ) {
            let agreement = Agreement::of(&pairs).expect("an item");
            let swapped: Vec<(u8, u8)> = pairs.iter().map(|(one, other)| (*other, *one)).collect();
            let renamed: Vec<(u8, u8)> =
                pairs.iter().map(|(one, other)| (3 - *one, 3 - *other)).collect();
            for other in [Agreement::of(&swapped), Agreement::of(&renamed)] {
                let other = other.expect("an item");
                prop_assert_eq!(agreement.kappa().is_some(), other.kappa().is_some());
                if let (Some(kappa), Some(again)) = (agreement.kappa(), other.kappa()) {
                    prop_assert!((kappa - again).abs() < 1e-9);
                }
            }
            if let Some(kappa) = agreement.kappa() {
                prop_assert!(kappa <= 1.0 + 1e-9);
            }
            let same: Vec<(u8, u8)> = pairs.iter().map(|(one, _)| (*one, *one)).collect();
            let full = Agreement::of(&same).expect("an item");
            let categories = same.iter().map(|(one, _)| *one).collect::<std::collections::BTreeSet<_>>();
            prop_assert_eq!(full.kappa().is_some(), categories.len() > 1);
            if let Some(kappa) = full.kappa() {
                prop_assert!((kappa - 1.0).abs() < 1e-9);
            }
        }
    }
}

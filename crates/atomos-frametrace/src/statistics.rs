// SPDX-License-Identifier: Apache-2.0

//! The order statistics the harness says its measures in, and the
//! confidence a percentile of a sample carries.
//!
//! A percentile is the nearest rank's ([`quantile`]): of `n` values in
//! order, the `ceil(n * q)`-th, so that it is always one of the values
//! measured, never one interpolated between two -- what a gate holds a
//! budget to was seen.
//!
//! A percentile of a sample is not the distribution's: input to latch is
//! sixty inputs at random phases, and their 95th percentile moves from one
//! batch to the next. Its confidence interval ([`interval`]) is
//! distribution-free -- order statistics chosen by the binomial
//! distribution of how many values fall below the true quantile (David and
//! Nagaraja, *Order Statistics*, section 7.1) -- so it assumes nothing of
//! the latencies' shape, which is a refresh's uniform phase over a
//! compositor's own delays. Where the sample is too small for a bound at
//! the confidence asked, that side has none.
//!
//! A median held to a bound over runs taken one after the other is decided
//! by CONTRIBUTING §5d rule 45's sign test ([`decided`]): from
//! [`FIRST_LOOK`] runs on, after each, where that look's 99 % interval of
//! the median lies wholly on one side of the bound; where it holds the
//! bound, by more runs, up to [`MOST_RUNS`], whose median decides.

/// The value at `per_mille` thousandths of `values` by the nearest rank:
/// the `ceil(n * per_mille / 1000)`-th smallest, the smallest for 0 and the
/// largest for 1000 or more. None of nothing.
#[must_use]
pub fn quantile(values: &[i64], per_mille: u32) -> Option<i64> {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    quantile_of_sorted(&sorted, per_mille)
}

/// [`quantile`] of values already in order.
fn quantile_of_sorted(sorted: &[i64], per_mille: u32) -> Option<i64> {
    let count = sorted.len();
    let rank = (count * per_mille.min(1000) as usize).div_ceil(1000).max(1);
    sorted.get(rank - 1).copied()
}

/// The median by the nearest rank: the lower of the two middle values of
/// an even count.
#[must_use]
pub fn median(values: &[i64]) -> Option<i64> {
    quantile(values, 500)
}

/// A percentile of a sample, with its distribution-free confidence
/// interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Estimate {
    /// The sample's own percentile.
    pub point: i64,
    /// The bound below which the distribution's percentile lies with at
    /// most half the remaining probability; none where the sample is too
    /// small for one.
    pub lower: Option<i64>,
    /// The bound above it, likewise.
    pub upper: Option<i64>,
}

/// How a measured percentile stands against a budget, at the confidence
/// its interval was made with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Within it, and so is the interval's upper bound.
    Within,
    /// Within it, but the upper bound is above it or there is none: another
    /// sample could fail.
    WithinNarrowly,
    /// Above it, but the lower bound is not: another sample could pass.
    AboveNarrowly,
    /// Above it, and so is the lower bound.
    Above,
}

impl Estimate {
    /// How it stands against `budget`.
    #[must_use]
    pub fn against(&self, budget: i64) -> Standing {
        if self.point <= budget {
            if self.upper.is_some_and(|upper| upper <= budget) {
                Standing::Within
            } else {
                Standing::WithinNarrowly
            }
        } else if self.lower.is_some_and(|lower| lower > budget) {
            Standing::Above
        } else {
            Standing::AboveNarrowly
        }
    }
}

impl Standing {
    /// Whether the percentile is within its budget.
    #[must_use]
    pub const fn holds(self) -> bool {
        matches!(self, Self::Within | Self::WithinNarrowly)
    }

    /// The word it is said with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Within => "within",
            Self::WithinNarrowly => "within, not decisively",
            Self::AboveNarrowly => "above, not decisively",
            Self::Above => "above",
        }
    }
}

/// The percentile `per_mille` of `values` with its confidence interval at
/// `confidence_per_mille` (950 for 95 %): order statistics `l` and `u`
/// such that the distribution's percentile lies between the `l`-th and
/// `u`-th smallest value with at least that probability, `l` the largest
/// and `u` the smallest that keep half of what remains on each side. None
/// of nothing, or for a percentile of 0 or 1000, which is a sample's
/// extreme and has no interval of this kind.
#[must_use]
pub fn interval(values: &[i64], per_mille: u32, confidence_per_mille: u32) -> Option<Estimate> {
    if !(1..1000).contains(&per_mille) {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let point = quantile_of_sorted(&sorted, per_mille)?;
    let count = sorted.len();
    let tail = f64::from(1000 - confidence_per_mille.min(1000)) / 2000.0;
    // `below[k]`: the probability that at most k of the count values fall
    // below the true quantile.
    let below = cumulative(count, f64::from(per_mille) / 1000.0);
    // The l-th value is at or below the quantile where at least l values
    // are: P(B >= l) = 1 - below[l - 1]. The largest l with below[l - 1]
    // at most the tail.
    let lower = (1..=count)
        .rev()
        .find(|&l| below[l - 1] <= tail)
        .map(|l| sorted[l - 1]);
    // The u-th value is above it where at most u - 1 are: the smallest u
    // with below[u - 1] at least one less the tail.
    let upper = (1..=count)
        .find(|&u| below[u - 1] >= 1.0 - tail)
        .map(|u| sorted[u - 1]);
    Some(Estimate {
        point,
        lower,
        upper,
    })
}

/// The runs rule 45's sign test takes before its first look: the fewest
/// whose 99 % interval of the median leaves two runs out on each side, so
/// that two runs a load moved never decide.
pub const FIRST_LOOK: usize = 15;

/// The runs after which rule 45's sign test lets the median decide where
/// every look's interval held the bound.
pub const MOST_RUNS: usize = 45;

/// The confidence of each look's interval, in thousandths: of up to 31
/// looks, the chance that one decides wrongly is above one look's 1 in 200
/// a side and below the looks' sum, 9 % a side (rule 45).
pub const LOOK_CONFIDENCE: u32 = 990;

/// What decided a median against its bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decided {
    /// A look's interval, wholly on one side of the bound.
    Interval,
    /// The median of the most runs, every look's interval having held the
    /// bound: decided as a coin would at the bound itself.
    Median,
}

/// A median decided against its bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    /// The median of the runs, with its interval at [`LOOK_CONFIDENCE`].
    pub estimate: Estimate,
    /// Whether the median is within the bound: at most it.
    pub holds: bool,
    /// What decided it.
    pub by: Decided,
}

/// The decision rule 45's sign test makes of `values`, runs in the order
/// they were taken, against `bound`, an upper one: none before `first`
/// runs; then, where the 99 % interval of their median lies at the bound
/// or below it, within, wholly above it, beyond; where the interval holds
/// the bound, none -- runs a load moved apart, or a median at the bound --
/// until `most` runs, whose median decides. [`FIRST_LOOK`] and
/// [`MOST_RUNS`] are rule 45's `first` and `most`.
#[must_use]
pub fn decided(values: &[i64], bound: i64, (first, most): (usize, usize)) -> Option<Decision> {
    if values.len() < first.max(1) {
        return None;
    }
    let estimate = interval(values, 500, LOOK_CONFIDENCE)?;
    let standing = estimate.against(bound);
    let by = match standing {
        Standing::Within | Standing::Above => Decided::Interval,
        Standing::WithinNarrowly | Standing::AboveNarrowly if values.len() >= most => {
            Decided::Median
        }
        Standing::WithinNarrowly | Standing::AboveNarrowly => return None,
    };
    Some(Decision {
        estimate,
        holds: standing.holds(),
        by,
    })
}

/// The binomial distribution's cumulative probabilities for `count` draws
/// of probability `probability`: element `k` is the probability of at
/// most `k`. Computed in logarithms, which hold where the terms themselves
/// would be below the smallest double.
#[expect(
    clippy::cast_precision_loss,
    reason = "a sample's size is far below 2^52, where a double counts every integer"
)]
fn cumulative(count: usize, probability: f64) -> Vec<f64> {
    let odds = probability.ln() - (1.0 - probability).ln();
    let mut logarithm = count as f64 * (1.0 - probability).ln();
    let mut sum = 0.0;
    let mut cumulative = Vec::with_capacity(count + 1);
    for k in 0..=count {
        sum += logarithm.exp();
        cumulative.push(sum.min(1.0));
        logarithm += ((count - k) as f64).ln() - ((k + 1) as f64).ln() + odds;
    }
    cumulative
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};
    use proptest::sample::SizeRange;

    use super::{
        Decided, Estimate, FIRST_LOOK, LOOK_CONFIDENCE, MOST_RUNS, Standing, cumulative, decided,
        interval, median, quantile,
    };

    #[test]
    fn a_percentile_is_the_nearest_rank_s_value() {
        let values = [50, 10, 40, 20, 30];
        assert_eq!(quantile(&values, 0), Some(10));
        assert_eq!(quantile(&values, 200), Some(10));
        assert_eq!(quantile(&values, 201), Some(20));
        assert_eq!(quantile(&values, 500), Some(30));
        assert_eq!(quantile(&values, 950), Some(50));
        assert_eq!(quantile(&values, 5000), Some(50));
        assert_eq!(median(&[4, 1, 3, 2]), Some(2));
        assert_eq!(quantile(&[], 500), None);
    }

    #[test]
    fn the_interval_of_sixty_values_brackets_their_ninety_fifth_percentile() {
        let values: Vec<i64> = (1..=60).collect();
        let estimate = interval(&values, 950, 950).expect("an estimate");
        assert_eq!(estimate.point, 57);
        // With sixty values, the 95th percentile's lower bound is the 53rd
        // value; no value is above it with 97.5 % probability, so there is
        // no upper bound.
        assert_eq!(estimate.lower, Some(53));
        assert_eq!(estimate.upper, None);
        let many: Vec<i64> = (1..=1000).collect();
        let estimate = interval(&many, 950, 950).expect("an estimate");
        assert_eq!((estimate.lower, estimate.upper), (Some(936), Some(964)));
        let median = interval(&many, 500, 950).expect("an estimate");
        assert_eq!(
            (median.lower, median.point, median.upper),
            (Some(469), 500, Some(532))
        );
    }

    #[test]
    fn an_extreme_percentile_or_nothing_has_no_interval() {
        assert_eq!(interval(&[1, 2, 3], 0, 950), None);
        assert_eq!(interval(&[1, 2, 3], 1000, 950), None);
        assert_eq!(interval(&[], 500, 950), None);
    }

    #[test]
    fn a_standing_says_whether_another_sample_could_decide_otherwise() {
        let estimate = Estimate {
            point: 10,
            lower: Some(8),
            upper: Some(12),
        };
        assert_eq!(estimate.against(12), Standing::Within);
        assert_eq!(estimate.against(11), Standing::WithinNarrowly);
        assert_eq!(estimate.against(9), Standing::AboveNarrowly);
        assert_eq!(estimate.against(7), Standing::Above);
        let open = Estimate {
            point: 10,
            lower: None,
            upper: None,
        };
        assert_eq!(open.against(100), Standing::WithinNarrowly);
        assert_eq!(open.against(1), Standing::AboveNarrowly);
        let words: Vec<(&str, bool)> = [
            Standing::Within,
            Standing::WithinNarrowly,
            Standing::AboveNarrowly,
            Standing::Above,
        ]
        .iter()
        .map(|standing| (standing.word(), standing.holds()))
        .collect();
        assert_eq!(
            words,
            [
                ("within", true),
                ("within, not decisively", true),
                ("above, not decisively", false),
                ("above", false),
            ]
        );
    }

    #[test]
    fn the_binomial_distribution_sums_to_one_where_its_terms_underflow() {
        // 0.05^2000 is far below the smallest double.
        let cumulative = cumulative(2000, 0.95);
        assert!(
            (cumulative[2000] - 1.0).abs() < 1e-9,
            "{}",
            cumulative[2000]
        );
        assert!(cumulative[1800] < 1e-12);
        let small = super::cumulative(2, 0.5);
        assert!((small[0] - 0.25).abs() < 1e-12 && (small[1] - 0.75).abs() < 1e-12);
    }

    /// Verifies: CONTRIBUTING §5d rule 45's sign test. Technique: boundary
    /// (the interval at the bound, one run past it, holding it; too few
    /// runs; the most runs). Oracle: specification -- the binomial
    /// distribution's order statistics of fifteen and forty-five runs: the
    /// third least to the third most of fifteen, the fourteenth of
    /// forty-five, 99.3 % each.
    #[test]
    fn a_median_is_decided_once_its_interval_leaves_the_bound() {
        let rule = (FIRST_LOOK, MOST_RUNS);
        let with = |few: &[i64], rest: i64| -> Vec<i64> {
            few.iter()
                .copied()
                .chain(std::iter::repeat(rest))
                .take(FIRST_LOOK)
                .collect()
        };
        // The most two may lie above the bound: the third most decides, at
        // the bound itself within.
        let within = with(&[150, 140, 100], 90);
        let decision = decided(&within, 100, rule).expect("decided");
        assert_eq!(
            (decision.holds, decision.by, decision.estimate.upper),
            (true, Decided::Interval, Some(100))
        );
        assert_eq!(decided(&with(&[150, 140, 101], 90), 100, rule), None);
        // And the least two below it: the third least decides beyond.
        let beyond = with(&[50, 60, 101], 130);
        let decision = decided(&beyond, 100, rule).expect("decided");
        assert_eq!(
            (decision.holds, decision.by, decision.estimate.lower),
            (false, Decided::Interval, Some(101))
        );
        // Fourteen runs, however far from the bound, decide nothing.
        assert_eq!(decided(&[1; FIRST_LOOK - 1], 100, rule), None);
        assert_eq!(decided(&[], 100, (0, 0)), None);
        // Runs a load moved apart hold the bound in every look until the
        // most, whose median decides as a coin would.
        let apart: Vec<i64> = (0..MOST_RUNS)
            .map(|run| if run % 2 == 0 { 80 } else { 120 })
            .collect();
        assert_eq!(decided(&apart[..MOST_RUNS - 1], 100, rule), None);
        let decision = decided(&apart, 100, rule).expect("decided");
        assert_eq!(
            (decision.holds, decision.by, decision.estimate.point),
            (true, Decided::Median, 80)
        );
        let higher: Vec<i64> = apart.iter().map(|value| 210 - value).collect();
        let decision = decided(&higher, 100, rule).expect("decided");
        assert_eq!(
            (decision.holds, decision.by, decision.estimate.point),
            (false, Decided::Median, 130)
        );
        // The interval's ranks the rule names.
        let ranks: Vec<i64> = (1..=45).collect();
        let estimate = interval(&ranks, 500, LOOK_CONFIDENCE).expect("an estimate");
        assert_eq!((estimate.lower, estimate.upper), (Some(14), Some(32)));
        let estimate = interval(&ranks[..15], 500, LOOK_CONFIDENCE).expect("an estimate");
        assert_eq!((estimate.lower, estimate.upper), (Some(3), Some(13)));
    }

    fn sizes() -> SizeRange {
        SizeRange::from(1..200)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_percentile_is_a_value_and_grows_with_its_rank(
            values in proptest::collection::vec(-1_000_000_i64..1_000_000, sizes()),
            first in 0_u32..1000,
            second in 0_u32..1000,
        ) {
            let (low, high) = (first.min(second), first.max(second));
            let at_low = quantile(&values, low);
            let at_high = quantile(&values, high);
            prop_assert!(at_low <= at_high);
            prop_assert!(at_low.is_some_and(|value| values.contains(&value)));
            let mut reversed = values.clone();
            reversed.reverse();
            prop_assert_eq!(quantile(&reversed, low), at_low);
        }

        #[test]
        fn the_interval_holds_its_point_and_covers_at_its_confidence(
            count in 1_i64..400,
            per_mille in 1_u32..1000,
        ) {
            // Distinct values 1..=count: each bound is its own rank.
            let values: Vec<i64> = (1..=count).rev().collect();
            let estimate = interval(&values, per_mille, 950);
            prop_assert!(estimate.is_some());
            let Some(estimate) = estimate else { return Ok(()) };
            prop_assert!(estimate.lower.is_none_or(|lower| lower <= estimate.point));
            prop_assert!(estimate.upper.is_none_or(|upper| upper >= estimate.point));
            let below = cumulative(values.len(), f64::from(per_mille) / 1000.0);
            let rank = |value: i64| usize::try_from(value).unwrap_or(0);
            let lower = estimate.lower.map_or(0, rank);
            let upper = estimate.upper.map_or(values.len() + 1, rank);
            // The interval's own probability is at least the confidence
            // asked, an open side counted as the sample's end.
            let at_most = |k: usize| if k == 0 { 0.0 } else { below.get(k - 1).copied().unwrap_or(1.0) };
            prop_assert!(at_most(upper) - at_most(lower) >= 0.95 - 1e-9);
        }
    }
}

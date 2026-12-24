// SPDX-License-Identifier: Apache-2.0

//! How two versions' times are compared: the shift between them in the
//! logarithm of time, estimated by Hodges and Lehmann and bounded by the
//! exact distribution-free confidence interval of the Wilcoxon-Mann-Whitney
//! test (Hodges and Lehmann, 1963; Bauer, 1972; Hollander and Wolfe,
//! *Nonparametric Statistical Methods*, §4.3), the A/B regression of
//! decision 0279, section 4.
//!
//! Why these, and not a ratio of medians with a bootstrap interval (the
//! research's first design, performance-2026-12 §10), and not the
//! sequential judgement a latency is held to ([`crate::BudgetSequence`]):
//!
//! - **Few runs.** A gate affords five runs a version of a build that
//!   takes minutes. A bootstrap interval from five values is known to
//!   cover less than it claims; the Mann-Whitney interval's coverage is
//!   exact for any continuous distribution and any number of runs, and
//!   needs no random numbers, so that the same times give the same verdict.
//!   A confidence sequence pays for holding at every sample with width:
//!   at a dozen runs it decides later than this interval does
//!   (measurement 0344).
//! - **Skew and outliers.** A build's time on a shared machine has a long
//!   right tail -- one warm build of four took 46 % longer (the research's
//!   §1) -- and the estimate is the median of every pairwise difference,
//!   which one stray run moves by one rank, not by its size.
//! - **Ratios.** Times are compared in their logarithm, so that the shift
//!   is a factor, the same for a two-second build as for a two-minute one,
//!   and a run's noise, which grows with its length, is the same on that
//!   scale (measurement 0074 found tests' times log-normal too).
//!
//! Five runs a version are the fewest for which a confidence of 99 % can
//! be had at all: of the 252 ways ten runs can fall into two groups of
//! five, the most extreme two (every run of one version slower than every
//! run of the other) are 0.8 % -- the interval is then the range of the
//! 25 differences. [`interval`] says the confidence it attains: at least
//! the one asked, where the runs are enough for it, and the most they give
//! where they are not.
//!
//! **The verdict has four outcomes, not three.** An interval wholly beyond
//! the least change that counts is `slower` or `faster`; one wholly within
//! it is `same`, an equivalence shown (two one-sided tests, Schuirmann,
//! 1987); and one that reaches past it, a change of that size neither
//! shown nor ruled out, is `undecided` -- never `same`, which it would be
//! read as.

use crate::{Level, Refused, Sample};

/// The comparison of a candidate's times with the release before's.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Shift {
    /// The estimated factor, candidate over before: 1.05 is five per cent
    /// slower.
    pub factor: f64,
    /// The interval's bounds on the factor, low and high.
    pub low: f64,
    /// The high bound.
    pub high: f64,
    /// The confidence the interval attains, at least the one asked unless
    /// the runs are too few for it, in which case it is the most they give.
    pub confidence: f64,
}

/// What a comparison says, against the least change that counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The whole interval is above the least change that counts: the
    /// candidate is slower.
    Slower,
    /// The whole interval is below the least change that counts: the
    /// candidate is faster.
    Faster,
    /// The whole interval lies within the least change that counts either
    /// way: the versions are the same, shown.
    Same,
    /// The interval reaches past the least change that counts: a change
    /// of that size is neither shown nor ruled out.
    Undecided,
}

impl Verdict {
    /// How the verdict is written.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Slower => "slower",
            Self::Faster => "faster",
            Self::Same => "same",
            Self::Undecided => "undecided",
        }
    }
}

impl Shift {
    /// The verdict against `least`, the least relative change that counts:
    /// 0.03, three per cent. Slower where the low bound is above `1 +
    /// least`, faster where the high bound is below `1 / (1 + least)`, the
    /// same where the interval lies within both.
    #[must_use]
    pub fn verdict(&self, least: f64) -> Verdict {
        let bound = 1.0 + least;
        if self.low > bound {
            Verdict::Slower
        } else if self.high < 1.0 / bound {
            Verdict::Faster
        } else if self.low >= 1.0 / bound && self.high <= bound {
            Verdict::Same
        } else {
            Verdict::Undecided
        }
    }
}

/// The comparison of two groups of counts on their own scale, not their
/// logarithm's: for counts that are often nought -- frames dropped --
/// where a factor means nothing. The same estimate and interval as
/// [`compared`]'s, of the differences themselves.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Difference {
    /// The estimated difference, candidate minus before.
    pub estimate: f64,
    /// The interval's low bound.
    pub low: f64,
    /// Its high bound.
    pub high: f64,
    /// The confidence the interval attains.
    pub confidence: f64,
}

/// The comparison of `candidate`'s values with `before`'s on their own
/// scale, at `confidence`: none where either has none, or a value that is
/// not finite.
#[must_use]
pub fn differed(before: &[f64], candidate: &[f64], confidence: f64) -> Option<Difference> {
    if before.is_empty()
        || candidate.is_empty()
        || before
            .iter()
            .chain(candidate)
            .any(|value| !value.is_finite())
    {
        return None;
    }
    let mut differences: Vec<f64> = candidate
        .iter()
        .flat_map(|later| before.iter().map(move |earlier| later - earlier))
        .collect();
    differences.sort_by(f64::total_cmp);
    let (rank, attained) = interval(candidate.len(), before.len(), confidence);
    let last = differences.len() - 1;
    Some(Difference {
        estimate: median(&differences),
        low: differences[rank],
        high: differences[last - rank],
        confidence: attained,
    })
}

/// The comparison of `candidate`'s times with `before`'s, each in seconds
/// and above nought, at `confidence` (0.99).
///
/// # Errors
///
/// [`Refused::Empty`] where either has no time, [`Refused::NotFinite`] or
/// [`Refused::NotPositive`] naming the first such time of the two read
/// one after the other, `before`'s first.
pub fn compared(before: &[f64], candidate: &[f64], confidence: Level) -> Result<Shift, Refused> {
    if before.is_empty() || candidate.is_empty() {
        return Err(Refused::Empty);
    }
    for (index, time) in before.iter().chain(candidate).enumerate() {
        if !time.is_finite() {
            return Err(Refused::NotFinite { index });
        }
        if *time <= 0.0 {
            return Err(Refused::NotPositive { index });
        }
    }
    let differences: Vec<f64> = candidate
        .iter()
        .flat_map(|later| before.iter().map(move |earlier| later.ln() - earlier.ln()))
        .collect();
    let differences = Sample::new(&differences)?;
    let (rank, attained) = interval(candidate.len(), before.len(), confidence.get());
    let sorted = differences.sorted();
    let last = sorted.len() - 1;
    Ok(Shift {
        factor: differences.median().exp(),
        low: sorted[rank].exp(),
        high: sorted[last - rank].exp(),
        confidence: attained,
    })
}

/// The interval of `confidence` over the `n · m` sorted pairwise
/// differences of two groups of `n` and `m` runs: the rank, counted from
/// nought, of its low bound -- the high bound is as far from the top -- and
/// the confidence it attains.
///
/// The rank is the largest `k` whose tail `P(U < k)` of the Mann-Whitney
/// statistic's exact distribution under no difference stays within half of
/// `1 - confidence` (Bauer, 1972); where even `P(U < 1)` is above that, the
/// widest interval, the range, and what it attains.
fn interval(n: usize, m: usize, confidence: f64) -> (usize, f64) {
    let counts = arrangements(n, m);
    let total: u128 = counts.iter().sum();
    let tail = (1.0 - confidence) / 2.0;
    let mut below = 0.0;
    let mut rank = 0;
    // P(U <= rank), as long as it stays within the tail: the bound's rank
    // is one past it.
    for (u, count) in counts.iter().enumerate().take(n * m / 2) {
        let next = below + share(*count, total);
        if next > tail {
            break;
        }
        below = next;
        rank = u + 1;
    }
    let rank = rank.max(1) - 1;
    let outside = if rank == 0 {
        // The range: outside it only the two arrangements where every run
        // of one group is beyond every run of the other.
        2.0 * share(counts[0], total)
    } else {
        2.0 * below
    };
    (rank, 1.0 - outside)
}

/// `count` of `total` arrangements, as a probability.
fn share(count: u128, total: u128) -> f64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "counts up to C(100, 50), some 1e29, held to f64's relative precision of 1e-16: \
                  a tail probability compared with half a per cent loses nothing it is judged by"
    )]
    let (count, total) = (count as f64, total as f64);
    count / total
}

/// How many of the arrangements of `n` and `m` runs give each value of the
/// Mann-Whitney statistic `U`, from nought to `n · m`: the classical
/// recurrence over the largest run, which belongs to one group or the
/// other (Mann and Whitney, 1947).
fn arrangements(n: usize, m: usize) -> Vec<u128> {
    // counts[i][j] is the distribution for i and j runs; only the row of
    // the last i is kept.
    let width = n * m + 1;
    let mut rows: Vec<Vec<u128>> = (0..=m)
        .map(|_| {
            let mut row = vec![0; width];
            row[0] = 1;
            row
        })
        .collect();
    for _ in 0..n {
        let mut next: Vec<Vec<u128>> = Vec::with_capacity(m + 1);
        let mut first = vec![0; width];
        first[0] = 1;
        next.push(first);
        for j in 1..=m {
            let row: Vec<u128> = (0..width)
                .map(|u| {
                    // The largest run is of the first group, and beats all
                    // j of the second; or it is of the second, and beats
                    // none.
                    let beaten = u.checked_sub(j).map_or(0, |rest| rows[j][rest]);
                    beaten.saturating_add(next[j - 1][u])
                })
                .collect();
            next.push(row);
        }
        rows = next;
    }
    rows.swap_remove(m)
}

#[cfg(test)]
mod tests {
    //! The comparison held to the textbook's tables and to its own
    //! invariants (roadmap M15.49).

    use atomos_testkit::floats;
    use proptest::prelude::{prop, proptest};

    use super::{Shift, Verdict, arrangements, compared, interval};
    use crate::{Level, Refused};

    /// 99 %, the bench's confidence.
    const NINETY_NINE: Level = Level::percent::<99>();

    /// C(n + m, n): every arrangement of the two groups.
    fn binomial(n: u128, k: u128) -> u128 {
        (1..=k).fold(1, |product, i| product * (n + 1 - i) / i)
    }

    /// Verifies: REQ-CI-630. Technique: comparison with published
    /// values. Oracle: Mann and Whitney's (1947) table for n = 3, m = 4
    /// -- the counts of U from nought: 1 1 2 3 4 4 5 4 4 3 2 1 1 -- and
    /// the total C(7, 3).
    #[test]
    fn the_distribution_is_the_mann_whitney_table() {
        assert_eq!(arrangements(3, 4), [1, 1, 2, 3, 4, 4, 5, 4, 4, 3, 2, 1, 1]);
        for (n, m) in [(5, 5), (8, 8), (10, 5), (1, 1), (30, 30)] {
            let counts = arrangements(n, m);
            assert_eq!(counts.len(), n * m + 1);
            assert_eq!(
                counts.iter().sum::<u128>(),
                binomial(
                    u128::try_from(n + m).expect("small"),
                    u128::try_from(n).expect("small")
                )
            );
            assert!(
                counts.iter().zip(counts.iter().rev()).all(|(a, b)| a == b),
                "symmetric about n·m/2"
            );
        }
    }

    /// Verifies: REQ-CI-630. Technique: boundary values. Oracle: the
    /// exact tails -- 2/252 is 0.79 %, the most extreme arrangements
    /// alone; 8 runs a version give an inner rank, the eighth of 64
    /// differences, as P(U <= 7) is 0.35 %, within the tail of 0.5 %,
    /// and P(U <= 8) is not.
    #[test]
    fn five_runs_a_version_give_the_range_at_ninety_nine_per_cent() {
        let (rank, attained) = interval(5, 5, 0.99);
        assert_eq!(rank, 0);
        assert!((attained - (1.0 - 2.0 / 252.0)).abs() < 1e-12, "{attained}");
        let (rank, attained) = interval(4, 4, 0.99);
        assert_eq!(rank, 0, "too few for 99 %: the range");
        assert!((attained - (1.0 - 2.0 / 70.0)).abs() < 1e-12, "{attained}");
        let (rank, attained) = interval(8, 8, 0.99);
        assert_eq!(rank, 7);
        assert!(attained >= 0.99, "{attained}");
    }

    /// Verifies: REQ-CI-630. Technique: partition, the four verdicts and
    /// each refusal. Oracle: the verdict's definition against a least
    /// change of 3 %.
    #[test]
    fn a_clear_change_is_slower_or_faster_and_only_a_narrow_interval_is_the_same() {
        let before = [100.0, 101.0, 99.5, 100.4, 100.9];
        let slower = [110.2, 111.0, 109.8, 110.5, 110.1];
        let shift = compared(&before, &slower, NINETY_NINE).expect("times");
        assert_eq!(shift.verdict(0.03), Verdict::Slower);
        assert!((shift.factor - 1.1).abs() < 0.01, "{shift:?}");
        let faster = [90.0, 90.5, 89.9, 90.2, 90.1];
        assert_eq!(
            compared(&before, &faster, NINETY_NINE)
                .expect("times")
                .verdict(0.03),
            Verdict::Faster
        );
        // Every run within a per cent and a half of the others: the
        // interval lies within 3 % either way.
        let noise = [100.2, 99.8, 101.2, 100.0, 99.0];
        assert_eq!(
            compared(&before, &noise, NINETY_NINE)
                .expect("times")
                .verdict(0.03),
            Verdict::Same
        );
        // Overlapping groups that spread 4 % either way: a change of 3 %
        // is neither shown nor ruled out.
        let wide = [96.0, 104.0, 98.0, 103.5, 100.0];
        assert_eq!(
            compared(&before, &wide, NINETY_NINE)
                .expect("times")
                .verdict(0.03),
            Verdict::Undecided
        );
        // The bounds of each outcome, exactly at the least change.
        let at = |low: f64, high: f64| Shift {
            factor: 1.0,
            low,
            high,
            confidence: 0.99,
        };
        assert_eq!(at(1.03, 1.2).verdict(0.03), Verdict::Undecided);
        assert_eq!(at(1.0 / 1.03, 1.03).verdict(0.03), Verdict::Same);
        assert_eq!(at(0.9, 1.0 / 1.03).verdict(0.03), Verdict::Undecided);
        assert_eq!(compared(&[], &noise, NINETY_NINE), Err(Refused::Empty));
        assert_eq!(
            compared(&before, &[1.0, 0.0], NINETY_NINE),
            Err(Refused::NotPositive { index: 6 })
        );
        assert_eq!(
            compared(&[f64::NAN], &[1.0], NINETY_NINE),
            Err(Refused::NotFinite { index: 0 })
        );
    }

    /// Verifies: REQ-CI-630. Technique: example. Oracle: the words
    /// verdicts.tsv is read by (docs/ci.md, "The performance gate").
    #[test]
    fn counts_differ_on_their_own_scale() {
        // Technique: examples. Oracle: the definition -- the median of the
        // pairwise differences, bounded by the exact interval's ranks.
        // Frames dropped: five batches each; two fewer every time.
        let before = [3.0, 2.0, 4.0, 3.0, 2.0];
        let fewer = before.map(|count| count - 2.0);
        let difference = super::differed(&before, &fewer, 0.99).expect("counts");
        assert!((difference.estimate + 2.0).abs() < 1e-12, "{difference:?}");
        assert!(difference.low <= difference.estimate && difference.estimate <= difference.high);
        assert_eq!(super::differed(&[], &fewer, 0.99), None);
        assert_eq!(super::differed(&before, &[f64::NAN], 0.99), None);
        // Nought against nought: no difference at all.
        let none = super::differed(&[0.0; 5], &[0.0; 5], 0.99).expect("counts");
        assert_eq!((none.estimate, none.low, none.high), (0.0, 0.0, 0.0));
    }

    #[test]
    fn verdict_words_are_stable() {
        assert_eq!(Verdict::Slower.word(), "slower");
        assert_eq!(Verdict::Faster.word(), "faster");
        assert_eq!(Verdict::Same.word(), "same");
        assert_eq!(Verdict::Undecided.word(), "undecided");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-630. Technique: property, metamorphic (a
        /// common factor, the versions swapped). Oracle: the invariants
        /// of a shift estimate -- equivariant under a common factor,
        /// antisymmetric when the versions swap, and the estimate inside
        /// its own interval.
        #[test]
        fn the_shift_is_scale_equivariant_antisymmetric_and_inside_its_interval(
            before in prop::collection::vec(floats::within(0.5_f64..500.0), 5..9),
            candidate in prop::collection::vec(floats::within(0.5_f64..500.0), 5..9),
            factor in floats::within(0.25_f64..4.0),
        ) {
            let shift = compared(&before, &candidate, NINETY_NINE).expect("times");
            assert!(shift.low <= shift.factor && shift.factor <= shift.high, "{shift:?}");
            assert!(shift.confidence > 0.99 - 1e-9 || before.len().min(candidate.len()) < 5);
            let scaled: Vec<f64> = candidate.iter().map(|time| time * factor).collect();
            let again = compared(&before, &scaled, NINETY_NINE).expect("times");
            assert!((again.factor / shift.factor - factor).abs() < 1e-9 * factor);
            let swapped = compared(&candidate, &before, NINETY_NINE).expect("times");
            assert!((swapped.factor * shift.factor - 1.0).abs() < 1e-9);
            assert!((swapped.low * shift.high - 1.0).abs() < 1e-9);
        }
    }

    /// Verifies: REQ-CI-630. Technique: Monte Carlo simulation, seeded,
    /// of 4000 A/A comparisons of five runs a version drawn from one
    /// continuous distribution. Oracle: the interval's exact coverage --
    /// it leaves out the true factor, 1, in 2 of the 252 arrangements,
    /// 0.79 % -- so that some 32 comparisons are judged slower or faster
    /// with no least change at all (between 10 and 60, beyond five
    /// standard deviations either way), and none with the gate's 3 % for
    /// noise of 1 %.
    #[test]
    fn the_same_version_twice_is_judged_different_as_seldom_as_the_interval_says() {
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut uniform = || {
            // xorshift64* (Vigna, 2016): 53 bits of it, in [0, 1).
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let drawn = state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11;
            #[expect(clippy::cast_precision_loss, reason = "53 bits, exact in f64")]
            let drawn = drawn as f64;
            drawn / 9_007_199_254_740_992.0
        };
        let mut told = 0;
        for _ in 0..4000 {
            let times: Vec<f64> = (0..10).map(|_| 60.0 * (1.0 + 0.01 * uniform())).collect();
            let shift = compared(&times[..5], &times[5..], NINETY_NINE).expect("times");
            if matches!(shift.verdict(0.0), Verdict::Slower | Verdict::Faster) {
                told += 1;
            }
            assert_eq!(shift.verdict(0.03), Verdict::Same, "{shift:?}");
        }
        assert!((10..=60).contains(&told), "{told} of 4000");
    }
}

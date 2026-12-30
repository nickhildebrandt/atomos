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

use crate::sample::NORMAL_CONSISTENCY;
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

    /// The verdict against `least` by `criterion`: [`Self::verdict`] for
    /// [`Criterion::Interval`]. For [`Criterion::Estimate`], slower where the
    /// factor is above `1 + least` and the low bound above 1, faster where
    /// the factor is below `1 / (1 + least)` and the high bound below 1;
    /// else the same where the interval ends within `1 + least`, which rules
    /// a slowdown of that size out, or where its half-width in the logarithm
    /// is within `ln(1 + least)` -- so that an estimate beyond the least
    /// change has its interval, about as wide either side of it, beyond no
    /// change, and the verdict is the estimate's; and undecided where a
    /// wider interval reaches past the least change, as a slowdown of that
    /// size could hide in its noise. Where the estimate lies is no part of
    /// the width's test, so that a true shift below the least change is
    /// decided as surely as none.
    #[must_use]
    pub fn judged(&self, least: f64, criterion: Criterion) -> Verdict {
        let bound = 1.0 + least;
        match criterion {
            Criterion::Interval => self.verdict(least),
            Criterion::Estimate if self.factor > bound && self.low > 1.0 => Verdict::Slower,
            Criterion::Estimate if self.factor < 1.0 / bound && self.high < 1.0 => Verdict::Faster,
            Criterion::Estimate if self.high <= bound || self.half_width() <= bound.ln() => {
                Verdict::Same
            }
            Criterion::Estimate => Verdict::Undecided,
        }
    }

    /// The runs a version a comparison judged by [`Criterion::Estimate`]
    /// would need to decide against `least`, from `rounds` a version taken:
    /// none where it is decided. A sample size re-estimated from the first
    /// rounds' own noise, after Stein's two stages (Stein, 1945): the first
    /// stage's interval measures the spread, and the rounds are sized from it
    /// alone, never from where the estimate fell. The interval's half-width
    /// `h` shrinks as one over the square root of the runs, so `rounds`
    /// become `rounds (h / (POWER_SHARE ln(1 + least)))^2`: the classical
    /// sample size for a two-sided test at 5 % to tell a shift of `least`
    /// from none with a power of 80 % ([`POWER_SHARE`]), whose half-width
    /// leaves room within the least change for the noise of the width
    /// itself. Rounded up to an even count, so that each version goes first
    /// as often; always more than twice `rounds`, as an undecided half-width
    /// is beyond `ln(1 + least)` and `(1 / POWER_SHARE)^2` is above two.
    #[must_use]
    pub fn rounds_to_resolve(&self, least: f64, rounds: usize) -> Option<usize> {
        if self.judged(least, Criterion::Estimate) != Verdict::Undecided {
            return None;
        }
        let room = POWER_SHARE * (1.0 + least).ln();
        #[expect(
            clippy::cast_precision_loss,
            reason = "a count of runs, below a thousand, exact in f64"
        )]
        let wanted = (rounds as f64) * (self.half_width() / room).powi(2);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a positive count of runs, rounded up and held to a billion before it is made \
                      a count"
        )]
        let wanted = wanted.ceil().min(1e9) as usize;
        Some(wanted.next_multiple_of(2))
    }

    /// The interval's half-width in the logarithm.
    fn half_width(&self) -> f64 {
        (self.high.ln() - self.low.ln()) / 2.0
    }
}

/// How a shift is judged against the least change that counts: the two
/// criteria of the table of budgets' A/B regressions (decision 0279,
/// section 4), each with the confidence of its interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Criterion {
    /// Processor time's (measurement 0191): slower only where the whole
    /// interval, at 99 %, lies beyond the least change ([`Shift::verdict`]).
    Interval,
    /// Wall time's (decision 0279, question 12.1, decided 2026-12-22):
    /// slower where the estimate lies beyond the least change and the
    /// interval, at 95 %, beyond no change at all -- a slowdown both large
    /// enough to matter and told from noise.
    Estimate,
}

impl Criterion {
    /// The confidence its interval is asked at.
    #[must_use]
    pub fn confidence(self) -> Level {
        match self {
            Self::Interval => Level::percent::<99>(),
            Self::Estimate => Level::percent::<95>(),
        }
    }
}

/// The share of the least change a second stage's interval is brought to
/// in half-width: `z(0.975) / (z(0.975) + z(0.80))`, 1.960 / (1.960 +
/// 0.842). At that width the runs are the classical sample size of a
/// two-sided test at 5 % with a power of 80 % (Cohen's convention) to tell
/// a shift of the least change from none, since `n = 2 (z(0.975) +
/// z(0.80))^2 s^2 / d^2` makes the half-width `z(0.975) s sqrt(2 / n)`
/// that share of `d`.
pub const POWER_SHARE: f64 = 0.699_6;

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
/// scale, at `confidence`: none where either has none, or a value -- or a
/// difference of two -- that is not finite.
#[must_use]
pub fn differed(before: &[f64], candidate: &[f64], confidence: Level) -> Option<Difference> {
    let differences: Vec<f64> = candidate
        .iter()
        .flat_map(|later| before.iter().map(move |earlier| later - earlier))
        .collect();
    let differences = Sample::new(&differences).ok()?;
    let (rank, attained) = interval(candidate.len(), before.len(), confidence.get());
    let sorted = differences.sorted();
    let last = sorted.len() - 1;
    Some(Difference {
        estimate: differences.median(),
        low: sorted[rank],
        high: sorted[last - rank],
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
    times(before, candidate)?;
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

/// The spread of two versions' runs, `before` and `candidate`, each in
/// seconds and above nought: the median absolute deviation of each run's
/// logarithm from its own version's median, both versions pooled, scaled
/// as [`Sample::spread`] is -- a robust standard deviation of the
/// logarithm of a run's time, some 0.05 for runs 5 % apart, which a shift
/// between the versions does not move (Hampel, 1974). What a wall time
/// counted against a shift is said with (measurement 0428).
///
/// # Errors
///
/// As [`compared`]'s.
pub fn spread_within(before: &[f64], candidate: &[f64]) -> Result<f64, Refused> {
    times(before, candidate)?;
    let mut deviations = Vec::with_capacity(before.len() + candidate.len());
    for version in [before, candidate] {
        let logarithms: Vec<f64> = version.iter().map(|time| time.ln()).collect();
        let middle = Sample::new(&logarithms)?.median();
        deviations.extend(logarithms.iter().map(|value| (value - middle).abs()));
    }
    Ok(NORMAL_CONSISTENCY * Sample::new(&deviations)?.median())
}

/// Two versions' times, refused where either has none, or one is not
/// finite or not above nought, named by its place in the two read one
/// after the other, `before`'s first.
fn times(before: &[f64], candidate: &[f64]) -> Result<(), Refused> {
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
    Ok(())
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

    use super::{Criterion, Shift, Verdict, arrangements, compared, interval, spread_within};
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

    /// Verifies: REQ-CI-630. Technique: examples. Oracle: the definition --
    /// the median of the pairwise differences, bounded by the exact
    /// interval's ranks.
    #[test]
    fn counts_differ_on_their_own_scale() {
        // Frames dropped: five batches each; two fewer every time.
        let before = [3.0, 2.0, 4.0, 3.0, 2.0];
        let fewer = before.map(|count| count - 2.0);
        let difference = super::differed(&before, &fewer, NINETY_NINE).expect("counts");
        assert!((difference.estimate + 2.0).abs() < 1e-12, "{difference:?}");
        assert!(difference.low <= difference.estimate && difference.estimate <= difference.high);
        assert_eq!(super::differed(&[], &fewer, NINETY_NINE), None);
        assert_eq!(super::differed(&before, &[f64::NAN], NINETY_NINE), None);
        // Nought against nought: no difference at all.
        let none = super::differed(&[0.0; 5], &[0.0; 5], NINETY_NINE).expect("counts");
        assert_eq!((none.estimate, none.low, none.high), (0.0, 0.0, 0.0));
    }

    /// A shift of `factor` in `[low, high]`, at 95 %.
    fn shift(factor: f64, low: f64, high: f64) -> Shift {
        Shift {
            factor,
            low,
            high,
            confidence: 0.95,
        }
    }

    /// Verifies: decision 0279, question 12.1 (decided 2026-12-22).
    /// Technique: decision table over the estimate (below, beyond the
    /// shift) and the interval (across no change, above it, below it,
    /// narrow or wide), at the boundaries. Oracle: question 12.1's answer --
    /// "a slowdown over 2 % whose 95 % interval excludes 0" -- decided only
    /// where the interval is narrow enough to tell 2 % from noise, and
    /// measurement 0191's criterion, the whole interval beyond the shift,
    /// for the processor's time.
    #[test]
    fn the_wall_time_is_slower_where_its_estimate_passes_the_shift_and_its_interval_no_change() {
        let least = 0.02;
        for (factor, low, high, estimate, interval) in [
            (1.05, 1.001, 1.09, Verdict::Slower, Verdict::Undecided),
            (1.05, 1.021, 1.09, Verdict::Slower, Verdict::Slower),
            (1.05, 0.999, 1.09, Verdict::Undecided, Verdict::Undecided),
            (1.019, 1.01, 1.03, Verdict::Same, Verdict::Undecided),
            (0.95, 0.92, 0.999, Verdict::Faster, Verdict::Undecided),
            (0.95, 0.92, 0.97, Verdict::Faster, Verdict::Faster),
            (0.981, 0.97, 0.99, Verdict::Same, Verdict::Undecided),
            (1.0, 0.99, 1.01, Verdict::Same, Verdict::Same),
        ] {
            let judged = shift(factor, low, high);
            assert_eq!(
                judged.judged(least, Criterion::Estimate),
                estimate,
                "{judged:?}"
            );
            assert_eq!(
                judged.judged(least, Criterion::Interval),
                interval,
                "{judged:?}"
            );
        }
        assert_eq!(Criterion::Estimate.confidence(), Level::percent::<95>());
        assert_eq!(Criterion::Interval.confidence(), Level::percent::<99>());
    }

    /// Verifies: decision 0279, question 12.1 -- enough rounds that the
    /// shift is told from noise. Technique: boundary values of the decision
    /// -- slower, a half-width just within the shift and one just past it,
    /// an estimate between no change and the shift -- and examples of the
    /// second stage's size. Oracle: the sample size re-estimated after
    /// Stein (1945): the interval's half-width h falls as one over the
    /// square root of the runs, so n runs become n (h / r)^2, r =
    /// `POWER_SHARE` ln 1.02 = 0.013854, rounded up to an even count.
    #[test]
    fn an_interval_reaching_past_the_shift_asks_for_the_rounds_its_width_says() {
        let least = 0.02;
        assert_eq!(
            shift(1.05, 1.001, 1.09).rounds_to_resolve(least, 6),
            None,
            "slower: decided"
        );
        // h = ln(1.019 / 0.98) / 2 = 0.019512, within ln 1.02 = 0.019803.
        assert_eq!(
            shift(1.0, 0.98, 1.019).rounds_to_resolve(least, 6),
            None,
            "an interval no wider than the shift either side is decided"
        );
        // h = ln(1.0201 / 0.98) / 2 = 0.020052, past it.
        assert_eq!(
            shift(1.0, 0.98, 1.0201).judged(least, Criterion::Estimate),
            Verdict::Undecided
        );
        // A true shift of 1.5 %, below the least change: its interval
        // reaches past the shift, but h = ln(1.033 / 0.997) / 2 = 0.017736
        // decides it, the same, as surely as no change at all.
        assert_eq!(
            shift(1.015, 0.997, 1.033).judged(least, Criterion::Estimate),
            Verdict::Same
        );
        // Clearly faster: an interval ending below 1.02 rules a slowdown of
        // 2 % out, however wide -- here h = ln(0.97 / 0.80) / 2 = 0.096.
        assert_eq!(shift(0.88, 0.80, 0.97).rounds_to_resolve(least, 6), None);
        // The interval +-10 %: h = 0.100335, 6 (h / r)^2 = 314.7: 315, even
        // 316.
        assert_eq!(shift(1.0, 0.9, 1.1).rounds_to_resolve(least, 6), Some(316));
        // Sized from the width alone, wherever the estimate fell: h =
        // ln(1.12 / 0.98) / 2 = 0.066766, 6 (h / r)^2 = 139.4: 140.
        assert_eq!(
            shift(1.05, 0.98, 1.12).rounds_to_resolve(least, 6),
            Some(140)
        );
        // Just past the shift, more than twice the rounds: h = 0.020248,
        // 12 (h / r)^2 = 25.6: 26.
        assert_eq!(
            shift(1.0, 0.98, 1.0205).rounds_to_resolve(least, 12),
            Some(26)
        );
        // No shift to pass: no room, the most a count can say.
        assert_eq!(
            shift(1.0, 0.99, 1.01).rounds_to_resolve(0.0, 6),
            Some(1_000_000_000)
        );
    }

    /// Verifies: decision 0279, question 12.1 -- enough rounds that the
    /// shift is told from noise. Technique: Monte Carlo simulation, seeded,
    /// of 400 A/B comparisons each of a candidate that changed nothing, one
    /// 1.5 % slower and one 4 % slower, on a noise of 2 % -- log-normal, as
    /// measurement 0074 found times -- six rounds a version and, where they
    /// leave the 2 % shift undecided, the rounds the first stage asks for,
    /// up to the bench's fifty, taken on as the bench takes them. Oracle:
    /// the sample size's aim ([`super::POWER_SHARE`]), the half-width at
    /// some 0.7 of the shift where the noise of the first stage's own width
    /// (Stein, 1945) and the cap allow -- so that nine in ten an undecided
    /// first stage asks for are decided, whatever the shift; no change
    /// judged slower beyond the interval's 2.5 % (at most one in 25: the
    /// drawing's own noise); a shift twice the least judged slower nine
    /// times in ten. A shift of 1.5 % is judged slower by the estimate's
    /// own noise about a third of the time in one pass -- the owner's
    /// criterion; the gate fails it only measured again.
    #[test]
    fn the_rounds_the_first_stage_asks_for_resolve_a_shift_below_the_least_and_find_one_beyond() {
        let mut state: u64 = 0x2545_F491_4F6C_DD1D;
        let mut uniform = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let drawn = state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11;
            #[expect(clippy::cast_precision_loss, reason = "53 bits, exact in f64")]
            let drawn = drawn as f64;
            (drawn + 0.5) / 9_007_199_254_740_992.0
        };
        // A standard normal by Box and Muller's transform.
        let mut normal = || {
            let (a, b) = (uniform(), uniform());
            (-2.0 * a.ln()).sqrt() * (2.0 * std::f64::consts::PI * b).cos()
        };
        let confidence = Criterion::Estimate.confidence();
        let mut judge = |true_factor: f64| {
            let mut times = |times: &mut Vec<f64>, factor: f64, count: usize| {
                times.extend((0..count).map(|_| factor * 60.0 * (0.02 * normal()).exp()));
            };
            let (mut asked, mut decided, mut slower) = (0, 0, 0);
            for _ in 0..400 {
                let (mut before, mut candidate) = (Vec::new(), Vec::new());
                times(&mut before, 1.0, 6);
                times(&mut candidate, true_factor, 6);
                let mut shift = compared(&before, &candidate, confidence).expect("times");
                if let Some(wanted) = shift.rounds_to_resolve(0.02, 6) {
                    asked += 1;
                    let wanted = wanted.min(50);
                    times(&mut before, 1.0, wanted - 6);
                    times(&mut candidate, true_factor, wanted - 6);
                    shift = compared(&before, &candidate, confidence).expect("times");
                    decided +=
                        usize::from(shift.judged(0.02, Criterion::Estimate) != Verdict::Undecided);
                }
                slower += usize::from(shift.judged(0.02, Criterion::Estimate) == Verdict::Slower);
            }
            (asked, decided, slower)
        };
        let (asked, decided, slower) = judge(1.0);
        assert!(
            asked > 200,
            "six rounds at 2 % seldom decide 2 %: {asked} of 400"
        );
        assert!(decided * 10 >= asked * 9, "{decided} of {asked} decided");
        assert!(
            slower * 25 <= 400,
            "{slower} of 400 slower with nothing changed"
        );
        let (asked, decided, _) = judge(1.015);
        assert!(
            decided * 10 >= asked * 9,
            "1.5 %: {decided} of {asked} decided"
        );
        let (_, _, slower) = judge(1.04);
        assert!(slower * 10 >= 400 * 9, "4 %: {slower} of 400 slower");
    }

    /// Verifies: decision 0279, question 12.1 -- the noise the bench says
    /// beside a wall time counted (measurement 0428). Technique: examples
    /// and boundaries -- three runs a version, a tenth apart in the
    /// logarithm, the candidate twice as slow; a run of nought; a version
    /// without runs. Oracle: the scaled median absolute deviation by hand:
    /// deviations 0, 0.1, 0.1 a version, their median 0.1, times 1.4826.
    #[test]
    fn the_spread_is_the_runs_own_and_no_shift_between_the_versions_moves_it() {
        let tenth = 0.1_f64.exp();
        let before = [1.0, tenth, 1.0 / tenth];
        let candidate = before.map(|time| 2.0 * time);
        let spread = spread_within(&before, &candidate).expect("runs");
        assert!((spread - 0.148_26).abs() < 1e-9, "{spread}");
        assert!((spread_within(&before, &before).expect("runs") - spread).abs() < 1e-12);
        assert_eq!(
            spread_within(&before, &[1.0, 0.0]),
            Err(Refused::NotPositive { index: 4 })
        );
        assert_eq!(spread_within(&[], &before), Err(Refused::Empty));
    }

    /// Verifies: REQ-CI-630. Technique: example. Oracle: the words
    /// verdicts.tsv is read by (docs/ci.md, "The performance gate").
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

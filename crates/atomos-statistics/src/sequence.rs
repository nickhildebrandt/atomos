// SPDX-License-Identifier: Apache-2.0

//! A quantile's confidence sequence, and a quantile judged against its
//! budget by it: a run that may stop at whatever sample decides it.
//!
//! **The problem it answers.** A confidence interval made for a fixed
//! count of samples holds at that count alone. A run that looks at its
//! interval as it goes and stops once it decides, or that is run again
//! after a red until it is green, is wrong far more often than the
//! interval's confidence says (the "peeking" of sequential analysis). A
//! *confidence sequence* holds at every count at once: with probability
//! at least its confidence, the quantile lies within it after the first
//! sample, after the second, and after every one after, so that a run may
//! stop whenever it likes, and one continued is the same test.
//!
//! **The construction** is Howard and Ramdas's for a quantile (S. R.
//! Howard and A. Ramdas, "Sequential estimation of quantiles with
//! applications to A/B-testing and best-arm identification", *Bernoulli*
//! 28(3), 2022, Theorem 1). Whether a value is at or below a threshold `q`
//! is a coin that falls so with the probability `F(q)`, and whether it is
//! below `q` one that falls so with `F(q-)`; the quantile at `p` is at or
//! below `q` exactly where `F(q) >= p`, and at or above it exactly where
//! `F(q-) <= p`, ties at `q` among either. For a threshold, two
//! nonnegative supermartingales -- e-processes -- weigh the coins:
//!
//! - one for "`F(q)` is below `p`", of the first coin, which grows where
//!   fewer values than `p` of them fall at or below `q`, and which, where
//!   `F(q) >= p`, stays below `2 / (1 - confidence)` at every count with
//!   probability at least `1 - (1 - confidence) / 2` (Ville's inequality,
//!   1939);
//! - one for "`F(q-)` is above `p`", of the second coin, the mirror.
//!
//! Each is a mixture of likelihood ratios of the coins against the
//! probability `p` (Robbins's method of mixtures, 1970): the alternatives
//! lie at 1/8, 1/4, 1/2, 1, 2 and 4 in the log-odds from `p` on their
//! side, weighed alike, so that a large difference and a small one are
//! each found at the count it needs, at the price of the six's logarithm
//! in the threshold. A likelihood ratio needs no special function: the
//! sequence is computed from logarithms and exponentials alone, in floating
//! point, whose error is far below what moves a bound by a sample. The
//! thresholds a supermartingale excludes are each an order statistic's
//! side, so that the sequence's bounds are values measured; where a side
//! has too few samples for its confidence, it has no bound. The bounds
//! kept are the intersection of every count's so far, which holds where
//! each does.
//!
//! **A budget** is judged by the same two supermartingales at the budget
//! itself ([`BudgetSequence`]): the quantile is decisively within it the
//! first time the evidence that `F(budget)` is above `p` passes its
//! threshold -- the sequence's upper bound is then at or below the budget
//! -- and decisively above it the first time the evidence that it is below
//! passes its own. Each error has a probability of at most half of
//! `1 - confidence` however long the run, and each side's evidence gives
//! an always-valid p-value, its inverse. Until either is passed, the
//! budget is read by the point (decision 0225: the gate reads the point,
//! and says whether the sequence decided it); there is no third verdict,
//! as a run that cannot decide is stopped at its most samples, and says
//! it did not.
//!
//! **Runs held to a bound** (CONTRIBUTING §5d rule 45) are judged by the
//! same judgement at their median ([`BudgetSequence::median_of_runs`]):
//! after each run, at [`RUNS_CONFIDENCE`], so that each wrong decision has
//! a probability of at most half a per cent however many runs are looked
//! at -- the sign test it replaced, a fixed-count 99 % interval of the
//! median looked at from fifteen runs on, erred at the bound itself in
//! 1.5 % of comparisons a side (measurement 0482). Every run on one side
//! decides at [`FEWEST_RUNS`]; with one on the other side, at fifteen at
//! the latest, with two at nineteen; runs that reach [`MOST_RUNS`]
//! undecided are judged by their median, and say that they were not
//! decided.
//!
//! **A fixed set of runs** judged once -- an absolute budget's tail, a
//! budget's median of a set count of rounds -- is judged by the same
//! sequence over the set at its statistic ([`BudgetSequence::of_set`]),
//! at no run more: where it decided the set's point, the gate says so
//! ([`DECIDED`]); where it did not, or where the statistic is none it can
//! decide -- the least, a mean -- the gate says [`JUDGED_BY_ITS_POINT`],
//! and never calls the set a pass without those words (the coordinator's
//! ruling of 2026-12-28, decision 0343 as amended).
//!
//! **What it assumes.** The error of a decision is bounded wherever every
//! sample, given those before it, is no more likely on the decision's side
//! than the hypothesis it rejects allows: for `above`, no sample more
//! likely beyond the budget than a quantile within it allows; for
//! `within`, none more likely at or below it than a quantile above it
//! allows. Samples need not be independent for it. The coverage of the
//! bounds themselves reads one quantile, and holds for samples drawn alike
//! and independently, which a measurement makes them by drawing each
//! sample's phase at random (the hardware harness's latency claims) and
//! checks in measurement 0344.

use crate::sample::rounded;
use crate::{Evidence, Level, Refused};

/// The alternatives' distances from `p` in the log-odds.
const DISTANCES: [f64; 6] = [0.125, 0.25, 0.5, 1.0, 2.0, 4.0];

/// The logarithm of the alternatives' count, each weighed alike.
fn log_count() -> f64 {
    #[expect(clippy::cast_precision_loss, reason = "six")]
    let count = DISTANCES.len() as f64;
    count.ln()
}

/// The likelihood ratios of one side's alternatives, in logarithms: for an
/// alternative `a`, `S ln(a / p) + (t - S) ln((1 - a) / (1 - p))` of `S`
/// coins of `t` that fell at or below the threshold.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Side {
    /// `ln(a / p)` for each alternative.
    fallen: [f64; 6],
    /// `ln((1 - a) / (1 - p))` for each alternative.
    beyond: [f64; 6],
}

impl Side {
    /// The side of `level`'s alternatives above it where `upward`, else
    /// below it. Each coefficient is worked from logarithms alone, `ln(a)`
    /// as `-ln(1 + e^-x)` of the alternative's log-odds `x`, so that every
    /// level strictly between nought and one -- the least double above
    /// nought, the greatest below one -- has finite coefficients.
    fn of(level: Level, upward: bool) -> Self {
        let level = level.get();
        let (log_level, log_rest) = (level.ln(), (-level).ln_1p());
        let odds = log_level - log_rest;
        let mut fallen = [0.0; 6];
        let mut beyond = [0.0; 6];
        for (index, distance) in DISTANCES.iter().enumerate() {
            let moved = if upward {
                odds + distance
            } else {
                odds - distance
            };
            fallen[index] = -softplus(-moved) - log_level;
            beyond[index] = -softplus(moved) - log_rest;
        }
        Self { fallen, beyond }
    }

    /// The logarithm of the mixture's evidence where `fallen` of `count`
    /// fell at or below the threshold.
    fn evidence(&self, fallen: usize, count: usize) -> f64 {
        #[expect(
            clippy::cast_precision_loss,
            reason = "a run's count of samples is far below 2^52"
        )]
        let (fallen, beyond) = (fallen as f64, (count - fallen) as f64);
        let terms: Vec<f64> = self
            .fallen
            .iter()
            .zip(&self.beyond)
            .map(|(up, down)| fallen * up + beyond * down)
            .collect();
        let largest = terms.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let sum: f64 = terms.iter().map(|term| (term - largest).exp()).sum();
        largest + sum.ln() - log_count()
    }
}

/// `ln(1 + e^x)`, finite for every finite `x`.
fn softplus(x: f64) -> f64 {
    x.max(0.0) + (-x.abs()).exp().ln_1p()
}

/// The least `k` of `0..=count` where `holds` turns true, `holds` false
/// below some `k` and true from it on; `count + 1` where it never does.
fn first(count: usize, holds: impl Fn(usize) -> bool) -> usize {
    let (mut low, mut high) = (0, count + 1);
    while low < high {
        let middle = low + (high - low) / 2;
        if holds(middle) {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    low
}

/// A confidence sequence for the quantile at a level: bounds that hold
/// the distribution's quantile at every count of samples at once, with
/// probability at least the confidence.
#[derive(Debug, Clone, PartialEq)]
pub struct QuantileSequence {
    level: Level,
    threshold: f64,
    below: Side,
    above: Side,
    sorted: Vec<f64>,
    lower: Option<f64>,
    upper: Option<f64>,
}

impl QuantileSequence {
    /// The sequence for the quantile at `level` at `confidence`, before
    /// any sample.
    #[must_use]
    pub fn new(level: Level, confidence: Level) -> Self {
        Self {
            level,
            threshold: (2.0 / (1.0 - confidence.get())).ln(),
            below: Side::of(level, false),
            above: Side::of(level, true),
            sorted: Vec::new(),
            lower: None,
            upper: None,
        }
    }

    /// The sequence after `value`, the next sample.
    ///
    /// # Errors
    ///
    /// [`Refused::NotFinite`] where it is NaN or infinite, its index the
    /// count of samples before it; the sequence is as it was.
    pub fn observe(&mut self, value: f64) -> Result<(), Refused> {
        if !value.is_finite() {
            return Err(Refused::NotFinite {
                index: self.sorted.len(),
            });
        }
        self.take(value);
        Ok(())
    }

    /// The sequence after `value`, the next sample, a whole number --
    /// nanoseconds, microseconds -- held as [`crate::Sample::of_integers`]
    /// holds it.
    pub fn observe_integer(&mut self, value: i64) {
        self.take(crate::sample::nearest(value));
    }

    /// The sequence after `value`, which is finite.
    fn take(&mut self, value: f64) {
        let place = self
            .sorted
            .partition_point(|held| held.total_cmp(&value).is_le());
        self.sorted.insert(place, value);
        let count = self.sorted.len();
        // The thresholds below the quantile excluded: those at or below
        // which fewer than `lowest` samples fall.
        let lowest = first(count, |fallen| {
            self.below.evidence(fallen, count) < self.threshold
        });
        if lowest >= 1 {
            let bound = self.sorted[lowest - 1];
            self.lower = Some(self.lower.map_or(bound, |held| held.max(bound)));
        }
        // The thresholds above it excluded: those below which `highest`
        // samples or more fall -- the second coin, below and not at.
        let highest = first(count, |fallen| {
            self.above.evidence(fallen, count) >= self.threshold
        });
        if (1..=count).contains(&highest) {
            let bound = self.sorted[highest - 1];
            self.upper = Some(self.upper.map_or(bound, |held| held.min(bound)));
        }
    }

    /// How many samples it has seen.
    #[must_use]
    pub fn count(&self) -> usize {
        self.sorted.len()
    }

    /// The samples' own quantile at its level, by Hyndman and Fan's
    /// eighth definition: none before the first sample.
    #[must_use]
    pub fn point(&self) -> Option<f64> {
        let sample = crate::Sample::new(&self.sorted).ok()?;
        Some(sample.quantile(self.level))
    }

    /// The bound the quantile is at or above: none until the samples are
    /// enough for it.
    #[must_use]
    pub fn lower(&self) -> Option<f64> {
        self.lower
    }

    /// The bound the quantile is at or below: none until the samples are
    /// enough for it.
    #[must_use]
    pub fn upper(&self) -> Option<f64> {
        self.upper
    }

    /// The point to the nearest whole unit, a half away from nought, as
    /// [`crate::Sample::quantile_rounded`] says one.
    #[must_use]
    pub fn point_rounded(&self) -> Option<i64> {
        self.point().map(rounded)
    }

    /// The lower bound to the nearest whole unit, likewise.
    #[must_use]
    pub fn lower_rounded(&self) -> Option<i64> {
        self.lower.map(rounded)
    }

    /// The upper bound to the nearest whole unit, likewise.
    #[must_use]
    pub fn upper_rounded(&self) -> Option<i64> {
        self.upper.map(rounded)
    }
}

/// How a quantile stands against its budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Within it, decided: the sequence's upper bound reached it.
    Within,
    /// Within it by the point, undecided: more samples could fail it.
    WithinNarrowly,
    /// Above it by the point, undecided: more samples could pass it.
    AboveNarrowly,
    /// Above it, decided: the sequence's lower bound passed it.
    Above,
}

impl Standing {
    /// Whether the quantile is within its budget.
    #[must_use]
    pub const fn holds(self) -> bool {
        matches!(self, Self::Within | Self::WithinNarrowly)
    }

    /// Whether the sequence decided it.
    #[must_use]
    pub const fn decided(self) -> bool {
        matches!(self, Self::Within | Self::Above)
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

/// The confidence runs held to a bound are judged at (CONTRIBUTING §5d rule
/// 45): each wrong decision at most half a per cent, however many runs are
/// looked at.
pub const RUNS_CONFIDENCE: Level = Level::percent::<99>();

/// The most runs held to a bound are taken (§5d rule 45): where their
/// median is undecided by then, it judges them by its point, undecided.
pub const MOST_RUNS: usize = 45;

/// The fewest runs that decide a median at [`RUNS_CONFIDENCE`], every one
/// of them on one side of the bound: the mixture's evidence is then
/// `(1/6) sum (2 a)^n` over its alternatives `a`, 106.8 at nine runs and
/// 200.1 at ten, past the threshold of 200 (`2 / (1 - 0.99)`). A most
/// below it can only end undecided.
pub const FEWEST_RUNS: usize = 10;

/// What a gate says of a fixed set of runs whose confidence sequence
/// decided its point ([`BudgetSequence::said`]).
pub const DECIDED: &str = "decided by its 99 % confidence sequence";

/// What a gate says of a fixed set of runs judged by its point alone:
/// the sequence did not decide it, or cannot -- the least, a mean.
pub const JUDGED_BY_ITS_POINT: &str = "undecided, judged by its point";

/// A quantile judged against a budget as its samples come: decided the
/// first time its confidence sequence lies wholly on one side.
#[derive(Debug, Clone, PartialEq)]
pub struct BudgetSequence {
    sequence: QuantileSequence,
    budget: f64,
    within: usize,
    against_within: f64,
    against_above: f64,
    decided: Option<(Standing, usize)>,
    stopped: Evidence,
}

impl BudgetSequence {
    /// The judgement of the quantile at `level` against `budget` at
    /// `confidence`, before any sample.
    ///
    /// # Errors
    ///
    /// [`Refused::OutOfRange`] where `budget` is not finite.
    pub fn new(level: Level, budget: f64, confidence: Level) -> Result<Self, Refused> {
        if budget.is_finite() {
            Ok(Self::starting(level, budget, confidence))
        } else {
            Err(Refused::OutOfRange)
        }
    }

    /// The judgement against a budget that is a whole number --
    /// nanoseconds -- held as [`crate::Sample::of_integers`] holds it.
    #[must_use]
    pub fn of_integer(level: Level, budget: i64, confidence: Level) -> Self {
        Self::starting(level, crate::sample::nearest(budget), confidence)
    }

    /// The judgement of runs' median against `bound` at
    /// [`RUNS_CONFIDENCE`] (CONTRIBUTING §5d rule 45), before any run. A
    /// floor -- a share of speed held at least -- is judged as its
    /// negation, each run's value negated with it: the median of negated
    /// values is the negated median.
    ///
    /// # Errors
    ///
    /// [`Refused::OutOfRange`] where `bound` is not finite.
    pub fn median_of_runs(bound: f64) -> Result<Self, Refused> {
        Self::new(Level::MEDIAN, bound, RUNS_CONFIDENCE)
    }

    /// [`BudgetSequence::median_of_runs`] against a bound that is a whole
    /// number -- KiB, nanoseconds -- held as [`crate::Sample::of_integers`]
    /// holds it.
    #[must_use]
    pub fn median_of_integer_runs(bound: i64) -> Self {
        Self::of_integer(Level::MEDIAN, bound, RUNS_CONFIDENCE)
    }

    /// The judgement of a fixed set of runs, `values` in the order they
    /// were taken, of their quantile at `level` against `bound` at
    /// [`RUNS_CONFIDENCE`]: the sequence a run would have seen, stopped at
    /// the set's count.
    ///
    /// # Errors
    ///
    /// [`Refused::OutOfRange`] where `bound` is not finite;
    /// [`Refused::NotFinite`] where a value is not, its index with it.
    pub fn of_set(level: Level, bound: f64, values: &[f64]) -> Result<Self, Refused> {
        let mut judged = Self::new(level, bound, RUNS_CONFIDENCE)?;
        for value in values {
            judged.observe(*value)?;
        }
        Ok(judged)
    }

    /// [`BudgetSequence::of_set`] of whole numbers -- nanoseconds -- held
    /// as [`crate::Sample::of_integers`] holds them.
    #[must_use]
    pub fn of_integer_set(level: Level, bound: i64, values: &[i64]) -> Self {
        let mut judged = Self::of_integer(level, bound, RUNS_CONFIDENCE);
        for value in values {
            judged.observe_integer(*value);
        }
        judged
    }

    /// Whether the sequence decided what the samples' point says: a
    /// decision on the point's side of the budget. A decision the later
    /// samples' point left behind decides nothing a gate reads by its
    /// point.
    #[must_use]
    pub fn decides_its_point(&self) -> bool {
        match (self.decided, self.sequence.point()) {
            (Some((standing, _)), Some(point)) => standing.holds() == (point <= self.budget),
            _ => false,
        }
    }

    /// What a gate that reads the point says of how it was judged:
    /// [`DECIDED`] where the sequence decided it, else
    /// [`JUDGED_BY_ITS_POINT`].
    #[must_use]
    pub fn said(&self) -> &'static str {
        if self.decides_its_point() {
            DECIDED
        } else {
            JUDGED_BY_ITS_POINT
        }
    }

    /// Whether a sample more is wanted, of at most `most`: not once the
    /// judgement is decided, nor once it has `most`.
    #[must_use]
    pub fn wants_more(&self, most: usize) -> bool {
        self.decided.is_none() && self.sequence.count() < most
    }

    /// The judgement against `budget`, which is finite.
    fn starting(level: Level, budget: f64, confidence: Level) -> Self {
        Self {
            sequence: QuantileSequence::new(level, confidence),
            budget,
            within: 0,
            against_within: 0.0,
            against_above: 0.0,
            decided: None,
            stopped: Evidence::none(),
        }
    }

    /// The judgement after `value`, the next sample; a decision once made
    /// stands.
    ///
    /// # Errors
    ///
    /// [`Refused::NotFinite`] where it is NaN or infinite, its index the
    /// count of samples before it; the judgement is as it was.
    pub fn observe(&mut self, value: f64) -> Result<(), Refused> {
        self.sequence.observe(value)?;
        self.judge(value);
        Ok(())
    }

    /// The judgement after `value`, the next sample, a whole number, held
    /// as [`crate::Sample::of_integers`] holds it.
    pub fn observe_integer(&mut self, value: i64) {
        let value = crate::sample::nearest(value);
        self.sequence.take(value);
        self.judge(value);
    }

    /// The judgement after `value`, which the sequence has taken.
    fn judge(&mut self, value: f64) {
        if value <= self.budget {
            self.within += 1;
        }
        let count = self.sequence.count();
        let sequence = &self.sequence;
        let now = Evidence::new(
            sequence.below.evidence(self.within, count),
            sequence.above.evidence(self.within, count),
        );
        self.against_within = self.against_within.max(now.against_within());
        self.against_above = self.against_above.max(now.against_above());
        if self.decided.is_none() {
            self.stopped = now;
            if self.against_above >= sequence.threshold {
                self.decided = Some((Standing::Within, count));
            } else if self.against_within >= sequence.threshold {
                self.decided = Some((Standing::Above, count));
            }
        }
    }

    /// The confidence sequence it judges by.
    #[must_use]
    pub fn sequence(&self) -> &QuantileSequence {
        &self.sequence
    }

    /// The budget.
    #[must_use]
    pub fn budget(&self) -> f64 {
        self.budget
    }

    /// How the quantile stands: as decided, or by the point where it is
    /// not; none before the first sample.
    #[must_use]
    pub fn standing(&self) -> Option<Standing> {
        if let Some((standing, _)) = self.decided {
            return Some(standing);
        }
        let point = self.sequence.point()?;
        Some(if point <= self.budget {
            Standing::WithinNarrowly
        } else {
            Standing::AboveNarrowly
        })
    }

    /// The count of samples at which it was decided, where it was.
    #[must_use]
    pub fn decided_at(&self) -> Option<usize> {
        self.decided.map(|(_, count)| count)
    }

    /// The always-valid p-value of the hypothesis that the quantile is
    /// within its budget: the inverse of the most evidence against it so
    /// far, at most one.
    #[must_use]
    pub fn p_within(&self) -> f64 {
        (-self.against_within).exp().min(1.0)
    }

    /// The always-valid p-value of the hypothesis that the quantile is
    /// above its budget, likewise.
    #[must_use]
    pub fn p_above(&self) -> f64 {
        (-self.against_above).exp().min(1.0)
    }

    /// [`BudgetSequence::p_within`] in thousandths, rounded up, so that
    /// it says no more against its side than the evidence does.
    #[must_use]
    pub fn p_within_thousandths(&self) -> i64 {
        rounded((self.p_within() * 1_000.0).ceil())
    }

    /// [`BudgetSequence::p_above`] in thousandths, rounded up, likewise.
    #[must_use]
    pub fn p_above_thousandths(&self) -> i64 {
        rounded((self.p_above() * 1_000.0).ceil())
    }

    /// Both e-processes' values where the judgement stopped: at the
    /// sample that decided it, a stopping time, or at the last sample
    /// where nothing did. Each is an e-value of its hypothesis however the
    /// run was stopped (optional stopping), so that runs of a claim are
    /// combined by their product ([`crate::Runs`]); the running maxima
    /// behind the p-values are not.
    #[must_use]
    pub fn stopped(&self) -> Evidence {
        self.stopped
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop, prop_assert, proptest};

    use super::{
        BudgetSequence, DECIDED, DISTANCES, FEWEST_RUNS, JUDGED_BY_ITS_POINT, MOST_RUNS,
        QuantileSequence, RUNS_CONFIDENCE, Side, Standing, first,
    };
    use crate::{Level, Refused};

    /// The level `value`.
    fn level(value: f64) -> Level {
        Level::new(value).expect("a level")
    }

    /// 95 %.
    const NINETY_FIVE: Level = Level::percent::<95>();

    /// The mixture's evidence written out term by term, without
    /// logarithms: the oracle `Side::evidence` is held to.
    fn mixture(level: f64, upward: bool, fallen: u32, count: u32) -> f64 {
        let odds = (level / (1.0 - level)).ln();
        DISTANCES
            .iter()
            .map(|distance| {
                let moved = if upward {
                    odds + distance
                } else {
                    odds - distance
                };
                let alternative = 1.0 / (1.0 + (-moved).exp());
                (alternative / level).powi(i32::try_from(fallen).expect("small"))
                    * ((1.0 - alternative) / (1.0 - level))
                        .powi(i32::try_from(count - fallen).expect("small"))
            })
            .sum::<f64>()
            / 6.0
    }

    /// Verifies: REQ-CI-631. Technique: property, against the mixture
    /// written out. Oracle: the definition of the mixture of likelihood
    /// ratios.
    #[test]
    fn the_evidence_is_the_mixture_of_likelihood_ratios() {
        for value in [0.05, 0.5, 0.95] {
            for upward in [false, true] {
                let side = Side::of(level(value), upward);
                for (fallen, count) in [(0, 0), (0, 10), (10, 10), (3, 40), (38, 40), (95, 100)] {
                    let read = side.evidence(fallen, count).exp();
                    let expected = mixture(
                        value,
                        upward,
                        u32::try_from(fallen).expect("small"),
                        u32::try_from(count).expect("small"),
                    );
                    assert!(
                        (read - expected).abs() <= 1e-9 * expected.max(1.0),
                        "{value} {upward} {fallen}/{count}: {read} {expected}"
                    );
                }
            }
        }
        // No sample: no evidence either way, a ratio of one.
        assert!(Side::of(NINETY_FIVE, true).evidence(0, 0).abs() < 1e-12);
    }

    /// Verifies: REQ-CI-631. Technique: boundary (the levels nearest
    /// nought and one a double holds). Oracle: specification (every
    /// coefficient finite, so that no evidence is a NaN), and the
    /// distances themselves: at a level far from both ends, an
    /// alternative's log-odds less the level's is the distance.
    #[test]
    fn every_level_has_finite_evidence() {
        let below_one = 1.0 - f64::EPSILON / 2.0;
        for value in [
            f64::from_bits(1),
            f64::MIN_POSITIVE,
            1.0e-300,
            1.0e-16,
            below_one,
        ] {
            for upward in [false, true] {
                let side = Side::of(level(value), upward);
                for coefficient in side.fallen.iter().chain(&side.beyond) {
                    assert!(coefficient.is_finite(), "{value} {upward}: {side:?}");
                }
                for (fallen, count) in [(0, 0), (0, 500), (500, 500), (7, 500)] {
                    assert!(!side.evidence(fallen, count).is_nan(), "{value} {upward}");
                }
            }
        }
        let side = Side::of(Level::MEDIAN, true);
        for (index, distance) in DISTANCES.iter().enumerate() {
            // At a half, ln(a / p) - ln((1 - a) / (1 - p)) is the log-odds
            // of a.
            let moved = side.fallen[index] - side.beyond[index];
            assert!((moved - distance).abs() < 1e-12, "{moved} {distance}");
        }
    }

    /// Verifies: REQ-CI-631. Technique: boundary (the first count, none,
    /// every count). Oracle: the definition of the least `k` where a
    /// monotone condition holds.
    #[test]
    fn the_first_count_where_a_monotone_condition_holds_is_found() {
        assert_eq!(first(10, |k| k >= 4), 4);
        assert_eq!(first(10, |_| true), 0);
        assert_eq!(first(10, |_| false), 11);
        assert_eq!(first(0, |k| k >= 1), 1);
    }

    /// Verifies: REQ-CI-631. Technique: partition, boundary (a budget
    /// not finite, a NaN sample, an integer at `i64`'s end). Oracle:
    /// specification.
    #[test]
    fn a_sequence_refuses_a_budget_or_a_sample_not_finite() {
        for budget in [f64::INFINITY, f64::NEG_INFINITY, f64::NAN] {
            assert_eq!(
                BudgetSequence::new(NINETY_FIVE, budget, NINETY_FIVE),
                Err(Refused::OutOfRange)
            );
        }
        let mut sequence = QuantileSequence::new(Level::MEDIAN, NINETY_FIVE);
        assert_eq!(sequence.point(), None);
        sequence.observe(1.0).expect("finite");
        assert_eq!(
            sequence.observe(f64::NAN),
            Err(Refused::NotFinite { index: 1 })
        );
        assert_eq!(sequence.count(), 1);
        assert_eq!(sequence.point(), Some(1.0));
        sequence.observe_integer(3);
        assert_eq!(sequence.count(), 2);
        assert_eq!(sequence.point(), Some(2.0));
        let mut budget = BudgetSequence::of_integer(NINETY_FIVE, 10, NINETY_FIVE);
        assert_eq!(budget.standing(), None);
        budget.observe_integer(4);
        assert_eq!(budget.standing(), Some(Standing::WithinNarrowly));
        budget.observe_integer(i64::MAX);
        assert_eq!(budget.sequence().count(), 2);
        assert_eq!(budget.budget(), 10.0);
        let mut budget = BudgetSequence::new(NINETY_FIVE, 10.0, NINETY_FIVE).expect("a judgement");
        assert_eq!(
            budget.observe(f64::NEG_INFINITY),
            Err(Refused::NotFinite { index: 0 })
        );
        assert_eq!(budget.sequence().count(), 0);
    }

    /// Verifies: REQ-CI-631, REQ-CI-632. Technique: boundary, by the
    /// count each side first needs. Oracle: the mixture's threshold
    /// worked by hand -- every sample at or below the budget, the
    /// evidence for the 95th percentile within it is the mixture of
    /// `(a / 0.95)^t`, which passes 40 (95 %'s `2 / 0.05`) first at 98
    /// samples; every sample beyond it, the evidence against is the
    /// mixture of `((1 - a) / 0.05)^t`, which passes 40 first at 2.
    #[test]
    fn a_side_decides_at_the_count_its_evidence_first_passes_the_threshold() {
        let needed = |value: f64, upward: bool| {
            let side = Side::of(level(value), upward);
            (1..10_000)
                .find(|&count| {
                    let fallen = if upward { count } else { 0 };
                    side.evidence(fallen, count) >= 40.0_f64.ln()
                })
                .expect("a count")
        };
        let within = needed(0.95, true);
        let above = needed(0.95, false);
        let all_within = |count: usize| {
            let mut judged = BudgetSequence::of_integer(NINETY_FIVE, 10, NINETY_FIVE);
            for _ in 0..count {
                judged.observe(5.0).expect("finite");
            }
            judged
        };
        let judged = all_within(within - 1);
        assert_eq!(judged.standing(), Some(Standing::WithinNarrowly));
        assert_eq!(judged.sequence().upper(), None);
        let judged = all_within(within);
        assert_eq!(judged.standing(), Some(Standing::Within));
        assert_eq!(judged.decided_at(), Some(within));
        assert_eq!(judged.sequence().upper(), Some(5.0));
        assert!(judged.p_above() <= 0.025, "{}", judged.p_above());
        assert!(judged.p_within() >= 0.999, "{}", judged.p_within());
        let mut beyond = BudgetSequence::of_integer(NINETY_FIVE, 10, NINETY_FIVE);
        for count in 1..=above {
            beyond.observe(20.0).expect("finite");
            let expected = if count < above {
                Standing::AboveNarrowly
            } else {
                Standing::Above
            };
            assert_eq!(beyond.standing(), Some(expected), "{count}");
        }
        assert_eq!(beyond.sequence().lower(), Some(20.0));
        assert!(beyond.p_within() <= 0.025);
        assert_eq!((within, above), (98, 2));
        // A decision stands: what comes after it does not undo it.
        for _ in 0..500 {
            beyond.observe(1.0).expect("finite");
        }
        assert_eq!(beyond.standing(), Some(Standing::Above));
        assert_eq!(beyond.decided_at(), Some(above));
    }

    /// Verifies: REQ-CI-661. Technique: boundary (the sample that decides,
    /// samples after it, a run that never decides). Oracle: the mixture's
    /// evidence worked from the counts -- the stopped values are those at
    /// the deciding sample, 98 within, and stay there; undecided, those at
    /// the last sample.
    #[test]
    fn a_judgement_stops_its_e_values_at_the_sample_that_decided_it() {
        let mut judged = BudgetSequence::of_integer(NINETY_FIVE, 10, NINETY_FIVE);
        for _ in 0..98 {
            judged.observe_integer(5);
        }
        let side = |upward| Side::of(NINETY_FIVE, upward);
        let at_98 = judged.stopped();
        // The p-values in thousandths, rounded up: a p of one is 1,000.
        assert_eq!(judged.p_within_thousandths(), 1_000);
        assert_eq!(at_98.against_above(), side(true).evidence(98, 98));
        assert_eq!(at_98.against_within(), side(false).evidence(98, 98));
        assert!(at_98.against_above() >= 40.0_f64.ln());
        for _ in 0..50 {
            judged.observe_integer(50);
        }
        assert_eq!(judged.stopped(), at_98);
        let mut undecided = BudgetSequence::of_integer(NINETY_FIVE, 10, NINETY_FIVE);
        for value in [5, 50, 5] {
            undecided.observe_integer(value);
        }
        assert_eq!(undecided.decided_at(), None);
        assert_eq!(
            undecided.stopped().against_above(),
            side(true).evidence(2, 3)
        );
        assert_eq!(
            undecided.stopped().against_within(),
            side(false).evidence(2, 3)
        );
        assert!((1..=25).contains(&judged.p_above_thousandths()));
    }

    /// Verifies: REQ-CI-631. Technique: example. Oracle: the bounds and
    /// the point, to the nearest whole unit, a half away from nought.
    #[test]
    fn a_sequence_says_its_point_and_bounds_in_whole_units() {
        let mut sequence = QuantileSequence::new(Level::MEDIAN, NINETY_FIVE);
        assert_eq!(sequence.point_rounded(), None);
        sequence.observe(2.5).expect("finite");
        sequence.observe(4.0).expect("finite");
        assert_eq!(sequence.point_rounded(), Some(3));
        let mut judged = BudgetSequence::of_integer(NINETY_FIVE, 10, NINETY_FIVE);
        for _ in 0..98 {
            judged.observe_integer(5);
        }
        assert_eq!(judged.sequence().upper_rounded(), Some(5));
        assert!(
            judged
                .sequence()
                .lower_rounded()
                .is_none_or(|lower| lower == 5)
        );
        let mut beyond = BudgetSequence::of_integer(NINETY_FIVE, 10, NINETY_FIVE);
        beyond.observe_integer(20);
        beyond.observe_integer(20);
        assert_eq!(beyond.sequence().lower_rounded(), Some(20));
    }

    /// Verifies: REQ-CI-619, REQ-CI-632. Technique: boundary and
    /// partition -- nine and ten runs within at the median, forty at a
    /// 95th percentile all within, far too few to decide it, a decision
    /// the later runs' point left behind, a value and a bound not finite.
    /// Oracle: specification -- a fixed set of runs judged once says
    /// whether the sequence decided its point (the coordinator's ruling of
    /// 2026-12-28, decision 0343 as amended); nine and ten as worked by
    /// hand at [`FEWEST_RUNS`].
    #[test]
    fn a_fixed_set_says_whether_its_sequence_decided_its_point() {
        let median = level(0.5);
        let nine = BudgetSequence::of_integer_set(median, 100, &[90; 9]);
        assert_eq!(nine.standing(), Some(Standing::WithinNarrowly));
        assert!(!nine.decides_its_point());
        assert_eq!(nine.said(), JUDGED_BY_ITS_POINT);
        let ten = BudgetSequence::of_integer_set(median, 100, &[90; 10]);
        assert_eq!(ten.standing(), Some(Standing::Within));
        assert_eq!(ten.said(), DECIDED);
        let above = BudgetSequence::of_set(median, 100.0, &[120.0; 10]).expect("a judgement");
        assert_eq!(
            (above.standing(), above.said()),
            (Some(Standing::Above), DECIDED)
        );
        // Forty runs all within are far too few to decide a 95th
        // percentile at 99 %.
        let tail = BudgetSequence::of_integer_set(level(0.95), 100, &[90; 40]);
        assert_eq!(
            (tail.standing(), tail.said()),
            (Some(Standing::WithinNarrowly), JUDGED_BY_ITS_POINT)
        );
        // Decided within at the tenth; thirty runs above after it move the
        // point above the bound: the decision stands, but decides nothing
        // the point says.
        let mut left: Vec<i64> = vec![90; 10];
        left.extend([120; 30]);
        let left = BudgetSequence::of_integer_set(median, 100, &left);
        assert_eq!(left.standing(), Some(Standing::Within));
        assert!(left.sequence().point().is_some_and(|point| point > 100.0));
        assert_eq!(left.said(), JUDGED_BY_ITS_POINT);
        // Nothing seen: no point, nothing decided.
        assert_eq!(
            BudgetSequence::of_integer_set(median, 100, &[]).said(),
            JUDGED_BY_ITS_POINT
        );
        assert_eq!(
            BudgetSequence::of_set(median, 1.0, &[0.5, f64::NAN]),
            Err(Refused::NotFinite { index: 1 })
        );
        assert_eq!(
            BudgetSequence::of_set(median, f64::INFINITY, &[0.5]),
            Err(Refused::OutOfRange)
        );
    }

    /// Verifies: REQ-CI-619, REQ-CI-632. Technique: boundary (nine runs
    /// and ten on one side of the bound; one run and two on the other; the
    /// most runs, undecided). Oracle: the mixture at the median worked by
    /// hand -- `(1/6) sum (2 a)^n`, its six `2 a` = `2 / (1 + e^-d)` for
    /// the distances `d` from 1/8 to 4: 106.8 at nine runs, 200.1 at ten,
    /// against the threshold of 200 that 99 % sets (`2 / 0.01`) -- and the
    /// mixture written out where runs lie beyond: one of fifteen and two of
    /// nineteen pass it, one of fourteen and two of eighteen do not.
    #[test]
    fn runs_held_to_a_bound_are_decided_where_the_mixture_worked_by_hand_passes() {
        let twice = [
            1.062_418_7,
            1.124_353_0,
            1.244_918_7,
            1.462_117_2,
            1.761_594_2,
            1.964_027_6,
        ];
        let by_hand = |runs: i32| twice.iter().map(|a: &f64| a.powi(runs)).sum::<f64>() / 6.0;
        assert!((by_hand(9) - 106.75).abs() < 0.01, "{}", by_hand(9));
        assert!((by_hand(10) - 200.08).abs() < 0.01, "{}", by_hand(10));
        assert!((mixture(0.5, true, 10, 10) - by_hand(10)).abs() < 1e-4);
        for (beyond, at) in [(1, 15), (2, 19)] {
            assert!(
                mixture(0.5, true, at - beyond, at) >= 200.0,
                "{beyond} of {at}"
            );
            assert!(
                mixture(0.5, true, at - 1 - beyond, at - 1) < 200.0,
                "{beyond}"
            );
        }
        assert_eq!(FEWEST_RUNS, 10);
        assert_eq!(RUNS_CONFIDENCE.get(), 0.99);
        // Every run within the bound: decided within at the tenth, and no
        // run more is wanted.
        let mut within = BudgetSequence::median_of_integer_runs(100);
        for _ in 0..FEWEST_RUNS {
            assert!(within.wants_more(MOST_RUNS));
            assert_eq!(within.decided_at(), None);
            within.observe_integer(90);
        }
        assert_eq!(
            (within.standing(), within.decided_at()),
            (Some(Standing::Within), Some(FEWEST_RUNS))
        );
        assert!(!within.wants_more(MOST_RUNS));
        // Every run beyond it, the mirror: above at the tenth.
        let mut beyond = BudgetSequence::median_of_runs(-90.0).expect("a judgement");
        for _ in 0..FEWEST_RUNS {
            beyond.observe(-60.0).expect("finite");
        }
        assert_eq!(
            (beyond.standing(), beyond.decided_at()),
            (Some(Standing::Above), Some(FEWEST_RUNS))
        );
        // Runs beyond it first, then within: one of fifteen, two of
        // nineteen.
        for (wrong, at) in [(1, 15), (2, 19)] {
            let mut judged = BudgetSequence::median_of_integer_runs(100);
            for run in 0..at {
                judged.observe_integer(if run < wrong { 120 } else { 90 });
            }
            assert_eq!(judged.decided_at(), Some(at), "{wrong}");
            assert_eq!(judged.standing(), Some(Standing::Within));
        }
        // Runs that alternate about the bound reach the most undecided and
        // are judged by their median, 80 of 23 at 80 and 22 at 120.
        let mut apart = BudgetSequence::median_of_integer_runs(100);
        let mut run = 0;
        while apart.wants_more(MOST_RUNS) {
            apart.observe_integer(if run % 2 == 0 { 80 } else { 120 });
            run += 1;
        }
        assert_eq!(apart.sequence().count(), MOST_RUNS);
        assert_eq!(apart.decided_at(), None);
        assert_eq!(apart.standing(), Some(Standing::WithinNarrowly));
        assert_eq!(apart.sequence().point(), Some(80.0));
        assert!(!apart.wants_more(MOST_RUNS));
        assert!(apart.wants_more(MOST_RUNS + 1));
        assert_eq!(
            BudgetSequence::median_of_runs(f64::NAN),
            Err(Refused::OutOfRange)
        );
    }

    /// Verifies: REQ-CI-632. Technique: partition. Oracle: specification
    /// (the words decision 0225 says a standing with, and which hold).
    #[test]
    fn a_standing_says_whether_it_holds_and_whether_it_was_decided() {
        let said: Vec<(&str, bool, bool)> = [
            Standing::Within,
            Standing::WithinNarrowly,
            Standing::AboveNarrowly,
            Standing::Above,
        ]
        .iter()
        .map(|standing| (standing.word(), standing.holds(), standing.decided()))
        .collect();
        assert_eq!(
            said,
            [
                ("within", true, true),
                ("within, not decisively", true, false),
                ("above, not decisively", false, false),
                ("above", false, true),
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-631. Technique: property, metamorphic (more
        /// samples). Oracle: the invariants of a confidence sequence's
        /// running intersection -- each bound a value measured, the lower
        /// rising and the upper falling as samples come.
        #[test]
        fn the_bounds_are_samples_and_only_narrow(
            values in prop::collection::vec(0_u16..1000, 1..400),
            value in prop::sample::select(vec![0.05, 0.5, 0.9, 0.95, 0.99]),
        ) {
            let mut sequence = QuantileSequence::new(level(value), NINETY_FIVE);
            let (mut lower, mut upper): (Option<f64>, Option<f64>) = (None, None);
            for value in &values {
                sequence.observe(f64::from(*value)).expect("finite");
                if let Some(bound) = sequence.lower() {
                    prop_assert!(values.iter().any(|value| f64::from(*value).total_cmp(&bound).is_eq()));
                    prop_assert!(lower.is_none_or(|held| held <= bound));
                }
                if let Some(bound) = sequence.upper() {
                    prop_assert!(values.iter().any(|value| f64::from(*value).total_cmp(&bound).is_eq()));
                    prop_assert!(upper.is_none_or(|held| held >= bound));
                }
                lower = sequence.lower();
                upper = sequence.upper();
            }
            prop_assert!(sequence.count() == values.len());
        }

        /// Verifies: REQ-CI-632. Technique: property. Oracle: the
        /// equivalence of the two readings of a decision -- decided
        /// within exactly where the sequence's upper bound reaches the
        /// budget, above exactly where its lower bound passes it.
        #[test]
        fn a_decision_is_the_sequence_wholly_on_one_side(
            values in prop::collection::vec(0_u16..100, 1..300),
            budget in 0_u16..100,
        ) {
            let budget = f64::from(budget);
            let mut judged = BudgetSequence::new(level(0.9), budget, NINETY_FIVE).expect("a judgement");
            for value in &values {
                judged.observe(f64::from(*value)).expect("finite");
                let sequence = judged.sequence();
                let standing = judged.standing().expect("a sample");
                if judged.decided_at() == Some(sequence.count()) {
                    match standing {
                        Standing::Within => prop_assert!(sequence.upper().is_some_and(|upper| upper <= budget)),
                        Standing::Above => prop_assert!(sequence.lower().is_some_and(|lower| lower > budget)),
                        _ => prop_assert!(false, "a decision is within or above"),
                    }
                }
                if judged.decided_at().is_none() {
                    prop_assert!(!standing.decided());
                    prop_assert!(sequence.upper().is_none_or(|upper| upper > budget));
                    prop_assert!(sequence.lower().is_none_or(|lower| lower <= budget));
                }
            }
        }
    }
}

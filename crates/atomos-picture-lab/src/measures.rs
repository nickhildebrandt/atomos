// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The measures a reading is said in (roadmap M22.685), each defined once:
//!
//! - **a run's figures** ([`Summary`]): the median and the 90th percentile
//!   of its runs, by the one estimator of `atomos-statistics` (decision
//!   0343: Hyndman and Fan's eighth quantile, the textbook median);
//! - **speed** ([`megapixels_per_second`]): the whole picture's
//!   megapixels over a run's median, whatever scale it was decoded at, so
//!   that a reduced decode's gain shows;
//! - **an encoder's size at a quality** ([`size_at_quality`]): the bytes
//!   its file of a picture takes at a score -- SSIMULACRA2, or Butteraugli's
//!   distance -- read between the two settings whose scores lie either side
//!   of it, so that two encoders' sizes are weighed at equal quality,
//!   never at equal setting -- and their times, by a target's reference
//!   task, at the settings that give it;
//! - **a ratio of two engines** ([`ratio`]): one's median over the other's
//!   on the same picture -- below one is faster -- and over many pictures
//!   their **geometric mean** ([`geometric_mean`]), which a picture twice as
//!   fast moves as far as one twice as slow, as no arithmetic mean of
//!   ratios does (Fleming and Wallace, *Communications of the ACM* 29(3),
//!   1986).
//!
//! The lab compares processor time: on a shared machine the wall clock
//! counts the others' load, the processor time the code's own work
//! (CONTRIBUTING section 5d rule 45); the pilot's ratios moved by at most
//! 0.05 between four loaded machines while their times moved by half.

use atomos_statistics::{Level, Sample};

/// A run's figures, in nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Summary {
    /// The median.
    pub median: f64,
    /// The 90th percentile.
    pub p90: f64,
    /// How many runs.
    pub runs: usize,
}

impl Summary {
    /// The figures of `runs`, each in nanoseconds; none where there are
    /// none.
    #[must_use]
    pub fn of(runs: &[u64]) -> Option<Self> {
        let values: Vec<i64> = runs
            .iter()
            .map(|&run| i64::try_from(run).unwrap_or(i64::MAX))
            .collect();
        let sample = Sample::of_integers(&values).ok()?;
        Some(Self {
            median: sample.median(),
            p90: sample.quantile(Level::percent::<90>()),
            runs: sample.count(),
        })
    }
}

/// `count` -- bytes, samples, nanoseconds -- as a figure: exact below 2^53,
/// which no count the lab takes reaches, and the nearest double above.
#[must_use]
pub fn figure(count: u64) -> f64 {
    let high = u32::try_from(count >> 32).unwrap_or(u32::MAX);
    let low = u32::try_from(count & 0xffff_ffff).unwrap_or(u32::MAX);
    f64::from(high) * 4_294_967_296.0 + f64::from(low)
}

/// The megapixels of a picture of `width` by `height` decoded each in
/// `median` nanoseconds, a second; none where `median` is not a finite
/// positive figure.
#[must_use]
pub fn megapixels_per_second(width: u32, height: u32, median: f64) -> Option<f64> {
    (median.is_finite() && median > 0.0)
        .then(|| f64::from(width) * f64::from(height) / median * 1_000.0)
}

/// The size an encoder's file takes at the score `quality`, from its
/// files of one picture at several settings, each `(score, size)`: the
/// size of a file of exactly that score, or the straight line between the
/// two whose scores lie nearest either side of it. None where fewer than
/// two settings bracket it -- the lab never reads past what it measured --
/// or a score or the quality is not finite.
#[must_use]
pub fn size_at_quality(points: &[(f64, u64)], quality: f64) -> Option<f64> {
    if !quality.is_finite() || points.iter().any(|(score, _)| !score.is_finite()) {
        return None;
    }
    let below = points
        .iter()
        .filter(|(score, _)| *score <= quality)
        .max_by(|one, other| one.0.total_cmp(&other.0))?;
    let above = points
        .iter()
        .filter(|(score, _)| *score >= quality)
        .min_by(|one, other| one.0.total_cmp(&other.0))?;
    if below.0 >= above.0 {
        return Some(figure(below.1));
    }
    let share = (quality - below.0) / (above.0 - below.0);
    Some(figure(below.1) + share * (figure(above.1) - figure(below.1)))
}

/// `measured` over `reference`: below one where `measured` took less;
/// none where either is not a finite positive figure.
#[must_use]
pub fn ratio(measured: f64, reference: f64) -> Option<f64> {
    (measured.is_finite() && reference.is_finite() && measured > 0.0 && reference > 0.0)
        .then_some(measured / reference)
}

/// The geometric mean of `ratios`: the exponential of their logarithms'
/// mean; none where there are none or one is not a finite positive figure.
#[must_use]
pub fn geometric_mean(ratios: &[f64]) -> Option<f64> {
    if ratios.is_empty()
        || ratios
            .iter()
            .any(|value| !value.is_finite() || *value <= 0.0)
    {
        return None;
    }
    let logarithms: f64 = ratios.iter().map(|value| value.ln()).sum();
    let count = f64::from(u32::try_from(ratios.len()).ok()?);
    Some((logarithms / count).exp())
}

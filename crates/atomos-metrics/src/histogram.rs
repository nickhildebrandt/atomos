// SPDX-License-Identifier: Apache-2.0

//! A histogram: how many of a program's observations -- a request's
//! duration, a message's size -- fell at or below each of fixed bounds,
//! how many there were in all and their sum, as Prometheus's and
//! OpenTelemetry's explicit-bucket histograms count them
//! (<https://opentelemetry.io/docs/specs/otel/metrics/data-model/#histogram>).
//!
//! - [`Histogram`] declares one: its family's name, its [`Measure`] and its
//!   [`Bounds`], each checked as the program is compiled.
//! - [`Distribution`] is a subject's reading: the count of each bucket and
//!   the observations' sum, never more observations than an `i64` counts.
//!
//! The counting is the program's own: one atomic count a bucket, kept
//! where the observation is made (the cache-aligned counts of
//! `atomos-reactor`'s `Counts`), the bucket found by [`Bounds::bucket`].
//! This module reads the counts out, never counts: it is no hot path.
//! `io.systemd.Metrics` has no histogram; [`crate::wire`] writes one as
//! three counter families and reads them back as one, and `atomos-node`
//! ships it as one OTLP histogram (decision 0324 as amended on
//! 2026-12-27).
//!
//! An observation is never below zero, as a duration and a size are not: the
//! sum is a counter's total, and a bound below zero would count nothing.

use std::borrow::Cow;

use atomos_catalogue::runtime::Measure;

use crate::family::{Family, Points, Subject, Total};
use crate::name::{LONGEST, MetricName};

/// The most bounds a histogram has: more than any explicit-bucket
/// histogram is declared with (OpenTelemetry's default has 15,
/// Prometheus's 11).
///
/// Nothing here bounds a histogram's subjects, and a reading holds at most
/// [`crate::wire::METRICS`] (16384) metrics of all its provider's
/// families together: a histogram of `b` bounds writes `b + 3` metrics a
/// subject (a bucket a bound, the one beyond, the count and the sum), so
/// one family alone holds at most `16384 / (b + 3)` subjects -- 712 at 20
/// bounds, 244 at 64. A reading of more is refused whole
/// ([`crate::wire::Problem::Many`]), every family of the provider with it.
/// Keeping the subjects -- the product of the values of each field, a
/// route by a method by a status -- within that is the declarer's duty.
pub const BOUNDS: usize = 64;

/// The member a histogram's buckets are named with after its name: one
/// counter a bucket of each subject, its bound the field `le`.
pub const BUCKET: &str = "Bucket";

/// The member its count of observations is named with.
pub const COUNT: &str = "Count";

/// The member the sum of its observations is named with.
pub const SUM: &str = "Sum";

atomos_error::error! {
    /// Why bounds or counts are no histogram.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Problem {
        /// No bound: a histogram of one bucket is a count.
        #[error("a histogram has no bound")]
        Boundless,
        /// More than [`BOUNDS`] bounds.
        #[error("a histogram has more than {BOUNDS} bounds")]
        Many,
        /// A bound that is no finite number.
        #[error("bound {at} of a histogram is no finite number")]
        Infinite {
            /// Its place, counted from 0.
            at: usize,
        },
        /// A bound below zero, or the zero below it.
        #[error("bound {at} of a histogram is below zero")]
        Negative {
            /// Its place, counted from 0.
            at: usize,
        },
        /// A bound not above the one before it.
        #[error("bound {at} of a histogram is not above the bound before it")]
        Unordered {
            /// Its place, counted from 0.
            at: usize,
        },
        /// Counts of another number of buckets than the bounds make: one a
        /// bound, and one beyond them all.
        #[error("{found} counts are given for the {expected} buckets of a histogram")]
        Counts {
            /// The buckets.
            expected: usize,
            /// The counts.
            found: usize,
        },
        /// More observations than an `i64` counts.
        #[error("a histogram counts more observations than 2^63 - 1")]
        Overflow,
    }
}

/// Whether `bounds` are a histogram's: one at least, at most [`BOUNDS`],
/// each a finite number not below zero and above the one before it.
const fn check(bounds: &[f64]) -> Result<(), Problem> {
    if bounds.is_empty() {
        return Err(Problem::Boundless);
    }
    if bounds.len() > BOUNDS {
        return Err(Problem::Many);
    }
    let mut at = 0;
    while at < bounds.len() {
        let bound = bounds[at];
        if !bound.is_finite() {
            return Err(Problem::Infinite { at });
        }
        if bound.is_sign_negative() {
            return Err(Problem::Negative { at });
        }
        if at > 0 && bound <= bounds[at - 1] {
            return Err(Problem::Unordered { at });
        }
        at += 1;
    }
    Ok(())
}

/// The upper bounds of a histogram's buckets, in its measure's base unit,
/// each inclusive -- an observation at a bound is counted in its bucket --
/// and a last bucket beyond them all. Two are equal where their bounds are
/// the same numbers.
#[derive(Debug, Clone)]
pub struct Bounds(Cow<'static, [f64]>);

impl PartialEq for Bounds {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len()
            && self
                .0
                .iter()
                .zip(other.0.iter())
                .all(|(left, right)| left.to_bits() == right.to_bits())
    }
}

/// No bound is NaN ([`Bounds::new`]): equality is total.
impl Eq for Bounds {}

impl Bounds {
    /// `bounds`, checked as the program is compiled where it is a constant.
    ///
    /// # Panics
    ///
    /// Where `bounds` are no histogram's ([`Bounds::new`]): as an error of
    /// the build, where the bounds are a constant's.
    #[must_use]
    pub const fn constant(bounds: &'static [f64]) -> Self {
        assert!(
            check(bounds).is_ok(),
            "a histogram's bounds are 1 to 64 finite numbers, none below zero, each above the one before"
        );
        Self(Cow::Borrowed(bounds))
    }

    /// `bounds`, where they are a histogram's.
    ///
    /// # Errors
    ///
    /// [`Problem::Boundless`], [`Problem::Many`], [`Problem::Infinite`],
    /// [`Problem::Negative`], [`Problem::Unordered`].
    pub fn new(bounds: Vec<f64>) -> Result<Self, Problem> {
        check(&bounds)?;
        Ok(Self(Cow::Owned(bounds)))
    }

    /// The bounds, in order.
    #[must_use]
    pub fn as_slice(&self) -> &[f64] {
        &self.0
    }

    /// How many buckets they make: one a bound, and the one beyond.
    #[must_use]
    pub fn buckets(&self) -> usize {
        self.0.len() + 1
    }

    /// The place of the bucket `observation` is counted in: the first whose
    /// bound is at or above it, and the last, beyond every bound, where none
    /// is -- a NaN's too, as Prometheus's own client counts one.
    #[must_use]
    pub fn bucket(&self, observation: f64) -> usize {
        if observation.is_nan() {
            return self.0.len();
        }
        self.0.partition_point(|bound| *bound < observation)
    }
}

/// A subject's reading of a histogram: the count of each bucket, the last
/// beyond every bound, and the sum of the observations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Distribution {
    bounds: Bounds,
    counts: Vec<u64>,
    sum: Total,
}

impl Distribution {
    /// The reading of a histogram of `bounds` whose buckets counted `counts`
    /// -- in the order of the buckets, the last beyond every bound -- and
    /// whose observations sum to `sum`.
    ///
    /// # Errors
    ///
    /// [`Problem::Counts`] where there are not as many counts as buckets,
    /// [`Problem::Overflow`] where they add up to more than 2^63 - 1.
    pub fn new(bounds: &Bounds, counts: &[u64], sum: Total) -> Result<Self, Problem> {
        if counts.len() != bounds.buckets() {
            return Err(Problem::Counts {
                expected: bounds.buckets(),
                found: counts.len(),
            });
        }
        let count = counts.iter().map(|count| u128::from(*count)).sum::<u128>();
        if i64::try_from(count).is_err() {
            return Err(Problem::Overflow);
        }
        Ok(Self::of(bounds.clone(), counts.to_vec(), sum))
    }

    /// The reading of `bounds` whose buckets counted `counts`, one a
    /// bucket and no more than 2^63 - 1 in all, as the reader of the
    /// families proves them, and whose observations sum to `sum`.
    pub(crate) fn of(bounds: Bounds, counts: Vec<u64>, sum: Total) -> Self {
        Self {
            bounds,
            counts,
            sum,
        }
    }

    /// The bounds of its buckets.
    #[must_use]
    pub fn bounds(&self) -> &Bounds {
        &self.bounds
    }

    /// The count of each bucket, the last beyond every bound.
    #[must_use]
    pub fn counts(&self) -> &[u64] {
        &self.counts
    }

    /// The count of each bucket and of every bucket below it, as
    /// Prometheus's bucket at its bound `le` counts: the last the count of
    /// all observations.
    pub fn cumulative(&self) -> impl Iterator<Item = u64> + '_ {
        self.counts.iter().scan(0_u64, |below, count| {
            // The counts add up to no more than 2^63 - 1 (`new`).
            *below = below.saturating_add(*count);
            Some(*below)
        })
    }

    /// Each bucket's bound -- none for the last, beyond every bound -- and
    /// its count with every bucket's below it, as Prometheus's bucket at
    /// its bound `le` counts.
    pub fn buckets(&self) -> impl Iterator<Item = (Option<f64>, u64)> + '_ {
        let bounds = self.bounds.as_slice().iter().copied().map(Some);
        bounds.chain([None]).zip(self.cumulative())
    }

    /// How many observations there were.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.cumulative().last().unwrap_or_default()
    }

    /// The sum of the observations.
    #[must_use]
    pub fn sum(&self) -> Total {
        self.sum
    }
}

/// A histogram declared: its family's name, what its observations measure,
/// and its buckets' bounds in that measure's base unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Histogram {
    name: MetricName,
    measure: Measure,
    bounds: Bounds,
}

impl Histogram {
    /// The histogram `name` of observations in `measure`, bucketed by
    /// `bounds`: checked as the program is compiled, where it is a
    /// constant -- declared as a `static`, whose bounds a reading borrows.
    ///
    /// ```
    /// use atomos_catalogue::runtime::Measure;
    /// use atomos_metrics::histogram::{Distribution, Histogram};
    /// use atomos_metrics::{Total, metric_name};
    ///
    /// static DURATION: Histogram = Histogram::constant(
    ///     metric_name!("Example", "RequestDuration"),
    ///     Measure::Seconds,
    ///     &[0.005, 0.05, 0.5],
    /// );
    /// // The program's own counts of each bucket, read out.
    /// let mut counts = [0_u64; 4];
    /// for observed in [0.004, 0.05, 0.7] {
    ///     counts[DURATION.bounds().bucket(observed)] += 1;
    /// }
    /// let sum = Total::new(atomos_metrics::Number::real(0.754).expect("finite"))
    ///     .expect("not below zero");
    /// let reading = Distribution::new(DURATION.bounds(), &counts, sum)?;
    /// assert_eq!(reading.cumulative().collect::<Vec<_>>(), [1, 2, 2, 3]);
    /// # Ok::<(), atomos_metrics::histogram::Problem>(())
    /// ```
    ///
    /// # Panics
    ///
    /// Where `bounds` are no histogram's ([`Bounds::new`]), or `name` leaves
    /// no room for its families' members within [`LONGEST`]: as an error of
    /// the build, where the histogram is a constant.
    #[must_use]
    pub const fn constant(name: MetricName, measure: Measure, bounds: &'static [f64]) -> Self {
        assert!(
            name.len() + 1 + BUCKET.len() <= LONGEST,
            "a histogram's name leaves room for `.Bucket` within the longest name"
        );
        Self {
            name,
            measure,
            bounds: Bounds::constant(bounds),
        }
    }

    /// Its family's name.
    #[must_use]
    pub fn name(&self) -> &MetricName {
        &self.name
    }

    /// What its observations measure.
    #[must_use]
    pub fn measure(&self) -> Measure {
        self.measure
    }

    /// Its buckets' bounds.
    #[must_use]
    pub fn bounds(&self) -> &Bounds {
        &self.bounds
    }

    /// Its family: what it is, and each subject's reading.
    #[must_use]
    pub fn family(
        &self,
        description: impl Into<String>,
        readings: std::collections::BTreeMap<Subject, Distribution>,
    ) -> Family {
        Family::of(self.name.clone(), description, Points::Histogram(readings))
            .measured(self.measure)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_catalogue::runtime::{Bytes, Measure};

    use super::{BOUNDS, Bounds, Distribution, Histogram, Problem};
    use crate::family::{LabelSet, Number, Points, Subject, Total};
    use crate::name::{LONGEST, MetricName};
    use crate::{label_name, metric_name};

    const DURATION: Histogram = Histogram::constant(
        metric_name!("Example", "Duration"),
        Measure::Seconds,
        &[0.005, 0.01, 0.025, 0.05, 0.1],
    );

    fn total(value: f64) -> Total {
        Number::real(value)
            .and_then(Total::new)
            .unwrap_or(Total::count(0))
    }

    /// Verifies: REQ-OBSERVE-382. Technique: boundary. Oracle: specification
    /// -- Prometheus's `le`: a bucket counts what is at or below its bound;
    /// a NaN counts beyond every bound, as `client_golang`'s
    /// `sort.SearchFloat64s` puts it.
    #[test]
    fn an_observation_is_counted_in_the_first_bucket_at_or_above_it() {
        let duration = DURATION;
        let bounds = duration.bounds();
        for (observation, bucket) in [
            (0.0, 0),
            (0.005, 0),
            (0.005_000_1, 1),
            (0.01, 1),
            (0.1, 4),
            (0.100_000_1, 5),
            (f64::INFINITY, 5),
            (f64::NAN, 5),
            (-f64::NAN, 5),
            (-1.0, 0),
        ] {
            assert_eq!(bounds.bucket(observation), bucket, "{observation}");
        }
        assert_eq!(bounds.buckets(), 6);
        assert_eq!(bounds.as_slice(), [0.005, 0.01, 0.025, 0.05, 0.1]);
    }

    /// Verifies: REQ-OBSERVE-382. Technique: boundary, partition. Oracle:
    /// specification -- the bounds the declaration allows.
    #[test]
    fn bounds_are_finite_ordered_and_not_below_zero() {
        assert_eq!(Bounds::new(Vec::new()), Err(Problem::Boundless));
        assert!(Bounds::new(vec![1.0; 1]).is_ok());
        let most: Vec<f64> = (0_u32..).take(BOUNDS).map(f64::from).collect();
        assert!(Bounds::new(most.clone()).is_ok());
        let many: Vec<f64> = (0_u32..).take(BOUNDS + 1).map(f64::from).collect();
        assert_eq!(Bounds::new(many), Err(Problem::Many));
        assert_eq!(Bounds::new(vec![0.0, 1.0]).map(|b| b.buckets()), Ok(3));
        for (bounds, refused) in [
            (vec![1.0, f64::INFINITY], Problem::Infinite { at: 1 }),
            (vec![f64::NAN], Problem::Infinite { at: 0 }),
            (vec![-0.5, 1.0], Problem::Negative { at: 0 }),
            (vec![-0.0, 1.0], Problem::Negative { at: 0 }),
            (vec![1.0, 1.0], Problem::Unordered { at: 1 }),
            (vec![1.0, 2.0, 1.5], Problem::Unordered { at: 2 }),
        ] {
            assert_eq!(Bounds::new(bounds.clone()), Err(refused), "{bounds:?}");
            assert_ne!(atomos_error::said(&refused), "");
        }
        assert_ne!(atomos_error::said(&Problem::Boundless), "");
        assert_ne!(atomos_error::said(&Problem::Many), "");
        // Equal by their numbers, whoever made them.
        assert_eq!(
            Bounds::new(vec![0.005, 0.01, 0.025, 0.05, 0.1]).as_ref(),
            Ok(DURATION.bounds())
        );
        assert_ne!(Bounds::new(vec![0.005]).as_ref(), Ok(DURATION.bounds()));
        assert_ne!(Bounds::new(most).as_ref(), Ok(DURATION.bounds()));
    }

    /// Verifies: REQ-OBSERVE-382. Technique: boundary. Oracle: specification
    /// -- the counts at or below each bound, added by hand.
    #[test]
    fn a_reading_has_a_count_a_bucket_and_no_more_than_an_i64_counts() {
        let duration = DURATION;
        let bounds = duration.bounds();
        let reading = Distribution::new(bounds, &[1, 0, 2, 0, 0, 3], total(0.5));
        let Ok(reading) = reading else {
            panic!("{reading:?}");
        };
        assert_eq!(reading.cumulative().collect::<Vec<_>>(), [1, 1, 3, 3, 3, 6]);
        assert_eq!(
            reading.buckets().collect::<Vec<_>>(),
            [
                (Some(0.005), 1),
                (Some(0.01), 1),
                (Some(0.025), 3),
                (Some(0.05), 3),
                (Some(0.1), 3),
                (None, 6)
            ]
        );
        assert_eq!(reading.count(), 6);
        assert_eq!(reading.counts(), [1, 0, 2, 0, 0, 3]);
        assert_eq!(reading.sum(), total(0.5));
        assert_eq!(reading.bounds(), bounds);
        assert_eq!(
            Distribution::new(bounds, &[1, 2], total(0.0)),
            Err(Problem::Counts {
                expected: 6,
                found: 2
            })
        );
        let half = u64::try_from(i64::MAX).unwrap_or_default();
        assert!(Distribution::new(bounds, &[half, 0, 0, 0, 0, 0], total(0.0)).is_ok());
        assert_eq!(
            Distribution::new(bounds, &[half, 1, 0, 0, 0, 0], total(0.0)),
            Err(Problem::Overflow)
        );
        assert_eq!(
            Distribution::new(bounds, &[u64::MAX; 6], total(0.0)),
            Err(Problem::Overflow)
        );
        for refused in [
            Problem::Overflow,
            Problem::Counts {
                expected: 2,
                found: 1,
            },
        ] {
            assert_ne!(atomos_error::said(&refused), "");
        }
    }

    /// Verifies: REQ-OBSERVE-381, REQ-OBSERVE-382. Technique: partition.
    /// Oracle: specification -- the declaration's name and measure are its
    /// family's.
    #[test]
    fn a_histogram_s_family_is_named_and_measured_as_it_is_declared() {
        assert_eq!(DURATION.name().as_str(), "de.ts13.atomos.Example.Duration");
        assert_eq!(DURATION.measure(), Measure::Seconds);
        let subject = Subject::from(LabelSet::new().with(label_name!("route"), "/"));
        let reading = Distribution::new(DURATION.bounds(), &[0; 6], total(0.0));
        let Ok(reading) = reading else {
            panic!("{reading:?}");
        };
        let family = DURATION.family(
            "How long a request took",
            BTreeMap::from([(subject.clone(), reading.clone())]),
        );
        assert_eq!(family.name(), DURATION.name());
        assert_eq!(family.description(), "How long a request took");
        assert_eq!(family.measure(), Some(Measure::Seconds));
        assert_eq!(family.points().type_name(), "histogram");
        assert_eq!(
            family.points(),
            &Points::Histogram(BTreeMap::from([(subject, reading)]))
        );
    }

    /// Verifies: REQ-OBSERVE-382. Technique: boundary. Oracle: specification
    /// -- a declaration made as the program runs is the one compiled, and
    /// refused where its bounds are no histogram's or its name leaves no
    /// room for `.Bucket`.
    #[test]
    fn a_histogram_declared_as_the_program_runs_is_checked_as_one_compiled() {
        let made = Histogram::constant(
            metric_name!("Example", "Duration"),
            Measure::Seconds,
            &[0.005, 0.01, 0.025, 0.05, 0.1],
        );
        assert_eq!(made, DURATION);
        let longest = format!("io.a.{}", "D".repeat(LONGEST - 5 - ".Bucket".len()));
        let Ok(name) = MetricName::read("io.a", &longest) else {
            panic!("{longest} is a name");
        };
        let made = Histogram::constant(name.clone(), Measure::Bytes(Bytes::Memory), &[1.0]);
        assert_eq!(made.name(), &name);
        assert_eq!(made.measure(), Measure::Bytes(Bytes::Memory));
        let longer = format!("{longest}D");
        let Ok(name) = MetricName::read("io.a", &longer) else {
            panic!("{longer} is a name");
        };
        assert!(
            std::panic::catch_unwind(|| Histogram::constant(name, Measure::Seconds, &[1.0]))
                .is_err()
        );
        assert!(std::panic::catch_unwind(|| Bounds::constant(&[])).is_err());
        assert!(std::panic::catch_unwind(|| Bounds::constant(&[2.0, 1.0])).is_err());
    }
}

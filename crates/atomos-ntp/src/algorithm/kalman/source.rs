// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Adopted from ntp-proto 1.9.0's `src/algorithm/kalman/source.rs`, which it
//! follows no longer: Statime replaced that algorithm by statime-algo's
//! (decision 0153 item 12); what atomos changed from it is in the crate's
//! `ATTRIBUTION.md`.
//!
//! One source's filter: a Kalman filter over its offset and frequency,
//! started from the mean of its first eight measurements, its noise
//! estimated from the round trips (a server) or fixed (the hypervisor's
//! clock), with the poll interval and the wander estimate it adapts.
//!
//! The filter and its constants are upstream's, as the paper behind them
//! sets them out (ntpd-rs's `docs/algorithm`); what atomos changed is that
//! no source here is periodic -- PPS is not taken -- and that a snapshot
//! carries whose clock the source reads, which the selection counts.

use std::collections::VecDeque;
use std::fmt::Debug;

use super::matrix::{Matrix, Vector};
use super::{AlgorithmConfiguration, ControllerMessage, SourceMessage, SourceSnapshot, sqr};
use crate::algorithm::ObservableSourceTimedata;
use crate::configuration::{Origin, SourceConfiguration};
use crate::source::Measurement;
use crate::time::{MonotonicInstant, PollInterval, PollIntervalLimits, SignedDuration, Timestamp};

/// The state of a filter: its estimate of the offset and the frequency,
/// their covariance, and the moment they are of.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct FilterState {
    /// Offset in seconds, frequency in seconds per second.
    pub(super) state: Vector<2>,
    /// Their covariance.
    pub(super) uncertainty: Matrix<2, 2>,
    /// The moment the estimate is of.
    pub(super) time: Timestamp,
}

/// How a measurement fitted the estimate.
pub(super) struct MeasurementStatistics {
    /// The probability of a measurement at least as far from the
    /// prediction.
    pub(super) observe_probability: f64,
    /// How much the measurement moved the estimate, nought to one.
    pub(super) weight: f64,
}

impl FilterState {
    /// The estimate moved on to `time`, the uncertainty grown by `wander`
    /// meanwhile; unchanged for a time before its own.
    #[must_use]
    pub(super) fn progress_time(&self, time: Timestamp, wander: f64) -> Self {
        if time.is_before(self.time) {
            return *self;
        }
        let elapsed = (time - self.time).to_seconds();
        let update = Matrix::new([[1.0, elapsed], [0.0, 1.0]]);
        let process_noise = Matrix::new([
            [
                wander * elapsed * elapsed * elapsed / 3.,
                wander * elapsed * elapsed / 2.,
            ],
            [wander * elapsed * elapsed / 2., wander * elapsed],
        ]);
        Self {
            state: update * self.state,
            uncertainty: update * self.uncertainty * update.transpose() + process_noise,
            time,
        }
    }

    /// The estimate corrected by `value`, measured through `measurement`
    /// with `noise`, and how it fitted.
    #[must_use]
    pub(super) fn absorb_measurement(
        &self,
        measurement: Matrix<1, 2>,
        value: Vector<1>,
        noise: Matrix<1, 1>,
    ) -> (Self, MeasurementStatistics) {
        let difference = value - measurement * self.state;
        let difference_covariance =
            measurement * self.uncertainty * measurement.transpose() + noise;
        let update_strength =
            self.uncertainty * measurement.transpose() * difference_covariance.inverse();
        (
            Self {
                state: self.state + update_strength * difference,
                uncertainty: ((Matrix::unit() - update_strength * measurement) * self.uncertainty)
                    .symmetrise(),
                time: self.time,
            },
            self.fit(measurement, value, noise),
        )
    }

    /// How `value`, measured through `measurement` with `noise`, fits the
    /// estimate, which it leaves as it is.
    #[must_use]
    pub(super) fn fit(
        &self,
        measurement: Matrix<1, 2>,
        value: Vector<1>,
        noise: Matrix<1, 1>,
    ) -> MeasurementStatistics {
        let difference = value - measurement * self.state;
        let difference_covariance =
            measurement * self.uncertainty * measurement.transpose() + noise;
        MeasurementStatistics {
            observe_probability: chi_1(
                difference.inner(difference_covariance.inverse() * difference),
            ),
            weight: 1.0 - noise.determinant() / difference_covariance.determinant(),
        }
    }

    /// The estimate merged with another of the same moment, each weighted
    /// by the other's uncertainty.
    #[must_use]
    pub(super) fn merge(&self, other: &Self) -> Self {
        let mixer = (self.uncertainty + other.uncertainty).inverse();
        Self {
            state: self.state + self.uncertainty * mixer * (other.state - self.state),
            uncertainty: self.uncertainty * mixer * other.uncertainty,
            time: self.time,
        }
    }

    /// The estimate with the server's own uncertainty, `dispersion`
    /// seconds, added to its offset's.
    #[must_use]
    pub(super) fn add_server_dispersion(&self, dispersion: f64) -> Self {
        Self {
            state: self.state,
            uncertainty: self.uncertainty + Matrix::new([[sqr(dispersion), 0.0], [0.0, 0.0]]),
            time: self.time,
        }
    }

    /// The offset, in seconds.
    pub(super) const fn offset(&self) -> f64 {
        self.state.ventry(0)
    }

    /// The offset's variance.
    pub(super) const fn offset_variance(&self) -> f64 {
        self.uncertainty.entry(0, 0)
    }

    /// The frequency, in seconds per second.
    pub(super) const fn frequency(&self) -> f64 {
        self.state.ventry(1)
    }

    /// The estimate with its offset held within `low` to `high` seconds,
    /// its frequency as it is, and the offset's variance grown by the
    /// square of the way it was moved: an estimate held from where its
    /// sources put it is no more certain than that distance.
    #[must_use]
    pub(super) fn held_within(&self, low: f64, high: f64) -> Self {
        let held = self.offset().max(low).min(high);
        Self {
            state: Vector::new_vector([held, self.frequency()]),
            uncertainty: self.uncertainty
                + Matrix::new([[sqr(held - self.offset()), 0.0], [0.0, 0.0]]),
            time: self.time,
        }
    }

    /// The frequency's variance.
    pub(super) const fn frequency_variance(&self) -> f64 {
        self.uncertainty.entry(1, 1)
    }

    /// The estimate after the clock was stepped by `steer` seconds.
    #[must_use]
    pub(super) fn process_offset_steering(&self, steer: f64) -> Self {
        Self {
            state: self.state - Vector::new_vector([steer, 0.0]),
            uncertainty: self.uncertainty,
            time: self.time + SignedDuration::from_seconds(steer),
        }
    }

    /// The estimate after the clock's frequency was changed by `steer` at
    /// `time`.
    #[must_use]
    pub(super) fn process_frequency_steering(
        &self,
        time: Timestamp,
        steer: f64,
        wander: f64,
    ) -> Self {
        let mut result = self.progress_time(time, wander);
        result.state = result.state - Vector::new_vector([0.0, steer]);
        result
    }
}

/// The last eight values of something, for their mean and variance.
#[derive(Debug, Clone, Default)]
pub(crate) struct AveragingBuffer {
    /// The values, a ring.
    data: [f64; 8],
    /// Where the next goes.
    next: usize,
}

/// The upper tail of the chi-squared distribution of one degree of freedom
/// at `chi`, by Abramowitz and Stegun's 7.1.26 for the error function.
fn chi_1(chi: f64) -> f64 {
    const P: f64 = 0.327_591_1;
    const A1: f64 = 0.254_829_592;
    const A2: f64 = -0.284_496_736;
    const A3: f64 = 1.421_413_741;
    const A4: f64 = -1.453_152_027;
    const A5: f64 = 1.061_405_429;

    let x = (chi / 2.).sqrt();
    let t = 1. / (1. + P * x);
    (A1 * t + A2 * t * t + A3 * t * t * t + A4 * t * t * t * t + A5 * t * t * t * t * t)
        * (-(x * x)).exp()
}

impl AveragingBuffer {
    /// The mean.
    fn mean(&self) -> f64 {
        self.data.iter().sum::<f64>() / 8.0
    }

    /// The sample variance.
    fn variance(&self) -> f64 {
        let mean = self.mean();
        self.data.iter().map(|value| sqr(value - mean)).sum::<f64>() / 7.0
    }

    /// `value` kept, the oldest given up.
    fn update(&mut self, value: f64) {
        self.data[self.next] = value;
        self.next = (self.next + 1) % self.data.len();
    }
}

/// How noisy a source's measurements are.
pub(crate) trait MeasurementNoiseEstimator {
    /// What a measurement's round trip is: a length for a server, nothing
    /// for a clock read directly.
    type MeasurementDelay;

    /// A measurement's round trip taken in, measured at `at`.
    fn update(&mut self, delay: Self::MeasurementDelay, at: MonotonicInstant);
    /// The variance of the offset of a measurement whose round trip took
    /// `delay`.
    fn noise_estimate(&self, delay: Self::MeasurementDelay) -> f64;
    /// The variance the poll interval judges a measurement of `delay` by:
    /// what the source's answers are worth as its path gives them now.
    fn poll_noise_estimate(&self, delay: Self::MeasurementDelay) -> f64;
    /// Whether the round trip is so long that the measurement is passed
    /// over.
    fn is_outlier(&self, delay: Self::MeasurementDelay, threshold: f64) -> bool;
    /// The round trip as the filter takes it.
    fn preprocess(&self, delay: Self::MeasurementDelay) -> Self::MeasurementDelay;
    /// The estimator a filter starting again starts with.
    fn reset(&self) -> Self;
    /// The longest round trip of the first `samples`.
    fn max_roundtrip(&self, samples: usize) -> f64;
    /// The mean round trip.
    fn delay_mean(&self) -> f64;
}

/// How long a round trip counts towards its path's floor: an hour of the
/// monotonic clock. Long enough that a path whose answers are held up most
/// of the time -- the virtual clock's, at three in four (measurement 0414)
/// -- still holds four prompt ones. A path that changed for good, a new
/// route or a machine moved to another network, is not left to the hour:
/// it is taken as it is once eight answers say so ([`CHANGED_PATH`]).
const FLOOR_MEMORY: f64 = 3_600.0;

/// The most round trips a path's floor is read from: the hour's at the
/// shortest poll interval the defaults allow, 16 s, and a bound on what one
/// source holds at any shorter.
const FLOOR_MEMORY_LENGTH: usize = 256;

/// A server's round trips, as its filter weighs its measurements by them:
/// the latest eight, whose mean and scatter say what the path takes now --
/// which answer is an outlier, how wide the selection takes the source's
/// interval -- and those of the last hour ([`FLOOR_MEMORY`]), the latest
/// eight always among them, whose four shortest say what the path takes at
/// its best: its floor.
#[derive(Debug, Clone, Default)]
pub(crate) struct RoundTrips {
    /// The latest eight, in seconds, a ring.
    latest: AveragingBuffer,
    /// The floor's memory: when each round trip was measured and how long
    /// it took, in seconds, the oldest first.
    remembered: VecDeque<(MonotonicInstant, f64)>,
    /// The path's floor: the four shortest round trips remembered, in
    /// seconds, the shortest first, as many as are remembered up to four;
    /// kept at each round trip taken in, read by both noise estimates.
    floor: Vec<f64>,
}

/// How many of their own standard deviations the eight latest round trips'
/// shortest must lie above the floor's shortest for the path to have
/// changed for good. Answers held up on their way scatter as widely as
/// they are held -- on the virtual clock from nought to 100 ms -- so eight
/// held ones lie within about one of their deviations of the floor at the
/// least; a path that changed -- a failover to another link, a tunnel come
/// up -- gives eight that lie together, tens of their deviations above the
/// old floor (roadmap M5.239, a lasting change of path).
const CHANGED_PATH: f64 = 3.0;

/// How many of the latest round trips say the path changed: eight, as
/// many as a source's latest. Four were replayed too: four held-up answers
/// on the virtual clock lie together often enough to seem a change, and
/// the first recorded run's clock then stood 2.42 ms off its servers' time
/// at the 95th percentile, where eight leave it 1.12 (roadmap M5.239).
const CHANGED_COUNT: usize = 8;

impl RoundTrips {
    /// The floor read again from what is remembered: the four shortest in
    /// one pass, without sorting the hour.
    fn refloor(&mut self) {
        self.floor.clear();
        for &(_, delay) in &self.remembered {
            let place = self.floor.partition_point(|&shorter| shorter <= delay);
            if place < 4 {
                self.floor.insert(place, delay);
                self.floor.truncate(4);
            }
        }
    }

    /// Whether the eight latest round trips lie together, more than
    /// [`CHANGED_PATH`] of their deviations above the floor: the path
    /// changed for good, and the floor before it is no longer the path's.
    fn changed(&self) -> bool {
        let newest: Vec<f64> = self
            .remembered
            .iter()
            .rev()
            .take(CHANGED_COUNT)
            .map(|(_, delay)| *delay)
            .collect();
        let shortest = newest.iter().copied().fold(f64::INFINITY, f64::min);
        let deviation = (scatter(&newest) * 4.0).sqrt();
        let floor = self.floor.first().copied().unwrap_or(shortest);
        shortest - floor > CHANGED_PATH * deviation
    }
}

/// A quarter of the sample variance of `best`, at most four round trips:
/// the noise of an offset measured over them, half of each round trip
/// counting.
fn scatter(best: &[f64]) -> f64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "at most four round trips, which a float counts exactly"
    )]
    let (count, deviations) = (best.len() as f64, best.len().max(2) as f64 - 1.0);
    let mean = best.iter().sum::<f64>() / count.max(1.0);
    best.iter().map(|value| sqr(value - mean)).sum::<f64>() / deviations / 4.0
}

/// The square of half what a round trip of `delay` took beyond the
/// shortest of `floor`, nought where it was none.
fn excess(floor: &[f64], delay: SignedDuration) -> f64 {
    let shortest = floor.first().copied().unwrap_or_default();
    sqr((delay.to_seconds() - shortest).max(0.0) / 2.0)
}

impl MeasurementNoiseEstimator for RoundTrips {
    type MeasurementDelay = SignedDuration;

    fn update(&mut self, delay: SignedDuration, at: MonotonicInstant) {
        self.latest.update(delay.to_seconds());
        self.remembered.push_back((at, delay.to_seconds()));
        let latest = self.latest.data.len();
        while self.remembered.len() > FLOOR_MEMORY_LENGTH
            || (self.remembered.len() > latest
                && self
                    .remembered
                    .front()
                    .is_some_and(|(then, _)| at.abs_diff(*then).to_seconds() > FLOOR_MEMORY))
        {
            self.remembered.pop_front();
        }
        self.refloor();
        if self.remembered.len() > latest && self.changed() {
            self.remembered
                .drain(..self.remembered.len() - CHANGED_COUNT);
            self.refloor();
        }
    }

    /// The scatter of the path's floor -- its four shortest round trips
    /// remembered, a quarter of their variance: the noise of the path at
    /// its best, where upstream took all eight latest -- and the square of
    /// half the round trip's excess over the shortest remembered: an NTP
    /// measurement's offset lies within half its round trip of the true
    /// one, however unevenly the delay falls on the two ways (RFC 5905
    /// section 8), so what a round trip took beyond the path's shortest may
    /// move its offset by half as much, all of it on one way. A queue or a
    /// pause on one way only -- a busy link's, or the virtual clock's,
    /// which read 0.3 of the round trip's excess as the offset's error over
    /// QEMU's virtual clock (measurement 0414) -- is so weighed out, where
    /// upstream's variance of all eight weighed a measurement of a 100 ms
    /// round trip as one of 2 ms, and the clock followed the queue. The
    /// floor is the last hour's, not the latest eight's: where those eight
    /// were all held up, their shortest is long, and an answer held up as
    /// long weighed as a prompt one (roadmap M5.239).
    fn noise_estimate(&self, delay: SignedDuration) -> f64 {
        scatter(&self.floor) + excess(&self.floor, delay)
    }

    /// The noise estimate with the scatter of the path's present answers
    /// -- the four shortest of the latest eight, as before the floor was
    /// the hour's -- in place of the floor's. The floor's four are the
    /// hour's best, on a path of many held-up answers so close together
    /// that a prompt answer weighs nearly all and one off by the path's own
    /// jitter seems a step: judged so, the filter asked the virtual clock's
    /// servers twice as often as before, and at the shortest interval after
    /// every such seeming step (measurement 0414). How often a server is
    /// asked is a matter of what its answers are worth as the path gives
    /// them, held-up ones among them, not of its best (roadmap M5.239).
    fn poll_noise_estimate(&self, delay: SignedDuration) -> f64 {
        let mut latest = self.latest.data;
        latest.sort_by(f64::total_cmp);
        scatter(&latest[..4]) + excess(&self.floor, delay)
    }

    fn is_outlier(&self, delay: SignedDuration, threshold: f64) -> bool {
        (delay.to_seconds() - self.latest.mean()) > threshold * self.latest.variance().sqrt()
    }

    fn preprocess(&self, delay: SignedDuration) -> SignedDuration {
        delay.max(MIN_DELAY)
    }

    fn reset(&self) -> Self {
        Self::default()
    }

    fn max_roundtrip(&self, samples: usize) -> f64 {
        self.latest.data[..samples.min(8)]
            .iter()
            .copied()
            .fold(0.0, f64::max)
    }

    fn delay_mean(&self) -> f64 {
        self.latest.mean()
    }
}

/// The noise of a clock read directly, the hypervisor's: fixed, as its
/// driver's precision and accuracy say.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FixedMeasurementNoise {
    /// The variance of a reading.
    pub(super) precision: f64,
    /// How far a reading may be off, in seconds.
    pub(super) accuracy: f64,
}

impl MeasurementNoiseEstimator for FixedMeasurementNoise {
    type MeasurementDelay = ();

    fn update(&mut self, (): (), _at: MonotonicInstant) {}

    fn noise_estimate(&self, (): ()) -> f64 {
        self.precision
    }

    fn poll_noise_estimate(&self, (): ()) -> f64 {
        self.precision
    }

    fn is_outlier(&self, (): (), _threshold: f64) -> bool {
        false
    }

    fn preprocess(&self, (): ()) {}

    fn reset(&self) -> Self {
        *self
    }

    /// The round trip it has running ([`Self::delay_mean`]), from its first
    /// reading: a fixed noise's longest is its mean, so that a filter still
    /// starting up is as uncertain as a running one, microseconds (decision
    /// 0207). Whether its first reading is taken is the controller's to say
    /// (decision 0153, as amended 2026-12-29); a placeholder second stood
    /// here until then, which kept it out of the selection until its eighth
    /// whatever the clock's state.
    fn max_roundtrip(&self, _samples: usize) -> f64 {
        self.delay_mean()
    }

    fn delay_mean(&self) -> f64 {
        4.0 * self.accuracy
    }
}

/// The variance of the offset of a filter still starting up, in seconds
/// squared, whose samples' longest round trip took `max_roundtrip`
/// seconds: half that round trip, squared. An NTP measurement's offset
/// lies within half its round trip of the true offset, however unevenly
/// the delay falls on the way there and back (RFC 5905 section 8); so does
/// the mean of several, and that bound is taken as the standard deviation,
/// which is more than a uniform error over it has. Upstream put the round
/// trip itself, in seconds, where a variance in seconds squared belongs:
/// that made a sample of 50 ms as uncertain as 224 ms, and the selection,
/// which takes an interval of two standard deviations and a quarter of the
/// round trip up to [`AlgorithmConfiguration::maximum_source_uncertainty`],
/// took no source whose first answer took longer than about 15 ms until
/// its eighth sample, two minutes later at the shortest poll interval. Now
/// it takes one whose answers took up to 200 ms from the first: 1.25 round
/// trips are the quarter of a second. The hypervisor's clock starts as
/// uncertain as it runs ([`FixedMeasurementNoise::max_roundtrip`]).
fn initial_variance(max_roundtrip: f64) -> f64 {
    sqr(max_roundtrip / 2.0)
}

/// The variance of a filter's frequency from its first sample until the
/// Kalman filter has measured it, in seconds a second squared: the one
/// value both the estimate of a filter still starting up and the Kalman
/// filter's start read, so that they cannot part again. Upstream gave the
/// former 100, ten seconds a second, which made an estimate moved forward
/// to another source's moment useless after some 12 ms (decision 0153
/// item 6).
fn initial_frequency_variance(algorithm: &AlgorithmConfiguration) -> f64 {
    sqr(algorithm.initial_frequency_uncertainty)
}

/// A filter's first eight measurements, averaged before the Kalman filter
/// starts from them: until then the source's estimate is their mean, its
/// standard deviation half their longest round trip ([`initial_variance`]).
#[derive(Debug, Clone)]
struct InitialSourceFilter<D: Debug + Copy, N: MeasurementNoiseEstimator<MeasurementDelay = D>> {
    /// The noise estimator.
    noise_estimator: N,
    /// The offsets so far.
    initial_offset: AveragingBuffer,
    /// The last measurement.
    last_measurement: Option<Measurement<D>>,
    /// How many there have been.
    samples: usize,
}

impl<D: Debug + Copy, N: MeasurementNoiseEstimator<MeasurementDelay = D>>
    InitialSourceFilter<D, N>
{
    /// A filter of no measurement yet.
    fn new(noise_estimator: N) -> Self {
        Self {
            noise_estimator,
            initial_offset: AveragingBuffer::default(),
            last_measurement: None,
            samples: 0,
        }
    }

    /// `measurement` taken in.
    fn update(&mut self, measurement: Measurement<D>) {
        self.noise_estimator
            .update(measurement.delay, measurement.monotime);
        self.initial_offset.update(measurement.offset.to_seconds());
        self.samples += 1;
        self.last_measurement = Some(measurement);
    }

    /// The offsets after the clock was stepped by `steer` seconds.
    fn process_offset_steering(&mut self, steer: f64) {
        for sample in &mut self.initial_offset.data {
            *sample -= steer;
        }
    }
}

/// A filter past its start: the Kalman filter itself.
#[derive(Debug, Clone)]
struct SourceFilter<D: Debug + Copy, N: MeasurementNoiseEstimator<MeasurementDelay = D>> {
    /// The estimate.
    state: FilterState,
    /// The clock's wander, the variance its frequency gains a second.
    clock_wander: f64,
    /// The noise estimator.
    noise_estimator: N,
    /// The measurements' count towards a change of the wander estimate.
    precision_score: i32,
    /// Their count towards a change of the poll interval.
    poll_score: i32,
    /// The poll interval the filter wants.
    desired_poll_interval: PollInterval,
    /// The last measurement taken.
    last_measurement: Measurement<D>,
    /// Whether the last measurement was passed over as an outlier, so
    /// that two in a row are not.
    previous_was_outlier: bool,
    /// When the filter last took a measurement.
    last_iteration: Timestamp,
}

impl<D: Debug + Copy, N: MeasurementNoiseEstimator<MeasurementDelay = D>> SourceFilter<D, N> {
    /// `measurement` absorbed, with how it fitted, how it fitted as the
    /// poll interval judges it ([`MeasurementNoiseEstimator::poll_noise_estimate`])
    /// and how long since the last one it came, in seconds.
    fn absorb_measurement(
        &mut self,
        measurement: Measurement<D>,
    ) -> (MeasurementStatistics, MeasurementStatistics, f64) {
        let measurement_interval =
            (measurement.localtime - self.last_measurement.localtime).to_seconds();
        let observes = Matrix::new([[1., 0.]]);
        let value = Vector::new_vector([measurement.offset.to_seconds()]);
        let polled = self.state.fit(
            observes,
            value,
            Matrix::new([[self.noise_estimator.poll_noise_estimate(measurement.delay)]]),
        );
        let (state, statistics) = self.state.absorb_measurement(
            observes,
            value,
            Matrix::new([[self.noise_estimator.noise_estimate(measurement.delay)]]),
        );
        self.state = state;
        self.last_measurement = measurement;
        (statistics, polled, measurement_interval)
    }

    /// The poll interval adapted to how much measurements still teach.
    fn update_desired_poll(
        &mut self,
        source: SourceConfiguration,
        algorithm: &AlgorithmConfiguration,
        probability: f64,
        weight: f64,
        measurement_interval: f64,
    ) {
        let reference = self.desired_poll_interval.as_duration().to_seconds();
        if weight < algorithm.poll_interval_low_weight && measurement_interval / reference > 0.75 {
            self.poll_score -= 1;
        } else if weight > algorithm.poll_interval_high_weight
            && measurement_interval / reference < 1.4
        {
            self.poll_score += 1;
        } else {
            self.poll_score -= self.poll_score.signum();
        }
        if probability <= algorithm.poll_interval_step_threshold {
            self.desired_poll_interval = source.poll_interval_limits.min;
            self.poll_score = 0;
        } else if self.poll_score <= -algorithm.poll_interval_hysteresis {
            self.desired_poll_interval = self
                .desired_poll_interval
                .doubled(source.poll_interval_limits);
            self.poll_score = 0;
        } else if self.poll_score >= algorithm.poll_interval_hysteresis {
            self.desired_poll_interval = self
                .desired_poll_interval
                .halved(source.poll_interval_limits);
            self.poll_score = 0;
        }
    }

    /// The wander estimate adapted to how well measurements fit.
    fn update_wander_estimate(
        &mut self,
        algorithm: &AlgorithmConfiguration,
        probability: f64,
        weight: f64,
    ) {
        if 1. - probability < algorithm.precision_low_probability
            && weight > algorithm.precision_minimum_weight
        {
            self.precision_score -= 1;
        } else if 1. - probability > algorithm.precision_high_probability {
            self.precision_score += 1;
        } else {
            self.precision_score -= self.precision_score.signum();
        }
        if self.precision_score <= -algorithm.precision_hysteresis {
            self.clock_wander /= 4.0;
            self.precision_score = 0;
        } else if self.precision_score >= algorithm.precision_hysteresis {
            self.clock_wander *= 4.0;
            self.precision_score = 0;
        }
    }

    /// `measurement` taken in; whether it was.
    fn update(
        &mut self,
        source: SourceConfiguration,
        algorithm: &AlgorithmConfiguration,
        measurement: Measurement<D>,
    ) -> bool {
        // What the server says of itself is current whatever the filter
        // makes of the measurement.
        self.last_measurement.root_delay = measurement.root_delay;
        self.last_measurement.root_uncertainty = measurement.root_uncertainty;
        self.last_measurement.stratum = measurement.stratum;
        self.last_measurement.leap = measurement.leap;
        if measurement.localtime.is_before(self.state.time) {
            return false;
        }
        self.last_iteration = measurement.localtime;
        if !self.previous_was_outlier
            && self
                .noise_estimator
                .is_outlier(measurement.delay, algorithm.delay_outlier_threshold)
        {
            self.previous_was_outlier = true;
            return false;
        }
        self.previous_was_outlier = false;
        self.state = self
            .state
            .progress_time(measurement.localtime, self.clock_wander);
        self.noise_estimator
            .update(measurement.delay, measurement.monotime);
        let (statistics, polled, interval) = self.absorb_measurement(measurement);
        self.update_wander_estimate(algorithm, statistics.observe_probability, statistics.weight);
        self.update_desired_poll(
            source,
            algorithm,
            polled.observe_probability,
            polled.weight,
            interval,
        );
        true
    }

    /// The filter after the clock was stepped by `steer` seconds.
    fn process_offset_steering(&mut self, steer: f64) {
        self.state = self.state.process_offset_steering(steer);
        self.last_measurement.offset -= SignedDuration::from_seconds(steer);
        self.last_measurement.localtime += SignedDuration::from_seconds(steer);
    }

    /// The filter after the clock's frequency changed by `steer` at `time`.
    fn process_frequency_steering(&mut self, time: Timestamp, steer: f64) {
        self.state = self
            .state
            .process_frequency_steering(time, steer, self.clock_wander);
        self.last_measurement.offset += SignedDuration::from_seconds(
            steer * (time - self.last_measurement.localtime).to_seconds(),
        );
    }
}

/// A filter, starting up or running.
#[derive(Debug, Clone)]
enum SourceState<D: Debug + Copy, N: MeasurementNoiseEstimator<MeasurementDelay = D> + Clone> {
    /// Its first eight measurements.
    Initial(InitialSourceFilter<D, N>),
    /// The Kalman filter.
    Stable(SourceFilter<D, N>),
}

/// The shortest round trip a measurement is taken to have: 2^-18 s.
const MIN_DELAY: SignedDuration = SignedDuration::from_exponent(-18);

impl<D: Debug + Copy, N: MeasurementNoiseEstimator<MeasurementDelay = D> + Clone>
    SourceState<D, N>
{
    /// `measurement` taken in; whether the filter changed.
    fn update(
        &mut self,
        source: SourceConfiguration,
        algorithm: &AlgorithmConfiguration,
        mut measurement: Measurement<D>,
    ) -> bool {
        match self {
            Self::Initial(filter) => {
                measurement.delay = filter.noise_estimator.preprocess(measurement.delay);
                filter.update(measurement);
                if filter.samples == 8 {
                    *self = Self::Stable(SourceFilter {
                        state: FilterState {
                            state: Vector::new_vector([filter.initial_offset.mean(), 0.]),
                            uncertainty: Matrix::new([
                                [filter.initial_offset.variance(), 0.],
                                [0., initial_frequency_variance(algorithm)],
                            ]),
                            time: measurement.localtime,
                        },
                        clock_wander: sqr(algorithm.initial_wander),
                        noise_estimator: filter.noise_estimator.clone(),
                        precision_score: 0,
                        poll_score: 0,
                        desired_poll_interval: source.initial_poll_interval,
                        last_measurement: measurement,
                        previous_was_outlier: false,
                        last_iteration: measurement.localtime,
                    });
                }
                true
            }
            Self::Stable(filter) => {
                measurement.delay = filter.noise_estimator.preprocess(measurement.delay);
                let localtime_difference =
                    measurement.localtime - filter.last_measurement.localtime;
                let monotime_difference = measurement
                    .monotime
                    .abs_diff(filter.last_measurement.monotime);
                if localtime_difference.abs_diff(monotime_difference) > algorithm.meddling_threshold
                {
                    // Something else moved the clock: what the filter knew
                    // is of another clock, and it starts again.
                    *self = self.restarted();
                    false
                } else {
                    filter.update(source, algorithm, measurement)
                }
            }
        }
    }

    /// The filter started again: no measurement yet, the noise estimator's
    /// own start.
    fn restarted(&self) -> Self {
        let noise_estimator = match self {
            Self::Initial(filter) => &filter.noise_estimator,
            Self::Stable(filter) => &filter.noise_estimator,
        };
        Self::Initial(InitialSourceFilter::new(noise_estimator.reset()))
    }

    /// The filter as the selection sees it; none before a measurement.
    #[expect(
        clippy::cast_precision_loss,
        reason = "at most eight samples, which a float counts exactly"
    )]
    fn snapshot<Index: Copy>(
        &self,
        index: Index,
        origin: Origin,
        algorithm: &AlgorithmConfiguration,
    ) -> Option<SourceSnapshot<Index>> {
        match self {
            Self::Initial(InitialSourceFilter {
                noise_estimator,
                initial_offset,
                last_measurement: Some(last_measurement),
                samples,
            }) => {
                let max_roundtrip = noise_estimator.max_roundtrip(*samples);
                Some(SourceSnapshot {
                    index,
                    origin,
                    source_uncertainty: last_measurement.root_uncertainty,
                    source_delay: last_measurement.root_delay,
                    leap_indicator: last_measurement.leap,
                    last_update: last_measurement.localtime,
                    delay: max_roundtrip,
                    state: FilterState {
                        state: Vector::new_vector([
                            initial_offset.data[..*samples].iter().sum::<f64>() / *samples as f64,
                            0.0,
                        ]),
                        uncertainty: Matrix::new([
                            [initial_variance(max_roundtrip), 0.0],
                            [0.0, initial_frequency_variance(algorithm)],
                        ]),
                        time: last_measurement.localtime,
                    },
                    wander: algorithm.initial_wander,
                    starting: true,
                })
            }
            Self::Initial(_) => None,
            Self::Stable(filter) => Some(SourceSnapshot {
                index,
                origin,
                state: filter.state,
                wander: filter.clock_wander,
                delay: filter.noise_estimator.delay_mean(),
                source_uncertainty: filter.last_measurement.root_uncertainty,
                source_delay: filter.last_measurement.root_delay,
                leap_indicator: filter.last_measurement.leap,
                last_update: filter.last_iteration,
                starting: false,
            }),
        }
    }

    /// The poll interval the filter wants.
    const fn desired_poll(&self, limits: PollIntervalLimits) -> PollInterval {
        match self {
            Self::Initial(_) => limits.min,
            Self::Stable(filter) => filter.desired_poll_interval,
        }
    }
}

/// A source's filter, as the controller hands it out and the source holds
/// it.
#[derive(Debug, Clone)]
pub(crate) struct SourceController<
    D: Debug + Copy,
    N: MeasurementNoiseEstimator<MeasurementDelay = D> + Clone,
> {
    /// The source.
    index: crate::configuration::SourceId,
    /// Whose clock it reads.
    origin: Origin,
    /// The filter.
    state: SourceState<D, N>,
    /// The constants.
    algorithm: AlgorithmConfiguration,
    /// How it is asked.
    source: SourceConfiguration,
}

/// The filter of a server's source, whose measurements have a round trip.
pub(crate) type TwoWaySourceController = SourceController<SignedDuration, RoundTrips>;

/// The filter of a clock read directly, the hypervisor's.
pub(crate) type OneWaySourceController = SourceController<(), FixedMeasurementNoise>;

impl<D: Debug + Copy, N: MeasurementNoiseEstimator<MeasurementDelay = D> + Clone>
    SourceController<D, N>
{
    /// The filter of `index`, reading `origin`'s clock, with no
    /// measurement yet.
    pub(super) fn new(
        index: crate::configuration::SourceId,
        origin: Origin,
        algorithm: AlgorithmConfiguration,
        source: SourceConfiguration,
        noise_estimator: N,
    ) -> Self {
        Self {
            index,
            origin,
            state: SourceState::Initial(InitialSourceFilter::new(noise_estimator)),
            algorithm,
            source,
        }
    }

    /// The controller's word to every source taken in: a step or a change
    /// of the frequency it made.
    pub(crate) fn handle_message(&mut self, message: &ControllerMessage) {
        match (message, &mut self.state) {
            (ControllerMessage::Step { steer }, SourceState::Initial(filter)) => {
                filter.process_offset_steering(*steer);
            }
            (ControllerMessage::Step { steer }, SourceState::Stable(filter)) => {
                filter.process_offset_steering(*steer);
            }
            (ControllerMessage::FrequencyChange { .. }, SourceState::Initial(_)) => {}
            (ControllerMessage::FrequencyChange { steer, time }, SourceState::Stable(filter)) => {
                filter.process_frequency_steering(*time, *steer);
            }
            (ControllerMessage::Restart, state) => *state = state.restarted(),
        }
    }

    /// `measurement` taken in, and what the controller is to learn of it.
    pub(crate) fn handle_measurement(
        &mut self,
        measurement: Measurement<D>,
    ) -> Option<SourceMessage> {
        if self.state.update(self.source, &self.algorithm, measurement) {
            self.state
                .snapshot(self.index, self.origin, &self.algorithm)
                .map(|inner| SourceMessage { inner })
        } else {
            None
        }
    }

    /// The poll interval the filter wants.
    #[must_use]
    pub(crate) const fn desired_poll_interval(&self) -> PollInterval {
        self.state.desired_poll(self.source.poll_interval_limits)
    }

    /// What the filter knows, for the status record.
    #[must_use]
    pub(crate) fn observe(&self) -> ObservableSourceTimedata {
        self.state
            .snapshot(self.index, self.origin, &self.algorithm)
            .map_or(
                ObservableSourceTimedata {
                    offset: SignedDuration::ZERO,
                    uncertainty: SignedDuration::MAX,
                    delay: SignedDuration::MAX,
                    remote_delay: SignedDuration::MAX,
                    remote_uncertainty: SignedDuration::MAX,
                    last_update: Timestamp::default(),
                },
                |snapshot| snapshot.observe(),
            )
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_testkit::floats;
    use proptest::prelude::{prop_assert, proptest};

    use super::SourceController;
    use super::{
        FLOOR_MEMORY_LENGTH, FilterState, FixedMeasurementNoise, MeasurementNoiseEstimator,
        RoundTrips, SourceState, TwoWaySourceController, chi_1, initial_variance, sqr,
    };
    use crate::algorithm::kalman::matrix::{Matrix, Vector};
    use crate::algorithm::kalman::{AlgorithmConfiguration, ControllerMessage};
    use crate::configuration::{Operator, Origin, SourceConfiguration, SourceId};
    use crate::packet::LeapIndicator;
    use crate::source::Measurement;
    use crate::time::{MonotonicInstant, PollInterval, SignedDuration, Timestamp};

    /// A server's filter, with no measurement yet.
    fn filter() -> TwoWaySourceController {
        SourceController::new(
            SourceId(1),
            Origin::Server(Operator(1)),
            AlgorithmConfiguration::default(),
            SourceConfiguration::default(),
            RoundTrips::default(),
        )
    }

    /// A measurement `offset` seconds off with a round trip of `delay`,
    /// `at` seconds after `start` on both clocks.
    fn measured(
        start: MonotonicInstant,
        at: u32,
        offset: f64,
        delay: f64,
    ) -> Measurement<SignedDuration> {
        Measurement {
            delay: SignedDuration::from_seconds(delay),
            offset: SignedDuration::from_seconds(offset),
            localtime: Timestamp::from_seconds_nanoseconds(at, 0),
            monotime: start + Duration::from_secs(u64::from(at)),
            stratum: 1,
            root_delay: SignedDuration::ZERO,
            root_uncertainty: SignedDuration::ZERO,
            leap: LeapIndicator::NoWarning,
            precision: -20,
        }
    }

    /// The round trips of the first eight measurements: a little apart,
    /// so that their variance is no nought.
    fn delay(sample: u32) -> f64 {
        0.010 + 0.000_1 * f64::from(sample % 4)
    }

    /// A filter past its first eight measurements of `offset`, sixteen
    /// seconds apart, and the time of the last.
    fn started(start: MonotonicInstant, offset: f64) -> (TwoWaySourceController, u32) {
        let mut filter = filter();
        for sample in 0..8 {
            assert!(
                filter
                    .handle_measurement(measured(start, 16 * sample, offset, delay(sample)))
                    .is_some()
            );
        }
        assert!(matches!(filter.state, SourceState::Stable(_)));
        (filter, 16 * 7)
    }

    /// Verifies: REQ-TIME-239. Technique: boundary, state-transition. Oracle: specification.
    #[test]
    fn the_first_eight_measurements_start_the_filter_from_their_mean() {
        let start = MonotonicInstant::now();
        let mut filter = filter();
        let limits = SourceConfiguration::default().poll_interval_limits;
        assert_eq!(filter.observe().uncertainty, SignedDuration::MAX);
        for sample in 0..7 {
            let offset = if sample % 2 == 0 { 0.1 } else { 0.2 };
            let message = filter
                .handle_measurement(measured(start, 16 * sample, offset, 0.01))
                .expect("a snapshot from the first");
            // The mean so far, within the fixed point's resolution.
            assert!((0.1 - 1e-9..=0.2 + 1e-9).contains(&message.inner.offset()));
            assert_eq!(filter.desired_poll_interval(), limits.min);
        }
        filter.handle_measurement(measured(start, 16 * 7, 0.2, 0.01));
        let SourceState::Stable(stable) = &filter.state else {
            panic!("stable after eight");
        };
        assert!((stable.state.offset() - 0.15).abs() < 1e-9);
        assert_eq!(
            filter.desired_poll_interval(),
            PollInterval::from_exponent(4)
        );
        assert!((filter.observe().offset.to_seconds() - 0.15).abs() < 1e-6);
    }

    /// Verifies: REQ-TIME-239. Technique: partition. Oracle: specification.
    #[test]
    fn a_starting_filter_s_offset_is_as_uncertain_as_half_its_longest_round_trip() {
        // RFC 5905 section 8's bound, taken as the standard deviation: half
        // the longest round trip so far, never the round trip's seconds
        // taken as the variance, as upstream's form had (decision 0153
        // item 6). Its frequency as uncertain as the Kalman filter's start,
        // 100 ppm, never ten seconds a second.
        let start = MonotonicInstant::now();
        let mut filter = filter();
        for (sample, (round_trip, longest)) in [(0.040, 0.040), (0.010, 0.040), (0.120, 0.120)]
            .into_iter()
            .enumerate()
        {
            let at = 16 * u32::try_from(sample).expect("small");
            let message = filter
                .handle_measurement(measured(start, at, 0.5, round_trip))
                .expect("a snapshot from the first");
            let uncertainty = message.inner.offset_uncertainty();
            assert!(
                (uncertainty - longest / 2.0).abs() < 1e-6,
                "after {round_trip} s: {uncertainty}"
            );
            assert!((message.inner.delay - longest).abs() < 1e-6);
            let frequency = message.inner.state.frequency_variance().sqrt();
            assert!((frequency - 100e-6).abs() < 1e-12, "{frequency}");
        }
        assert!((initial_variance(0.2) - 0.01).abs() < 1e-15);
    }

    /// Verifies: REQ-TIME-17. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_long_round_trip_is_passed_over_once_and_not_after_a_good_one() {
        let start = MonotonicInstant::now();
        let (mut filter, last) = started(start, 0.0);
        let long = |at| measured(start, at, 0.0, 1.0);
        assert!(filter.handle_measurement(long(last + 16)).is_none());
        // Twice in a row it is taken: the path may have changed.
        assert!(filter.handle_measurement(long(last + 32)).is_some());
        // After a good one, a long one is an outlier again; upstream never
        // forgot the first and took every later one.
        let (mut filter, last) = started(start, 0.0);
        assert!(filter.handle_measurement(long(last + 16)).is_none());
        assert!(
            filter
                .handle_measurement(measured(start, last + 32, 0.0, delay(0)))
                .is_some()
        );
        assert!(filter.handle_measurement(long(last + 48)).is_none());
    }

    /// Verifies: REQ-TIME-221. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_clock_moved_by_another_starts_the_filter_again() {
        let start = MonotonicInstant::now();
        let (mut filter, last) = started(start, 0.0);
        let mut moved = measured(start, last + 16, 0.0, delay(0));
        moved.localtime += SignedDuration::from_seconds(60.0);
        assert!(filter.handle_measurement(moved).is_none());
        assert!(matches!(filter.state, SourceState::Initial(_)));
        assert_eq!(filter.observe().uncertainty, SignedDuration::MAX);
    }

    /// Verifies: REQ-TIME-180. Technique: partition. Oracle: specification.
    #[test]
    fn a_measurement_from_before_the_estimate_is_not_taken() {
        let start = MonotonicInstant::now();
        let (mut filter, last) = started(start, 0.0);
        let mut earlier = measured(start, last, 0.0, delay(0));
        earlier.localtime = Timestamp::from_seconds_nanoseconds(last - 1, 0);
        earlier.stratum = 2;
        assert!(filter.handle_measurement(earlier).is_none());
        let SourceState::Stable(stable) = &filter.state else {
            panic!("still stable");
        };
        // What the server says of itself is current all the same.
        assert_eq!(stable.last_measurement.stratum, 2);
    }

    /// Verifies: REQ-TIME-240. Technique: partition, state-transition. Oracle: specification.
    #[test]
    fn steps_and_frequency_changes_move_the_estimates_with_the_clock() {
        let start = MonotonicInstant::now();
        let mut filter = filter();
        filter.handle_measurement(measured(start, 0, 0.5, 0.01));
        filter.handle_message(&ControllerMessage::Step { steer: 0.5 });
        filter.handle_message(&ControllerMessage::FrequencyChange {
            steer: 1e-5,
            time: Timestamp::default(),
        });
        assert!(filter.observe().offset.to_seconds().abs() < 1e-6);

        let (mut filter, last) = started(start, 2.0);
        filter.handle_message(&ControllerMessage::Step { steer: 2.0 });
        assert!(filter.observe().offset.to_seconds().abs() < 1e-6);
        let time = Timestamp::from_seconds_nanoseconds(last, 0);
        filter.handle_message(&ControllerMessage::FrequencyChange { steer: 1e-5, time });
        let SourceState::Stable(stable) = &filter.state else {
            panic!("still stable");
        };
        assert!((stable.state.frequency() + 1e-5).abs() < 1e-9);
    }

    /// Verifies: REQ-TIME-241. Technique: scenario. Oracle: specification.
    #[test]
    fn measurements_that_teach_little_lengthen_the_poll_and_a_jump_shortens_it() {
        let start = MonotonicInstant::now();
        let (mut filter, mut last) = started(start, 0.0);
        let first = filter.desired_poll_interval();
        for sample in 0..400 {
            let interval = u32::try_from(
                filter
                    .desired_poll_interval()
                    .as_system_duration()
                    .as_secs(),
            )
            .expect("an interval of seconds");
            last += interval;
            filter.handle_measurement(measured(start, last, 0.0, delay(sample)));
        }
        assert!(
            filter.desired_poll_interval() > first,
            "{:?}",
            filter.desired_poll_interval()
        );
        // A measurement far from every estimate: back to the shortest.
        last += 16;
        filter.handle_measurement(measured(start, last, 0.2, delay(0)));
        assert_eq!(
            filter.desired_poll_interval(),
            SourceConfiguration::default().poll_interval_limits.min
        );
    }

    /// Verifies: REQ-TIME-241. Technique: boundary, state-transition. Oracle: specification.
    #[test]
    fn the_poll_and_wander_scores_move_by_their_hysteresis() {
        let start = MonotonicInstant::now();
        let (mut filter, _) = started(start, 0.0);
        let algorithm = AlgorithmConfiguration::default();
        let source = SourceConfiguration::default();
        let SourceState::Stable(stable) = &mut filter.state else {
            panic!("stable");
        };
        let wander = stable.clock_wander;
        // Measurements that fit and weigh lower the wander estimate...
        for _ in 0..16 {
            stable.update_wander_estimate(&algorithm, 0.9, 0.5);
        }
        assert!((stable.clock_wander - wander / 4.0).abs() < f64::EPSILON * wander);
        // ...ones that do not, raise it...
        for _ in 0..16 {
            stable.update_wander_estimate(&algorithm, 0.1, 0.5);
        }
        assert!((stable.clock_wander - wander).abs() < f64::EPSILON * wander);
        // ...and ones in between let the score fall back to nought.
        stable.update_wander_estimate(&algorithm, 0.1, 0.5);
        stable.update_wander_estimate(&algorithm, 0.5, 0.0);
        assert_eq!(stable.precision_score, 0);

        // Heavy measurements at the interval shorten the poll.
        stable.desired_poll_interval = PollInterval::from_exponent(6);
        for _ in 0..16 {
            stable.update_desired_poll(source, &algorithm, 0.5, 0.9, 64.0);
        }
        assert_eq!(stable.desired_poll_interval, PollInterval::from_exponent(5));
        stable.update_desired_poll(source, &algorithm, 0.5, 0.9, 32.0);
        stable.update_desired_poll(source, &algorithm, 0.5, 0.5, 32.0);
        assert_eq!(stable.poll_score, 0);
    }

    /// Verifies: REQ-TIME-242. Technique: partition. Oracle: specification.
    #[test]
    fn the_noise_estimators_say_what_they_hold() {
        let start = MonotonicInstant::now();
        let after = |seconds: f64| start + Duration::from_secs_f64(seconds);
        let mut round_trips = RoundTrips::default();
        for (at, value) in [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0]
            .into_iter()
            .enumerate()
        {
            let at = f64::from(u8::try_from(at).expect("eight"));
            round_trips.update(SignedDuration::from_seconds(value), after(at));
        }
        assert!((round_trips.delay_mean() - 4.5).abs() < 1e-6);
        // The four shortest's scatter, a quarter of their variance, 5/3;
        // and half of a round trip's excess over the shortest, squared.
        let one = SignedDuration::from_seconds(1.0);
        assert!((round_trips.noise_estimate(one) - 5.0 / 12.0).abs() < 1e-6);
        let nine = SignedDuration::from_seconds(9.0);
        assert!((round_trips.noise_estimate(nine) - (16.0 + 5.0 / 12.0)).abs() < 1e-6);
        // Shorter than the shortest held adds nothing: never so in the
        // filter, which takes a round trip in before it weighs it.
        let half = SignedDuration::from_seconds(0.5);
        assert!((round_trips.noise_estimate(half) - 5.0 / 12.0).abs() < 1e-6);
        // Where the latest eight are all the hour holds, the poll interval
        // judges an answer as the filter weighs it.
        for delay in [one, nine, half] {
            let (weighed, judged) = (
                round_trips.noise_estimate(delay),
                round_trips.poll_noise_estimate(delay),
            );
            assert!((weighed - judged).abs() < 1e-12);
        }
        assert!((round_trips.max_roundtrip(3) - 3.0).abs() < 1e-6);
        assert!((round_trips.max_roundtrip(20) - 8.0).abs() < 1e-6);
        assert!(round_trips.is_outlier(SignedDuration::from_seconds(30.0), 5.0));
        assert!(!round_trips.is_outlier(SignedDuration::from_seconds(5.0), 5.0));
        assert_eq!(
            round_trips.preprocess(SignedDuration::ZERO),
            SignedDuration::from_exponent(-18)
        );
        let started_again = round_trips.reset();
        assert!(started_again.remembered.is_empty());
        assert_eq!(started_again.latest.data, [0.0; 8]);
    }

    /// Verifies: M5.239. Technique: boundary. Oracle: specification.
    ///
    /// A source's measurements are weighed by their round trip's excess
    /// over the path's floor, the four shortest round trips of the last
    /// hour -- the eight latest always among them -- so that eight answers
    /// held up in a row are not weighed as prompt ones, and a path that
    /// changed for good is taken as it is within the hour: the hour's and
    /// the memory's length at their boundaries, the variance written out.
    #[test]
    fn a_path_s_floor_is_its_last_hour_s_and_never_fewer_than_its_eight_latest() {
        let start = MonotonicInstant::now();
        let after = |seconds: f64| start + Duration::from_secs_f64(seconds);
        let mut round_trips = RoundTrips::default();
        // Nothing heard: an answer weighs by half its round trip alone.
        let two = SignedDuration::from_seconds(2.0);
        assert!((round_trips.noise_estimate(two) - 1.0).abs() < 1e-9);
        // One prompt answer: no scatter yet.
        round_trips.update(SignedDuration::from_seconds(0.001), after(0.0));
        assert!((round_trips.noise_estimate(two) - sqr(1.999 / 2.0)).abs() < 1e-9);
        for at in 1..4 {
            round_trips.update(SignedDuration::from_seconds(0.001), after(f64::from(at)));
        }
        // Then twelve held up, by 10 to 98 ms as held ones scatter, the
        // last at 2,100 s: the eight latest are all held, and an answer
        // held 50 ms still weighs by its excess over the four prompt ones
        // of the hour.
        let scattered =
            |step: u32| SignedDuration::from_seconds(0.011 + 0.008 * f64::from(step % 12));
        for at in 0..12 {
            round_trips.update(scattered(at), after(1_000.0 + 100.0 * f64::from(at)));
        }
        let held = SignedDuration::from_seconds(0.051);
        // To within NTP's 2^-32 s, which the round trips are kept to.
        assert!((round_trips.noise_estimate(held) - sqr(0.025)).abs() < 1e-10);
        // An hour after the last prompt one they are forgotten, and the
        // path is what its answers since say: the four shortest held ones,
        // 11 to 35 ms, are its floor -- deviations of 12 and 4 ms, twice
        // each, over three, a quarter of it -- and the 51 ms answer weighs
        // by its excess over 11 ms.
        round_trips.update(held, after(3_603.5));
        let floor = 2.0 * (sqr(0.012) + sqr(0.004)) / 3.0 / 4.0;
        assert!((round_trips.noise_estimate(held) - (floor + sqr(0.020))).abs() < 1e-10);
        assert_eq!(round_trips.remembered.len(), 13);
        // Past the hour, the eight latest stay however old they are.
        round_trips.update(held, after(100_000.0));
        assert_eq!(round_trips.remembered.len(), 8);
        // At most as many as the hour holds at the shortest poll interval.
        for at in 0..300 {
            round_trips.update(scattered(at), after(100_001.0 + f64::from(at)));
        }
        assert_eq!(round_trips.remembered.len(), FLOOR_MEMORY_LENGTH);
    }

    /// Verifies: M5.239. Technique: boundary. Oracle: specification.
    ///
    /// A path that changed for good is taken as it is at the eighth answer
    /// that says so, not after the hour: four prompt answers of 1 ms, then
    /// round trips of 41.0 to 41.7 ms, 0.1 ms apart. At the seventh the
    /// eight latest still hold a prompt one and the floor stands; at the
    /// eighth they lie together 40 ms above it, far beyond three of their
    /// deviations, and the floor is theirs, the variance written out.
    #[test]
    fn a_path_that_changed_for_good_is_its_floor_at_the_eighth_answer_that_says_so() {
        let start = MonotonicInstant::now();
        let after = |seconds: u32| start + Duration::from_secs(u64::from(seconds));
        let mut round_trips = RoundTrips::default();
        for at in 0..4 {
            round_trips.update(SignedDuration::from_seconds(0.001), after(at * 64));
        }
        let changed = |step: u32| SignedDuration::from_seconds(0.041 + 0.000_1 * f64::from(step));
        for step in 0..7 {
            round_trips.update(changed(step), after(256 + step * 64));
        }
        // To within NTP's 2^-32 s, which the round trips are kept to.
        assert_eq!(round_trips.remembered.len(), 11);
        assert!((round_trips.noise_estimate(changed(0)) - sqr(0.020)).abs() < 1e-10);
        round_trips.update(changed(7), after(256 + 7 * 64));
        assert_eq!(round_trips.remembered.len(), 8);
        let floor = 2.0 * (sqr(0.000_15) + sqr(0.000_05)) / 3.0 / 4.0;
        assert!((round_trips.noise_estimate(changed(0)) - floor).abs() < 1e-11);
    }

    /// Verifies: M5.239. Technique: example. Oracle: specification.
    ///
    /// The poll interval judges an answer by the scatter of the path's
    /// present answers, the four shortest of the latest eight, where the
    /// filter weighs it by the floor's: four prompt answers 0.1 ms apart,
    /// then eight held up by 50 to 120 ms, 10 ms apart, as held ones
    /// scatter, the variances written out.
    #[test]
    fn the_poll_interval_judges_an_answer_by_the_path_s_present_scatter() {
        let start = MonotonicInstant::now();
        let after = |seconds: u32| start + Duration::from_secs(u64::from(seconds));
        let mut round_trips = RoundTrips::default();
        for (delay, at) in [0.001, 0.0011, 0.0012, 0.0013].into_iter().zip(0..) {
            round_trips.update(SignedDuration::from_seconds(delay), after(at * 64));
        }
        for step in 0..8 {
            round_trips.update(
                SignedDuration::from_seconds(0.050 + 0.010 * f64::from(step)),
                after(256 + step * 64),
            );
        }
        let prompt = SignedDuration::from_seconds(0.001);
        // The floor's: deviations of 0.15 and 0.05 ms, twice each, over
        // three, a quarter of it.
        let floor = (2.0 * (sqr(0.000_15) + sqr(0.000_05))) / 3.0 / 4.0;
        assert!((round_trips.noise_estimate(prompt) - floor).abs() < 1e-11);
        // The present's: deviations of 15 and 5 ms, twice each.
        let present = (2.0 * (sqr(0.015) + sqr(0.005))) / 3.0 / 4.0;
        assert!((round_trips.poll_noise_estimate(prompt) - present).abs() < 1e-11);
        // Both count a held answer's excess over the hour's floor alike.
        let held = SignedDuration::from_seconds(0.051);
        assert!((round_trips.noise_estimate(held) - (floor + sqr(0.025))).abs() < 1e-11);
        assert!((round_trips.poll_noise_estimate(held) - (present + sqr(0.025))).abs() < 1e-11);
    }

    /// Verifies: M5.151. Technique: partition. Oracle: specification.
    #[test]
    fn the_hypervisor_s_clock_s_noise_is_fixed() {
        let mut fixed = FixedMeasurementNoise {
            precision: 1e-12,
            accuracy: 2.0,
        };
        fixed.update((), MonotonicInstant::now());
        fixed.preprocess(());
        assert!((fixed.noise_estimate(()) - 1e-12).abs() < f64::EPSILON);
        assert!((fixed.poll_noise_estimate(()) - 1e-12).abs() < f64::EPSILON);
        assert!(!fixed.is_outlier((), 0.0));
        assert!((fixed.max_roundtrip(1) - 8.0).abs() < f64::EPSILON);
        assert!((fixed.max_roundtrip(8) - 8.0).abs() < f64::EPSILON);
        assert!((fixed.delay_mean() - 8.0).abs() < f64::EPSILON);
        assert!((fixed.reset().accuracy - 2.0).abs() < f64::EPSILON);
    }

    /// Verifies: REQ-TIME-242. Technique: boundary. Oracle: specification.
    #[test]
    fn the_chi_squared_tail_falls_from_one_to_nought() {
        assert!((chi_1(0.0) - 1.0).abs() < 1e-6);
        // The tail at one degree of freedom's 95th percentile.
        assert!((chi_1(3.841) - 0.05).abs() < 1e-3);
        assert!(chi_1(100.0) < 1e-20);
    }

    /// Verifies: REQ-TIME-180. Technique: partition. Oracle: specification.
    #[test]
    fn an_estimate_is_not_moved_back_in_time() {
        let state = FilterState {
            state: Vector::new_vector([1.0, 1e-6]),
            uncertainty: Matrix::new([[1e-6, 0.0], [0.0, 1e-12]]),
            time: Timestamp::from_seconds_nanoseconds(100, 0),
        };
        let earlier = Timestamp::from_seconds_nanoseconds(50, 0);
        assert_eq!(state.progress_time(earlier, 1e-8), state);
        let moved = state.progress_time(Timestamp::from_seconds_nanoseconds(110, 0), 0.0);
        assert!((moved.offset() - (1.0 + 1e-5)).abs() < 1e-12);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-21. Technique: property. Oracle: invariant.
        #[test]
        fn uncertainty_is_never_negative_and_grows_without_measurements(
            variance in floats::within(0.0..1.0f64),
            frequency_variance in floats::within(0.0..1e-6f64),
            wander in floats::within(0.0..1e-6f64),
            elapsed in 0u32..100_000,
            measured in floats::within(-1.0..1.0f64),
            noise in floats::within(1e-12..1.0f64),
        ) {
            let state = FilterState {
                state: Vector::new_vector([0.0, 0.0]),
                uncertainty: Matrix::new([[variance, 0.0], [0.0, frequency_variance]]),
                time: Timestamp::default(),
            };
            let later = state.progress_time(Timestamp::from_seconds_nanoseconds(elapsed, 0), wander);
            prop_assert!(later.offset_variance() >= state.offset_variance());
            prop_assert!(later.frequency_variance() >= state.frequency_variance());
            let (absorbed, statistics) = later.absorb_measurement(
                Matrix::new([[1.0, 0.0]]),
                Vector::new_vector([measured]),
                Matrix::new([[noise]]),
            );
            prop_assert!(absorbed.offset_variance() >= 0.0);
            prop_assert!(absorbed.frequency_variance() >= 0.0);
            prop_assert!(absorbed.offset_variance() <= later.offset_variance() + 1e-15);
            prop_assert!((0.0..=1.0).contains(&statistics.weight));
            prop_assert!((0.0..=1.0 + 1e-9).contains(&statistics.observe_probability));
            // Judged with more noise -- the poll interval's judgment where
            // the path's present scatter is the wider -- a measurement
            // weighs less and seems likelier.
            let louder = later.fit(
                Matrix::new([[1.0, 0.0]]),
                Vector::new_vector([measured]),
                Matrix::new([[noise * 4.0]]),
            );
            prop_assert!(louder.weight <= statistics.weight + 1e-12);
            prop_assert!(louder.observe_probability >= statistics.observe_probability - 1e-12);
        }
    }

    /// Verifies: REQ-TIME-16. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_step_in_doubt_starts_the_filter_again_whatever_it_had() {
        let start = MonotonicInstant::now();
        let (mut stable, _) = started(start, 2.0);
        stable.handle_message(&ControllerMessage::Restart);
        assert!(matches!(stable.state, SourceState::Initial(_)));
        assert_eq!(stable.observe().uncertainty, SignedDuration::MAX);
        let mut starting = filter();
        starting.handle_measurement(measured(start, 0, 0.5, 0.01));
        starting.handle_message(&ControllerMessage::Restart);
        let SourceState::Initial(initial) = &starting.state else {
            panic!("starting still");
        };
        assert_eq!(initial.samples, 0);
        assert!(initial.last_measurement.is_none());
    }
}

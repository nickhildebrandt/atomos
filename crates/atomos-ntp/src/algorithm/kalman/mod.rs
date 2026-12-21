// SPDX-License-Identifier: Apache-2.0
//
// Follows ntp-proto 1.9.0's src/algorithm/kalman/mod.rs by the ntpd-rs
// contributors (Trifecta Tech Foundation, Tweede Golf), under Apache-2.0
// OR MIT (ATTRIBUTION.md).

//! The clock's control: each source's filter's estimate, the selection of
//! those that agree, their combination, and what the clock is told -- a
//! step, a slew by a changed frequency, the error estimates and the leap
//! second.
//!
//! Upstream's controller holds the clock and sets it; this one says what
//! to set as [`ClockAction`]s and the caller -- the time service's process
//! with the network, which hands them to the one with `CAP_SYS_TIME` --
//! carries them out. It has no panic threshold and never ends the process:
//! a step is a step, at startup or later, and the steerer holds it to its
//! bounds (decision 0207, CONTRIBUTING §11d).

mod combiner;
mod configuration;
mod matrix;
mod select;
mod source;

use std::collections::HashMap;
use std::time::Duration;

use self::combiner::combine;
use self::source::{AveragingBuffer, FixedMeasurementNoise, KalmanState};
use super::{ClockAction, ObservableSourceTimedata, StateUpdate};
use crate::configuration::{Origin, SourceConfiguration, SourceId, Synchronisation};
use crate::packet::NtpLeapIndicator;
use crate::system::TimeSnapshot;
use crate::time::{NtpDuration, NtpTimestamp};

pub use configuration::AlgorithmConfiguration;
pub(crate) use source::{OneWayKalmanSourceController, TwoWayKalmanSourceController};

/// `x` squared.
fn sqr(x: f64) -> f64 {
    x * x
}

/// A source's filter as the selection and the combination see it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct SourceSnapshot<Index: Copy> {
    /// The source.
    index: Index,
    /// Whose clock it reads.
    origin: Origin,
    /// Its estimate.
    state: KalmanState,
    /// Its clock's wander.
    wander: f64,
    /// Its round trip, in seconds.
    delay: f64,
    /// The server's own uncertainty.
    source_uncertainty: NtpDuration,
    /// The server's round trip to its reference.
    source_delay: NtpDuration,
    /// The leap second it announces.
    leap_indicator: NtpLeapIndicator,
    /// When it was last measured.
    last_update: NtpTimestamp,
}

impl<Index: Copy> SourceSnapshot<Index> {
    /// The offset, in seconds.
    const fn offset(&self) -> f64 {
        self.state.offset()
    }

    /// The offset's standard deviation.
    fn offset_uncertainty(&self) -> f64 {
        self.state.offset_variance().sqrt()
    }

    /// What it knows, for the status record.
    fn observe(&self) -> ObservableSourceTimedata {
        ObservableSourceTimedata {
            offset: NtpDuration::from_seconds(self.offset()),
            uncertainty: NtpDuration::from_seconds(self.offset_uncertainty()),
            delay: NtpDuration::from_seconds(self.delay),
            remote_delay: self.source_delay,
            remote_uncertainty: self.source_uncertainty,
            last_update: self.last_update,
        }
    }
}

/// The controller's word to every source's filter: what it did to the
/// clock, which their estimates follow.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum KalmanControllerMessage {
    /// The clock was stepped by `steer` seconds.
    Step {
        /// The step.
        steer: f64,
    },
    /// The clock's frequency changed by `steer` at `time`.
    FrequencyChange {
        /// The change, in seconds per second.
        steer: f64,
        /// When.
        time: NtpTimestamp,
    },
    /// Whether the clock was stepped is not known -- the steerer was asked
    /// and never answered: every filter starts again from its next
    /// measurement.
    Restart,
}

/// A source's word to the controller: its filter's snapshot.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KalmanSourceMessage {
    /// The snapshot.
    inner: SourceSnapshot<SourceId>,
}

/// The clock's control.
#[derive(Debug, Clone)]
pub struct KalmanClockController {
    /// Each source's last snapshot, and whether it may be selected.
    sources: HashMap<SourceId, (Option<SourceSnapshot<SourceId>>, bool)>,
    /// When the clock may be set.
    synchronisation: Synchronisation,
    /// The constants.
    algorithm: AlgorithmConfiguration,
    /// The frequency offset the clock runs at now.
    frequency_offset: f64,
    /// What the clock is known to be.
    timedata: TimeSnapshot,
    /// The frequency a slew in progress runs at; nought without one.
    desired_frequency: f64,
}

impl KalmanClockController {
    /// A controller of a clock whose frequency offset is `frequency`, in
    /// seconds per second, as the kernel holds it.
    #[must_use]
    pub fn new(
        synchronisation: Synchronisation,
        algorithm: AlgorithmConfiguration,
        frequency: f64,
    ) -> Self {
        Self {
            sources: HashMap::new(),
            synchronisation,
            algorithm,
            frequency_offset: frequency,
            timedata: TimeSnapshot::default(),
            desired_frequency: 0.0,
        }
    }

    /// The filter of a new server's source, `id`, a server of `origin`.
    pub(crate) fn add_source(
        &mut self,
        id: SourceId,
        origin: Origin,
        source: SourceConfiguration,
    ) -> TwoWayKalmanSourceController {
        self.sources.insert(id, (None, false));
        source::KalmanSourceController::new(
            id,
            origin,
            self.algorithm,
            source,
            AveragingBuffer::default(),
        )
    }

    /// The filter of the hypervisor's clock, `id`, whose readings vary by
    /// `noise` (a variance) and are off by `accuracy` seconds at most.
    pub(crate) fn add_one_way_source(
        &mut self,
        id: SourceId,
        source: SourceConfiguration,
        noise: f64,
        accuracy: f64,
    ) -> OneWayKalmanSourceController {
        self.sources.insert(id, (None, false));
        source::KalmanSourceController::new(
            id,
            Origin::Hypervisor,
            self.algorithm,
            source,
            FixedMeasurementNoise {
                precision: noise,
                accuracy,
            },
        )
    }

    /// `id` gone.
    pub fn remove_source(&mut self, id: SourceId) {
        self.sources.remove(&id);
    }

    /// Whether `id` may be selected now.
    pub fn source_update(&mut self, id: SourceId, usable: bool) {
        if let Some(source) = self.sources.get_mut(&id) {
            source.1 = usable;
        }
    }

    /// `id`'s new snapshot taken in, at `now` on the clock controlled.
    pub fn source_message(
        &mut self,
        id: SourceId,
        message: KalmanSourceMessage,
        now: NtpTimestamp,
    ) -> StateUpdate {
        match self.sources.get_mut(&id) {
            Some(source) => {
                let time = message.inner.last_update;
                source.0 = Some(message.inner);
                self.update_clock(time, now)
            }
            None => StateUpdate::default(),
        }
    }

    /// A step of `change` seconds that the clock did not take -- the
    /// steerer refused it: every snapshot's estimate put back where the
    /// step had moved it, and the steps taken counted without it.
    pub fn step_refused(&mut self, change: f64) {
        for snapshot in self
            .sources
            .values_mut()
            .filter_map(|(snapshot, _)| snapshot.as_mut())
        {
            snapshot.state = snapshot.state.process_offset_steering(-change);
        }
        self.timedata.accumulated_steps -= NtpDuration::from_seconds(change).abs();
    }

    /// A step whose outcome is not known -- the steerer was asked and never
    /// answered: no snapshot can say where the clock is, so every one is
    /// dropped until its source measures the clock afresh. The step stays
    /// counted, as one that may have been taken.
    pub fn clock_unknown(&mut self) {
        for (snapshot, _) in self.sources.values_mut() {
            *snapshot = None;
        }
    }

    /// The end of a slew, at `now`: back to the frequency the estimate
    /// says.
    pub fn time_update(&mut self, now: NtpTimestamp) -> StateUpdate {
        self.change_desired_frequency(0.0, 0.0, now)
    }

    /// What the clock is known to be.
    #[must_use]
    pub const fn timedata(&self) -> TimeSnapshot {
        self.timedata
    }

    /// The selection and the combination at `time`, and what follows for
    /// the clock at `now`.
    fn update_clock(&mut self, time: NtpTimestamp, now: NtpTimestamp) -> StateUpdate {
        // Every estimate must be of the same moment: a source ahead of it
        // waits for the next.
        if self
            .sources
            .values()
            .filter_map(|(snapshot, _)| snapshot.map(|snapshot| snapshot.state.time))
            .any(|source_time| time.is_before(source_time))
        {
            return StateUpdate {
                time_snapshot: Some(self.timedata),
                ..StateUpdate::default()
            };
        }
        for (snapshot, _) in self.sources.values_mut() {
            if let Some(snapshot) = snapshot {
                snapshot.state = snapshot.state.progress_time(time, snapshot.wander);
            }
        }
        let mut candidates: Vec<SourceSnapshot<SourceId>> = self
            .sources
            .values()
            .filter(|(_, usable)| *usable)
            .filter_map(|(snapshot, _)| *snapshot)
            .collect();
        // In a fixed order, so that the merge and its rounding do not
        // follow the map's.
        candidates.sort_by_key(|snapshot| snapshot.index);
        let selection = select::select(self.synchronisation, &self.algorithm, &candidates);
        // No agreement: none of them is used now, and the clock is left.
        let Some(combined) = combine(&selection, &self.algorithm) else {
            return StateUpdate {
                time_snapshot: Some(self.timedata),
                used_sources: Some(Vec::new()),
                ..StateUpdate::default()
            };
        };

        let frequency_delta = combined.estimate.frequency() - self.desired_frequency;
        let frequency_uncertainty = combined.estimate.frequency_variance().sqrt();
        let offset_delta = combined.estimate.offset();
        let offset_uncertainty = combined.estimate.offset_variance().sqrt();
        let mut update = if self.desired_frequency == 0.0
            && offset_delta.abs() > offset_uncertainty * self.algorithm.steer_offset_threshold
        {
            // The offset is likely an extreme estimate just past the
            // threshold, so the uncertainty's share is left uncorrected;
            // the frequency is corrected whole.
            self.steer_offset(
                offset_delta
                    - offset_uncertainty
                        * self.algorithm.steer_offset_leftover
                        * offset_delta.signum(),
                frequency_delta,
                now,
            )
        } else if frequency_delta.abs()
            > frequency_uncertainty * self.algorithm.steer_frequency_threshold
        {
            self.steer_frequency(
                frequency_delta
                    - frequency_uncertainty
                        * self.algorithm.steer_frequency_leftover
                        * frequency_delta.signum(),
                now,
            )
        } else {
            StateUpdate::default()
        };

        self.timedata.root_delay = combined.delay;
        self.timedata.root_variance_base_time = time;
        self.timedata.root_variance_base = combined.estimate.uncertainty.entry(0, 0);
        self.timedata.root_variance_linear = combined.estimate.uncertainty.entry(0, 1);
        self.timedata.root_variance_quadratic = combined.estimate.uncertainty.entry(1, 1);
        self.timedata.root_variance_cubic = selection
            .iter()
            .map(|snapshot| snapshot.wander)
            .fold(self.algorithm.initial_wander, f64::max);
        // What the clock is still off by: the estimate, less a step taken
        // now; a slew begun has all of it yet to take away.
        let remaining = match update.source_message {
            Some(KalmanControllerMessage::Step { steer }) => offset_delta - steer,
            _ => offset_delta,
        };
        update.clock.push(ClockAction::ErrorEstimates {
            dispersion: self.timedata.root_dispersion(time),
            delay: self.timedata.root_delay,
            offset: NtpDuration::from_seconds(remaining.abs()),
        });
        // Told every time: the leap state is what marks the kernel's clock
        // synchronised.
        let leap = announced(combined.leap_indicator, now);
        update.clock.push(ClockAction::Leap(leap));
        self.timedata.leap_indicator = leap;
        update.used_sources = Some(combined.sources);
        update.time_snapshot = Some(self.timedata);
        update
    }

    /// The clock moved by `change` seconds, its frequency's own error
    /// `frequency_delta` corrected with it: a step above the threshold, a
    /// slew below it.
    fn steer_offset(
        &mut self,
        change: f64,
        frequency_delta: f64,
        now: NtpTimestamp,
    ) -> StateUpdate {
        if stepped(change, &self.algorithm) {
            for snapshot in self
                .sources
                .values_mut()
                .filter_map(|(snapshot, _)| snapshot.as_mut())
            {
                snapshot.state = snapshot.state.process_offset_steering(change);
            }
            self.timedata.accumulated_steps += NtpDuration::from_seconds(change).abs();
            StateUpdate {
                source_message: Some(KalmanControllerMessage::Step { steer: change }),
                clock: vec![ClockAction::Step(NtpDuration::from_seconds(change))],
                ..StateUpdate::default()
            }
        } else {
            let frequency = self
                .algorithm
                .slew_maximum_frequency_offset
                .min(change.abs() / self.algorithm.slew_minimum_duration);
            let duration =
                Duration::try_from_secs_f64(change.abs() / frequency).unwrap_or(Duration::ZERO);
            let mut update =
                self.change_desired_frequency(-frequency * change.signum(), frequency_delta, now);
            update.next_update = Some(duration);
            update
        }
    }

    /// A slew at `frequency` begun, or ended at nought, the estimate's own
    /// `frequency_delta` corrected with it.
    fn change_desired_frequency(
        &mut self,
        frequency: f64,
        frequency_delta: f64,
        now: NtpTimestamp,
    ) -> StateUpdate {
        let change = self.desired_frequency - frequency + frequency_delta;
        self.desired_frequency = frequency;
        self.steer_frequency(change, now)
    }

    /// The clock's frequency changed by `change` at `now`, within the
    /// largest the configuration allows.
    fn steer_frequency(&mut self, change: f64, now: NtpTimestamp) -> StateUpdate {
        let limit = self.algorithm.maximum_frequency_steer;
        let frequency_offset =
            ((1.0 + self.frequency_offset) * (1.0 + change) - 1.0).clamp(-limit, limit);
        let actual_change = (1.0 + frequency_offset) / (1.0 + self.frequency_offset) - 1.0;
        self.frequency_offset = frequency_offset;
        for (snapshot, _) in self.sources.values_mut() {
            if let Some(snapshot) = snapshot {
                snapshot.state =
                    snapshot
                        .state
                        .process_frequency_steering(now, actual_change, snapshot.wander);
            }
        }
        StateUpdate {
            source_message: Some(KalmanControllerMessage::FrequencyChange {
                steer: actual_change,
                time: now,
            }),
            clock: vec![ClockAction::Frequency(frequency_offset)],
            ..StateUpdate::default()
        }
    }
}

/// Whether a change of `change` seconds is stepped rather than slewed:
/// above the threshold, a second (decision 0207), at any time.
fn stepped(change: f64, algorithm: &AlgorithmConfiguration) -> bool {
    change.abs() > algorithm.step_threshold
}

/// The leap second `voted` that the clock is told of at `now`: one is
/// inserted or deleted only at the end of a month's last day (ITU-R
/// TF.460-6), and the kernel takes it at the first midnight after it is
/// told -- so an announcement on any other day, as servers make one up to a
/// month ahead, is kept from the clock until that last day.
fn announced(voted: NtpLeapIndicator, now: NtpTimestamp) -> NtpLeapIndicator {
    match voted {
        NtpLeapIndicator::Leap61 | NtpLeapIndicator::Leap59
            if !crate::time::last_day_of_a_month(now.unix_seconds()) =>
        {
            NtpLeapIndicator::NoWarning
        }
        other => other,
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::matrix::{Matrix, Vector};
    use super::source::KalmanState;
    use super::{
        AlgorithmConfiguration, KalmanClockController, KalmanControllerMessage,
        KalmanSourceMessage, SourceSnapshot, sqr, stepped,
    };
    use crate::algorithm::{ClockAction, StateUpdate};
    use crate::configuration::{Operator, Origin, SourceConfiguration, SourceId, Synchronisation};
    use crate::packet::NtpLeapIndicator;
    use crate::time::{NtpDuration, NtpTimestamp};

    /// A source of `origin` at `centre` seconds, its interval half
    /// `uncertainty` wide under the defaults' weight of two.
    pub(in crate::algorithm::kalman) fn snapshot<Index: Copy>(
        index: Index,
        origin: Origin,
        centre: f64,
        uncertainty: f64,
    ) -> SourceSnapshot<Index> {
        SourceSnapshot {
            index,
            origin,
            state: KalmanState {
                state: Vector::new_vector([centre, 0.0]),
                uncertainty: Matrix::new([[sqr(uncertainty), 0.0], [0.0, 1e-18]]),
                time: NtpTimestamp::default(),
            },
            wander: 0.0,
            delay: 0.0,
            source_uncertainty: NtpDuration::ZERO,
            source_delay: NtpDuration::ZERO,
            leap_indicator: NtpLeapIndicator::NoWarning,
            last_update: NtpTimestamp::default(),
        }
    }

    /// A server of `operator`.
    pub(in crate::algorithm::kalman) const fn server(operator: u32) -> Origin {
        Origin::Server(Operator(operator))
    }

    /// A controller with a source of each of operators one and two, both
    /// usable.
    fn controller(frequency: f64) -> KalmanClockController {
        let mut controller = KalmanClockController::new(
            Synchronisation::default(),
            AlgorithmConfiguration::default(),
            frequency,
        );
        for id in [1, 2] {
            controller.add_source(SourceId(id), server(id), SourceConfiguration::default());
            controller.source_update(SourceId(id), true);
        }
        controller
    }

    /// Source `id`'s word that it is `centre` seconds off.
    fn said(id: u32, centre: f64) -> KalmanSourceMessage {
        KalmanSourceMessage {
            inner: snapshot(SourceId(id), server(id), centre, 0.001),
        }
    }

    /// The moment of the snapshots [`said`] makes, so that nothing
    /// progresses between them and the controller's moves.
    fn now() -> NtpTimestamp {
        NtpTimestamp::default()
    }

    fn frequency_of(update: &StateUpdate) -> f64 {
        match update.clock.first() {
            Some(ClockAction::Frequency(frequency)) => *frequency,
            other => panic!("a frequency first: {other:?}"),
        }
    }

    #[test]
    fn two_operators_two_seconds_off_step_the_clock_and_one_alone_does_not() {
        let mut controller = controller(0.0);
        let alone = controller.source_message(SourceId(1), said(1, 2.0), now());
        assert_eq!(alone.clock, []);
        assert_eq!(alone.used_sources, Some(Vec::new()));
        assert!(alone.time_snapshot.is_some());
        let both = controller.source_message(SourceId(2), said(2, 2.0), now());
        let [
            ClockAction::Step(step),
            ClockAction::ErrorEstimates { offset, .. },
            ClockAction::Leap(leap),
        ] = both.clock.as_slice()
        else {
            panic!("a step, the estimates and the leap: {:?}", both.clock);
        };
        // The step leaves the estimate's uncertainty uncorrected, and the
        // clock's error counts what it left.
        assert!((step.to_seconds() - 2.0).abs() < 0.001, "{step:?}");
        assert!(
            (offset.to_seconds() - (2.0 - step.to_seconds())).abs() < 1e-9,
            "{offset:?}"
        );
        assert!(offset.to_seconds() > 0.0);
        assert_eq!(*leap, NtpLeapIndicator::NoWarning);
        let Some(KalmanControllerMessage::Step { steer }) = both.source_message else {
            panic!("the step told: {:?}", both.source_message);
        };
        assert!((steer - step.to_seconds()).abs() < 1e-9);
        assert_eq!(
            both.used_sources.map(|mut used| {
                used.sort_unstable_by_key(|id| id.0);
                used
            }),
            Some(vec![SourceId(1), SourceId(2)])
        );
        let timedata = controller.timedata();
        assert!((timedata.accumulated_steps.to_seconds() - step.to_seconds()).abs() < 1e-6);
        assert_eq!(timedata.leap_indicator, NtpLeapIndicator::NoWarning);
    }

    #[test]
    fn a_step_refused_puts_every_estimate_back_where_it_was() {
        let offsets = |controller: &KalmanClockController| {
            let mut offsets: Vec<f64> = controller
                .sources
                .values()
                .filter_map(|(snapshot, _)| snapshot.map(|snapshot| snapshot.state.offset()))
                .collect();
            offsets.sort_by(f64::total_cmp);
            offsets
        };
        let mut controller = controller(0.0);
        controller.source_message(SourceId(1), said(1, 2.0), now());
        let before = offsets(&controller);
        let both = controller.source_message(SourceId(2), said(2, 2.0), now());
        let Some(ClockAction::Step(step)) = both.clock.first() else {
            panic!("a step: {:?}", both.clock);
        };
        // The step moved every estimate by itself; refused, it is undone.
        assert!(
            offsets(&controller)
                .iter()
                .all(|offset| offset.abs() < 0.01)
        );
        controller.step_refused(step.to_seconds());
        let after = offsets(&controller);
        assert_eq!(after.len(), 2);
        assert!(
            after.iter().all(|offset| (offset - 2.0).abs() < 0.01),
            "{after:?} from {before:?}"
        );
        assert_eq!(controller.timedata().accumulated_steps, NtpDuration::ZERO);
    }

    #[test]
    fn a_tenth_of_a_second_is_slewed_until_the_timer_ends_it() {
        let mut controller = controller(0.0);
        controller.source_message(SourceId(1), said(1, 0.1), now());
        let slewed = controller.source_message(SourceId(2), said(2, 0.1), now());
        // At the largest slew, 200 ppm: half a millisecond a second.
        let frequency = frequency_of(&slewed);
        assert!((frequency - 200e-6).abs() < 1e-9, "{frequency}");
        let duration = slewed.next_update.expect("a timer").as_secs_f64();
        // Two estimates of a millisecond merge into one of a millisecond
        // over the square root of two, which is left uncorrected.
        let change = 0.1 - 0.001 / 2f64.sqrt();
        assert!((duration - change / 200e-6).abs() < 1e-3, "{duration}");
        // The whole tenth is still to slew away: the clock's error says so.
        let Some(ClockAction::ErrorEstimates { offset, .. }) = slewed.clock.get(1) else {
            panic!("the errors: {:?}", slewed.clock);
        };
        assert!((offset.to_seconds() - 0.1).abs() < 1e-6, "{offset:?}");
        assert!(matches!(
            slewed.source_message,
            Some(KalmanControllerMessage::FrequencyChange { .. })
        ));
        // During the slew a new word, of a filter that took the change
        // in, is no step.
        let Some(KalmanControllerMessage::FrequencyChange { steer, .. }) = slewed.source_message
        else {
            panic!("the change told: {:?}", slewed.source_message);
        };
        let mut during = said(1, 0.1);
        during.inner.state.state = Vector::new_vector([0.1, -steer]);
        let during = controller.source_message(SourceId(1), during, now());
        assert!(
            !during
                .clock
                .iter()
                .any(|action| matches!(action, ClockAction::Step(_)))
        );
        // Back where it started, but for the product of the two changes:
        // frequencies compose by multiplication.
        let ended = controller.time_update(now());
        assert!(
            (frequency_of(&ended) + sqr(200e-6)).abs() < 1e-12,
            "{ended:?}"
        );
        assert_eq!(ended.next_update, None);
    }

    #[test]
    fn the_frequency_is_held_within_the_kernel_s_bound() {
        let mut controller = controller(490e-6);
        controller.source_message(SourceId(1), said(1, 0.1), now());
        let slewed = controller.source_message(SourceId(2), said(2, 0.1), now());
        assert!((frequency_of(&slewed) - 495e-6).abs() < 1e-12);
    }

    #[test]
    fn unknown_unusable_and_removed_sources_change_nothing() {
        let mut controller = controller(0.0);
        assert_eq!(
            controller.source_message(SourceId(7), said(7, 2.0), now()),
            StateUpdate::default()
        );
        controller.source_update(SourceId(7), true);
        controller.source_update(SourceId(2), false);
        controller.source_message(SourceId(1), said(1, 2.0), now());
        let unusable = controller.source_message(SourceId(2), said(2, 2.0), now());
        assert_eq!(unusable.clock, []);
        controller.source_update(SourceId(2), true);
        controller.remove_source(SourceId(2));
        let removed = controller.source_message(SourceId(2), said(2, 2.0), now());
        assert_eq!(removed, StateUpdate::default());
    }

    #[test]
    fn a_word_older_than_another_source_s_waits_for_the_next() {
        let mut controller = controller(0.0);
        let mut ahead = said(1, 2.0);
        let later = now() + NtpDuration::from_seconds(1.0);
        ahead.inner.state.time = later;
        ahead.inner.last_update = later;
        controller.source_message(SourceId(1), ahead, now());
        let behind = controller.source_message(SourceId(2), said(2, 2.0), now());
        assert_eq!(behind.clock, []);
        assert_eq!(behind.used_sources, None);
        assert_eq!(behind.time_snapshot, Some(controller.timedata()));
    }

    #[test]
    fn agreement_on_the_clock_s_own_time_changes_nothing_and_a_split_vote_no_leap() {
        let mut controller = controller(0.0);
        let mut leaping = said(1, 0.0);
        leaping.inner.leap_indicator = NtpLeapIndicator::Leap61;
        controller.source_message(SourceId(1), leaping, now());
        let mut other = said(2, 0.0);
        other.inner.leap_indicator = NtpLeapIndicator::Leap59;
        let update = controller.source_message(SourceId(2), other, now());
        // No majority, no leap second -- and the clock is still told its
        // state, which is what marks it synchronised.
        assert!(
            matches!(
                update.clock.as_slice(),
                [
                    ClockAction::ErrorEstimates { .. },
                    ClockAction::Leap(NtpLeapIndicator::NoWarning)
                ]
            ),
            "{:?}",
            update.clock
        );
        assert_eq!(update.source_message, None);
        assert_eq!(update.next_update, None);
        assert_eq!(
            controller.timedata().leap_indicator,
            NtpLeapIndicator::NoWarning
        );
    }

    #[test]
    fn only_a_change_of_more_than_a_second_is_stepped() {
        let algorithm = AlgorithmConfiguration::default();
        assert!(!stepped(1.0, &algorithm));
        assert!(!stepped(-0.5, &algorithm));
        assert!(stepped(1.000_001, &algorithm));
        assert!(stepped(-3600.0, &algorithm));
    }

    #[test]
    fn a_slew_of_nothing_lasts_no_time() {
        let mut controller = controller(0.0);
        let update = controller.steer_offset(0.0, 0.0, now());
        assert_eq!(update.next_update, Some(std::time::Duration::ZERO));
    }

    #[test]
    fn a_leap_second_reaches_the_clock_on_a_month_s_last_day_alone() {
        let announcing = |id: u32| KalmanSourceMessage {
            inner: SourceSnapshot {
                leap_indicator: NtpLeapIndicator::Leap61,
                ..snapshot(SourceId(id), server(id), 0.0, 0.001)
            },
        };
        // 2016-12-31 at noon, and 2016-12-01 at noon, as NTP counts them.
        let moment = |unix: u32| NtpTimestamp::from_seconds_nanoseconds(unix + 2_208_988_800, 0);
        let last = moment(1_483_185_600);
        let first = moment(1_480_593_600);
        let leap_told = |now: NtpTimestamp| {
            let mut controller = controller(0.0);
            controller.source_message(SourceId(1), announcing(1), now);
            let update = controller.source_message(SourceId(2), announcing(2), now);
            let told = update
                .clock
                .iter()
                .find_map(|action| match action {
                    ClockAction::Leap(leap) => Some(*leap),
                    _ => None,
                })
                .expect("a leap told");
            assert_eq!(controller.timedata().leap_indicator, told);
            told
        };
        assert_eq!(leap_told(last), NtpLeapIndicator::Leap61);
        assert_eq!(leap_told(first), NtpLeapIndicator::NoWarning);
        assert_eq!(
            super::announced(NtpLeapIndicator::Leap59, first),
            NtpLeapIndicator::NoWarning
        );
        assert_eq!(
            super::announced(NtpLeapIndicator::Leap59, last),
            NtpLeapIndicator::Leap59
        );
        assert_eq!(
            super::announced(NtpLeapIndicator::Unsynchronised, first),
            NtpLeapIndicator::Unsynchronised
        );
    }

    #[test]
    fn a_step_in_doubt_drops_every_snapshot_and_steps_on_none_of_them() {
        let mut controller = controller(0.0);
        controller.source_message(SourceId(1), said(1, 2.0), now());
        let both = controller.source_message(SourceId(2), said(2, 2.0), now());
        let Some(ClockAction::Step(step)) = both.clock.first() else {
            panic!("a step: {:?}", both.clock);
        };
        controller.clock_unknown();
        assert!(
            controller
                .sources
                .values()
                .all(|(snapshot, _)| snapshot.is_none())
        );
        // Counted still, as a step that may have been taken.
        assert_eq!(controller.timedata().accumulated_steps, step.abs());
        // One source's fresh word is no agreement to step on.
        let one = controller.source_message(SourceId(1), said(1, 2.0), now());
        assert_eq!(one.clock, []);
    }
}

// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Adopted from ntp-proto 1.9.0's `src/algorithm/kalman/mod.rs`, which it
//! follows no longer: Statime replaced that algorithm by statime-algo's
//! (decision 0153 item 12); what atomos changed from it is in the crate's
//! `ATTRIBUTION.md`.
//!
//! The clock's control: each source's filter's estimate, the selection of
//! those that agree, their combination, and what the clock is told -- a
//! step, a slew by a changed frequency, the error estimates and the leap
//! second.
//!
//! Upstream's controller holds the clock and sets it; this one says what
//! to set as [`ClockAction`]s and the caller -- the time service's process
//! with the network, which hands them to the one with `CAP_SYS_TIME` --
//! carries them out. It has no panic threshold and never ends the process:
//! it steps until it is told the clock is set ([`handle_clock_set`]) and slews
//! every offset after, however large, and the steerer holds each step to
//! its bounds (decision 0207, amended 2026-12-22; CONTRIBUTING §11d).
//!
//! [`handle_clock_set`]: crate::system::System::handle_clock_set

mod combiner;
mod configuration;
mod matrix;
mod select;
mod source;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use atomos_cryptography::tls::{Validity, Window};

use self::combiner::combine;
use self::source::{AveragingBuffer, FilterState, FixedMeasurementNoise};
use super::{ClockAction, ObservableSourceTimedata, StateUpdate};
use crate::configuration::{Origin, SourceConfiguration, SourceId, Synchronisation};
use crate::packet::LeapIndicator;
use crate::system::TimeSnapshot;
use crate::time::{SignedDuration, Timestamp};

pub use configuration::AlgorithmConfiguration;
pub(crate) use source::{OneWaySourceController, TwoWaySourceController};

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
    state: FilterState,
    /// Its clock's wander.
    wander: f64,
    /// Its round trip, in seconds.
    delay: f64,
    /// The server's own uncertainty.
    source_uncertainty: SignedDuration,
    /// The server's round trip to its reference.
    source_delay: SignedDuration,
    /// The leap second it announces.
    leap_indicator: LeapIndicator,
    /// When it was last measured.
    last_update: Timestamp,
    /// Whether its filter is still starting, before its eighth sample.
    starting: bool,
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
            offset: SignedDuration::from_seconds(self.offset()),
            uncertainty: SignedDuration::from_seconds(self.offset_uncertainty()),
            delay: SignedDuration::from_seconds(self.delay),
            remote_delay: self.source_delay,
            remote_uncertainty: self.source_uncertainty,
            last_update: self.last_update,
        }
    }
}

/// The sources used: those that give the time, `giving`, the most certain
/// first, and after them those of `agreeing` that only vouch for it --
/// every one that agrees.
fn used(mut giving: Vec<SourceId>, agreeing: &[SourceSnapshot<SourceId>]) -> Vec<SourceId> {
    let vouching: Vec<SourceId> = agreeing
        .iter()
        .map(|snapshot| snapshot.index)
        .filter(|index| !giving.contains(index))
        .collect();
    giving.extend(vouching);
    giving
}

/// The controller's word to every source's filter: what it did to the
/// clock, which their estimates follow.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ControllerMessage {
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
        time: Timestamp,
    },
    /// Whether the clock was stepped is not known -- the steerer was asked
    /// and never answered: every filter starts again from its next
    /// measurement.
    Restart,
}

/// A source's word to the controller: its filter's snapshot.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SourceMessage {
    /// The snapshot.
    inner: SourceSnapshot<SourceId>,
}

/// The clock's control.
#[derive(Debug, Clone)]
pub(crate) struct ClockController {
    /// Each source's last snapshot, and whether it may be selected.
    sources: BTreeMap<SourceId, (Option<SourceSnapshot<SourceId>>, bool)>,
    /// The sources whose server's certificate was judged while the clock
    /// was not set ([`Validity::Within`], [`Validity::Lapsed`]): the window
    /// of times their chain is valid at, which they are counted only for a
    /// time inside, and whether it had lapsed, which a source is counted
    /// for only where a second, independent operator agrees with it
    /// (decision 0207).
    judged: BTreeMap<SourceId, (Window, bool)>,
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
    /// Whether the clock is set since the machine booted -- stepped once,
    /// or marked synchronised -- after which every offset is slewed and
    /// none stepped (decision 0207, the owner's rule of 2026-12-22).
    set: bool,
}

impl ClockController {
    /// A controller of a clock whose frequency offset is `frequency`, in
    /// seconds per second, as the kernel holds it.
    #[must_use]
    pub(crate) fn new(
        synchronisation: Synchronisation,
        algorithm: AlgorithmConfiguration,
        frequency: f64,
    ) -> Self {
        Self {
            sources: BTreeMap::new(),
            judged: BTreeMap::new(),
            synchronisation,
            algorithm,
            frequency_offset: frequency,
            timedata: TimeSnapshot::default(),
            desired_frequency: 0.0,
            set: false,
        }
    }

    /// The clock is set since the machine booted -- a step was made, the
    /// clock was marked synchronised, or the steerer refused a step for
    /// it: from now on every offset is slewed, however large.
    pub(crate) const fn clock_set(&mut self) {
        self.set = true;
    }

    /// The filter of a new server's source, `id`, a server of `origin`
    /// whose certificate was taken as `validity` says.
    pub(crate) fn add_source(
        &mut self,
        id: SourceId,
        origin: Origin,
        validity: Validity,
        source: SourceConfiguration,
    ) -> TwoWaySourceController {
        self.sources.insert(id, (None, false));
        match validity {
            Validity::Within { window } => self.judged.insert(id, (window, false)),
            Validity::Lapsed { window } => self.judged.insert(id, (window, true)),
            Validity::Current => self.judged.remove(&id),
        };
        source::SourceController::new(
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
    ) -> OneWaySourceController {
        self.sources.insert(id, (None, false));
        source::SourceController::new(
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
    pub(crate) fn remove_source(&mut self, id: SourceId) {
        self.sources.remove(&id);
        self.judged.remove(&id);
    }

    /// Whether `id` may be selected now.
    pub(crate) fn source_update(&mut self, id: SourceId, usable: bool) {
        if let Some(source) = self.sources.get_mut(&id) {
            source.1 = usable;
        }
    }

    /// `id`'s new snapshot taken in, at `now` on the clock controlled.
    pub(crate) fn source_message(
        &mut self,
        id: SourceId,
        message: SourceMessage,
        now: Timestamp,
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
    pub(crate) fn step_refused(&mut self, change: f64) {
        for snapshot in self
            .sources
            .values_mut()
            .filter_map(|(snapshot, _)| snapshot.as_mut())
        {
            snapshot.state = snapshot.state.process_offset_steering(-change);
        }
        self.timedata.accumulated_steps -= SignedDuration::from_seconds(change).abs();
        self.timedata.root_variance_base_time -= SignedDuration::from_seconds(change);
    }

    /// A step whose outcome is not known -- the steerer was asked and never
    /// answered: no snapshot can say where the clock is, so every one is
    /// dropped until its source measures the clock afresh. The step stays
    /// counted, as one that may have been taken.
    pub(crate) fn clock_unknown(&mut self) {
        for (snapshot, _) in self.sources.values_mut() {
            *snapshot = None;
        }
    }

    /// Whether `selection` holds a source whose certificate had lapsed,
    /// beside fewer than two known operators: no second, independent
    /// operator vouches for it.
    fn vouched_alone(&self, selection: &[SourceSnapshot<SourceId>]) -> bool {
        let operators: BTreeSet<Origin> = selection
            .iter()
            .map(|snapshot| snapshot.origin)
            .filter(|origin| matches!(origin, Origin::Server(_)))
            .collect();
        operators.len() < 2 && selection.iter().any(|snapshot| self.lapsed(snapshot))
    }

    /// Whether `snapshot`'s server's certificate had lapsed when it was
    /// taken.
    fn lapsed(&self, snapshot: &SourceSnapshot<SourceId>) -> bool {
        self.judged
            .get(&snapshot.index)
            .is_some_and(|&(_, lapsed)| lapsed)
    }

    /// Whether `snapshot` may be selected now: every source but the
    /// hypervisor's clock still starting, while the clock is not set and
    /// servers are written -- a quorum to meet. Until then it is taken from
    /// its eighth reading, seven seconds after its first, so that servers
    /// answering in that time take the boot's one step before the host's
    /// clock is taken; once it is made the hypervisor's clock is taken at
    /// its next reading, and a majority of operators that agree elsewhere
    /// outvotes it from then on as before (decision 0207).
    /// Once the clock is set -- a keeper started again in the boot -- every
    /// offset is slewed whoever gives it, and where no server is written
    /// nothing is waited for: it is taken at its first reading (decision
    /// 0153, as amended 2026-12-29).
    fn taken(&self, snapshot: &SourceSnapshot<SourceId>) -> bool {
        let servers = self.synchronisation.agreeing_operators
            + self.synchronisation.agreeing_unattributed
            > 0;
        !(snapshot.starting && snapshot.origin == Origin::Hypervisor && !self.set && servers)
    }

    /// Whether `snapshot` says a time, at the moment `time` of this clock,
    /// inside its certificate's window -- always, for a source whose
    /// certificate was judged by a clock that is set.
    fn within_its_certificate(&self, snapshot: &SourceSnapshot<SourceId>, time: Timestamp) -> bool {
        self.judged.get(&snapshot.index).is_none_or(|&(window, _)| {
            #[expect(
                clippy::cast_precision_loss,
                reason = "seconds since 1970 are exact in a double for 285 million years"
            )]
            let said = time.unix_seconds() as f64 + snapshot.offset();
            window.holds(said)
        })
    }

    /// The end of a slew, at `now`: back to the frequency the estimate
    /// says.
    pub(crate) fn time_update(&mut self, now: Timestamp) -> StateUpdate {
        self.change_desired_frequency(0.0, 0.0, now)
    }

    /// What the clock is known to be.
    #[must_use]
    pub(crate) const fn timedata(&self) -> TimeSnapshot {
        self.timedata
    }

    /// The selection over `candidates`. A source whose server's
    /// certificate had lapsed counts only where a second, independent
    /// operator agrees with it (decision 0207): where the operators that
    /// give the time are fewer than two -- one that only vouches for it is
    /// no second giving the same -- the selection is made again without
    /// such sources.
    fn selected(
        &self,
        mut candidates: Vec<SourceSnapshot<SourceId>>,
    ) -> Option<select::Selection<SourceId>> {
        let selection = select::select(self.synchronisation, &self.algorithm, &candidates);
        if selection
            .as_ref()
            .is_some_and(|selection| self.vouched_alone(&selection.steering))
        {
            candidates.retain(|snapshot| !self.lapsed(snapshot));
            return select::select(self.synchronisation, &self.algorithm, &candidates);
        }
        selection
    }

    /// The selection and the combination at `time`, and what follows for
    /// the clock at `now`.
    fn update_clock(&mut self, time: Timestamp, now: Timestamp) -> StateUpdate {
        // Every estimate of the same moment, the latest any source was
        // measured at: one handed over after a later one is moved forward
        // to it, as every other is.
        let time = self
            .sources
            .values()
            .filter_map(|(snapshot, _)| snapshot.map(|snapshot| snapshot.state.time))
            .fold(time, |latest, source_time| {
                if latest.is_before(source_time) {
                    source_time
                } else {
                    latest
                }
            });
        for (snapshot, _) in self.sources.values_mut() {
            if let Some(snapshot) = snapshot {
                snapshot.state = snapshot.state.progress_time(time, snapshot.wander);
            }
        }
        // A source whose server's certificate was judged while the clock
        // was not set counts only for a time it gives inside the window
        // its chain is valid at: the moment it was judged at may not be the
        // time, and a source that says a time past its own certificate's
        // end -- one that keys retired after it would serve -- or before
        // its start is never taken; a clock ahead is set back to a time the
        // certificate was valid at (decision 0207).
        let mut candidates: Vec<SourceSnapshot<SourceId>> = self
            .sources
            .values()
            .filter(|(_, usable)| *usable)
            .filter_map(|(snapshot, _)| *snapshot)
            .filter(|snapshot| self.within_its_certificate(snapshot, time))
            .filter(|snapshot| self.taken(snapshot))
            .collect();
        // In a fixed order, so that the merge and its rounding do not
        // follow the map's.
        candidates.sort_by_key(|snapshot| snapshot.index);
        let selection = self.selected(candidates);
        // No agreement: none of them is used now, and the clock is left.
        // The time is the steering sources' alone: one that only vouches
        // for it, its centre outside the span, never pulls it out; the leap
        // second is every agreeing operator's vote (decision 0207, amended
        // 2026-12-31).
        // The time held within the span the operators agree in, and the
        // core of every operator that only vouches: an operator agrees by
        // the intersection of its servers' intervals, but each server's own
        // offset weighs in the combination, and a server of small
        // uncertainty whose interval only meets the span would pull the
        // time out of it -- past the honest operator's own interval. And
        // set only where a majority of the operators' intervals covers it,
        // moved to the nearest such point, its variance grown by the move
        // (decision 0207, amended 2026-12-31).
        let Some((selection, combined)) = selection.and_then(|selection| {
            let mut combined = combine(&selection.steering, &selection.agreeing, &self.algorithm)?;
            let place = selection.place(combined.estimate.offset())?;
            combined.estimate = combined.estimate.held_within(place, place);
            Some((selection, combined))
        }) else {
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
        let beyond =
            offset_delta.abs() > offset_uncertainty * self.algorithm.steer_offset_threshold;
        // A starting filter's estimate has no frequency and follows no
        // change of it (`SourceController::handle_message`): while a
        // slew runs, an estimate one is part of would undo the slew's
        // frequency at every reading, so it leaves the frequency as it is.
        // A slew lasts eight seconds at least (`slew_minimum_duration`).
        let steers = self.desired_frequency == 0.0
            || !selection.steering.iter().any(|chosen| chosen.starting);
        let mut update = if !self.set && beyond {
            // Not set since the boot: the whole offset is stepped, however
            // small, so that the clock first reported synchronised is right
            // to within the estimate's uncertainty -- not off by what a
            // slew still has to take away (decision 0207, amended
            // 2026-12-24).
            self.step(offset_delta)
        } else if self.desired_frequency == 0.0 && beyond {
            // The offset is likely an extreme estimate just past the
            // threshold, so the uncertainty's share is left uncorrected;
            // the frequency is corrected whole.
            self.slew(
                offset_delta
                    - offset_uncertainty
                        * self.algorithm.steer_offset_leftover
                        * offset_delta.signum(),
                frequency_delta,
                now,
            )
        } else if frequency_delta.abs()
            > frequency_uncertainty * self.algorithm.steer_frequency_threshold
            && steers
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

        // A step taken now: the clock reads `stepped` seconds more from now.
        let stepped = match update.source_message {
            Some(ControllerMessage::Step { steer }) => steer,
            _ => 0.0,
        };
        self.timedata.root_delay = combined.delay;
        // The estimate's moment is a reading of the clock: it moves with a
        // step, as every source's does, or the step would count as time
        // elapsed since it.
        self.timedata.root_variance_base_time = time + SignedDuration::from_seconds(stepped);
        self.timedata.root_variance_base = combined.estimate.uncertainty.entry(0, 0);
        // What the clock is still off by: the estimate, less a step taken
        // now; a slew begun has all of it yet to take away. A clock not set
        // is stepped wherever the estimate is beyond its threshold, so the
        // leap state below marks it synchronised only with this within the
        // estimate's uncertainty.
        let remaining = offset_delta - stepped;
        update.clock.push(ClockAction::ErrorEstimates {
            dispersion: self
                .timedata
                .uncertainty(self.timedata.root_variance_base_time),
            delay: self.timedata.root_delay,
            offset: SignedDuration::from_seconds(remaining.abs()),
        });
        // Told every time: the leap state is what marks the kernel's clock
        // synchronised.
        let leap = announced(combined.leap_indicator, now);
        update.clock.push(ClockAction::Leap(leap));
        self.timedata.leap_indicator = leap;
        update.used_sources = Some(used(combined.sources, &selection.agreeing));
        update.time_snapshot = Some(self.timedata);
        update
    }

    /// The clock, not set since the boot, stepped by `change` seconds,
    /// and every source's estimate with it.
    fn step(&mut self, change: f64) -> StateUpdate {
        for snapshot in self
            .sources
            .values_mut()
            .filter_map(|(snapshot, _)| snapshot.as_mut())
        {
            snapshot.state = snapshot.state.process_offset_steering(change);
        }
        self.timedata.accumulated_steps += SignedDuration::from_seconds(change).abs();
        StateUpdate {
            source_message: Some(ControllerMessage::Step { steer: change }),
            clock: vec![ClockAction::Step(SignedDuration::from_seconds(change))],
            ..StateUpdate::default()
        }
    }

    /// The clock slewed by `change` seconds, its frequency's own error
    /// `frequency_delta` corrected with it.
    fn slew(&mut self, change: f64, frequency_delta: f64, now: Timestamp) -> StateUpdate {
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

    /// A slew at `frequency` begun, or ended at nought, the estimate's own
    /// `frequency_delta` corrected with it.
    fn change_desired_frequency(
        &mut self,
        frequency: f64,
        frequency_delta: f64,
        now: Timestamp,
    ) -> StateUpdate {
        let change = self.desired_frequency - frequency + frequency_delta;
        self.desired_frequency = frequency;
        self.steer_frequency(change, now)
    }

    /// The clock's frequency changed by `change` at `now`, within the
    /// largest the configuration allows.
    fn steer_frequency(&mut self, change: f64, now: Timestamp) -> StateUpdate {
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
            source_message: Some(ControllerMessage::FrequencyChange {
                steer: actual_change,
                time: now,
            }),
            clock: vec![ClockAction::Frequency(frequency_offset)],
            ..StateUpdate::default()
        }
    }
}

/// The leap second `voted` that the clock is told of at `now`: one is
/// inserted or deleted only at the end of a month's last day (ITU-R
/// TF.460-6), and the kernel takes it at the first midnight after it is
/// told -- so an announcement on any other day, as servers make one up to a
/// month ahead, is kept from the clock until that last day.
fn announced(voted: LeapIndicator, now: Timestamp) -> LeapIndicator {
    match voted {
        LeapIndicator::Leap61 | LeapIndicator::Leap59
            if !crate::time::last_day_of_a_month(now.unix_seconds()) =>
        {
            LeapIndicator::NoWarning
        }
        other => other,
    }
}

#[cfg(test)]
pub(super) mod tests {
    use atomos_cryptography::tls::{Validity, Window};

    use super::matrix::{Matrix, Vector};
    use super::source::FilterState;
    use super::{
        AlgorithmConfiguration, ClockController, ControllerMessage, SourceMessage, SourceSnapshot,
        sqr,
    };
    use crate::algorithm::{ClockAction, StateUpdate};
    use crate::configuration::{Operator, Origin, SourceConfiguration, SourceId, Synchronisation};
    use crate::packet::LeapIndicator;
    use crate::time::{SignedDuration, Timestamp};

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
            state: FilterState {
                state: Vector::new_vector([centre, 0.0]),
                uncertainty: Matrix::new([[sqr(uncertainty), 0.0], [0.0, 1e-18]]),
                time: Timestamp::default(),
            },
            wander: 0.0,
            delay: 0.0,
            source_uncertainty: SignedDuration::ZERO,
            source_delay: SignedDuration::ZERO,
            leap_indicator: LeapIndicator::NoWarning,
            last_update: Timestamp::default(),
            starting: false,
        }
    }

    /// A server of `operator`.
    pub(in crate::algorithm::kalman) const fn server(operator: u32) -> Origin {
        Origin::Server(Operator(operator))
    }

    /// A controller with a source of each of operators one and two, both
    /// usable.
    fn controller(frequency: f64) -> ClockController {
        let mut controller = ClockController::new(
            Synchronisation::default(),
            AlgorithmConfiguration::default(),
            frequency,
        );
        for id in [1, 2] {
            controller.add_source(
                SourceId(id),
                server(id),
                Validity::Current,
                SourceConfiguration::default(),
            );
            controller.source_update(SourceId(id), true);
        }
        controller
    }

    /// Source `id`'s word that it is `centre` seconds off.
    fn said(id: u32, centre: f64) -> SourceMessage {
        SourceMessage {
            inner: snapshot(SourceId(id), server(id), centre, 0.001),
        }
    }

    /// The moment of the snapshots [`said`] makes, so that nothing
    /// progresses between them and the controller's moves.
    fn now() -> Timestamp {
        Timestamp::default()
    }

    fn frequency_of(update: &StateUpdate) -> f64 {
        match update.clock.first() {
            Some(ClockAction::Frequency(frequency)) => *frequency,
            other => panic!("a frequency first: {other:?}"),
        }
    }

    /// Verifies: REQ-TIME-34, REQ-TIME-14, REQ-TIME-73. Technique: boundary, state-transition. Oracle: specification.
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
        // The first step takes the whole estimate: nothing is left for the
        // clock's error to count.
        assert!((step.to_seconds() - 2.0).abs() < 1e-9, "{step:?}");
        assert_eq!(*offset, SignedDuration::ZERO);
        assert_eq!(*leap, LeapIndicator::NoWarning);
        let Some(ControllerMessage::Step { steer }) = both.source_message else {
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
        assert_eq!(timedata.leap_indicator, LeapIndicator::NoWarning);
    }

    /// Verifies: REQ-TIME-10, REQ-TIME-34. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_lying_operator_s_second_server_never_pulls_the_time_past_the_span() {
        // An honest operator at 0 s, give or take 7 ms; a lying one whose
        // intersection holds that centre: one server wide at 0 s, the other
        // 0.24 s off with a tiny uncertainty and a long round trip -- its
        // interval reaches back to 0 s. The operators agree in [-2 us,
        // 7 ms]; combined by uncertainty, the second server alone would
        // set the clock 0.24 s off, 0.233 s past the honest interval.
        let heard = |id: u32, operator: u32, centre: f64, uncertainty: f64, delay: f64| {
            let mut inner = snapshot(SourceId(id), server(operator), centre, uncertainty);
            inner.delay = delay;
            SourceMessage { inner }
        };
        let honest = heard(1, 1, 0.0, 0.001, 0.02);
        let wide = heard(2, 2, 0.0, 0.003_5, 0.0);
        let pulling = heard(3, 2, 0.24, 0.000_001, 0.96);
        let mut controller = admitting(
            2,
            &[
                (1, 1, Validity::Current),
                (2, 2, Validity::Current),
                (3, 2, Validity::Current),
            ],
        );
        let mut update = StateUpdate::default();
        for word in [honest, wide, pulling] {
            update = controller.source_message(word.inner.index, word, now());
        }
        // Held at the honest edge, 7 ms, and some 0.233 s from where the
        // second server put it, the estimate claims no more certainty than
        // that: the clock is stepped no further than the edge -- here not
        // at all, the honest 0 s being well within it -- and the offset
        // it is told it is off by is the edge's.
        for action in &update.clock {
            match action {
                ClockAction::Step(step) => {
                    assert!(step.to_seconds().abs() <= 0.007 + 1e-6, "{step:?}");
                }
                ClockAction::ErrorEstimates { offset, .. } => {
                    assert!((offset.to_seconds() - 0.007).abs() < 1e-6, "{offset:?}");
                }
                _ => {}
            }
        }
        assert!(
            update
                .clock
                .iter()
                .any(|action| matches!(action, ClockAction::ErrorEstimates { .. })),
            "{:?}",
            update.clock
        );
        let variance = controller.timedata().root_variance_base;
        assert!(variance >= sqr(0.232), "{variance}");
    }

    /// Verifies: REQ-TIME-10, REQ-TIME-34. Technique: scenario. Oracle: specification.
    #[test]
    fn two_first_answers_of_unequal_width_18_microseconds_apart_step_the_clock_in_either_order() {
        // The year-before run of 2026-12-31: netnod's narrow answer and
        // PTB's wide one, whose centre lies outside netnod's interval,
        // handed over 18 microseconds apart. The second steps the clock to
        // netnod's time whichever came first; PTB only vouches for it.
        let heard = |id: u32, centre: f64, uncertainty: f64, delay: f64, after: f64| {
            let mut inner = snapshot(SourceId(id), server(id), centre, uncertainty);
            inner.delay = delay;
            let at = now() + SignedDuration::from_seconds(after);
            inner.state.time = at;
            inner.last_update = at;
            SourceMessage { inner }
        };
        let netnod = |id, after| heard(id, 3_434_082.929_518, 0.000_301, 0.000_602, after);
        let ptb = |id, after| heard(id, 3_434_082.928_224, 0.001_714, 0.003_427, after);
        for (order, first, second, narrow) in [
            ("netnod first", netnod(1, 0.0), ptb(2, 0.000_018), 1),
            ("PTB first", ptb(1, 0.0), netnod(2, 0.000_018), 2),
        ] {
            let mut controller = controller(0.0);
            let alone = controller.source_message(first.inner.index, first, now());
            assert_eq!(alone.clock, [], "{order}");
            let both = controller.source_message(second.inner.index, second, now());
            let Some(ClockAction::Step(step)) = both.clock.first() else {
                panic!("{order}: a step: {:?}", both.clock);
            };
            assert!(
                (step.to_seconds() - 3_434_082.929_518).abs() < 1e-6,
                "{order}: {step:?}"
            );
            let wide = 3 - narrow;
            assert_eq!(
                both.used_sources,
                Some(vec![SourceId(narrow), SourceId(wide)]),
                "{order}"
            );
        }
    }

    /// Verifies: REQ-TIME-15. Technique: fault-injection, state-transition. Oracle: specification.
    #[test]
    fn a_step_refused_puts_every_estimate_back_where_it_was() {
        let offsets = |controller: &ClockController| {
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
        assert_eq!(
            controller.timedata().accumulated_steps,
            SignedDuration::ZERO
        );
    }

    /// Verifies: REQ-TIME-14, REQ-TIME-222, REQ-TIME-44. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_tenth_of_a_second_is_slewed_until_the_timer_ends_it() {
        let mut controller = controller(0.0);
        controller.clock_set();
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
            Some(ControllerMessage::FrequencyChange { .. })
        ));
        // During the slew a new word, of a filter that took the change
        // in, is no step.
        let Some(ControllerMessage::FrequencyChange { steer, .. }) = slewed.source_message else {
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

    /// A controller needing `quorum` known operators, with a source of
    /// each `(id, operator, validity)`, usable.
    fn admitting(quorum: usize, sources: &[(u32, u32, Validity)]) -> ClockController {
        let mut controller = ClockController::new(
            Synchronisation {
                agreeing_operators: quorum,
                agreeing_unattributed: 0,
            },
            AlgorithmConfiguration::default(),
            0.0,
        );
        for &(id, operator, validity) in sources {
            controller.add_source(
                SourceId(id),
                server(operator),
                validity,
                SourceConfiguration::default(),
            );
            controller.source_update(SourceId(id), true);
        }
        controller
    }

    const DAY: i64 = 86_400;

    /// A certificate lapsed, ended `after` seconds after [`now`].
    fn lapsed_after(after: i64) -> Validity {
        Validity::Lapsed {
            window: Window {
                begins: i64::MIN,
                ends: now().unix_seconds() + after,
            },
        }
    }

    /// A certificate judged by an unset clock and valid at that moment,
    /// from `begins` to `ends` seconds after [`now`].
    fn within(begins: i64, ends: i64) -> Validity {
        let at = now().unix_seconds();
        Validity::Within {
            window: Window {
                begins: at + begins,
                ends: at + ends,
            },
        }
    }

    /// Verifies: REQ-TIME-49. Technique: partition. Oracle: specification.
    #[test]
    fn a_source_judged_by_an_unset_clock_counts_only_for_a_time_inside_its_window() {
        // Decision 0207 -- a certificate judged while the clock
        // is not set was judged at a moment that may not be the time: valid
        // at the image's date, it may have ended since, its retired key in
        // other hands. Its source counts only for a time it gives inside
        // its chain's window. The inputs: equivalence classes of the time
        // said (before the window, inside, past it) with one operator, the
        // quorum one, and a differential breaker: the same source judged by
        // a set clock (Current) steps the clock where the window refuses.
        // Judged by RFC 5280 section 4.1.2.5 and the security review of
        // 14c02f2a31, finding 1 -- such a source was Current, and counted
        // for any time.
        let ahead = 30.0 * 86_400.0;
        // The time it says lies past its certificate's end: refused --
        // and judged by a set clock the same source steps the clock (the
        // breaker).
        let ended = within(-60 * DAY, DAY);
        assert_eq!(
            step_by(&mut admitting(1, &[(1, 1, ended)]), &[(1, 1)], ahead),
            None
        );
        let unbounded = (1, 1, Validity::Current);
        let step = step_by(&mut admitting(1, &[unbounded]), &[(1, 1)], ahead).expect("stepped");
        assert!((step - ahead).abs() < 1.0, "{step}");
        // Inside: taken, one operator being enough, as for a current one.
        let inside = within(-60 * DAY, 60 * DAY);
        let step =
            step_by(&mut admitting(1, &[(1, 1, inside)]), &[(1, 1)], ahead).expect("stepped");
        assert!((step - ahead).abs() < 1.0, "{step}");
        // Before its start: refused, as no honest server says a time
        // before its own certificate began.
        let later = within(60 * DAY, 90 * DAY);
        assert_eq!(
            step_by(&mut admitting(1, &[(1, 1, later)]), &[(1, 1)], ahead),
            None
        );
    }

    /// Verifies: REQ-TIME-49. Technique: boundary. Oracle: specification.
    #[test]
    fn a_time_said_counts_from_its_window_s_start_to_just_before_its_end() {
        // The chain's window as `atomos_cryptography::tls::Window` holds
        // it: its start inside, its end outside. Each edge at three values,
        // a millisecond either side and at it, the window one to two days
        // after the moment judged at.
        let window = within(DAY, 2 * DAY);
        for (offset, counted) in [
            (86_399.999, false),
            (86_400.0, true),
            (86_400.001, true),
            (172_799.999, true),
            (172_800.0, false),
            (172_800.001, false),
        ] {
            let step = step_by(&mut admitting(1, &[(1, 1, window)]), &[(1, 1)], offset);
            assert_eq!(step.is_some(), counted, "{offset} s: {step:?}");
        }
    }

    /// Verifies: REQ-TIME-49. Technique: decision-table. Oracle: specification.
    ///
    /// Whether a source's word that the clock is off counts -- steps the
    /// clock, its one operator the quorum -- by three conditions: J, its
    /// server's chain was judged while the clock was not set
    /// (`Validity::Within`, against `Validity::Current`); S, the time it
    /// says is at or after the chain's latest start; E, that time is
    /// before the chain's earliest end. The row: counted where not J, or
    /// where S and E. The window runs from one to two days after the
    /// moment judged at; the times said are half a day, a day and a half
    /// and two days and a half ahead, the same for a source judged by a
    /// clock that was set. Rows: 1 not J, before the start -> counted;
    /// 2 not J, inside -> counted; 3 not J, past the end -> counted; 4 J,
    /// not S -> refused; 5 J, S and E -> counted; 6 J, not E -> refused.
    /// Pairs: J decides alone in rows 1/4 (S false) and 3/6 (E false); S
    /// in rows 4/5; E in rows 6/5. S and E are never false together: no
    /// time is both before a window's start and past its end.
    #[test]
    fn each_condition_of_a_chain_s_window_decides_whether_its_source_counts_alone() {
        let window = within(DAY, 2 * DAY);
        let (before, inside, past) = (43_200.0, 129_600.0, 216_000.0);
        for (row, validity, offset, counted) in [
            (
                "1: not J, before the start",
                Validity::Current,
                before,
                true,
            ),
            ("2: not J, inside", Validity::Current, inside, true),
            ("3: not J, past the end", Validity::Current, past, true),
            ("4: J, not S", window, before, false),
            ("5: J, S, E", window, inside, true),
            ("6: J, not E", window, past, false),
        ] {
            let step = step_by(&mut admitting(1, &[(1, 1, validity)]), &[(1, 1)], offset);
            assert_eq!(step.is_some(), counted, "{row}: {step:?}");
            if let Some(step) = step {
                assert!((step - offset).abs() < 1.0, "{row}: {step}");
            }
        }
    }

    /// The step the sources `(id, operator)`, each saying the clock is
    /// `offset` seconds off, make in `controller`, if any.
    fn step_by(
        controller: &mut ClockController,
        sources: &[(u32, u32)],
        offset: f64,
    ) -> Option<f64> {
        sources.iter().find_map(|&(id, operator)| {
            let word = SourceMessage {
                inner: snapshot(SourceId(id), server(operator), offset, 0.001),
            };
            controller
                .source_message(SourceId(id), word, now())
                .clock
                .iter()
                .find_map(|action| match action {
                    ClockAction::Step(step) => Some(step.to_seconds()),
                    _ => None,
                })
        })
    }

    /// Verifies: REQ-TIME-48, REQ-TIME-49. Technique: partition. Oracle: specification.
    #[test]
    fn a_lapsed_source_counts_only_for_a_time_before_its_certificate_ended() {
        // Decision 0207, the coordinator's narrowing of 2026-12-22: a
        // source whose certificate had lapsed is taken only for a time it
        // gives before that certificate ended -- the earliest end of its
        // chain's -- since at no later time was it valid.
        //
        // The clock ahead (a battery that failed forward): the true time lies
        // before each certificate's end, two operators agree, and the clock
        // is stepped back to it.
        let ahead = 3.0 * 365.0 * 86_400.0;
        let ended = -3 * 365 * DAY + 30 * DAY;
        let mut set_back = admitting(
            1,
            &[(1, 1, lapsed_after(ended)), (2, 2, lapsed_after(ended))],
        );
        let step = step_by(&mut set_back, &[(1, 1), (2, 2)], -ahead).expect("stepped");
        assert!((step + ahead).abs() < 1.0, "{step}");
        // A time past a certificate's end is never taken, whatever agrees:
        // two operators whose keys retired before the time they say set
        // nothing.
        let mut past = admitting(1, &[(1, 1, lapsed_after(1)), (2, 2, lapsed_after(1))]);
        assert_eq!(step_by(&mut past, &[(1, 1), (2, 2)], 2.0), None);
        // Both operators are needed: where one of the two says a time past
        // its certificate's end, the other is alone, and sets nothing.
        let mut one_left = admitting(1, &[(1, 1, lapsed_after(DAY)), (2, 2, lapsed_after(1))]);
        assert_eq!(step_by(&mut one_left, &[(1, 1), (2, 2)], 2.0), None);
        // A current certificate's source is held to no end.
        let mut current = admitting(1, &[(1, 1, Validity::Current), (2, 2, lapsed_after(1))]);
        assert_eq!(
            step_by(&mut current, &[(1, 1), (2, 2)], 2.0).map(f64::round),
            Some(2.0)
        );
    }

    /// Verifies: REQ-TIME-48, REQ-TIME-49. Technique: partition. Oracle: specification.
    #[test]
    fn what_two_operators_retired_keys_still_do_is_set_the_clock_back_before_their_end() {
        // The risk decision 0207 states: an attacker on the path who holds
        // the retired keys of two independent operators, whose certificates
        // ended after the image's date, is taken on any boot before the
        // clock is set -- every boot starts unsynchronised -- but only for
        // a time before those certificates ended: a clock that is right is
        // set back into [the image's date, their end], never forward, nor
        // past it.
        let ended = -400 * DAY;
        let keys = [(1, 1, lapsed_after(ended)), (2, 2, lapsed_after(ended))];
        // Back to a time before the end: taken.
        let back = -500.0 * 86_400.0;
        let step = step_by(&mut admitting(1, &keys), &[(1, 1), (2, 2)], back).expect("stepped");
        assert!((step - back).abs() < 1.0, "{step}");
        // Back, but to a time past the end -- or forward: refused.
        for offset in [-300.0 * 86_400.0, 2.0, 30.0 * 86_400.0] {
            assert_eq!(
                step_by(&mut admitting(1, &keys), &[(1, 1), (2, 2)], offset),
                None,
                "{offset}"
            );
        }
        // And one operator's keys alone set nothing at all.
        let one = [(1, 1, lapsed_after(ended)), (2, 1, lapsed_after(ended))];
        assert_eq!(
            step_by(&mut admitting(1, &one), &[(1, 1), (2, 1)], back),
            None
        );
    }

    /// Whether the sources `(id, operator)` each saying the clock is two
    /// seconds off step it, in `controller`.
    fn stepped_by(controller: &mut ClockController, sources: &[(u32, u32)]) -> bool {
        sources.iter().any(|&(id, operator)| {
            let word = SourceMessage {
                inner: snapshot(SourceId(id), server(operator), 2.0, 0.001),
            };
            controller
                .source_message(SourceId(id), word, now())
                .clock
                .iter()
                .any(|action| matches!(action, ClockAction::Step(_)))
        })
    }

    /// Verifies: REQ-TIME-48. Technique: decision-table, state-transition. Oracle: specification.
    #[test]
    fn a_lapsed_source_counts_only_where_a_second_operator_agrees() {
        // The owner's rule of 2026-12-22 (decision 0207): a server whose
        // certificate had lapsed sets the clock only beside a second,
        // independent operator. One operator written, its quorum one: a
        // current certificate steps the clock, a lapsed one does not.
        let current = (1, 1, Validity::Current);
        let lapsed = (1, 1, lapsed_after(DAY));
        assert!(stepped_by(&mut admitting(1, &[current]), &[(1, 1)]));
        assert!(!stepped_by(&mut admitting(1, &[lapsed]), &[(1, 1)]));
        // Two servers of that one operator, both lapsed: one operator
        // still, no step.
        let mut one_operator = admitting(1, &[lapsed, (2, 1, lapsed_after(DAY))]);
        assert!(!stepped_by(&mut one_operator, &[(1, 1), (2, 1)]));
        // A second operator that agrees, lapsed or current: stepped.
        for second in [lapsed_after(DAY), Validity::Current] {
            let mut two = admitting(1, &[lapsed, (2, 2, second)]);
            assert!(stepped_by(&mut two, &[(1, 1), (2, 2)]), "{second:?}");
        }
        // Where a current operator alone would meet the quorum, the lapsed
        // one is left out of what sets the clock.
        let mut beside = admitting(1, &[(1, 1, Validity::Current), (2, 1, lapsed_after(DAY))]);
        let of_one = |id| SourceMessage {
            inner: snapshot(SourceId(id), server(1), 2.0, 0.001),
        };
        beside.source_message(SourceId(2), of_one(2), now());
        let update = beside.source_message(SourceId(1), of_one(1), now());
        assert_eq!(update.used_sources, Some(vec![SourceId(1)]));
        // A source removed is forgotten, lapsed or not: its identity taken
        // again with a current certificate counts as current.
        let mut again = admitting(1, &[lapsed]);
        again.remove_source(SourceId(1));
        again.add_source(
            SourceId(1),
            server(1),
            Validity::Current,
            SourceConfiguration::default(),
        );
        again.source_update(SourceId(1), true);
        assert!(stepped_by(&mut again, &[(1, 1)]));
        let mut relapsed = admitting(1, &[current]);
        relapsed.add_source(
            SourceId(1),
            server(1),
            lapsed_after(DAY),
            SourceConfiguration::default(),
        );
        relapsed.source_update(SourceId(1), true);
        assert!(!stepped_by(&mut relapsed, &[(1, 1)]));
    }

    /// Verifies: REQ-TIME-48. Technique: boundary. Oracle: specification.
    ///
    /// The number of known operators selected beside a lapsed source at
    /// three values: one, where the selection is made again without it;
    /// two, the least that vouches for it; and three. Each row's quorum is
    /// its number of operators, so that only the last source's word
    /// completes the selection. And the time a lapsed source says, at three
    /// values about its certificate's end, beside a second lapsed operator:
    /// a millisecond before it counted, at it and a millisecond past it
    /// not.
    #[test]
    fn a_lapsed_source_is_kept_from_two_operators_selected_and_dropped_at_one() {
        let lapsed = lapsed_after(DAY);
        let rows = [
            (
                "one operator",
                1,
                vec![(2, 1, lapsed), (1, 1, Validity::Current)],
                vec![1],
            ),
            (
                "two operators",
                2,
                vec![(1, 1, Validity::Current), (2, 2, lapsed)],
                vec![1, 2],
            ),
            (
                "three operators",
                3,
                vec![
                    (1, 1, Validity::Current),
                    (2, 2, lapsed),
                    (3, 3, Validity::Current),
                ],
                vec![1, 2, 3],
            ),
        ];
        for (row, quorum, sources, used) in rows {
            let mut controller = admitting(quorum, &sources);
            let mut update = None;
            for &(id, operator, _) in &sources {
                let word = SourceMessage {
                    inner: snapshot(SourceId(id), server(operator), 2.0, 0.001),
                };
                update = Some(controller.source_message(SourceId(id), word, now()));
            }
            let mut selected = update
                .and_then(|update| update.used_sources)
                .unwrap_or_default();
            selected.sort_unstable();
            let used: Vec<SourceId> = used.into_iter().map(SourceId).collect();
            assert_eq!(selected, used, "{row}");
        }
        #[expect(
            clippy::cast_precision_loss,
            reason = "a day's seconds are exact in a double"
        )]
        let end = DAY as f64;
        for (offset, counted) in [(end - 0.001, true), (end, false), (end + 0.001, false)] {
            let mut controller = admitting(1, &[(1, 1, lapsed), (2, 2, lapsed)]);
            let step = step_by(&mut controller, &[(1, 1), (2, 2)], offset);
            assert_eq!(step.is_some(), counted, "{offset} s: {step:?}");
        }
    }

    /// Verifies: REQ-TIME-14, REQ-TIME-222, REQ-TIME-44. Technique: partition. Oracle: specification.
    #[test]
    fn a_clock_set_slews_what_it_would_have_stepped() {
        // Two operators two seconds off, as above -- but the clock was set
        // since the machine booted: slewed, at the largest slew, for as long
        // as two seconds take at 200 parts per million, and never stepped.
        let mut controller = controller(0.0);
        controller.clock_set();
        controller.source_message(SourceId(1), said(1, 2.0), now());
        let slewed = controller.source_message(SourceId(2), said(2, 2.0), now());
        assert!(
            !slewed
                .clock
                .iter()
                .any(|action| matches!(action, ClockAction::Step(_))),
            "{:?}",
            slewed.clock
        );
        let frequency = frequency_of(&slewed);
        assert!((frequency - 200e-6).abs() < 1e-9, "{frequency}");
        let duration = slewed.next_update.expect("a timer").as_secs_f64();
        assert!((duration - 2.0 / 200e-6).abs() < 20.0, "{duration}");
        // The two seconds are still to slew away: the clock's error says so.
        let Some(ClockAction::ErrorEstimates { offset, .. }) = slewed.clock.get(1) else {
            panic!("the errors: {:?}", slewed.clock);
        };
        assert!((offset.to_seconds() - 2.0).abs() < 1e-6, "{offset:?}");
        assert_eq!(
            controller.timedata().accumulated_steps,
            SignedDuration::ZERO
        );
    }

    /// Verifies: REQ-TIME-181. Technique: boundary. Oracle: specification.
    #[test]
    fn the_frequency_is_held_within_the_kernel_s_bound() {
        let mut controller = controller(490e-6);
        controller.clock_set();
        controller.source_message(SourceId(1), said(1, 0.1), now());
        let slewed = controller.source_message(SourceId(2), said(2, 0.1), now());
        assert!((frequency_of(&slewed) - 495e-6).abs() < 1e-12);
    }

    /// Verifies: REQ-TIME-219. Technique: partition. Oracle: specification.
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

    /// Verifies: REQ-TIME-239. Technique: partition. Oracle: specification.
    #[test]
    fn a_word_older_than_another_source_s_counts_at_the_later_moment() {
        // Upstream left a word measured before another source's latest to
        // wait for its source's next poll; it is taken at once, moved
        // forward to the later moment, and the two step the clock -- the
        // estimate's moment the later one, moved with the step.
        let mut controller = controller(0.0);
        let mut ahead = said(1, 2.0);
        let later = now() + SignedDuration::from_seconds(1.0);
        ahead.inner.state.time = later;
        ahead.inner.last_update = later;
        controller.source_message(SourceId(1), ahead, now());
        let behind = controller.source_message(SourceId(2), said(2, 2.0), now());
        let [ClockAction::Step(step), ..] = behind.clock.as_slice() else {
            panic!("no step first: {:?}", behind.clock);
        };
        assert!((step.to_seconds() - 2.0).abs() < 1e-6, "{step:?}");
        assert_eq!(
            behind.used_sources.as_ref().map(Vec::len),
            Some(2),
            "{behind:?}"
        );
        assert_eq!(
            controller.timedata().root_variance_base_time,
            later + SignedDuration::from_seconds(step.to_seconds())
        );
    }

    /// Verifies: REQ-TIME-12, REQ-TIME-39. Technique: partition. Oracle: specification.
    #[test]
    fn agreement_on_the_clock_s_own_time_changes_nothing_and_a_split_vote_no_leap() {
        let mut controller = controller(0.0);
        let mut leaping = said(1, 0.0);
        leaping.inner.leap_indicator = LeapIndicator::Leap61;
        controller.source_message(SourceId(1), leaping, now());
        let mut other = said(2, 0.0);
        other.inner.leap_indicator = LeapIndicator::Leap59;
        let update = controller.source_message(SourceId(2), other, now());
        // No majority, no leap second -- and the clock is still told its
        // state, which is what marks it synchronised.
        assert!(
            matches!(
                update.clock.as_slice(),
                [
                    ClockAction::ErrorEstimates { .. },
                    ClockAction::Leap(LeapIndicator::NoWarning)
                ]
            ),
            "{:?}",
            update.clock
        );
        assert_eq!(update.source_message, None);
        assert_eq!(update.next_update, None);
        assert_eq!(
            controller.timedata().leap_indicator,
            LeapIndicator::NoWarning
        );
    }

    /// Verifies: REQ-TIME-73, REQ-TIME-14. Technique: boundary. Oracle: specification.
    #[test]
    fn a_clock_not_set_is_stepped_by_the_whole_of_any_offset_past_its_uncertainty() {
        // Decision 0207, amended 2026-12-24 -- the clock is
        // first reported synchronised only once it is right to within the
        // estimate's uncertainty: an offset under a second is stepped too,
        // whole, before the clock is set. The inputs: boundary values about
        // the 2-sigma threshold -- two estimates of a millisecond merge into
        // one of 0.71 ms, so its threshold is 1.41 ms -- and a second each
        // side of the former floor of a second. Judged by the RTC's whole
        // seconds, which leave a booted guest up to a second off (gw-berlin's
        // 1.02 s, gw-hamburg's 0.22 s).
        for offset in [0.0015, -0.0015, 0.22, 0.6, -0.999, 1.02, -3600.0] {
            let mut controller = controller(0.0);
            controller.source_message(SourceId(1), said(1, offset), now());
            let both = controller.source_message(SourceId(2), said(2, offset), now());
            let [
                ClockAction::Step(step),
                ClockAction::ErrorEstimates { offset: left, .. },
                ClockAction::Leap(LeapIndicator::NoWarning),
            ] = both.clock.as_slice()
            else {
                panic!(
                    "{offset}: a step, the estimates and the leap: {:?}",
                    both.clock
                );
            };
            assert!(
                (step.to_seconds() - offset).abs() < 1e-9,
                "{offset}: {step:?}"
            );
            assert_eq!(*left, SignedDuration::ZERO, "{offset}");
        }
        // Within the uncertainty: no step, and the clock marked synchronised
        // with what is left counted in its error.
        let mut controller = controller(0.0);
        controller.source_message(SourceId(1), said(1, 0.0013), now());
        let within = controller.source_message(SourceId(2), said(2, 0.0013), now());
        let [
            ClockAction::ErrorEstimates { offset: left, .. },
            ClockAction::Leap(LeapIndicator::NoWarning),
        ] = within.clock.as_slice()
        else {
            panic!("the estimates and the leap: {:?}", within.clock);
        };
        assert!((left.to_seconds() - 0.0013).abs() < 1e-9, "{left:?}");
        assert_eq!(
            controller.timedata().accumulated_steps,
            SignedDuration::ZERO
        );
    }

    /// Verifies: REQ-TIME-14. Technique: boundary. Oracle: invariant.
    #[test]
    fn a_slew_of_nothing_lasts_no_time() {
        let mut controller = controller(0.0);
        let update = controller.slew(0.0, 0.0, now());
        assert_eq!(update.next_update, Some(std::time::Duration::ZERO));
    }

    /// Verifies: REQ-TIME-13. Technique: partition. Oracle: specification.
    #[test]
    fn a_leap_second_reaches_the_clock_on_a_month_s_last_day_alone() {
        let announcing = |id: u32| SourceMessage {
            inner: SourceSnapshot {
                leap_indicator: LeapIndicator::Leap61,
                ..snapshot(SourceId(id), server(id), 0.0, 0.001)
            },
        };
        // 2016-12-31 at noon, and 2016-12-01 at noon, as NTP counts them.
        let moment = |unix: u32| Timestamp::from_seconds_nanoseconds(unix + 2_208_988_800, 0);
        let last = moment(1_483_185_600);
        let first = moment(1_480_593_600);
        let leap_told = |now: Timestamp| {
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
        assert_eq!(leap_told(last), LeapIndicator::Leap61);
        assert_eq!(leap_told(first), LeapIndicator::NoWarning);
        assert_eq!(
            super::announced(LeapIndicator::Leap59, first),
            LeapIndicator::NoWarning
        );
        assert_eq!(
            super::announced(LeapIndicator::Leap59, last),
            LeapIndicator::Leap59
        );
        assert_eq!(
            super::announced(LeapIndicator::Unsynchronised, first),
            LeapIndicator::Unsynchronised
        );
    }

    /// Verifies: REQ-TIME-16. Technique: fault-injection, state-transition. Oracle: specification.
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

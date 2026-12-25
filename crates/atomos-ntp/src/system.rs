// SPDX-License-Identifier: Apache-2.0

//! Follows `statime-ntp`: `src/system.rs`; changed by atomos as the crate's
//! `ATTRIBUTION.md` says file by file.
//!
//! The system: the sources, the clock's control over them, and what the
//! clock is known to be. The caller creates its sources here, hands each
//! source's word to the system and the system's word to every source, and
//! carries out what the system says to do to the clock.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use atomos_cryptography::tls::Validity;

use crate::algorithm::kalman::{AlgorithmConfiguration, ClockController, ControllerMessage};
use crate::algorithm::{ClockAction, StateUpdate};
use crate::configuration::{Operator, Origin, SourceConfiguration, SourceId, Synchronisation};
use crate::identifiers::ReferenceId;
use crate::packet::LeapIndicator;
use crate::source::{
    NtsSession, OneWaySource, OneWaySourceUpdate, Source, SourceAction, SourceUpdate,
};
use crate::time::{SignedDuration, Timestamp};

/// RFC 5905's frequency tolerance, PHI: 15 parts per million, by which a
/// clock's dispersion grows each second after its estimate (section 7.3).
pub const PHI: Duration = Duration::from_micros(15);

/// How many standard deviations a root dispersion spans: 5. RFC 5905 has
/// the root dispersion a bound -- the most a clock's time may be off by
/// besides half its root delay (sections 4 and 7.3), which a client takes
/// its root distance from and refuses a server past `MAXDIST` by -- where a
/// filter's estimate is a standard deviation. A server says this many of
/// its deviations, and a client reads a server's root dispersion as that
/// many of the server's: as statime-ntp 2.0.0 does
/// (`NTP_ROOT_DISPERSION_SD`, after the definition of `NTPv5`), so that a client
/// of either takes the other's bound for what it is (decision 0153).
pub const ROOT_DISPERSION_DEVIATIONS: f64 = 5.0;

/// What the clock is known to be: how uncertain its time is and grows,
/// the round trip to its reference, and the leap second announced.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TimeSnapshot {
    /// The clock's precision.
    pub precision: SignedDuration,
    /// The round trip to its reference.
    pub root_delay: SignedDuration,
    /// The moment the variance below is of, on the clock's time scale: moved
    /// with the clock where it is stepped.
    pub root_variance_base_time: Timestamp,
    /// The offset's variance then.
    pub root_variance_base: f64,
    /// The leap second announced.
    pub leap_indicator: LeapIndicator,
    /// How far the clock has been stepped in all.
    pub accumulated_steps: SignedDuration,
}

impl TimeSnapshot {
    /// How uncertain the clock's time is at `now`: the estimate's standard
    /// deviation at its moment, grown by [`PHI`] for every second since, as
    /// RFC 5905 grows a dispersion (section 7.3) -- none before it, where the
    /// clock was set back since.
    ///
    /// The estimate's own growth -- the variance of its frequency -- is not
    /// extrapolated: of filters still starting it is no bound at all (a
    /// variance of 100, ten seconds a second), and grown so, an estimate
    /// read a minute later said ten minutes; the kernel holds the clock's
    /// frequency within 500 parts per million whatever an estimate says.
    #[must_use]
    pub fn uncertainty(&self, now: Timestamp) -> SignedDuration {
        SignedDuration::from_seconds(self.root_variance_base.sqrt() + self.grown(now))
    }

    /// The clock's root dispersion at `now`, the bound a server of it says
    /// (RFC 5905 section 7.3): [`ROOT_DISPERSION_DEVIATIONS`] of the
    /// estimate's standard deviations at its moment, grown by [`PHI`] for
    /// every second since -- PHI a bound already, so not multiplied.
    #[must_use]
    pub fn root_dispersion(&self, now: Timestamp) -> SignedDuration {
        SignedDuration::from_seconds(
            ROOT_DISPERSION_DEVIATIONS * self.root_variance_base.sqrt() + self.grown(now),
        )
    }

    /// How far [`PHI`] has grown a dispersion by `now` since the estimate's
    /// moment, in seconds: nothing before it.
    fn grown(&self, now: Timestamp) -> f64 {
        (now - self.root_variance_base_time).to_seconds().max(0.0) * PHI.as_secs_f64()
    }
}

impl Default for TimeSnapshot {
    /// A clock nothing is known of yet.
    fn default() -> Self {
        Self {
            precision: SignedDuration::from_exponent(-18),
            root_delay: SignedDuration::ZERO,
            root_variance_base_time: Timestamp::default(),
            root_variance_base: 0.0,
            leap_indicator: LeapIndicator::Unknown,
            accumulated_steps: SignedDuration::ZERO,
        }
    }
}

/// What the system is, as the status record says it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SystemSnapshot {
    /// Its stratum: one more than the source it follows, sixteen while it
    /// follows none.
    pub stratum: u8,
    /// The source it follows, as a server names it to its clients (RFC
    /// 5905 section 7.3): a server by its address
    /// ([`ReferenceId::of_address`]), the hypervisor's clock as `PHC`.
    pub reference_id: ReferenceId,
    /// What the clock is known to be.
    pub time_snapshot: TimeSnapshot,
    /// Whether the clock has been set from an agreeing quorum since the
    /// start.
    pub synchronised: bool,
}

impl Default for SystemSnapshot {
    fn default() -> Self {
        Self {
            stratum: 16,
            reference_id: ReferenceId::NONE,
            time_snapshot: TimeSnapshot::default(),
            synchronised: false,
        }
    }
}

/// What a source was last seen as, for the system's stratum and
/// reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceSnapshot {
    /// A server, of this stratum, named by this identifier.
    Ntp {
        /// Its stratum.
        stratum: u8,
        /// The identifier its address gives ([`ReferenceId::of_address`]).
        reference_id: ReferenceId,
    },
    /// A clock read directly, of this stratum.
    OneWay {
        /// Its stratum.
        stratum: u8,
    },
}

/// What the system asks the caller to do.
#[derive(Debug, Clone, PartialEq)]
pub enum SystemAction {
    /// Hand this to every source.
    UpdateSources(ControllerMessage),
    /// Call [`System::handle_timer`] after this long.
    SetTimer(Duration),
    /// Do this to the clock.
    Clock(ClockAction),
}

/// The sources and the clock's control.
#[derive(Debug)]
pub struct System {
    /// What the system is.
    state: SystemSnapshot,
    /// Each source's last snapshot.
    sources: BTreeMap<SourceId, Option<SourceSnapshot>>,
    /// The sources the last selection took, the most certain first.
    used: Vec<SourceId>,
    /// The clock's control.
    controller: ClockController,
}

impl System {
    /// A system that sets the clock when `synchronisation` says it may,
    /// the kernel's frequency offset now being `frequency`.
    #[must_use]
    pub fn new(
        synchronisation: Synchronisation,
        algorithm: AlgorithmConfiguration,
        frequency: f64,
    ) -> Self {
        Self {
            state: SystemSnapshot::default(),
            sources: BTreeMap::new(),
            used: Vec::new(),
            controller: ClockController::new(synchronisation, algorithm, frequency),
        }
    }

    /// What the system is.
    #[must_use]
    pub const fn system_snapshot(&self) -> SystemSnapshot {
        self.state
    }

    /// The sources the last selection took, the most certain first: those
    /// agreeing, against those outvoted; none before the first and none
    /// while no quorum agrees.
    #[must_use]
    pub fn used_sources(&self) -> &[SourceId] {
        &self.used
    }

    /// A source `id` of the server of `operator` -- none where it is not
    /// known -- at the second of `addresses`, asked from the first, over
    /// `nts`, which a key exchange agreed under a certificate taken as
    /// `validity` says; and its first actions.
    pub fn create_ntp_source(
        &mut self,
        id: SourceId,
        (operator, validity): (Option<Operator>, Validity),
        source: SourceConfiguration,
        addresses: (IpAddr, SocketAddr),
        nts: NtsSession,
    ) -> (Source, Vec<SourceAction>) {
        let controller = self.controller.add_source(
            id,
            operator.map_or(Origin::Unattributed(id), Origin::Server),
            validity,
            source,
        );
        self.sources.insert(id, None);
        Source::new(addresses, source, controller, nts)
    }

    /// A source `id` of the hypervisor's clock, whose readings vary by
    /// `noise` (a variance) and are off by `accuracy` seconds at most.
    pub fn create_hypervisor_source(
        &mut self,
        id: SourceId,
        source: SourceConfiguration,
        noise: f64,
        accuracy: f64,
    ) -> OneWaySource {
        let controller = self
            .controller
            .add_one_way_source(id, source, noise, accuracy);
        self.sources.insert(id, None);
        OneWaySource::new(controller)
    }

    /// `id` gone.
    pub fn handle_source_remove(&mut self, id: SourceId) {
        self.controller.remove_source(id);
        self.sources.remove(&id);
        self.used.retain(|used| *used != id);
    }

    /// A server's source's word taken in, at `now` on the clock kept.
    pub fn handle_source_update(
        &mut self,
        id: SourceId,
        update: SourceUpdate,
        now: Timestamp,
    ) -> Vec<SystemAction> {
        let usable = update.snapshot.accept_synchronisation().is_ok();
        self.controller.source_update(id, usable);
        let Some(entry) = self.sources.get_mut(&id) else {
            return Vec::new();
        };
        *entry = Some(SourceSnapshot::Ntp {
            stratum: update.snapshot.stratum,
            reference_id: ReferenceId::of_address(update.snapshot.address.ip()),
        });
        match update.message {
            Some(message) => {
                let state = self.controller.source_message(id, message, now);
                self.handle_algorithm_state_update(state)
            }
            None => Vec::new(),
        }
    }

    /// A clock read directly's word taken in, at `now`.
    pub fn handle_one_way_source_update(
        &mut self,
        id: SourceId,
        update: OneWaySourceUpdate,
        now: Timestamp,
    ) -> Vec<SystemAction> {
        self.controller.source_update(id, true);
        let Some(entry) = self.sources.get_mut(&id) else {
            return Vec::new();
        };
        *entry = Some(SourceSnapshot::OneWay {
            stratum: update.stratum,
        });
        match update.message {
            Some(message) => {
                let state = self.controller.source_message(id, message, now);
                self.handle_algorithm_state_update(state)
            }
            None => Vec::new(),
        }
    }

    /// The step `step` the controller asked for was not taken -- the
    /// steerer refused it, or could not be asked -- so the clock is as it
    /// was: the estimates put back, the sources not told of it (their word
    /// of the step is the caller's to keep back), and the system
    /// unsynchronised until the controller's next word, which asks again.
    pub fn handle_step_refused(&mut self, step: SignedDuration) {
        self.controller.step_refused(step.to_seconds());
        self.state.synchronised = false;
        self.state.time_snapshot = self.controller.timedata();
    }

    /// The clock is set since the machine booted -- a step the controller
    /// asked for was made, the clock marked synchronised, or a step refused
    /// for it (decision 0207): every offset from now on is slewed.
    pub const fn handle_clock_set(&mut self) {
        self.controller.clock_set();
    }

    /// A step the controller asked for whose outcome is not known -- the
    /// steerer was asked and fell silent, or the connection broke before it
    /// answered: the step may have been taken, so it is neither undone nor
    /// built on. Every estimate is dropped, the system unsynchronised, and
    /// the sources are to start their filters again: the action returned,
    /// for the caller to pass on.
    pub fn handle_step_unknown(&mut self) -> Vec<SystemAction> {
        self.controller.clock_unknown();
        self.used.clear();
        self.state.synchronised = false;
        self.state.time_snapshot = self.controller.timedata();
        vec![SystemAction::UpdateSources(ControllerMessage::Restart)]
    }

    /// The system's timer ran out at `now`: a slew ends.
    pub fn handle_timer(&mut self, now: Timestamp) -> Vec<SystemAction> {
        let state = self.controller.time_update(now);
        self.handle_algorithm_state_update(state)
    }

    /// What the controller made of it, as actions, and the system brought
    /// up to date.
    fn handle_algorithm_state_update(&mut self, update: StateUpdate) -> Vec<SystemAction> {
        if let Some(followed) = update
            .used_sources
            .as_ref()
            .and_then(|used| used.first())
            .and_then(|first| self.sources.get(first).copied().flatten())
        {
            let (stratum, reference_id) = match followed {
                SourceSnapshot::Ntp {
                    stratum,
                    reference_id,
                } => (stratum, reference_id),
                SourceSnapshot::OneWay { stratum } => (stratum, ReferenceId::from_bytes(*b"PHC\0")),
            };
            self.state.stratum = stratum.saturating_add(1);
            self.state.reference_id = reference_id;
            self.state.synchronised = true;
        }
        if let Some(used) = update.used_sources {
            self.used = used;
        }
        if let Some(time_snapshot) = update.time_snapshot {
            self.state.time_snapshot = time_snapshot;
        }
        let mut actions: Vec<SystemAction> =
            update.clock.into_iter().map(SystemAction::Clock).collect();
        if let Some(timeout) = update.next_update {
            actions.push(SystemAction::SetTimer(timeout));
        }
        if let Some(message) = update.source_message {
            actions.push(SystemAction::UpdateSources(message));
        }
        actions
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_cryptography::tls::Validity;

    use super::{System, SystemAction, SystemSnapshot, TimeSnapshot};
    use crate::algorithm::ClockAction;
    use crate::algorithm::kalman::{AlgorithmConfiguration, ControllerMessage};
    use crate::configuration::{Operator, SourceConfiguration, SourceId, Synchronisation};
    use crate::identifiers::ReferenceId;
    use crate::packet::LeapIndicator;
    use crate::packet::tests::said;
    use crate::source::tests::{address, answered, local, polled, session};
    use crate::source::{Measurement, Source, SourceAction};
    use crate::time::{MonotonicInstant, SignedDuration, Timestamp};

    fn system() -> System {
        System::new(
            Synchronisation::default(),
            AlgorithmConfiguration::default(),
            0.0,
        )
    }

    fn send() -> Timestamp {
        Timestamp::from_seconds_nanoseconds(4_000_000_000, 0)
    }

    fn receive() -> Timestamp {
        send() + SignedDuration::from_seconds(0.010)
    }

    /// Source `id`'s server, of operator `id`, asked `later` seconds after
    /// [`send`] and answering `ahead` seconds ahead: the system's actions
    /// on it.
    fn answer(
        system: &mut System,
        source: &mut Source,
        (id, later): (u32, f64),
        ahead: f64,
    ) -> Vec<SystemAction> {
        let now = MonotonicInstant::now();
        let bytes = polled(source, now);
        let sent = send() + SignedDuration::from_seconds(later);
        let received = receive() + SignedDuration::from_seconds(later);
        let back = answered(&bytes, sent, ahead, said());
        let actions = source.handle_incoming(&back, now, sent, received);
        let [SourceAction::UpdateSystem(update)] = actions.as_slice() else {
            panic!("an update: {actions:?}");
        };
        system.handle_source_update(SourceId(id), *update, received)
    }

    fn mobilise(system: &mut System, id: u32) -> Source {
        system
            .create_ntp_source(
                SourceId(id),
                (Some(Operator(id)), Validity::Current),
                SourceConfiguration::default(),
                (local(), address()),
                session(8, 100),
            )
            .0
    }

    /// Verifies: REQ-TIME-34, REQ-TIME-14, REQ-TIME-225. Technique: scenario. Oracle: specification.
    #[test]
    fn two_operators_answering_two_seconds_ahead_step_the_clock() {
        let mut system = system();
        assert_eq!(system.system_snapshot(), SystemSnapshot::default());
        assert_eq!(system.used_sources(), []);
        let mut first = mobilise(&mut system, 1);
        let mut second = mobilise(&mut system, 2);
        assert_eq!(answer(&mut system, &mut first, (1, 0.0), 2.0), []);
        assert_eq!(system.used_sources(), []);
        let actions = answer(&mut system, &mut second, (2, 0.0), 2.0);
        let [
            SystemAction::Clock(ClockAction::Step(step)),
            SystemAction::Clock(ClockAction::ErrorEstimates { .. }),
            SystemAction::Clock(ClockAction::Leap(LeapIndicator::NoWarning)),
            SystemAction::UpdateSources(message),
        ] = actions.as_slice()
        else {
            panic!("a step: {actions:?}");
        };
        // The clock not set: the whole of the estimate.
        assert!((step.to_seconds() - 2.0).abs() < 1e-3, "{step:?}");
        for source in [&mut first, &mut second] {
            source.handle_system_update(message);
        }
        let mut used = system.used_sources().to_vec();
        used.sort_unstable();
        assert_eq!(used, [SourceId(1), SourceId(2)]);
        let snapshot = system.system_snapshot();
        assert!(snapshot.synchronised);
        assert_eq!(snapshot.stratum, 2);
        // Named by the address it is asked at, 192.0.2.1, not by the
        // reference it names itself (RFC 5905 section 7.3).
        assert_eq!(
            snapshot.reference_id,
            ReferenceId::from_bytes([192, 0, 2, 1])
        );
        assert_eq!(snapshot.time_snapshot.accumulated_steps, step.abs());
        // A word that leaves no agreement empties the selection: one a
        // minute on, after the step the estimates moved past.
        let mut lying = answer(&mut system, &mut second, (2, 60.0), 30.0);
        lying.retain(|action| matches!(action, SystemAction::Clock(ClockAction::Step(_))));
        assert_eq!(lying, []);
        assert_eq!(system.used_sources(), []);
        // The slew's end, though there is none, sets the frequency again,
        // and leaves the selection as it was.
        let timer = system.handle_timer(receive());
        assert_eq!(system.used_sources(), []);
        assert!(matches!(
            timer.as_slice(),
            [
                SystemAction::Clock(ClockAction::Frequency(_)),
                SystemAction::UpdateSources(ControllerMessage::FrequencyChange { .. })
            ]
        ));
    }

    /// Verifies: REQ-TIME-226, REQ-TIME-44. Technique: scenario, boundary. Oracle: specification.
    #[test]
    fn after_a_step_the_root_dispersion_is_the_estimate_s_own_not_the_step_s() {
        // The root dispersion the record and a server say after
        // a step is the estimate's, not the step's (QEMU saved-time runs,
        // 2026-12-23: 7.07 times every step). The input: a step of an hour
        // by two operators, the dispersion read on the clock's new time.
        // Judged by the dispersion at the estimate's moment, grown by PHI.
        let mut system = system();
        let mut first = mobilise(&mut system, 1);
        let mut second = mobilise(&mut system, 2);
        answer(&mut system, &mut first, (1, 0.0), 3600.0);
        let actions = answer(&mut system, &mut second, (2, 0.0), 3600.0);
        let Some(SystemAction::Clock(ClockAction::Step(step))) = actions.first() else {
            panic!("a step: {actions:?}");
        };
        let snapshot = system.system_snapshot().time_snapshot;
        // Right after the step, the clock reads the estimate's moment moved
        // by the step: the estimate's own uncertainty, well under a second,
        // and the root dispersion said its bound, five of those deviations
        // -- nothing of the step's hour. (This held the root dispersion
        // itself under 0.1 s while it was one deviation; a bound of five is
        // held to five of them.)
        let stepped = receive() + *step;
        let uncertainty = snapshot.uncertainty(stepped).to_seconds();
        assert!(
            uncertainty < 0.1,
            "{uncertainty} s after a step of {} s",
            step.to_seconds()
        );
        let after = snapshot.root_dispersion(stepped).to_seconds();
        assert!(
            (after - 5.0 * snapshot.root_variance_base.sqrt()).abs() < 1e-5 && after < 0.5,
            "{after} s beside an uncertainty of {uncertainty} s"
        );
        // The estimate's moment moved with the clock.
        let moved = (snapshot.root_variance_base_time - receive()).to_seconds();
        assert!((moved - step.to_seconds()).abs() < 0.1, "{moved} s");
        // Half a minute after the estimate's moment, grown by PHI alone: 15
        // ppm of 30 s, 450 us -- not by a frequency no estimate of filters
        // still starting knows.
        let at = snapshot.root_variance_base_time;
        let own = snapshot.root_dispersion(at).to_seconds();
        let later = snapshot
            .root_dispersion(at + SignedDuration::from_seconds(30.0))
            .to_seconds();
        assert!(
            (later - own - 30.0 * 15e-6).abs() < 1e-9,
            "{later} s half a minute after {own} s"
        );
        // Before its moment -- a clock set back since --, not grown.
        let before = snapshot
            .root_dispersion(at - SignedDuration::from_seconds(30.0))
            .to_seconds();
        assert!((before - own).abs() < 1e-12, "{before} s");
    }

    /// Verifies: REQ-TIME-15. Technique: fault-injection, state-transition. Oracle: specification.
    #[test]
    fn a_step_the_clock_did_not_take_is_asked_again() {
        let mut system = system();
        let mut first = mobilise(&mut system, 1);
        let mut second = mobilise(&mut system, 2);
        answer(&mut system, &mut first, (1, 0.0), 2.0);
        let actions = answer(&mut system, &mut second, (2, 0.0), 2.0);
        let Some(SystemAction::Clock(ClockAction::Step(step))) = actions.first() else {
            panic!("a step: {actions:?}");
        };
        // Refused: the sources are not told, the system is unsynchronised
        // and has taken no step.
        system.handle_step_refused(*step);
        let snapshot = system.system_snapshot();
        assert!(!snapshot.synchronised);
        assert_eq!(
            snapshot.time_snapshot.accumulated_steps,
            SignedDuration::ZERO
        );
        // The estimate's moment back on the clock's own time, as it was.
        let back = (snapshot.time_snapshot.root_variance_base_time - receive()).to_seconds();
        assert!(back.abs() < 0.1, "{back} s");
        // The clock still two seconds behind, the next word asks the same
        // step again.
        let mut retried = None;
        for round in 1..=8_u32 {
            let later = f64::from(round);
            for (id, source) in [(1, &mut first), (2, &mut second)] {
                let again = answer(&mut system, source, (id, later), 2.0);
                if let Some(SystemAction::Clock(ClockAction::Step(step))) = again.first() {
                    retried = retried.or(Some(*step));
                }
            }
        }
        let retried = retried.expect("the step asked again");
        assert!(
            (retried.to_seconds() - step.to_seconds()).abs() < 0.1,
            "{retried:?} after {step:?}"
        );
        assert!(system.system_snapshot().synchronised);
    }

    /// Verifies: REQ-TIME-36. Technique: scenario. Oracle: specification.
    #[test]
    fn servers_of_no_known_operator_vote_each_alone_and_a_liar_among_them_is_outvoted() {
        // A configuration of addresses alone: none known, none to agree.
        let mut system = System::new(
            Synchronisation {
                agreeing_operators: 0,
                agreeing_unattributed: 2,
            },
            AlgorithmConfiguration::default(),
            0.0,
        );
        let mut sources: Vec<Source> = (1..=3)
            .map(|id| {
                system
                    .create_ntp_source(
                        SourceId(id),
                        (None, Validity::Current),
                        SourceConfiguration::default(),
                        (local(), address()),
                        session(8, 100),
                    )
                    .0
            })
            .collect();
        // Two two seconds ahead, the third a minute: were the three one
        // operator, their intervals would not meet and nothing be set.
        let [first, second, third] = sources.as_mut_slice() else {
            panic!("three sources");
        };
        // The first to answer, alone, sets nothing.
        assert_eq!(answer(&mut system, third, (3, 0.0), 60.0), []);
        assert_eq!(answer(&mut system, first, (1, 0.0), 2.0), []);
        let actions = answer(&mut system, second, (2, 0.0), 2.0);
        let Some(SystemAction::Clock(ClockAction::Step(step))) = actions.first() else {
            panic!("a step: {actions:?}");
        };
        // The clock not set: the whole of the estimate.
        assert!((step.to_seconds() - 2.0).abs() < 1e-3, "{step:?}");
        let mut used = system.used_sources().to_vec();
        used.sort_unstable();
        assert_eq!(used, [SourceId(1), SourceId(2)]);
    }

    /// Verifies: REQ-TIME-14, REQ-TIME-73. Technique: partition. Oracle: specification.
    #[test]
    fn two_operators_half_a_second_ahead_step_a_clock_not_set_and_slew_a_set_one() {
        // Above twice the first measurements' uncertainty, a tenth of a
        // second each: a clock not set since the boot is stepped by the
        // whole of it (decision 0207, amended 2026-12-24).
        let mut unset = system();
        let mut first = mobilise(&mut unset, 1);
        let mut second = mobilise(&mut unset, 2);
        answer(&mut unset, &mut first, (1, 0.0), 0.5);
        let actions = answer(&mut unset, &mut second, (2, 0.0), 0.5);
        let Some(SystemAction::Clock(ClockAction::Step(step))) = actions.first() else {
            panic!("a step: {actions:?}");
        };
        assert!((step.to_seconds() - 0.5).abs() < 1e-3, "{step:?}");
        // A clock set is slewed, a timer ending the slew.
        let mut set = system();
        set.handle_clock_set();
        let mut first = mobilise(&mut set, 1);
        let mut second = mobilise(&mut set, 2);
        answer(&mut set, &mut first, (1, 0.0), 0.5);
        let actions = answer(&mut set, &mut second, (2, 0.0), 0.5);
        assert!(
            matches!(
                actions.as_slice(),
                [
                    SystemAction::Clock(ClockAction::Frequency(_)),
                    SystemAction::Clock(ClockAction::ErrorEstimates { .. }),
                    SystemAction::Clock(ClockAction::Leap(_)),
                    SystemAction::SetTimer(_),
                    SystemAction::UpdateSources(ControllerMessage::FrequencyChange { .. }),
                ]
            ),
            "{actions:?}"
        );
    }

    /// Verifies: REQ-TIME-225. Technique: partition. Oracle: specification.
    #[test]
    fn a_word_with_no_measurement_or_of_a_removed_source_changes_nothing() {
        let mut system = system();
        let mut source = mobilise(&mut system, 1);
        let actions = source
            .handle_timer(MonotonicInstant::now())
            .expect("a request");
        let Some(SourceAction::UpdateSystem(update)) = actions.get(1) else {
            panic!("an update: {actions:?}");
        };
        assert_eq!(update.message, None);
        assert_eq!(
            system.handle_source_update(SourceId(1), *update, receive()),
            []
        );
        system.handle_source_remove(SourceId(1));
        assert_eq!(
            system.handle_source_update(SourceId(1), *update, receive()),
            []
        );
        assert_eq!(system.system_snapshot().stratum, 16);
    }

    /// The hypervisor's clock of `system`, `SourceId(9)`, read once a second
    /// `ahead` seconds ahead, `readings` times: each action on the clock,
    /// and the reading it was asked at, counted from one.
    fn read(system: &mut System, ahead: f64, readings: u32) -> Vec<(u32, ClockAction)> {
        let mut hypervisor = system.create_hypervisor_source(
            SourceId(9),
            SourceConfiguration::default(),
            1e-12,
            1e-7,
        );
        let start = MonotonicInstant::now();
        let mut actions = Vec::new();
        for second in 0..readings {
            let localtime = send() + SignedDuration::from_seconds(f64::from(second));
            let update = hypervisor.handle_measurement(Measurement {
                delay: (),
                offset: SignedDuration::from_seconds(ahead),
                localtime,
                monotime: start + Duration::from_secs(u64::from(second)),
                stratum: 0,
                root_delay: SignedDuration::ZERO,
                root_uncertainty: SignedDuration::ZERO,
                leap: LeapIndicator::NoWarning,
                precision: -30,
            });
            for action in system.handle_one_way_source_update(SourceId(9), update, localtime) {
                if let SystemAction::Clock(action) = action {
                    actions.push((second + 1, action));
                }
            }
        }
        actions
    }

    /// The hypervisor's clock of `system` read once a second three seconds
    /// ahead, `readings` times: each step, and the reading it was asked at.
    fn read_ahead(system: &mut System, readings: u32) -> Vec<(u32, SignedDuration)> {
        read(system, 3.0, readings)
            .into_iter()
            .filter_map(|(reading, action)| match action {
                ClockAction::Step(step) => Some((reading, step)),
                _ => None,
            })
            .collect()
    }

    /// Verifies: REQ-TIME-38, REQ-TIME-225. Technique: scenario, boundary --
    /// the seventh reading and the eighth. Oracle: specification (decision
    /// 0153, item 4, as amended 2026-12-29).
    #[test]
    fn an_unset_clock_waits_for_the_hypervisor_s_eighth_reading_where_servers_are_written() {
        // Servers are written (two operators' quorum) and the clock is not
        // set: the hypervisor's clock waits its eight readings, so that the
        // servers' first answers may take the boot's one step; then it
        // steps the clock alone, enough on a virtual machine.
        let mut system = system();
        let steps = read_ahead(&mut system, 8);
        let [(reading, step)] = steps[..] else {
            panic!("one step: {steps:?}");
        };
        assert_eq!(reading, 8);
        assert!((step.to_seconds() - 3.0).abs() < 1e-3, "{step:?}");
        let snapshot = system.system_snapshot();
        assert_eq!(snapshot.stratum, 1);
        assert_eq!(snapshot.reference_id, ReferenceId::from_bytes(*b"PHC\0"));
        assert_eq!(system.used_sources(), [SourceId(9)]);
        let none = super::OneWaySourceUpdate {
            stratum: 0,
            message: None,
        };
        assert_eq!(
            system.handle_one_way_source_update(SourceId(9), none, send()),
            []
        );
        system.handle_source_remove(SourceId(9));
        assert_eq!(system.used_sources(), []);
        assert_eq!(
            system.handle_one_way_source_update(SourceId(9), none, send()),
            []
        );
    }

    /// Verifies: REQ-TIME-38, REQ-TIME-225. Technique: partition -- no
    /// server written; the clock set before, servers written. Oracle:
    /// specification (decision 0153, item 4, as amended 2026-12-29).
    #[test]
    fn the_hypervisor_s_clock_is_taken_at_its_first_reading_where_nothing_waits_for_it() {
        // No server is written: nothing to wait for, and its first reading
        // steps the clock.
        let mut alone = System::new(
            Synchronisation {
                agreeing_operators: 0,
                agreeing_unattributed: 0,
            },
            AlgorithmConfiguration::default(),
            0.0,
        );
        let steps = read_ahead(&mut alone, 1);
        let [(1, step)] = steps[..] else {
            panic!("a step at the first reading: {steps:?}");
        };
        assert!((step.to_seconds() - 3.0).abs() < 1e-3, "{step:?}");
        assert_eq!(alone.used_sources(), [SourceId(9)]);
        // The clock was set before -- a keeper started again in the boot:
        // its first reading is taken, and slewed, never stepped.
        let mut again = system();
        again.handle_clock_set();
        assert_eq!(read_ahead(&mut again, 1), []);
        assert_eq!(again.used_sources(), [SourceId(9)]);
        assert!(again.system_snapshot().synchronised);
    }

    /// Verifies: REQ-TIME-38, REQ-TIME-225. Technique: scenario, boundary --
    /// the slew's start and the seven readings after it. Oracle:
    /// specification (decision 0153, item 4, as amended 2026-12-29: a
    /// starting filter follows no change of the frequency, so it is not
    /// taken while a slew runs).
    #[test]
    fn a_slew_begun_by_the_hypervisor_s_first_reading_is_left_to_run_while_its_filter_starts() {
        // A keeper started again in the boot finds its hypervisor's clock
        // a millisecond ahead: its first reading begins a slew, at the
        // eighth of a millisecond a second that takes it in eight seconds,
        // and the six readings after it change no frequency: a starting
        // filter's would undo the slew's each second.
        let mut set = system();
        set.handle_clock_set();
        let actions = read(&mut set, 1e-3, 7);
        let frequencies: Vec<(u32, f64)> = actions
            .iter()
            .filter_map(|(reading, action)| match action {
                ClockAction::Frequency(frequency) => Some((*reading, *frequency)),
                _ => None,
            })
            .collect();
        let [(1, frequency)] = frequencies[..] else {
            panic!("one change of the frequency, at the first reading: {actions:?}");
        };
        assert!((frequency.abs() - 1e-3 / 8.0).abs() < 1e-6, "{frequency}");
        assert!(
            actions
                .iter()
                .all(|(_, action)| !matches!(action, ClockAction::Step(_))),
            "{actions:?}"
        );
        assert!(set.system_snapshot().synchronised);
    }

    /// Verifies: REQ-TIME-34, REQ-TIME-225. Technique: scenario, boundary --
    /// the slew's start and the six answers after it, the server's filter
    /// still starting. Oracle: specification (decision 0153, item 4, as
    /// amended 2026-12-29: an estimate a starting filter is part of changes
    /// no frequency while a slew runs).
    #[test]
    fn a_slew_begun_by_a_server_s_first_answer_is_left_to_run_while_its_filter_starts() {
        // One operator written, the clock set before: the server's first
        // answer, half a second ahead, begins a slew; its next six, its
        // filter still starting, change no frequency -- they would undo
        // the slew's at every answer.
        let mut system = System::new(
            Synchronisation {
                agreeing_operators: 1,
                agreeing_unattributed: 0,
            },
            AlgorithmConfiguration::default(),
            0.0,
        );
        system.handle_clock_set();
        let mut server = mobilise(&mut system, 1);
        let mut frequencies = Vec::new();
        for answered in 0..7_u32 {
            for action in answer(&mut system, &mut server, (1, f64::from(answered)), 0.5) {
                if let SystemAction::Clock(ClockAction::Frequency(frequency)) = action {
                    frequencies.push((answered + 1, frequency));
                }
            }
        }
        let [(1, frequency)] = frequencies[..] else {
            panic!("one change of the frequency, at the first answer: {frequencies:?}");
        };
        assert!(frequency.abs() <= 200e-6 + 1e-9, "{frequency}");
        assert!(frequency.abs() > 0.0, "{frequency}");
        assert_eq!(system.used_sources(), [SourceId(1)]);
    }

    /// Verifies: REQ-TIME-226, REQ-TIME-44. Technique: partition. Oracle: specification.
    #[test]
    fn the_clock_s_uncertainty_grows_from_its_estimate_by_phi() {
        // A standard deviation of 1 ms at its moment; ten seconds on, 150 us
        // more (RFC 5905's PHI, 15 ppm).
        let snapshot = TimeSnapshot {
            root_variance_base_time: Timestamp::default(),
            root_variance_base: 1e-6,
            ..TimeSnapshot::default()
        };
        let now = Timestamp::default() + SignedDuration::from_seconds(10.0);
        let uncertainty = snapshot.uncertainty(now).to_seconds();
        assert!(
            (uncertainty - (1e-3 + 150e-6)).abs() < 1e-9,
            "{uncertainty}"
        );
        // The root dispersion a server says is a bound: five deviations,
        // and PHI's growth, a bound already, once.
        let dispersion = snapshot.root_dispersion(now).to_seconds();
        assert!((dispersion - (5e-3 + 150e-6)).abs() < 1e-9, "{dispersion}");
        assert!((super::ROOT_DISPERSION_DEVIATIONS - 5.0).abs() < f64::EPSILON);
        // Known answer on the wire: a deviation of 2^-10 s at its moment is
        // said as 5 * 2^-10 s, the short format's 0x00000140 exactly.
        let exact = TimeSnapshot {
            root_variance_base: (1.0_f64 / 1024.0).powi(2),
            ..TimeSnapshot::default()
        };
        assert_eq!(
            exact.root_dispersion(Timestamp::default()).to_bits_short(),
            [0, 0, 0x01, 0x40]
        );
        assert_eq!(super::PHI, Duration::from_micros(15));
        assert_eq!(
            TimeSnapshot::default().leap_indicator,
            LeapIndicator::Unknown
        );
    }

    /// Verifies: REQ-TIME-16. Technique: fault-injection, state-transition. Oracle: specification.
    #[test]
    fn a_step_in_doubt_is_neither_undone_nor_built_on() {
        let mut system = system();
        let mut first = mobilise(&mut system, 1);
        let mut second = mobilise(&mut system, 2);
        answer(&mut system, &mut first, (1, 0.0), 2.0);
        let actions = answer(&mut system, &mut second, (2, 0.0), 2.0);
        let Some(SystemAction::Clock(ClockAction::Step(step))) = actions.first() else {
            panic!("a step: {actions:?}");
        };
        assert!(system.system_snapshot().synchronised);
        let restart = system.handle_step_unknown();
        assert_eq!(
            restart,
            [SystemAction::UpdateSources(ControllerMessage::Restart)]
        );
        let snapshot = system.system_snapshot();
        assert!(!snapshot.synchronised);
        assert_eq!(system.used_sources(), []);
        assert_eq!(snapshot.time_snapshot.accumulated_steps, step.abs());
    }
}

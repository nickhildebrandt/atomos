// SPDX-License-Identifier: Apache-2.0

//! The hypervisor's clock as a source of the synchroniser's: read, measured
//! as a reference clock, and handed to the system (decision 0207).

use std::io::Write;
use std::time::Instant;

use atomos_error::said;
use atomos_journal::Priority;
use atomos_ntp::configuration::{SourceConfiguration, SourceId};
use atomos_ntp::packet::NtpLeapIndicator;
use atomos_ntp::source::Measurement;
use atomos_ntp::time::{NtpDuration, NtpInstant};
use atomos_syscall::ptp::Reading;

use super::{
    HYPERVISOR_ACCURACY, HYPERVISOR_EVERY, HYPERVISOR_NOISE, HYPERVISOR_PATIENCE, Synchroniser,
    seconds, timestamp,
};
use crate::hypervisor::{Reads, Unread};
use crate::program::say;

impl Synchroniser {
    /// The source identity of the hypervisor's clock: after every server's.
    pub(super) fn guest_id(&self) -> SourceId {
        SourceId(u32::try_from(self.servers.len()).unwrap_or(u32::MAX))
    }

    /// The hypervisor's clock read when due: its source made at its first
    /// reading, its absence said once udev had time enough to name it.
    pub(super) fn hypervisor(&mut self, clock: &mut dyn Reads, journal: &mut dyn Write) {
        let guest_id = self.guest_id();
        let Some(guest) = self.guest.as_mut() else {
            return;
        };
        let now = Instant::now();
        if guest.next > now {
            return;
        }
        guest.next = now + HYPERVISOR_EVERY;
        let reading = match clock.read() {
            Ok(reading) => reading,
            Err(error @ Unread::Unnamed(_)) => {
                guest.reason = Some(said(&error));
                if !guest.missed && now.duration_since(guest.since) >= HYPERVISOR_PATIENCE {
                    guest.missed = true;
                    let kept = if self.servers.is_empty() {
                        "no server is configured: nothing this machine reaches can set its clock"
                    } else {
                        "the clock is kept from its servers alone"
                    };
                    say(
                        journal,
                        Priority::Warning,
                        format_args!(
                            "the hypervisor's clock is not there, and {kept}: {}",
                            said(&error)
                        ),
                    );
                }
                return;
            }
            // Said once for each reason, not each second it lasts.
            Err(error @ Unread::Refused(_)) => {
                let reason = said(&error);
                if guest.reason.as_deref() != Some(reason.as_str()) {
                    say(
                        journal,
                        Priority::Warning,
                        format_args!("the hypervisor's clock could not be read: {reason}"),
                    );
                }
                guest.reason = Some(reason);
                return;
            }
        };
        guest.reason = None;
        let system = &mut self.system;
        let source = guest.source.get_or_insert_with(|| {
            system.create_hypervisor_source(
                guest_id,
                SourceConfiguration::default(),
                HYPERVISOR_NOISE,
                HYPERVISOR_ACCURACY,
            )
        });
        let update = source.handle_measurement(measurement(reading));
        let actions =
            self.system
                .handle_one_way_source_update(guest_id, update, timestamp(reading.at));
        self.system_actions(actions, journal);
    }
}

/// A reading of the hypervisor's clock, as a measurement of a clock read
/// directly: of stratum nought, a reference clock.
fn measurement(reading: Reading) -> Measurement<()> {
    Measurement {
        delay: (),
        offset: NtpDuration::from_seconds(seconds(reading.offset)),
        localtime: timestamp(reading.at),
        monotime: NtpInstant::now(),
        stratum: 0,
        root_delay: NtpDuration::ZERO,
        root_dispersion: NtpDuration::from_seconds(seconds(reading.uncertainty)),
        // It carries no word of leap seconds, and casts no vote on them.
        leap: NtpLeapIndicator::Unknown,
        precision: -20,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use atomos_ntp::packet::NtpLeapIndicator;
    use atomos_ntp::time::NtpDuration;
    use atomos_syscall::ptp::Reading;
    use atomos_syscall::time::Timespec;
    use atomos_syscall_process::Errno;
    use atomos_time_record::State;
    use proptest::strategy::Strategy as _;

    use super::measurement;
    use crate::hypervisor::Unread;
    use crate::steering::{Change, Leap};
    use crate::synchronise::tests::{
        Ahead, EPOCH, NANOSECONDS, Prepared, client, configuration, context, debian_suffixes, due,
        said, steering, synchroniser, unnamed,
    };
    use crate::synchronise::{HYPERVISOR_PATIENCE, timestamp};

    /// Verifies: REQ-TIME-38. Technique: partition. Oracle: specification.
    #[test]
    fn a_reading_of_the_hypervisor_is_a_measurement_of_a_reference_clock() {
        let at = Timespec {
            tv_sec: 1_800_000_000,
            tv_nsec: 0,
        };
        let measured = measurement(Reading {
            offset: 2 * NANOSECONDS,
            uncertainty: 500,
            at,
        });
        assert_eq!(measured.stratum, 0);
        assert_eq!(measured.localtime, timestamp(at));
        assert_eq!(measured.leap, NtpLeapIndicator::Unknown);
        assert!((measured.offset.to_seconds() - 2.0).abs() < 1e-9);
        assert!((measured.root_dispersion.to_seconds() - 5e-7).abs() < 1e-9);
        assert_eq!(measured.root_delay, NtpDuration::ZERO);
    }

    /// Verifies: REQ-TIME-38, REQ-TIME-73. Technique: scenario, state-transition. Oracle: specification.
    #[test]
    fn the_hypervisor_s_clock_alone_steps_the_clock_and_synchronises_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let behind = Arc::new(Mutex::new(3 * NANOSECONDS));
        let mut journal = Vec::new();
        let ((first, last, rounds), changes, _) =
            steering(directory.path(), (&behind, EPOCH), || {
                let mut synchroniser = synchroniser(&[], true, directory.path());
                let mut hypervisor = Ahead {
                    behind: Arc::clone(&behind),
                    second: 0,
                };
                due(&mut synchroniser);
                synchroniser.hypervisor(&mut hypervisor, &mut journal);
                let first = synchroniser.status();
                let mut rounds = 1;
                while !synchroniser.status().synchronised && rounds < 64 {
                    due(&mut synchroniser);
                    synchroniser.hypervisor(&mut hypervisor, &mut journal);
                    rounds += 1;
                }
                (first, synchroniser.status(), rounds)
            });
        // Its first reading is the source's alone, not yet trusted: the
        // clock is unsynchronised, the offset recorded.
        assert!(!first.synchronised);
        assert_eq!(first.sources[0].name, "hypervisor");
        assert_eq!(first.sources[0].state, State::Outvoted);
        assert_eq!(first.sources[0].offset, Some(3 * NANOSECONDS));
        // A few readings on, the clock was stepped by the three seconds it
        // was behind, once, and is synchronised with nothing left to take.
        assert!(rounds < 64, "{rounds} readings");
        assert!(last.synchronised, "{last:?}");
        assert_eq!(last.sources[0].state, State::Agreeing);
        assert_eq!(last.offset, Some(0));
        assert_eq!(*behind.lock().expect("the cell"), 0);
        assert_eq!(changes[0], Change::Step(3 * NANOSECONDS));
        assert_eq!(
            changes
                .iter()
                .filter(|change| matches!(change, Change::Step(_)))
                .count(),
            1
        );
        assert!(changes.contains(&Change::Status(Leap::None)), "{changes:?}");
        assert_eq!(said(&journal), "");
    }

    /// A guest `behind` nanoseconds behind its hypervisor's clock, read
    /// forty times -- the filter trusts the clock after 7 to 12 readings,
    /// the more the further it is off: it is stepped once, by the whole of it, marked
    /// synchronised only after that, and every maximum error told from
    /// then on is the estimate's, under 10 microseconds -- no offset left
    /// to slew is counted in it.
    fn set_whole_and_then_marked(behind: i64) {
        let directory = tempfile::tempdir().expect("a directory");
        let cell = Arc::new(Mutex::new(behind));
        let mut journal = Vec::new();
        let ((), changes, _) = steering(directory.path(), (&cell, EPOCH), || {
            let mut synchroniser = synchroniser(&[], true, directory.path());
            let mut hypervisor = Ahead {
                behind: Arc::clone(&cell),
                second: 0,
            };
            for _ in 0..40 {
                due(&mut synchroniser);
                synchroniser.hypervisor(&mut hypervisor, &mut journal);
            }
        });
        let steps: Vec<usize> = changes
            .iter()
            .enumerate()
            .filter(|(_, change)| matches!(change, Change::Step(_)))
            .map(|(at, _)| at)
            .collect();
        assert_eq!(steps.len(), 1, "{behind}: {changes:?}");
        assert_eq!(changes[steps[0]], Change::Step(behind), "{behind}");
        let marked = changes
            .iter()
            .position(|change| *change == Change::Status(Leap::None))
            .expect("marked synchronised");
        assert!(marked > steps[0], "{behind}: {changes:?}");
        let maxima: Vec<i64> = changes[steps[0]..]
            .iter()
            .filter_map(|change| match change {
                Change::Errors { maximum, .. } => Some(*maximum),
                _ => None,
            })
            .collect();
        assert!(maxima.len() >= 20, "{behind}: {maxima:?}");
        assert!(
            maxima.iter().all(|maximum| (0..10).contains(maximum)),
            "{behind}: {maxima:?}"
        );
        assert_eq!(*cell.lock().expect("the cell"), 0);
        assert_eq!(said(&journal), "");
    }

    /// Verifies: REQ-TIME-73, REQ-TIME-44. Technique: boundary. Oracle: specification.
    #[test]
    fn a_guest_under_a_second_off_is_stepped_once_and_said_synchronised_after() {
        // Decision 0207, amended 2026-12-24 -- the clock is
        // first marked synchronised after the step that sets it, with
        // nothing left to slew: its maximum error, which `atomos-time wait`
        // and a served root distance read, is the estimate's and not the
        // offset's. The inputs: boundary values about the former floor of a
        // second, either way, and the RTC's offsets of gw-hamburg (0.22 s)
        // and gw-berlin (1.02 s). Judged by the recording of gw-berlin under
        // line J, a maximum error over a second, slewed away at 200 ppm,
        // the wait for it 123 s where it was 8.
        for behind in [
            220_000_000,
            600_000_000,
            -600_000_000,
            1_020_000_000,
            3 * NANOSECONDS,
        ] {
            set_whole_and_then_marked(behind);
        }
    }

    proptest::proptest! {
        // Fewer than the tier's count: each case starts a steerer of its
        // own on a socket and reads the hypervisor's clock forty times
        // through it.
        #![proptest_config(atomos_testkit::properties::with_cases(64))]

        /// Verifies: REQ-TIME-73, REQ-TIME-44. Technique: property. Oracle: invariant.
        ///
        /// Property: for any offset a booted guest starts with, up to
        /// five seconds either way to the nanosecond and past a tenth of a
        /// millisecond, far past the filter's gate on a clock read to the
        /// microsecond (less is within it, and marked synchronised as it
        /// is, the controller's own test), the maximum error
        /// told never rises past the estimate's own while the readings
        /// come -- the offset is stepped away whole before the clock is
        /// marked synchronised (decision 0207, amended 2026-12-24).
        #[test]
        fn no_offset_a_guest_starts_with_is_left_in_its_maximum_error(
            behind in (-5 * NANOSECONDS..=5 * NANOSECONDS)
                .prop_filter("past the filter's gate", |behind| behind.abs() >= 100_000),
        ) {
            set_whole_and_then_marked(behind);
        }
    }

    /// Verifies: REQ-TIME-196. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_hypervisor_s_clock_not_there_is_said_once_udev_had_time_to_name_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut synchroniser = synchroniser(&[], true, directory.path());
        let mut hypervisor = Prepared(VecDeque::from([
            Err(unnamed()),
            Err(unnamed()),
            Err(unnamed()),
            Err(Unread::Refused(Errno::NOTTY)),
            Err(Unread::Refused(Errno::NOTTY)),
        ]));
        let mut journal = Vec::new();
        // Within its patience, a missing device is waited for in silence.
        due(&mut synchroniser);
        synchroniser.hypervisor(&mut hypervisor, &mut journal);
        assert_eq!(said(&journal), "");
        // And not read again before its second is up.
        synchroniser.hypervisor(&mut hypervisor, &mut journal);
        assert_eq!(hypervisor.0.len(), 4);
        let status = synchroniser.status();
        assert_eq!(status.sources[0].state, State::Unreached);
        assert!(
            status.sources[0]
                .reason
                .as_deref()
                .is_some_and(|reason| reason.starts_with("it could not be opened: ")),
            "{status:?}"
        );
        // Its patience spent, its absence is said -- once.
        let guest = synchroniser.guest.as_mut().expect("a guest");
        guest.since = Instant::now()
            .checked_sub(HYPERVISOR_PATIENCE)
            .expect("a machine up for ten seconds");
        for _ in 0..2 {
            due(&mut synchroniser);
            synchroniser.hypervisor(&mut hypervisor, &mut journal);
        }
        let lines = said(&journal);
        assert_eq!(lines.matches("is not there").count(), 1, "{lines}");
        assert!(
            lines.starts_with("<4>atomos-time: the hypervisor's clock is not there"),
            "{lines}"
        );
        // A device that does not answer is said once while it says the
        // same.
        for _ in 0..2 {
            due(&mut synchroniser);
            synchroniser.hypervisor(&mut hypervisor, &mut journal);
        }
        assert_eq!(
            said(&journal)
                .matches("could not be read: the kernel refused to read it")
                .count(),
            1
        );
        assert_eq!(hypervisor.0.len(), 0);

        // A machine without one never reads it.
        let mut synchroniser = crate::synchronise::Synchroniser::new(
            &configuration(&["ptbtime1.ptb.de"], false),
            &debian_suffixes(),
            client(),
            crate::synchronise::Resolvers::of(directory.path().join("resolv.conf")),
            &context(directory.path()),
            0.0,
        );
        synchroniser.hypervisor(&mut Prepared(VecDeque::new()), &mut journal);
        assert_eq!(synchroniser.status().sources.len(), 1);
    }

    /// Verifies: REQ-TIME-196, REQ-TIME-42. Technique: partition. Oracle: specification.
    #[test]
    fn a_hypervisor_s_clock_missed_beside_a_server_leaves_the_clock_to_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut synchroniser = synchroniser(&["ptbtime1.ptb.de"], true, directory.path());
        synchroniser.guest.as_mut().expect("a guest").since = Instant::now()
            .checked_sub(HYPERVISOR_PATIENCE)
            .expect("a machine up for ten seconds");
        let mut journal = Vec::new();
        due(&mut synchroniser);
        synchroniser.hypervisor(
            &mut Prepared(VecDeque::from([Err(unnamed())])),
            &mut journal,
        );
        // Its absence is said with what keeps the clock now: the server.
        let lines = said(&journal);
        assert!(
            lines.starts_with(
                "<4>atomos-time: the hypervisor's clock is not there, and the clock is kept \
                 from its servers alone: "
            ),
            "{lines}"
        );
        // And the waiters are not told that nothing can set it.
        assert!(!synchroniser.unsettable());
    }

    /// Verifies: REQ-TIME-42, REQ-TIME-199. Technique: state-transition. Oracle: specification.
    #[test]
    fn nothing_sets_the_clock_once_the_hypervisor_s_is_missed_until_one_is_read() {
        let directory = tempfile::tempdir().expect("a directory");
        let unsettable = directory
            .path()
            .join(atomos_time_record::waiting::UNSETTABLE);
        let behind = Arc::new(Mutex::new(3 * NANOSECONDS));
        let mut journal = Vec::new();
        let ((on_time, (within, missed, marked), (withdrawn, taken_away)), _, _) =
            steering(directory.path(), (&behind, EPOCH), || {
                let mut hypervisor = Ahead {
                    behind: Arc::clone(&behind),
                    second: 0,
                };
                // Read within its patience: the clock can be set, never said
                // otherwise.
                let on_time = {
                    let mut synchroniser = synchroniser(&[], true, directory.path());
                    due(&mut synchroniser);
                    synchroniser.hypervisor(&mut hypervisor, &mut journal);
                    synchroniser.unsettable()
                };
                // Missed past its patience, with no server to ask: nothing
                // can, and the waiters are told.
                let mut synchroniser = synchroniser(&[], true, directory.path());
                let within = synchroniser.unsettable();
                synchroniser.guest.as_mut().expect("a guest").since = Instant::now()
                    .checked_sub(HYPERVISOR_PATIENCE)
                    .expect("a machine up for ten seconds");
                due(&mut synchroniser);
                synchroniser.hypervisor(
                    &mut Prepared(VecDeque::from([Err(unnamed())])),
                    &mut journal,
                );
                let missed = synchroniser.unsettable();
                synchroniser.marked(false, &mut journal);
                let marked = unsettable.exists();
                // Read after all, late: the word is withdrawn, and its marker.
                due(&mut synchroniser);
                synchroniser.hypervisor(&mut hypervisor, &mut journal);
                let withdrawn = synchroniser.unsettable();
                synchroniser.marked(false, &mut journal);
                (
                    on_time,
                    (within, missed, marked),
                    (withdrawn, !unsettable.exists()),
                )
            });
        assert!(!on_time);
        assert!(!within);
        assert!(missed && marked);
        assert!(!withdrawn && taken_away);
        assert!(
            said(&journal).contains(
                "the hypervisor's clock is not there, and no server is configured: nothing this \
                 machine reaches can set its clock"
            ),
            "{}",
            said(&journal)
        );
    }
}

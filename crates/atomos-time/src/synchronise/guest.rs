// SPDX-License-Identifier: Apache-2.0

//! The hypervisor's clock as a source of the synchroniser's: read, measured
//! as a reference clock, and handed to the system (decision 0207).

use std::time::Instant;

use atomos_error::said;
use atomos_journal::message::time::HYPERVISOR_CLOCK_AWAITED;
use atomos_journal::{Journal, Priority};
use atomos_ntp::configuration::{SourceConfiguration, SourceId};
use atomos_ntp::packet::LeapIndicator;
use atomos_ntp::source::Measurement;
use atomos_ntp::time::{MonotonicInstant, SignedDuration};
use atomos_syscall::ptp::Reading;

use super::{
    HYPERVISOR_ACCURACY, HYPERVISOR_EVERY, HYPERVISOR_NOISE, Synchroniser, seconds, timestamp,
};
use crate::hypervisor::{Reads, Unread};

impl Synchroniser {
    /// The source identity of the hypervisor's clock: after every server's.
    pub(super) fn guest_id(&self) -> SourceId {
        SourceId(u32::try_from(self.servers.len()).unwrap_or(u32::MAX))
    }

    /// The hypervisor's clock read when due -- every
    /// [`HYPERVISOR_EVERY`] while it is open, else only when what tells of
    /// it woke the round: its source made at its first reading, its absence
    /// said once the kernel says it holds none, its wait once as it
    /// begins, each other reason once.
    pub(super) fn hypervisor(&mut self, clock: &mut dyn Reads, journal: &mut dyn Journal) {
        let guest_id = self.guest_id();
        let Some(guest) = self.guest.as_mut() else {
            return;
        };
        let now = Instant::now();
        if guest.next.is_none_or(|next| next > now) {
            return;
        }
        let reading = clock.read();
        guest.next = match &reading {
            Ok(_) | Err(Unread::Refused(_)) => Some(now + HYPERVISOR_EVERY),
            // Let go: read again at once, which watches for it anew.
            Err(Unread::Gone) => Some(now),
            Err(_) => None,
        };
        let reading = match reading {
            Ok(reading) => reading,
            // Not there, and nothing will bring it: said at once, once.
            Err(error @ Unread::Unregistered) => {
                let reason = said(&error);
                if !guest.missed {
                    guest.missed = true;
                    let kept = if self.servers.is_empty() {
                        "no server is configured: nothing this machine reaches can set its clock"
                    } else {
                        "the clock is kept from its servers alone"
                    };
                    crate::journal::hypervisor_clock_unread(
                        journal,
                        format_args!("the hypervisor's clock is not there, and {kept}: {reason}"),
                    );
                }
                guest.reason = Some(reason);
                return;
            }
            // On its way: said once as the wait begins, so that a wait
            // udev never ends is seen.
            Err(error @ Unread::Unnamed) => {
                let reason = said(&error);
                if guest.reason.as_deref() != Some(reason.as_str()) {
                    journal.say(
                        Priority::Info,
                        &HYPERVISOR_CLOCK_AWAITED,
                        format_args!("the hypervisor's clock is awaited: {reason}"),
                    );
                }
                guest.reason = Some(reason);
                return;
            }
            // Said once for each reason, not each time it lasts.
            Err(error) => {
                let reason = said(&error);
                if guest.reason.as_deref() != Some(reason.as_str()) {
                    crate::journal::hypervisor_clock_unread(
                        journal,
                        format_args!("the hypervisor's clock could not be read: {reason}"),
                    );
                }
                guest.reason = Some(reason);
                return;
            }
        };
        guest.missed = false;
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
        offset: SignedDuration::from_seconds(seconds(reading.offset)),
        localtime: timestamp(reading.at),
        monotime: MonotonicInstant::now(),
        stratum: 0,
        root_delay: SignedDuration::ZERO,
        root_uncertainty: SignedDuration::from_seconds(seconds(reading.uncertainty)),
        // It carries no word of leap seconds, and casts no vote on them.
        leap: LeapIndicator::Unknown,
        precision: -20,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{Read as _, Write as _};
    use std::os::fd::AsFd as _;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use atomos_journal::message::time::{HYPERVISOR_CLOCK_AWAITED, HYPERVISOR_CLOCK_UNREAD};
    use atomos_journal::{Priority, Recording};
    use atomos_ntp::packet::LeapIndicator;
    use atomos_ntp::time::SignedDuration;
    use atomos_syscall::ptp::Reading;
    use atomos_syscall::time::Timespec;
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;
    use atomos_time_interface::{Standing, State};
    use proptest::strategy::Strategy as _;

    use super::measurement;
    use crate::hypervisor::{Device, KVM_CLOCK, Reads as _, Unread};
    use crate::steering::{Change, Leap};
    use crate::synchronise::tests::{
        Ahead, EPOCH, NANOSECONDS, Prepared, agreed, answered, client, configuration, context,
        debian_suffixes, due, responder, said, steering, synchroniser,
    };
    use crate::synchronise::timestamp;

    /// The texts of the hypervisor's clock's awaited entries in `journal`,
    /// each said at [`Priority::Info`].
    fn awaited(journal: &Recording) -> Vec<&str> {
        journal
            .of(&HYPERVISOR_CLOCK_AWAITED)
            .into_iter()
            .inspect(|entry| assert_eq!(entry.priority, Priority::Info, "{entry:?}"))
            .map(|entry| entry.text.as_str())
            .collect()
    }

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
        assert_eq!(measured.leap, LeapIndicator::Unknown);
        assert!((measured.offset.to_seconds() - 2.0).abs() < 1e-9);
        assert!((measured.root_uncertainty.to_seconds() - 5e-7).abs() < 1e-9);
        assert_eq!(measured.root_delay, SignedDuration::ZERO);
    }

    /// Verifies: REQ-TIME-38, REQ-TIME-73. Technique: scenario, state-transition. Oracle: specification.
    #[test]
    fn the_hypervisor_s_clock_alone_steps_the_clock_and_synchronises_it() {
        let directory = atomos_testkit::shallow::directory("time-steer").expect("a directory");
        let behind = Arc::new(Mutex::new(3 * NANOSECONDS));
        let mut journal = Recording::default();
        let ((first, last), changes, _) = steering(directory.path(), (&behind, EPOCH), || {
            let mut synchroniser = synchroniser(&[], true, directory.path());
            let mut hypervisor = Ahead {
                behind: Arc::clone(&behind),
                second: 0,
            };
            due(&mut synchroniser);
            synchroniser.hypervisor(&mut hypervisor, &mut journal);
            let first = synchroniser.status();
            due(&mut synchroniser);
            synchroniser.hypervisor(&mut hypervisor, &mut journal);
            (first, synchroniser.status())
        });
        // No server is written, so nothing waits for its first reading,
        // which is taken (decision 0153, as amended 2026-12-29): the clock was
        // stepped by the three seconds it was behind, once, and is
        // synchronised with nothing left to take -- and stays so at the
        // next reading, nothing stepped again.
        assert_eq!(first.standing, Standing::Synchronised, "{first:?}");
        assert_eq!(first.sources[0].name, "hypervisor");
        assert_eq!(first.sources[0].state, State::Agreeing);
        assert_eq!(last.standing, Standing::Synchronised, "{last:?}");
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
        assert!(journal.entries.is_empty(), "{journal:?}");
    }

    /// A guest `behind` nanoseconds behind its hypervisor's clock, read
    /// forty times, no server written -- so its first reading is taken: it
    /// is stepped once, by the whole of it, marked
    /// synchronised only after that, and every maximum error told from
    /// then on is the estimate's, under 10 microseconds -- no offset left
    /// to slew is counted in it.
    fn set_whole_and_then_marked(behind: i64) {
        let directory = atomos_testkit::shallow::directory("time-steer").expect("a directory");
        let cell = Arc::new(Mutex::new(behind));
        let mut journal = Recording::default();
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
        assert!(journal.entries.is_empty(), "{journal:?}");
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

    /// Verifies: REQ-TIME-196, M5.250. Technique: state-transition. Oracle: specification.
    ///
    /// The device never there (decision 0207, amended 2026-12-27): the
    /// kernel's word, once its driver's unit ended, says at the first
    /// reading that no hypervisor's clock comes; nothing waits a patience
    /// for it, and nothing reads it again on a timer.
    #[test]
    fn a_hypervisor_s_clock_the_kernel_holds_none_of_is_said_not_there_at_once() {
        let directory = atomos_testkit::shallow::directory("time-steer").expect("a directory");
        let mut synchroniser = synchroniser(&[], true, directory.path());
        let mut hypervisor = Prepared(VecDeque::from([
            Err(Unread::Unregistered),
            Err(Unread::Unregistered),
            Err(Unread::Refused(Errno::NOTTY)),
            Err(Unread::Refused(Errno::NOTTY)),
        ]));
        let mut journal = Recording::default();
        synchroniser.hypervisor(&mut hypervisor, &mut journal);
        assert_eq!(said(&journal), ["hypervisor-clock-unread"], "{journal:?}");
        assert_eq!(journal.entries[0].priority, Priority::Warning);
        assert!(
            journal.entries[0].text.starts_with(
                "the hypervisor's clock is not there, and no server is configured: nothing this \
                 machine reaches can set its clock: the kernel holds no PTP clock of KVM's"
            ),
            "{journal:?}"
        );
        // Not read again until what tells of it wakes the round: never by
        // a timer of its own.
        assert_eq!(synchroniser.guest.as_ref().expect("a guest").next, None);
        synchroniser.hypervisor(&mut hypervisor, &mut journal);
        assert_eq!(hypervisor.0.len(), 3);
        let status = synchroniser.status();
        assert_eq!(status.sources[0].state, State::Unreached);
        assert_eq!(
            status.sources[0].reason.as_deref(),
            Some("the kernel holds no PTP clock of KVM's")
        );
        // Woken, and still none: said no second time.
        due(&mut synchroniser);
        synchroniser.hypervisor(&mut hypervisor, &mut journal);
        assert_eq!(said(&journal), ["hypervisor-clock-unread"], "{journal:?}");
        // A device that does not answer is said once while it says the
        // same, and read again each second.
        for _ in 0..2 {
            due(&mut synchroniser);
            synchroniser.hypervisor(&mut hypervisor, &mut journal);
        }
        assert_eq!(
            said(&journal),
            ["hypervisor-clock-unread", "hypervisor-clock-unread"],
            "{journal:?}"
        );
        let next = synchroniser.guest.as_ref().expect("a guest").next;
        assert!(next.is_some_and(|next| next > Instant::now()), "{next:?}");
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

    /// Verifies: REQ-TIME-196, REQ-TIME-42, M5.250. Technique: partition. Oracle: specification.
    ///
    /// The absence beside a server: said with what keeps the clock, and
    /// the waiters not told that nothing can set it.
    #[test]
    fn a_hypervisor_s_clock_missed_beside_a_server_leaves_the_clock_to_it() {
        let directory = atomos_testkit::shallow::directory("time-steer").expect("a directory");
        let mut synchroniser = synchroniser(&["ptbtime1.ptb.de"], true, directory.path());
        let mut journal = Recording::default();
        synchroniser.hypervisor(
            &mut Prepared(VecDeque::from([Err(Unread::Unregistered)])),
            &mut journal,
        );
        // Its absence is said, with what keeps the clock now: the server.
        assert_eq!(said(&journal), ["hypervisor-clock-unread"], "{journal:?}");
        assert_eq!(journal.entries[0].priority, Priority::Warning);
        // And the waiters are not told that nothing can set it.
        assert!(!synchroniser.unsettable());
    }

    /// A pipe whose reading end stands for what tells of the hypervisor's
    /// clock: readable once its writing end wrote.
    fn telling() -> (std::io::PipeReader, std::io::PipeWriter) {
        std::io::pipe().expect("a pipe")
    }

    /// Verifies: REQ-TIME-196, M5.250. Technique: state-transition. Oracle: specification.
    ///
    /// The device late beside a server that answers at once: the server is
    /// measured in the first wait, which its answer ends, not the device;
    /// the wait for the device is said once as it begins; the device is
    /// read again only when what tells of it wakes the round, and then
    /// joins as a source.
    #[test]
    fn the_servers_are_asked_and_measured_while_the_hypervisor_s_clock_is_awaited() {
        let directory = atomos_testkit::shallow::directory("time-steer").expect("a directory");
        let (responder, address) = responder();
        let mut synchroniser = synchroniser(&["localhost"], true, directory.path());
        let mut journal = Recording::default();
        let mut hypervisor = Prepared(VecDeque::from([
            Err(Unread::Unnamed),
            Ok(Reading {
                offset: 0,
                uncertainty: 0,
                at: Timespec {
                    tv_sec: 1_800_000_000,
                    tv_nsec: 0,
                },
            }),
        ]));
        let (agreed, opening, sealing) = agreed(8);
        synchroniser.asking(0, agreed, address, &mut journal);
        synchroniser.hypervisor(&mut hypervisor, &mut journal);
        // Its wait said once as it begins.
        assert_eq!(
            awaited(&journal),
            [
                "the hypervisor's clock is awaited: the kernel holds it, and udev has not named it yet"
            ],
            "{journal:?}"
        );
        synchroniser.timers(&mut journal);
        answered(&responder, &opening, &sealing);
        let (told, mut tell) = telling();
        let waited = Instant::now();
        synchroniser.waited(Timeout::Answer.duration(), Some(told.as_fd()), &mut journal);
        assert!(waited.elapsed() < Timeout::Answer.duration());
        let status = synchroniser.status();
        assert!(status.sources[0].offset.is_some(), "{status:?}");
        assert_eq!(status.sources[1].state, State::Unreached);
        assert_eq!(
            status.sources[1].reason.as_deref(),
            Some("the kernel holds it, and udev has not named it yet")
        );
        // Not due: the round leaves it alone.
        synchroniser.hypervisor(&mut hypervisor, &mut journal);
        assert_eq!(hypervisor.0.len(), 1);
        // udev named it: the round is woken, the device read and made a
        // source.
        tell.write_all(b"named").expect("told");
        synchroniser.waited(Timeout::Answer.duration(), Some(told.as_fd()), &mut journal);
        synchroniser.hypervisor(&mut hypervisor, &mut journal);
        assert_eq!(hypervisor.0.len(), 0);
        let status = synchroniser.status();
        assert_ne!(status.sources[1].state, State::Unreached, "{status:?}");
        assert_eq!(status.sources[1].reason, None);
    }

    /// Verifies: REQ-TIME-196, M5.250. Technique: state-transition. Oracle: specification.
    ///
    /// The device gone again: said, read again at once -- which watches
    /// for it anew -- its absence said, and read once it is back, its
    /// source kept for its return.
    #[test]
    fn a_hypervisor_s_clock_taken_away_is_said_awaited_anew_and_read_once_it_is_back() {
        let directory = atomos_testkit::shallow::directory("time-steer").expect("a directory");
        let mut synchroniser = synchroniser(&["ptbtime1.ptb.de"], true, directory.path());
        let reading = |second: i64| {
            Ok(Reading {
                offset: 0,
                uncertainty: 0,
                at: Timespec {
                    tv_sec: 1_800_000_000 + second,
                    tv_nsec: 0,
                },
            })
        };
        let mut hypervisor = Prepared(VecDeque::from([
            reading(0),
            Err(Unread::Gone),
            Err(Unread::Unregistered),
            reading(1),
        ]));
        let mut journal = Recording::default();
        synchroniser.hypervisor(&mut hypervisor, &mut journal);
        due(&mut synchroniser);
        synchroniser.hypervisor(&mut hypervisor, &mut journal);
        // Let go, and read again at once, which watches for it anew.
        let next = synchroniser.guest.as_ref().expect("a guest").next;
        assert!(next.is_some_and(|next| next <= Instant::now()), "{next:?}");
        synchroniser.hypervisor(&mut hypervisor, &mut journal);
        assert_eq!(synchroniser.guest.as_ref().expect("a guest").next, None);
        let unread = journal.of(&HYPERVISOR_CLOCK_UNREAD);
        assert!(
            unread
                .iter()
                .any(|entry| entry.priority == Priority::Warning
                    && entry.text
                        == "the hypervisor's clock could not be read: the kernel took it away"),
            "{journal:?}"
        );
        assert!(
            unread.iter().any(|entry| entry
                .text
                .starts_with("the hypervisor's clock is not there")),
            "{journal:?}"
        );
        // Back: read, and its absence may be said anew should it go again.
        due(&mut synchroniser);
        synchroniser.hypervisor(&mut hypervisor, &mut journal);
        assert_eq!(hypervisor.0.len(), 0);
        let guest = synchroniser.guest.as_ref().expect("a guest");
        assert!(guest.source.is_some() && !guest.missed && guest.reason.is_none());
    }

    /// Verifies: REQ-TIME-196, M5.250. Technique: state-transition. Oracle: specification.
    ///
    /// The machine's device through whole rounds: awaited after the first,
    /// the next round's wait ended by udev's naming it -- not by its
    /// longest -- and the round after reads it.
    #[test]
    fn a_round_waits_on_udev_s_naming_of_the_hypervisor_s_clock_and_the_next_reads_it() {
        let directory = atomos_testkit::shallow::directory("time-steer").expect("a directory");
        let (dev, clocks) = (directory.path().join("dev"), directory.path().join("ptp"));
        std::fs::create_dir(&dev).expect("made");
        std::fs::create_dir_all(clocks.join("ptp0")).expect("made");
        std::fs::write(
            clocks.join("ptp0").join("clock_name"),
            format!("{KVM_CLOCK}\n"),
        )
        .expect("written");
        let path = dev.join("ptp_kvm");
        let mut device = Device::at(&path, &clocks);
        let mut synchroniser = synchroniser(&[], true, directory.path());
        let mut journal = Recording::default();
        synchroniser.round(&mut device, Duration::ZERO, &mut journal);
        assert!(device.awaited().is_some());
        std::os::unix::fs::symlink("/dev/null", &path).expect("named");
        let longest = Timeout::Answer.duration();
        let waited = Instant::now();
        synchroniser.round(&mut device, longest, &mut journal);
        assert!(waited.elapsed() < longest);
        synchroniser.round(&mut device, Duration::ZERO, &mut journal);
        assert!(device.awaited().is_none());
        assert!(
            journal
                .of(&HYPERVISOR_CLOCK_UNREAD)
                .iter()
                .any(|entry| entry.text.starts_with(
                    "the hypervisor's clock could not be read: the kernel refused to read it"
                )),
            "{journal:?}"
        );
    }

    /// Verifies: REQ-TIME-196, M5.250. Technique: state-transition. Oracle: specification.
    ///
    /// The machine's device awaited through whole rounds, and another name
    /// made in its directory: the watch wakes the next round's wait -- not
    /// its longest -- the round after reads it again and finds it still
    /// unnamed, awaits it on, and says the wait no second time.
    #[test]
    fn a_round_woken_by_another_name_says_the_wait_for_the_hypervisor_s_clock_no_second_time() {
        let directory = atomos_testkit::shallow::directory("time-steer").expect("a directory");
        let (dev, clocks) = (directory.path().join("dev"), directory.path().join("ptp"));
        std::fs::create_dir(&dev).expect("made");
        std::fs::create_dir_all(clocks.join("ptp0")).expect("made");
        std::fs::write(
            clocks.join("ptp0").join("clock_name"),
            format!("{KVM_CLOCK}\n"),
        )
        .expect("written");
        let mut device = Device::at(&dev.join("ptp_kvm"), &clocks);
        let mut synchroniser = synchroniser(&[], true, directory.path());
        let mut journal = Recording::default();
        synchroniser.round(&mut device, Duration::ZERO, &mut journal);
        let said_once = [
            "the hypervisor's clock is awaited: the kernel holds it, and udev has not named it yet",
        ];
        assert_eq!(awaited(&journal), said_once, "{journal:?}");
        std::fs::write(dev.join("tty1"), "").expect("made");
        let longest = Timeout::Answer.duration();
        let waited = Instant::now();
        synchroniser.round(&mut device, longest, &mut journal);
        assert!(waited.elapsed() < longest);
        synchroniser.round(&mut device, Duration::ZERO, &mut journal);
        // Read again, still unnamed: awaited on, its reason kept, and its
        // wait said only as it began.
        assert!(device.awaited().is_some());
        let guest = synchroniser.guest.as_ref().expect("a guest");
        assert_eq!(guest.next, None);
        assert_eq!(
            guest.reason.as_deref(),
            Some("the kernel holds it, and udev has not named it yet")
        );
        assert_eq!(awaited(&journal), said_once, "{journal:?}");
        assert_eq!(said(&journal), ["hypervisor-clock-awaited"], "{journal:?}");
    }

    /// Verifies: REQ-TIME-42, REQ-TIME-199. Technique: scenario. Oracle: specification.
    ///
    /// The round that finds the kernel holds no hypervisor's clock, on a
    /// machine with no server, tells the interface's callers before it
    /// waits: a round with nothing to wait on waits its whole bound, and a
    /// word published only at the next round would hold `time-sync.target`
    /// that long (the joint look of 2026-12-28: the waiter's three minutes
    /// at every boot, and its restart past every mend's bound). A call
    /// that came before the round is answered within its wait, however
    /// short, with the word.
    #[test]
    fn a_round_that_misses_the_hypervisor_s_clock_tells_the_waiters_before_it_waits() {
        let directory = atomos_testkit::shallow::directory("time-steer").expect("a directory");
        let path = directory.path().join(atomos_time_interface::INTERFACE);
        let behind = Arc::new(Mutex::new(3 * NANOSECONDS));
        let mut journal = Recording::default();
        let (answer, _, _) = steering(directory.path(), (&behind, EPOCH), || {
            let mut synchroniser = synchroniser(&[], true, directory.path());
            let listener = std::os::unix::net::UnixListener::bind(&path).expect("bound");
            synchroniser.serve_on(
                atomos_time_interface::server::Server::listening(
                    listener,
                    atomos_time_interface::server::Product {
                        name: "atomos-time",
                        version: "0",
                    },
                    synchroniser.status(),
                )
                .expect("served"),
            );
            let mut caller = std::os::unix::net::UnixStream::connect(&path).expect("connected");
            caller
                .write_all(b"{\"method\":\"de.ts13.atomos.Time.Status\"}\0")
                .expect("called");
            synchroniser.round(
                &mut Prepared(VecDeque::from([Err(Unread::Unregistered)])),
                Duration::ZERO,
                &mut journal,
            );
            // Answered within the round, or not at all: what was sent is
            // there to read, and nothing is waited for.
            caller.set_nonblocking(true).expect("not waiting");
            let mut answer = Vec::new();
            let mut byte = [0_u8; 1];
            while caller.read_exact(&mut byte).is_ok() && byte[0] != 0 {
                answer.push(byte[0]);
            }
            String::from_utf8(answer).expect("text")
        });
        assert!(
            answer.contains("\"standing\":\"unsettable\""),
            "{answer} {journal:?}"
        );
    }

    /// Verifies: REQ-TIME-42, REQ-TIME-199, M5.189, M5.250. Technique: state-transition. Oracle: specification.
    ///
    /// The clock said unsettable: never while the clock may still come,
    /// at once where the kernel holds none and no server is configured,
    /// and withdrawn once a clock is read after all.
    #[test]
    fn nothing_sets_the_clock_once_the_hypervisor_s_is_missed_until_one_is_read() {
        let directory = atomos_testkit::shallow::directory("time-steer").expect("a directory");
        let behind = Arc::new(Mutex::new(3 * NANOSECONDS));
        let mut journal = Recording::default();
        let ((on_time, (within, missed, said_unsettable), (withdrawn, said_after)), _, _) =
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
                // None the kernel holds, and no server to ask: nothing
                // can, and the interface says so at once.
                let mut synchroniser = synchroniser(&[], true, directory.path());
                let within = synchroniser.unsettable();
                synchroniser.hypervisor(
                    &mut Prepared(VecDeque::from([Err(Unread::Unregistered)])),
                    &mut journal,
                );
                let missed = synchroniser.unsettable();
                let said_unsettable = synchroniser.synchronisation(false).standing;
                // Read after all, late: the word is withdrawn.
                due(&mut synchroniser);
                synchroniser.hypervisor(&mut hypervisor, &mut journal);
                let withdrawn = synchroniser.unsettable();
                (
                    on_time,
                    (within, missed, said_unsettable),
                    (withdrawn, synchroniser.synchronisation(false).standing),
                )
            });
        assert!(!on_time);
        assert!(!within);
        assert!(missed);
        assert!(
            matches!(
                &said_unsettable,
                Standing::Unsettable { reason }
                    if reason.starts_with("no server to ask, and the hypervisor's clock unread: ")
            ),
            "{said_unsettable:?}"
        );
        // Withdrawn: the clock is said as one read stands, unset or, where
        // the reading set it, in holdover -- never unsettable again.
        assert!(!withdrawn);
        assert!(
            matches!(said_after, Standing::Unset | Standing::Holdover),
            "{said_after:?}"
        );
        assert_eq!(journal.of(&HYPERVISOR_CLOCK_UNREAD).len(), 1, "{journal:?}");
    }
}

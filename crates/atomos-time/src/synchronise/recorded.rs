// SPDX-License-Identifier: Apache-2.0

//! The status record as the synchroniser fills it after every round: the
//! clock and every source as they stand, what a server of this clock says
//! of it, and the file written.

use std::io::ErrorKind;

use atomos_error::said;
use atomos_journal::message::time::{TIME_CLOCK_JUMPED, TIME_STATUS_UNWRITTEN};
use atomos_journal::{Journal, Priority};
use atomos_ntp::configuration::SourceId;
use atomos_ntp::packet::NtpLeapIndicator;
use atomos_ntp::source::OneWaySource;
use atomos_ntp::time::NtpTimestamp;
use atomos_syscall::time::Timespec;
use atomos_time_record::{LeapSecond, State, Status};

use super::{Standing, Synchroniser, nanoseconds, timestamp};

/// What the synchronising process says as it first finds the clock jumped
/// in the boot ([`crate::trust`]).
pub(super) const JUMPED: &str = "the clock ran ahead of the time since this boot's last trusted moment \
                          by more than the time service's steering moves it: nothing is destroyed \
                          by the clock until the next boot";

impl Synchroniser {
    /// The status record, as the system and every source stand: this boot's
    /// last trusted moment and whether its clock jumped carried to the
    /// moment it is of ([`crate::trust::carried`]).
    #[must_use]
    pub fn status(&self) -> Status {
        let used = self.system.used_sources();
        let snapshot = self.system.system_snapshot();
        let mut sources: Vec<atomos_time_record::Source> = self
            .servers
            .iter()
            .enumerate()
            .map(|(index, server)| {
                let id = SourceId(u32::try_from(index).unwrap_or(u32::MAX));
                let (state, offset, uncertainty) = match &server.standing {
                    Standing::Asking(asked) => {
                        let observed = asked.source.observe();
                        (
                            standing(
                                observed.unanswered_polls,
                                asked.source.snapshot().looped,
                                used.contains(&id),
                            ),
                            Some(nanoseconds(observed.timedata.offset)),
                            Some(nanoseconds(observed.timedata.uncertainty)),
                        )
                    }
                    _ => (State::Unreached, None, None),
                };
                atomos_time_record::Source {
                    name: server.name.clone(),
                    operator: server.operator.clone(),
                    state,
                    offset,
                    uncertainty,
                    reason: server.reason.clone(),
                }
            })
            .collect();
        if let Some(guest) = &self.guest {
            let guest_id = self.guest_id();
            let observed = guest.source.as_ref().map(OneWaySource::observe);
            sources.push(atomos_time_record::Source {
                name: "hypervisor".to_owned(),
                operator: Some("kvm".to_owned()),
                state: match observed {
                    Some(_) if used.contains(&guest_id) => State::Agreeing,
                    Some(_) => State::Outvoted,
                    None => State::Unreached,
                },
                offset: observed.map(|observed| nanoseconds(observed.offset)),
                uncertainty: observed.map(|observed| nanoseconds(observed.uncertainty)),
                reason: guest.reason.clone(),
            });
        }
        let first = used.first().and_then(|first| {
            sources
                .get(usize::try_from(first.0).unwrap_or(usize::MAX))
                .and_then(|source| source.offset)
        });
        // One reading of the clocks: the moment the record is of, the root
        // dispersion's at it, and the boot's clock beside it, which this
        // boot's last trusted moment is read with.
        let reading = crate::trust::read().ok();
        let now = reading.map_or_else(NtpTimestamp::default, |reading| {
            timestamp(Timespec {
                tv_sec: reading.realtime.div_euclid(1_000_000_000),
                tv_nsec: reading.realtime.rem_euclid(1_000_000_000),
            })
        });
        let synchronised = snapshot.synchronised;
        let dispersion =
            synchronised.then(|| nanoseconds(snapshot.time_snapshot.root_dispersion(now)));
        // The root dispersion a server of this clock says: the estimate's,
        // and the offset still to be slewed away, which the clock is off by
        // until it is -- RFC 5905's clock_update adds the offset's absolute
        // value to the root dispersion (Appendix A.5.5), as ntpd does. A
        // clock slewing back an hour after a pause is so no clock to follow.
        let root_dispersion = dispersion
            .map(|dispersion| dispersion.saturating_add(first.map_or(0, i64::saturating_abs)));
        let mut status = Status {
            synchronised,
            offset: first,
            uncertainty: dispersion,
            quorum: self.quorum,
            stratum: if synchronised { snapshot.stratum } else { 16 },
            reference: u32::from_be_bytes(snapshot.reference_id.to_bytes()),
            root_delay: synchronised.then(|| nanoseconds(snapshot.time_snapshot.root_delay)),
            root_dispersion,
            updated: reading
                .filter(|_| synchronised)
                .map(|reading| reading.realtime),
            leap: leap_second(snapshot.time_snapshot.leap_indicator),
            trusted: self.trusted,
            jumped: self.jumped,
            sources,
        };
        if let Some(reading) = reading {
            (status.trusted, status.jumped) =
                crate::trust::carried(&status, (self.trusted, self.jumped), reading);
        }
        status
    }

    /// The status record written as [`atomos_time_record::write`] writes it: whole,
    /// and everyone's to read -- and what it carries of the boot kept for
    /// the next, a jump said as it is first found.
    pub(super) fn recorded(&mut self, journal: &mut dyn Journal) {
        let status = self.status();
        if status.jumped && !self.jumped {
            journal.say(Priority::Warning, &TIME_CLOCK_JUMPED, JUMPED);
        }
        (self.trusted, self.jumped) = (status.trusted, status.jumped);
        if let Err(error) = atomos_time_record::write(&self.status, &status) {
            journal.say(
                Priority::Warning,
                &TIME_STATUS_UNWRITTEN,
                format_args!(
                    "the status record {}: {}",
                    self.status.display(),
                    said(&error)
                ),
            );
        }
    }

    /// The markers the waiters are woken by, beside the status record, as
    /// the clock stands: [`atomos_time_record::waiting::MARKER`] where it is
    /// `synchronised`, and [`atomos_time_record::waiting::UNSETTABLE`] where nothing
    /// this machine reaches can set it ([`Self::unsettable`]). Each is made
    /// where it is not there yet, so that a waiter is woken once, not every
    /// round, and taken away where it no longer holds.
    pub(super) fn marked(&self, synchronised: bool, journal: &mut dyn Journal) {
        self.marker(atomos_time_record::waiting::MARKER, synchronised, journal);
        self.unsettable_marked(journal);
    }

    /// The marker [`atomos_time_record::waiting::UNSETTABLE`] as
    /// [`Self::unsettable`] stands: what a round's reading of the
    /// hypervisor's clock found, said to the waiters before the round waits
    /// ([`Synchroniser::round`]) -- a machine nothing can set may wait on
    /// nothing for [`super::LAST_RETRY`], and its waiters would hold
    /// `time-sync.target` that long.
    pub(super) fn unsettable_marked(&self, journal: &mut dyn Journal) {
        self.marker(
            atomos_time_record::waiting::UNSETTABLE,
            self.unsettable(),
            journal,
        );
    }

    /// Both markers taken away, as the process stops: it holds the clock
    /// no longer, and the next to start finds out anew what can set it.
    pub(super) fn unmarked(&self, journal: &mut dyn Journal) {
        self.marker(atomos_time_record::waiting::MARKER, false, journal);
        self.marker(atomos_time_record::waiting::UNSETTABLE, false, journal);
    }

    /// Whether nothing this machine reaches can set its clock: no server to
    /// ask, and the hypervisor's clock -- where the machine reads one --
    /// one the kernel holds none of, and never read.
    /// A clock that comes later withdraws it: once read, it holds no more.
    pub(super) fn unsettable(&self) -> bool {
        self.servers.is_empty()
            && self
                .guest
                .as_ref()
                .is_none_or(|guest| guest.missed && guest.source.is_none())
    }

    /// The marker `name` beside the status record: made where it is to be
    /// `there` and is not, taken away where it is not to be; a failure said.
    pub(super) fn marker(&self, name: &str, there: bool, journal: &mut dyn Journal) {
        let marker = self.status.with_file_name(name);
        let kept = if there {
            match std::fs::File::create_new(&marker) {
                Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(()),
                made => made.map(drop),
            }
        } else {
            match std::fs::remove_file(&marker) {
                Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
                removed => removed,
            }
        };
        if let Err(error) = kept {
            journal.say(
                Priority::Warning,
                &TIME_STATUS_UNWRITTEN,
                format_args!("the marker {}: {}", marker.display(), said(&error)),
            );
        }
    }
}

/// Where a server asked stands, by how many requests in a row it left
/// unanswered, whether it follows this clock (`looped`, RFC 5905's loop
/// check) and whether the selection `used` it: eight unanswered is
/// unreached, whatever its last answer still counts for.
const fn standing(unanswered: u32, looped: bool, used: bool) -> State {
    if unanswered >= 8 {
        State::Unreached
    } else if looped {
        State::Unsynchronised
    } else if used {
        State::Agreeing
    } else {
        State::Outvoted
    }
}

/// The leap second `indicator` announces, as the status record says it
/// (RFC 5905 section 7.3): none where it announces none, or is not known,
/// or the clock is not synchronised -- which the record says on a line of
/// its own.
const fn leap_second(indicator: NtpLeapIndicator) -> LeapSecond {
    match indicator {
        NtpLeapIndicator::Leap61 => LeapSecond::Insert,
        NtpLeapIndicator::Leap59 => LeapSecond::Delete,
        NtpLeapIndicator::NoWarning
        | NtpLeapIndicator::Unknown
        | NtpLeapIndicator::Unsynchronised => LeapSecond::None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use atomos_journal::message::time::TIME_STATUS_UNWRITTEN;
    use atomos_journal::{Priority, Recording};
    use atomos_ntp::packet::NtpLeapIndicator;
    use atomos_time_record::{BootMoment, LeapSecond, State, Status};

    use super::{JUMPED, leap_second, standing};
    use crate::synchronise::remembered;
    use crate::synchronise::tests::{Ahead, EPOCH, NANOSECONDS, due, said, steering, synchroniser};

    /// Verifies: REQ-TIME-229. Technique: boundary, decision-table. Oracle: specification.
    #[test]
    fn a_server_asked_agrees_where_used_is_outvoted_where_not_and_unreached_after_eight() {
        // Boundary values of the unanswered requests (7, 8, the largest)
        // crossed with the loop check and the selection: unreached first,
        // then a server that follows this clock (RFC 5905's loop check),
        // then the selection's verdict.
        assert_eq!(standing(0, false, true), State::Agreeing);
        assert_eq!(standing(7, false, true), State::Agreeing);
        assert_eq!(standing(0, false, false), State::Outvoted);
        assert_eq!(standing(7, false, false), State::Outvoted);
        assert_eq!(standing(0, true, true), State::Unsynchronised);
        assert_eq!(standing(7, true, false), State::Unsynchronised);
        assert_eq!(standing(8, true, true), State::Unreached);
        assert_eq!(standing(8, false, false), State::Unreached);
        assert_eq!(standing(u32::MAX, false, true), State::Unreached);
    }

    /// Verifies: REQ-TIME-57. Technique: scenario. Oracle: invariant.
    #[test]
    fn the_root_dispersion_recorded_holds_the_offset_still_to_be_slewed() {
        let directory = atomos_testkit::shallow::directory("time-steer").expect("a directory");
        let behind = Arc::new(Mutex::new(3 * NANOSECONDS));
        let mut journal = Recording::default();
        let (status, _, _) = steering(directory.path(), (&behind, EPOCH), || {
            let mut synchroniser = synchroniser(&[], true, directory.path());
            let mut hypervisor = Ahead {
                behind: Arc::clone(&behind),
                second: 0,
            };
            let mut rounds = 0;
            while !synchroniser.status().synchronised && rounds < 64 {
                due(&mut synchroniser);
                synchroniser.hypervisor(&mut hypervisor, &mut journal);
                rounds += 1;
            }
            // Synchronised, the clock is found 50 ms behind: an offset to
            // slew, not to step.
            *behind.lock().expect("the cell") = NANOSECONDS / 20;
            for _ in 0..4 {
                due(&mut synchroniser);
                synchroniser.hypervisor(&mut hypervisor, &mut journal);
            }
            synchroniser.status()
        });
        assert!(status.synchronised, "{status:?}");
        let offset = status.offset.expect("an offset");
        assert!(offset.abs() > NANOSECONDS / 100, "{offset} ns");
        let uncertainty = status.uncertainty.expect("an uncertainty");
        assert_eq!(status.root_dispersion, Some(uncertainty + offset.abs()));
    }

    /// Verifies: REQ-TIME-45. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_status_record_that_cannot_be_written_is_said() {
        let directory = atomos_testkit::shallow::directory("time-steer").expect("a directory");
        let mut synchroniser = synchroniser(&[], false, directory.path());
        synchroniser.status = directory.path().join("missing").join("status");
        let mut journal = Recording::default();
        synchroniser.recorded(&mut journal);
        assert_eq!(said(&journal), ["time-status-unwritten"]);
        assert_eq!(journal.entries[0].priority, Priority::Warning);
    }

    /// Verifies: REQ-TIME-198. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_waiters_marker_is_there_while_the_clock_is_synchronised_and_made_once() {
        let directory = atomos_testkit::shallow::directory("time-steer").expect("a directory");
        // A server to ask: the clock can be set, and no other marker made.
        let synchroniser = synchroniser(&["ptbtime1.ptb.de"], false, directory.path());
        let marker = directory.path().join(atomos_time_record::waiting::MARKER);
        let mut journal = Recording::default();
        // Taken away where none is: nothing to say.
        synchroniser.marked(false, &mut journal);
        assert!(!marker.exists());
        synchroniser.marked(true, &mut journal);
        let made = std::fs::metadata(&marker)
            .expect("the marker")
            .modified()
            .expect("a time");
        // Kept, not made again: a waiter is woken once.
        synchroniser.marked(true, &mut journal);
        assert_eq!(
            std::fs::metadata(&marker)
                .expect("the marker")
                .modified()
                .expect("a time"),
            made
        );
        synchroniser.marked(false, &mut journal);
        assert!(!marker.exists());
        assert!(
            !directory
                .path()
                .join(atomos_time_record::waiting::UNSETTABLE)
                .exists()
        );
        assert!(journal.entries.is_empty(), "{journal:?}");
    }

    /// Verifies: REQ-TIME-42, REQ-TIME-197. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_machine_nothing_can_set_marks_it_until_the_process_stops() {
        // No server and no hypervisor's clock: nothing can set it, from
        // the first round on; both markers taken away as it stops.
        let directory = atomos_testkit::shallow::directory("time-steer").expect("a directory");
        let synchroniser = synchroniser(&[], false, directory.path());
        let unsettable = directory
            .path()
            .join(atomos_time_record::waiting::UNSETTABLE);
        let mut journal = Recording::default();
        assert!(synchroniser.unsettable());
        synchroniser.marked(false, &mut journal);
        assert!(unsettable.exists());
        synchroniser.marked(true, &mut journal);
        synchroniser.unmarked(&mut journal);
        assert!(!unsettable.exists());
        assert!(
            !directory
                .path()
                .join(atomos_time_record::waiting::MARKER)
                .exists()
        );
        assert!(journal.entries.is_empty(), "{journal:?}");
    }

    /// Verifies: REQ-TIME-198. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_marker_that_cannot_be_made_or_taken_away_is_said() {
        let directory = atomos_testkit::shallow::directory("time-steer").expect("a directory");
        let mut synchroniser = synchroniser(&[], false, directory.path());
        synchroniser.status = directory.path().join("missing").join("status");
        let mut journal = Recording::default();
        synchroniser.marker(atomos_time_record::waiting::MARKER, true, &mut journal);
        // A directory where the marker would be is no file to take away.
        synchroniser.status = directory.path().join("status");
        std::fs::create_dir(directory.path().join(atomos_time_record::waiting::MARKER))
            .expect("made");
        synchroniser.marker(atomos_time_record::waiting::MARKER, false, &mut journal);
        assert_eq!(journal.of(&TIME_STATUS_UNWRITTEN).len(), 2, "{journal:?}");
        assert_eq!(said(&journal).len(), 2, "{journal:?}");
    }

    /// Verifies: REQ-TIME-250. Technique: exhaustive. Oracle: specification.
    #[test]
    fn the_leap_second_the_sources_announce_is_recorded_and_none_where_they_know_of_none() {
        // RFC 5905 section 7.3: LI 1 a minute of 61 seconds, LI 2 of 59;
        // no warning, an unknown one and the alarm record none.
        for (indicator, leap) in [
            (NtpLeapIndicator::NoWarning, LeapSecond::None),
            (NtpLeapIndicator::Leap61, LeapSecond::Insert),
            (NtpLeapIndicator::Leap59, LeapSecond::Delete),
            (NtpLeapIndicator::Unknown, LeapSecond::None),
            (NtpLeapIndicator::Unsynchronised, LeapSecond::None),
        ] {
            assert_eq!(leap_second(indicator), leap, "{indicator:?}");
        }
    }

    /// Verifies: M10.54, decision 0207. Technique: equivalence classes. Oracle: the
    /// ruling's answer (i), a jump held for the boot.
    #[test]
    fn a_record_of_this_boot_is_remembered_and_none_of_another_or_none_at_all() {
        let directory = atomos_testkit::shallow::directory("time-steer").expect("a directory");
        let path = directory.path().join("status");
        let now = BootMoment {
            realtime: 1_800_000_000 * NANOSECONDS,
            boottime: 7200 * NANOSECONDS,
        };
        // No record yet: nothing remembered.
        assert_eq!(remembered(&path, Some(now)), (None, false));
        let earlier = BootMoment {
            realtime: now.realtime - 3600 * NANOSECONDS,
            boottime: now.boottime - 3600 * NANOSECONDS,
        };
        let record = Status {
            trusted: Some(earlier),
            jumped: true,
            ..Status::default()
        };
        atomos_time_record::write(&path, &record).expect("written");
        assert_eq!(remembered(&path, Some(now)), (Some(earlier), true));
        // Its trusted moment read later in the boot than now: no record of
        // this boot's, forgotten -- and so where the boot's clock is not
        // read at all.
        let before = BootMoment {
            boottime: earlier.boottime - 1,
            ..now
        };
        assert_eq!(remembered(&path, Some(before)), (None, false));
        assert_eq!(remembered(&path, None), (None, false));
        // What is no record is forgotten.
        std::fs::write(&path, "synchronised maybe\n").expect("written");
        assert_eq!(remembered(&path, Some(now)), (None, false));
    }

    /// Verifies: M10.54, decision 0207. Technique: state transition. Oracle: the
    /// ruling's answer (i).
    #[test]
    fn a_synchroniser_started_again_in_the_boot_forgets_no_jump_and_says_a_new_one_once() {
        let directory = atomos_testkit::shallow::directory("time-steer").expect("a directory");
        let now = crate::trust::read().expect("the clocks");
        // A record of this boot that says the clock jumped: a synchroniser
        // started again takes it up, and writes it on.
        let record = Status {
            trusted: Some(BootMoment {
                realtime: now.realtime - NANOSECONDS,
                boottime: now.boottime - NANOSECONDS,
            }),
            jumped: true,
            ..Status::default()
        };
        atomos_time_record::write(&directory.path().join("status"), &record).expect("written");
        let mut started = synchroniser(&[], false, directory.path());
        let mut journal = Recording::default();
        started.recorded(&mut journal);
        let written = std::fs::read_to_string(directory.path().join("status")).expect("read");
        let read = Status::read(&written).expect("a record");
        assert!(read.jumped, "{written}");
        assert_eq!(read.trusted, record.trusted);
        // Taken up, not found: nothing said.
        assert_eq!(said(&journal), Vec::<&str>::new());

        // One that trusted the clock an hour of the boot ago, its wall
        // clock a minute further on since: the clock jumped, said as it is
        // found and not again.
        let mut started = synchroniser(&[], false, directory.path());
        started.jumped = false;
        started.trusted = Some(BootMoment {
            realtime: now.realtime - 3660 * NANOSECONDS,
            boottime: now.boottime - 3600 * NANOSECONDS,
        });
        let mut journal = Recording::default();
        started.recorded(&mut journal);
        started.recorded(&mut journal);
        assert_eq!(said(&journal), ["time-clock-jumped"], "{journal:?}");
        assert_eq!(journal.entries[0].priority, Priority::Warning);
        assert_eq!(journal.entries[0].text, JUMPED);
        assert!(started.status().jumped);

        // Within steering of the moment: no jump, and an unsynchronised
        // clock moves no trusted moment.
        let mut started = synchroniser(&[], false, directory.path());
        let moment = BootMoment {
            realtime: now.realtime - 3600 * NANOSECONDS,
            boottime: now.boottime - 3600 * NANOSECONDS,
        };
        started.jumped = false;
        started.trusted = Some(moment);
        let status = started.status();
        assert!(!status.jumped);
        assert_eq!(status.trusted, Some(moment));
    }
}

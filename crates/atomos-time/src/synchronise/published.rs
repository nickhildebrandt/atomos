// SPDX-License-Identifier: Apache-2.0

//! What the synchroniser knows of the clock, as its interface says it
//! ([`atomos_time_interface`]): how the clock stands, every source as it
//! stands, what a server of this clock says of it, this boot's last
//! trusted moment and whether its clock jumped ([`crate::trust`]) -- filled
//! after every round and published to the watchers where it changed -- and
//! the interface's connections served. Nothing of it is written to a file
//! for another program to read: this boot's last trusted moment alone is
//! left in the process's runtime directory, for a process of its own
//! started again in the boot ([`crate::trust::REMEMBERED`]).

use std::io::{ErrorKind, Write};

use atomos_error::said;
use atomos_journal::message::time::{TIME_CLOCK_JUMPED, TIME_MEMORY_UNWRITTEN};
use atomos_journal::{Journal, Priority};
use atomos_ntp::configuration::SourceId;
use atomos_ntp::packet::LeapIndicator;
use atomos_ntp::source::OneWaySource;
use atomos_ntp::time::Timestamp;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_time_interface::server::Server;
use atomos_time_interface::{LeapSecond, Standing as Clock, State, Synchronisation};

use super::{Standing, Synchroniser, nanoseconds, timestamp};
use crate::trust;

/// What the synchronising process says as it first finds the clock jumped
/// in the boot ([`crate::trust`]).
pub(super) const JUMPED: &str = "the clock ran ahead of the time since this boot's last trusted moment \
                          by more than the time service's steering moves it: nothing is destroyed \
                          by the clock until the next boot";

impl Synchroniser {
    /// What it knows, as the system and every source stand, the clock
    /// `synchronised` as [`Synchroniser::synchronised`] says it -- the
    /// quorum met and the kernel's word -- where a server of it says what
    /// RFC 5905 has a server say, and none of that where not; this boot's
    /// last trusted moment and whether its clock jumped carried to the
    /// moment it is of ([`trust::carried`]).
    #[must_use]
    pub fn synchronisation(&self, synchronised: bool) -> Synchronisation {
        let used = self.system.used_sources();
        let snapshot = self.system.system_snapshot();
        let mut sources: Vec<atomos_time_interface::Source> = self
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
                atomos_time_interface::Source {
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
            sources.push(atomos_time_interface::Source {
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
        // One reading of the clocks: the moment the synchronisation is of,
        // the root dispersion's at it, and the boot's clock beside it, which
        // this boot's last trusted moment is read with.
        let reading = trust::read().ok();
        let now = reading.map_or_else(Timestamp::default, |reading| {
            timestamp(Timespec {
                tv_sec: reading.realtime.div_euclid(1_000_000_000),
                tv_nsec: reading.realtime.rem_euclid(1_000_000_000),
            })
        });
        let uncertainty =
            synchronised.then(|| nanoseconds(snapshot.time_snapshot.uncertainty(now)));
        // The root dispersion a server of this clock says: the estimate's
        // bound -- `atomos_ntp::system::ROOT_DISPERSION_DEVIATIONS` of its
        // deviations, RFC 5905's dispersion a bound -- and the offset still
        // to be slewed away, which the clock is off by until it is -- RFC
        // 5905's clock_update adds the offset's absolute value to the root
        // dispersion (Appendix A.5.5), as ntpd does. A clock slewing back an
        // hour after a pause is so no clock to follow.
        let root_dispersion = synchronised.then(|| {
            nanoseconds(snapshot.time_snapshot.root_dispersion(now))
                .saturating_add(first.map_or(0, i64::saturating_abs))
        });
        let mut told = Synchronisation {
            standing: self.standing(synchronised),
            offset: first,
            uncertainty,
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
            (told.trusted, told.jumped) =
                trust::carried(&told, (self.trusted, self.jumped), reading);
        }
        told
    }

    /// How the clock stands, `synchronised` as [`Synchroniser::synchronised`]
    /// says it -- the one meaning every answer of the interface gives the
    /// word: else unsettable where nothing this machine reaches can set it
    /// ([`Self::unsettable`]), in holdover where it was set since the
    /// machine booted, unset where not.
    #[must_use]
    pub fn standing(&self, synchronised: bool) -> Clock {
        if synchronised {
            Clock::Synchronised
        } else if self.unsettable() {
            Clock::Unsettable {
                reason: self.guest.as_ref().map_or_else(
                    || "no server to ask, and no hypervisor's clock".to_owned(),
                    |guest| {
                        format!(
                            "no server to ask, and the hypervisor's clock unread: {}",
                            guest.reason.as_deref().unwrap_or("not named by udev")
                        )
                    },
                ),
            }
        } else if self.set {
            Clock::Holdover
        } else {
            Clock::Unset
        }
    }

    /// What it knows as a kernel that holds the clock synchronised would
    /// have it said: the quorum's word alone.
    #[cfg(test)]
    pub(super) fn status(&self) -> Synchronisation {
        self.synchronisation(self.synchronised(Ok((false, 0))))
    }

    /// The time service's interface served by `interface` from now on, its
    /// connections waited on with the servers' sockets.
    pub fn serve_on(&mut self, interface: Server) {
        self.interface = Some(interface);
    }

    /// What the synchroniser knows, the clock `synchronised` as
    /// [`Synchroniser::synchronised`] says it, published to the interface's
    /// watchers where it changed, and what the interface has to say said --
    /// what it carries of the boot left in the runtime directory for a
    /// process of its own started again in it, a jump said as it is first
    /// found.
    pub(super) fn published(&mut self, synchronised: bool, journal: &mut dyn Journal) {
        let now = self.synchronisation(synchronised);
        if now.jumped && !self.jumped {
            journal.say(Priority::Warning, &TIME_CLOCK_JUMPED, JUMPED);
        }
        if (now.trusted, now.jumped) != (self.trusted, self.jumped) {
            (self.trusted, self.jumped) = (now.trusted, now.jumped);
            self.remember(journal);
        }
        if let Some(interface) = &mut self.interface {
            interface.publish(now);
        }
        self.interface_said(journal);
    }

    /// This boot's last trusted moment and whether its clock jumped left
    /// in the runtime directory ([`trust::REMEMBERED`]), replaced whole, the
    /// one way, the process's own to read; a failure said.
    fn remember(&self, journal: &mut dyn Journal) {
        let path = self.runtime.join(trust::REMEMBERED);
        let memory = trust::memory(self.trusted, self.jumped);
        if let Err(error) = replace(
            &path,
            Attributes::mode(0o600),
            Existing::Replaced,
            |mut file| file.write_all(memory.as_bytes()),
        ) {
            journal.say(
                Priority::Warning,
                &TIME_MEMORY_UNWRITTEN,
                format_args!(
                    "this boot's last trusted moment could not be kept in {}: {}",
                    path.display(),
                    said(&error)
                ),
            );
        }
    }

    /// The marker `name` in the runtime directory, the process's own memory
    /// across a start again in the boot: made where it is not; a failure
    /// said.
    pub(super) fn marker(&self, name: &str, journal: &mut dyn Journal) {
        let marker = self.runtime.join(name);
        let made = match std::fs::File::create_new(&marker) {
            Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(()),
            made => made.map(drop),
        };
        if let Err(error) = made {
            journal.say(
                Priority::Warning,
                &TIME_MEMORY_UNWRITTEN,
                format_args!("the marker {}: {}", marker.display(), said(&error)),
            );
        }
    }

    /// The interface's connections served -- taken by the serving core,
    /// their calls answered -- and what it has to say said.
    pub(super) fn interface_served(&mut self, journal: &mut dyn Journal) {
        self.interface.iter_mut().for_each(Server::served);
        self.interface_said(journal);
    }

    /// What the interface has to say, said with its message: a connection
    /// closed as it came or ended, or the serving core's failure.
    fn interface_said(&mut self, journal: &mut dyn Journal) {
        for (priority, message, text) in self.interface.as_mut().map_or_default(Server::notes) {
            journal.say(priority, message, text);
        }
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

/// The leap second `indicator` announces, as the interface says it (RFC
/// 5905 section 7.3): none where it announces none, or is not known, or
/// the clock is not synchronised -- which the interface says by its
/// standing.
const fn leap_second(indicator: LeapIndicator) -> LeapSecond {
    match indicator {
        LeapIndicator::Leap61 => LeapSecond::Insert,
        LeapIndicator::Leap59 => LeapSecond::Delete,
        LeapIndicator::NoWarning | LeapIndicator::Unknown | LeapIndicator::Unsynchronised => {
            LeapSecond::None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use atomos_journal::message::time::TIME_MEMORY_UNWRITTEN;
    use atomos_journal::{Priority, Recording};
    use atomos_ntp::packet::LeapIndicator;
    use atomos_time_interface::{BootMoment, LeapSecond, Standing, State};

    use super::{JUMPED, leap_second, standing};
    use crate::synchronise::remembered;
    use crate::synchronise::tests::{Ahead, EPOCH, NANOSECONDS, due, said, steering, synchroniser};
    use crate::trust;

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
    fn the_root_dispersion_said_holds_the_offset_still_to_be_slewed() {
        let directory = tempfile::tempdir().expect("a directory");
        let behind = Arc::new(Mutex::new(3 * NANOSECONDS));
        let mut journal = Recording::default();
        let (status, _, _) = steering(directory.path(), (&behind, EPOCH), || {
            let mut synchroniser = synchroniser(&[], true, directory.path());
            let mut hypervisor = Ahead {
                behind: Arc::clone(&behind),
                second: 0,
            };
            let mut rounds = 0;
            while synchroniser.status().standing != Standing::Synchronised && rounds < 64 {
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
        assert_eq!(status.standing, Standing::Synchronised, "{status:?}");
        let offset = status.offset.expect("an offset");
        assert!(offset.abs() > NANOSECONDS / 100, "{offset} ns");
        let uncertainty = status.uncertainty.expect("an uncertainty");
        // The bound besides the offset: five of the estimate's deviations
        // and PHI's growth, where the uncertainty is one deviation and the
        // same growth -- more than the uncertainty, at most five times it.
        let bound = status.root_dispersion.expect("a root dispersion") - offset.abs();
        assert!(
            bound > uncertainty && bound <= 5 * uncertainty,
            "{bound} ns beside an uncertainty of {uncertainty} ns"
        );
    }

    /// Verifies: REQ-TIME-45, M10.54. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_trusted_moment_that_cannot_be_kept_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut synchroniser = synchroniser(&[], false, directory.path());
        synchroniser.runtime = directory.path().join("missing");
        let mut journal = Recording::default();
        synchroniser.remember(&mut journal);
        assert_eq!(journal.of(&TIME_MEMORY_UNWRITTEN).len(), 1, "{journal:?}");
        assert_eq!(journal.entries[0].priority, Priority::Warning);
    }

    /// Verifies: REQ-TIME-198, REQ-TIME-42, REQ-TIME-197. Technique:
    /// state-transition. Oracle: specification -- the one meaning of the
    /// word: synchronised only where the quorum and the kernel say so.
    #[test]
    fn the_clock_stands_as_one_word_unset_holdover_synchronised_or_unsettable() {
        let directory = tempfile::tempdir().expect("a directory");
        // A server to ask: the clock can be set.
        let mut asking = synchroniser(&["ptbtime1.ptb.de"], false, directory.path());
        assert!(!asking.unsettable());
        assert_eq!(asking.standing(false), Standing::Unset);
        assert_eq!(asking.standing(true), Standing::Synchronised);
        // Set since the boot, and lost: holdover, never synchronised.
        asking.set = true;
        assert_eq!(asking.standing(false), Standing::Holdover);
        assert_eq!(asking.synchronisation(false).standing, Standing::Holdover);
        assert_eq!(asking.synchronisation(false).stratum, 16);
        // No server and no hypervisor's clock: nothing can set it, and why.
        let nothing = synchroniser(&[], false, directory.path());
        assert!(nothing.unsettable());
        assert_eq!(
            nothing.standing(false),
            Standing::Unsettable {
                reason: "no server to ask, and no hypervisor's clock".to_owned()
            }
        );
        // Published with no interface served: nothing is said, nothing
        // written but the boot's memory, which holds nothing new.
        let mut journal = Recording::default();
        let mut nothing = nothing;
        nothing.published(false, &mut journal);
        assert!(journal.entries.is_empty(), "{journal:?}");
        assert!(!directory.path().join(trust::REMEMBERED).exists());
    }

    /// Verifies: REQ-TIME-250. Technique: exhaustive. Oracle: specification.
    #[test]
    fn the_leap_second_the_sources_announce_is_said_and_none_where_they_know_of_none() {
        // RFC 5905 section 7.3: LI 1 a minute of 61 seconds, LI 2 of 59;
        // no warning, an unknown one and the alarm say none.
        for (indicator, leap) in [
            (LeapIndicator::NoWarning, LeapSecond::None),
            (LeapIndicator::Leap61, LeapSecond::Insert),
            (LeapIndicator::Leap59, LeapSecond::Delete),
            (LeapIndicator::Unknown, LeapSecond::None),
            (LeapIndicator::Unsynchronised, LeapSecond::None),
        ] {
            assert_eq!(leap_second(indicator), leap, "{indicator:?}");
        }
    }

    /// Verifies: M10.54, decision 0207. Technique: equivalence classes. Oracle: the
    /// ruling's answer (i), a jump held for the boot.
    #[test]
    fn what_this_boot_left_is_remembered_and_nothing_of_another_or_nothing_at_all() {
        let directory = tempfile::tempdir().expect("a directory");
        let now = BootMoment {
            realtime: 1_800_000_000 * NANOSECONDS,
            boottime: 7200 * NANOSECONDS,
        };
        // Nothing left yet: nothing remembered.
        assert_eq!(remembered(directory.path(), Some(now)), (None, false));
        let earlier = BootMoment {
            realtime: now.realtime - 3600 * NANOSECONDS,
            boottime: now.boottime - 3600 * NANOSECONDS,
        };
        std::fs::write(
            directory.path().join(trust::REMEMBERED),
            trust::memory(Some(earlier), true),
        )
        .expect("written");
        assert_eq!(
            remembered(directory.path(), Some(now)),
            (Some(earlier), true)
        );
        // Its trusted moment read later in the boot than now: of no boot
        // of this one's, forgotten -- and so where the boot's clock is not
        // read at all.
        let before = BootMoment {
            boottime: earlier.boottime - 1,
            ..now
        };
        assert_eq!(remembered(directory.path(), Some(before)), (None, false));
        assert_eq!(remembered(directory.path(), None), (None, false));
        // What is no such line is forgotten.
        std::fs::write(directory.path().join(trust::REMEMBERED), "maybe\n").expect("written");
        assert_eq!(remembered(directory.path(), Some(now)), (None, false));
    }

    /// Verifies: M10.54, decision 0207. Technique: state transition. Oracle: the
    /// ruling's answer (i).
    #[test]
    fn a_synchroniser_started_again_in_the_boot_forgets_no_jump_and_says_a_new_one_once() {
        let directory = tempfile::tempdir().expect("a directory");
        let now = trust::read().expect("the clocks");
        // What this boot left says the clock jumped: a synchroniser started
        // again takes it up, and says it on.
        let trusted = Some(BootMoment {
            realtime: now.realtime - NANOSECONDS,
            boottime: now.boottime - NANOSECONDS,
        });
        std::fs::write(
            directory.path().join(trust::REMEMBERED),
            trust::memory(trusted, true),
        )
        .expect("written");
        let mut started = synchroniser(&[], false, directory.path());
        let mut journal = Recording::default();
        started.published(false, &mut journal);
        let said_now = started.status();
        assert!(said_now.jumped, "{said_now:?}");
        assert_eq!(said_now.trusted, trusted);
        // Taken up, not found: nothing said.
        assert_eq!(said(&journal), Vec::<&str>::new());

        // One that trusted the clock an hour of the boot ago, its wall
        // clock a minute further on since: the clock jumped, said as it is
        // found and not again, and left for the next process.
        let mut started = synchroniser(&[], false, directory.path());
        started.jumped = false;
        started.trusted = Some(BootMoment {
            realtime: now.realtime - 3660 * NANOSECONDS,
            boottime: now.boottime - 3600 * NANOSECONDS,
        });
        let mut journal = Recording::default();
        started.published(false, &mut journal);
        started.published(false, &mut journal);
        assert_eq!(said(&journal), ["time-clock-jumped"], "{journal:?}");
        assert_eq!(journal.entries[0].priority, Priority::Warning);
        assert_eq!(journal.entries[0].text, JUMPED);
        assert!(started.status().jumped);
        let left = std::fs::read_to_string(directory.path().join(trust::REMEMBERED)).expect("left");
        assert!(left.ends_with(" yes\n"), "{left}");

        // Within steering of the moment: no jump, and an unsynchronised
        // clock moves no trusted moment.
        let mut started = synchroniser(&[], false, directory.path());
        let moment = BootMoment {
            realtime: now.realtime - 3600 * NANOSECONDS,
            boottime: now.boottime - 3600 * NANOSECONDS,
        };
        started.jumped = false;
        started.trusted = Some(moment);
        let status = started.synchronisation(false);
        assert!(!status.jumped);
        assert_eq!(status.trusted, Some(moment));
    }
}

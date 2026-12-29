// SPDX-License-Identifier: Apache-2.0

//! What the synchroniser knows of the clock, as its interface says it
//! ([`atomos_time_interface`]): how the clock stands, every source as it
//! stands, what a server of this clock says of it, this boot's last
//! trusted moment and whether its clock jumped ([`crate::trust`]) -- filled
//! after every round and published to the watchers where it changed -- and
//! the interface's connections served.

use std::io::{ErrorKind, Write};

use atomos_error::said;
use atomos_journal::Priority;
use atomos_ntp::configuration::SourceId;
use atomos_ntp::packet::LeapIndicator;
use atomos_ntp::source::OneWaySource;
use atomos_ntp::time::Timestamp;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_time_interface::server::Server;
use atomos_time_interface::{BootMoment, LeapSecond, Standing as Clock, State, Synchronisation};

use super::{Standing, Synchroniser, nanoseconds, timestamp};
use crate::program::say;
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
        // One reading of the clocks: the moment the synchronisation is of,
        // the root dispersion's at it, and the boot's clock beside it, which
        // this boot's last trusted moment is read with.
        self.synchronisation_read(synchronised, trust::read().ok())
    }

    /// [`Self::synchronisation`] at `reading`, the clocks' reading -- none
    /// where they could not be read: then of no moment, nothing updated,
    /// and this boot's last trusted moment and its jump kept as they were
    /// rather than carried to a moment nobody read.
    fn synchronisation_read(
        &self,
        synchronised: bool,
        reading: Option<BootMoment>,
    ) -> Synchronisation {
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
    /// says it: else unsettable where nothing this machine reaches can set
    /// it (`unsettable`), in holdover where it was set since the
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
    pub(super) fn known(&self) -> Synchronisation {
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
    pub(super) fn published(&mut self, synchronised: bool, journal: &mut dyn Write) {
        let now = self.synchronisation(synchronised);
        if now.jumped && !self.jumped {
            say(journal, Priority::Warning, JUMPED);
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
    /// one way; a failure said.
    fn remember(&self, journal: &mut dyn Write) {
        let path = self.runtime.join(trust::REMEMBERED);
        let memory = trust::memory(self.trusted, self.jumped);
        if let Err(error) = replace(
            &path,
            Attributes::mode(0o600),
            Existing::Replaced,
            |mut file| file.write_all(memory.as_bytes()),
        ) {
            say(
                journal,
                Priority::Warning,
                format_args!("{} could not be written: {}", path.display(), said(&error)),
            );
        }
    }

    /// The interface's connections served -- taken, judged, their calls
    /// answered -- and what it has to say said.
    pub(super) fn interface_served(&mut self, journal: &mut dyn Write) {
        self.interface.iter_mut().for_each(Server::served);
        self.interface_said(journal);
    }

    /// What the interface has to say, said: a connection refused or ended.
    fn interface_said(&mut self, journal: &mut dyn Write) {
        for note in self.interface.as_mut().map_or_default(Server::notes) {
            say(journal, Priority::Notice, note);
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

    /// The marker `name` in the process's runtime directory, made where it
    /// is not; a failure said.
    pub(super) fn marker(&self, name: &str, journal: &mut dyn Write) {
        let marker = self.runtime.join(name);
        let made = match std::fs::File::create_new(&marker) {
            Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(()),
            made => made.map(drop),
        };
        if let Err(error) = made {
            say(
                journal,
                Priority::Warning,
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
    use std::collections::VecDeque;
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::{Arc, Mutex};

    use atomos_ntp::packet::LeapIndicator;
    use atomos_testkit::timeout::Timeout;
    use atomos_time_interface::client::{Client, Waited, wait};
    use atomos_time_interface::server::{Product, Server};
    use atomos_time_interface::{
        BootMoment, INTERFACE, LeapSecond, Standing, State, Synchronisation,
    };

    use super::{JUMPED, leap_second, standing};
    use crate::hypervisor::Unread;
    use crate::synchronise::tests::{
        Ahead, EPOCH, NANOSECONDS, Prepared, due, said, steering, synchronised_said, synchroniser,
    };
    use crate::synchronise::{LAST_RETRY, remembered};
    use crate::trust;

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

    #[test]
    fn the_root_dispersion_recorded_holds_the_offset_still_to_be_slewed() {
        let directory = tempfile::tempdir().expect("a directory");
        let behind = Arc::new(Mutex::new(3 * NANOSECONDS));
        let mut journal = Vec::new();
        let (status, _, _) = steering(directory.path(), (&behind, EPOCH), || {
            let mut synchroniser = synchroniser(&[], true, directory.path());
            let mut hypervisor = Ahead {
                behind: Arc::clone(&behind),
                second: 0,
            };
            let mut rounds = 0;
            while !synchronised_said(&synchroniser.known()) && rounds < 64 {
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
            synchroniser.known()
        });
        assert!(synchronised_said(&status), "{status:?}");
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

    #[test]
    fn the_clock_stands_synchronised_else_unsettable_else_in_holdover_else_unset() {
        let directory = tempfile::tempdir().expect("a directory");
        // A server to ask: the clock can be set.
        let mut settable = synchroniser(&["ptbtime1.ptb.de"], false, directory.path());
        assert_eq!(settable.standing(false), Standing::Unset);
        assert_eq!(settable.standing(true), Standing::Synchronised);
        settable.set = true;
        assert_eq!(settable.standing(false), Standing::Holdover);
        // Nothing to ask, and no hypervisor's clock: nothing can set it,
        // whether it was set before or not -- and what is synchronised is
        // synchronised.
        let mut nothing = synchroniser(&[], false, directory.path());
        let unsettable = Standing::Unsettable {
            reason: "no server to ask, and no hypervisor's clock".to_owned(),
        };
        assert_eq!(nothing.standing(false), unsettable);
        nothing.set = true;
        assert_eq!(nothing.standing(false), unsettable);
        assert_eq!(nothing.standing(true), Standing::Synchronised);
        // The hypervisor's clock missed: why, as the guest says it.
        let mut guest = synchroniser(&[], true, directory.path());
        assert_eq!(guest.standing(false), Standing::Unset);
        guest.guest.as_mut().expect("a guest").missed = true;
        assert_eq!(
            guest.standing(false),
            Standing::Unsettable {
                reason: "no server to ask, and the hypervisor's clock unread: not named by udev"
                    .to_owned()
            }
        );
        guest.guest.as_mut().expect("a guest").reason = Some("it could not be opened".to_owned());
        assert_eq!(
            guest.standing(false),
            Standing::Unsettable {
                reason: "no server to ask, and the hypervisor's clock unread: it could not be \
                         opened"
                    .to_owned()
            }
        );
    }

    /// `asking`, on a thread of its own, while `synchroniser` serves its
    /// interface: waiting on its descriptors a moment at a time -- the
    /// synchroniser's own loop waits on them so -- until `asking` ends.
    fn served_while<T: Send>(
        synchroniser: &mut super::Synchroniser,
        journal: &mut Vec<u8>,
        asking: impl FnOnce() -> T + Send,
    ) -> T {
        use atomos_syscall::event::{PollFd, poll};
        use atomos_syscall::time::Timespec;
        std::thread::scope(|scope| {
            let asked = scope.spawn(asking);
            let deadline = std::time::Instant::now() + Timeout::Answer.duration();
            while !asked.is_finished() {
                assert!(std::time::Instant::now() < deadline, "not asked in time");
                let interface = synchroniser.interface.as_ref().expect("serving");
                let watched = interface.watched();
                let mut descriptors: Vec<PollFd<'_>> = watched
                    .iter()
                    .map(|(descriptor, events)| PollFd::new(descriptor, *events))
                    .collect();
                let a_moment = Timespec {
                    tv_sec: 0,
                    tv_nsec: 5_000_000,
                };
                poll(&mut descriptors, Some(&a_moment)).expect("waited");
                synchroniser.interface_served(journal);
            }
            asked.join().expect("asked")
        })
    }

    #[test]
    fn what_it_knows_is_served_and_each_change_told_to_a_watcher_once() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join(INTERFACE);
        let listener = UnixListener::bind(&path).expect("bound");
        let mut synchroniser = synchroniser(&[], false, directory.path());
        synchroniser.serve_on(
            Server::listening(
                listener,
                Product {
                    name: "atomos-time",
                    version: "0",
                },
                Synchronisation::default(),
            )
            .expect("served"),
        );
        let mut journal = Vec::new();
        let within = Timeout::Answer.duration();
        // Accepted and answered with what was published, the default.
        let (mut watching, now) = served_while(&mut synchroniser, &mut journal, || {
            let mut watching = Client::connect(&path)
                .expect("connected")
                .watch(within)
                .expect("watched");
            let now = watching.next(within).expect("now");
            (watching, now)
        });
        assert_eq!(now.standing, Standing::Unset);
        // Published: nothing can set this clock -- told; published again,
        // no change, which the server tells no watcher (its own tests hold
        // that each change is told once).
        synchroniser.published(false, &mut journal);
        let told = served_while(&mut synchroniser, &mut journal, || {
            watching.next(within).expect("told")
        });
        assert!(
            matches!(told.standing, Standing::Unsettable { .. }),
            "{told:?}"
        );
        synchroniser.published(false, &mut journal);
        // Asked: the same, from another connection.
        let asked = served_while(&mut synchroniser, &mut journal, || {
            Client::connect(&path)
                .expect("connected")
                .status(within)
                .expect("answered")
        });
        assert_eq!(asked, told);
        assert_eq!(said(&journal), "");
        // A caller that sends no call: ended, and that said.
        served_while(&mut synchroniser, &mut journal, || {
            let mut stream = UnixStream::connect(&path).expect("connected");
            stream.write_all(b"no call\0").expect("sent");
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).expect("ended");
        });
        let journal = said(&journal);
        assert!(journal.contains("was ended"), "{journal}");
    }

    /// Verifies: REQ-TIME-42, REQ-TIME-199. Technique: scenario. Oracle: specification.
    ///
    /// The round that finds the kernel holds no hypervisor's clock, on a
    /// machine with no server, tells the waiters before it waits: a round
    /// with nothing to wait on waits its whole bound, and a state published
    /// only after it would hold `time-sync.target` that long (the joint
    /// look of 2026-12-28: the waiter's three minutes at every boot, and its
    /// restart past every mend's bound). The waiter is `time-sync.target`'s,
    /// asking over the interface while the round waits; the round's wait --
    /// [`LAST_RETRY`], as a clock not synchronised waits -- ends by the word
    /// to stop, said as the waiter ends, whatever it came to.
    #[test]
    fn a_round_that_misses_the_hypervisor_s_clock_tells_the_waiters_before_it_waits() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join(INTERFACE);
        let listener = UnixListener::bind(&path).expect("bound");
        let mut synchroniser = synchroniser(&[], true, directory.path());
        synchroniser.serve_on(
            Server::listening(
                listener,
                Product {
                    name: "atomos-time",
                    version: "0",
                },
                Synchronisation::default(),
            )
            .expect("served"),
        );
        let (stop, stopping) = std::io::pipe().expect("a pipe");
        synchroniser.stop_on(stop.into());
        let mut journal = Vec::new();
        let within = Timeout::Answer.duration();
        let waited = std::thread::scope(|scope| {
            let waiter = scope.spawn(move || {
                let waited = wait(&path, within, within);
                drop(stopping);
                waited
            });
            synchroniser.round(
                &mut Prepared(VecDeque::from([Err(Unread::Unregistered)])),
                LAST_RETRY,
                &mut journal,
            );
            waiter.join().expect("the waiter ends")
        });
        assert!(
            matches!(
                &waited,
                Ok(Waited::Unsettable { reason })
                    if reason.starts_with("no server to ask, and the hypervisor's clock unread: ")
            ),
            "{waited:?}\n{}",
            said(&journal)
        );
    }

    #[test]
    fn the_leap_second_the_sources_announce_is_recorded_and_none_where_they_know_of_none() {
        // RFC 5905 section 7.3: LI 1 a minute of 61 seconds, LI 2 of 59;
        // no warning, an unknown one and the alarm record none.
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
    fn what_the_runtime_directory_keeps_of_this_boot_is_taken_up_and_nothing_else() {
        let directory = tempfile::tempdir().expect("a directory");
        let now = BootMoment {
            realtime: 1_800_000_000 * NANOSECONDS,
            boottime: 7200 * NANOSECONDS,
        };
        // Nothing kept yet: nothing remembered.
        assert_eq!(remembered(directory.path(), Some(now)), (None, false));
        let earlier = BootMoment {
            realtime: now.realtime - 3600 * NANOSECONDS,
            boottime: now.boottime - 3600 * NANOSECONDS,
        };
        let kept = directory.path().join(trust::REMEMBERED);
        std::fs::write(&kept, trust::memory(Some(earlier), true)).expect("written");
        assert_eq!(
            remembered(directory.path(), Some(now)),
            (Some(earlier), true)
        );
        // Its trusted moment read later in the boot than now: of no boot of
        // this one's, forgotten -- and so where the boot's clock is unread.
        let before = BootMoment {
            boottime: earlier.boottime - 1,
            ..now
        };
        assert_eq!(remembered(directory.path(), Some(before)), (None, false));
        assert_eq!(remembered(directory.path(), None), (None, false));
        // What is no such line is forgotten.
        std::fs::write(&kept, "jumped maybe\n").expect("written");
        assert_eq!(remembered(directory.path(), Some(now)), (None, false));
    }

    /// Verifies: M10.54, decision 0207. Technique: state transition. Oracle: the
    /// ruling's answer (i).
    #[test]
    fn a_synchroniser_started_again_in_the_boot_forgets_no_jump_and_says_a_new_one_once() {
        let directory = tempfile::tempdir().expect("a directory");
        let kept = directory.path().join(trust::REMEMBERED);
        let now = trust::read().expect("the clocks");
        // This boot's memory says the clock jumped: a synchroniser started
        // again takes it up, and says it on.
        let trusted = BootMoment {
            realtime: now.realtime - NANOSECONDS,
            boottime: now.boottime - NANOSECONDS,
        };
        std::fs::write(&kept, trust::memory(Some(trusted), true)).expect("written");
        let mut started = synchroniser(&[], false, directory.path());
        let mut journal = Vec::new();
        started.published(false, &mut journal);
        let told = started.synchronisation(false);
        assert!(told.jumped, "{told:?}");
        assert_eq!(told.trusted, Some(trusted));
        // Taken up, not found: nothing said.
        assert_eq!(said(&journal), "");

        // One that trusted the clock an hour of the boot ago, its wall
        // clock a minute further on since: the clock jumped, said as it is
        // found and not again -- and left for the next process.
        std::fs::remove_file(&kept).expect("removed");
        let mut started = synchroniser(&[], false, directory.path());
        let trusted = BootMoment {
            realtime: now.realtime - 3660 * NANOSECONDS,
            boottime: now.boottime - 3600 * NANOSECONDS,
        };
        started.jumped = false;
        started.trusted = Some(trusted);
        let mut journal = Vec::new();
        started.published(false, &mut journal);
        started.published(false, &mut journal);
        assert_eq!(
            said(&journal).matches(JUMPED).count(),
            1,
            "{}",
            said(&journal)
        );
        assert!(said(&journal).starts_with("<4>atomos-time: the clock ran ahead"));
        assert!(started.synchronisation(false).jumped);
        assert_eq!(
            std::fs::read_to_string(&kept).expect("kept"),
            trust::memory(Some(trusted), true)
        );

        // Within steering of the moment: no jump, and an unsynchronised
        // clock moves no trusted moment.
        let mut started = synchroniser(&[], false, directory.path());
        let moment = BootMoment {
            realtime: now.realtime - 3600 * NANOSECONDS,
            boottime: now.boottime - 3600 * NANOSECONDS,
        };
        started.jumped = false;
        started.trusted = Some(moment);
        let told = started.synchronisation(false);
        assert!(!told.jumped);
        assert_eq!(told.trusted, Some(moment));
    }

    /// Verifies: M10.54, decision 0207 -- a synchronisation whose clocks could not be
    /// read is of no moment: nothing updated, and this boot's last trusted
    /// moment and its jump kept as they were, never carried to a moment
    /// nobody read. Technique: fault injection, the reading the clocks
    /// failed to give, beside the same synchronisation read. Oracle: the
    /// synchronisation told.
    #[test]
    fn clocks_that_cannot_be_read_carry_nothing_to_a_moment_nobody_read() {
        let directory = tempfile::tempdir().expect("a directory");
        let now = trust::read().expect("the clocks");
        // Trusted an hour of the boot ago, the wall clock a minute further
        // on since: a jump wherever the moment is read.
        let trusted = BootMoment {
            realtime: now.realtime - 3660 * NANOSECONDS,
            boottime: now.boottime - 3600 * NANOSECONDS,
        };
        let mut started = synchroniser(&[], false, directory.path());
        started.jumped = false;
        started.trusted = Some(trusted);
        let read = started.synchronisation_read(true, Some(now));
        assert!(read.jumped, "{read:?}");
        assert_eq!(read.updated, Some(now.realtime));
        let unread = started.synchronisation_read(true, None);
        assert!(!unread.jumped, "{unread:?}");
        assert_eq!(unread.trusted, Some(trusted));
        assert_eq!(unread.updated, None);
    }

    /// Verifies: M10.54, decision 0207 -- what cannot be left in the
    /// runtime directory for the next process is said, never passed over.
    /// Technique: fault injection, the memory's place taken by a directory
    /// that is not empty. Oracle: the journal's warning, naming the file.
    #[test]
    fn a_memory_that_cannot_be_left_for_the_next_process_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let kept = directory.path().join(trust::REMEMBERED);
        std::fs::create_dir_all(kept.join("in the way")).expect("a directory in its place");
        let now = trust::read().expect("the clocks");
        let mut started = synchroniser(&[], false, directory.path());
        // A jump found, which is to be left for the next process.
        started.jumped = false;
        started.trusted = Some(BootMoment {
            realtime: now.realtime - 3660 * NANOSECONDS,
            boottime: now.boottime - 3600 * NANOSECONDS,
        });
        let mut journal = Vec::new();
        started.published(false, &mut journal);
        let written = said(&journal);
        assert!(
            written.contains(&format!("{} could not be written: ", kept.display())),
            "{written}"
        );
        assert!(kept.join("in the way").is_dir(), "nothing taken away");
    }
}

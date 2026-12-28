// SPDX-License-Identifier: Apache-2.0

//! The clock as the synchroniser keeps it: the controller's word handed to
//! the steerer and what came of it, the clock found set or raised at the
//! start to the time saved, the time saved while it is synchronised, and
//! the word to stop.

use std::os::fd::OwnedFd;
use std::time::{Instant, SystemTime};

use atomos_cryptography::tls::Validity;
use atomos_error::said;
use atomos_journal::message::time::{
    CLOCK_FOUND_SET, NTS_KEYS_AGREED_AGAIN, SAVED_TIME_FAILED, STEERER_NOT_ASKED,
    STEERER_UNANSWERED,
};
use atomos_journal::notify::{Heartbeat, Supervisor};
use atomos_journal::{Journal, Priority};
use atomos_ntp::algorithm::kalman::KalmanControllerMessage;
use atomos_ntp::configuration::SourceId;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use super::{LAST_RETRY, Outcome, Standing, Synchroniser, UNSET_AGAIN, said_of_server};
use crate::hypervisor::Reads;
use crate::saved::{self, Saver};
use crate::steered::{self, Steered};
use crate::steering::{Leap, Moment, Request, SMALLEST_RAISE};

/// The marker the synchronising process leaves beside its status record
/// once the clock is set since the machine booted, in `/run`, which the
/// boot ends: a process started again in the same boot finds the clock set
/// by it, where the kernel's mark no longer says so -- every process marks
/// the clock unsynchronised as it starts, and one cut off from its sources
/// (a breaker's) leaves it so -- and asks the steerer for no step it would
/// refuse (decision 0207, amended 2026-12-24). It only ever withholds a
/// step, which the steerer refuses all the same.
pub(super) const SET: &str = "set";

impl Synchroniser {
    /// The clock set since the machine booted: from now on the controller
    /// slews alone, and every server whose keys were agreed while the clock
    /// was not set is asked for keys again -- its certificate judged now by
    /// a clock that is set, where an ended certificate is ended, however
    /// it was taken before (decision 0207). An exchange still under way
    /// is judged again as it ends ([`Self::asking`]).
    pub(super) fn clock_set(&mut self, journal: &mut dyn Journal) {
        self.set = true;
        self.marker(SET, true, journal);
        self.system.handle_clock_set();
        let now = Instant::now();
        for (index, server) in self.servers.iter_mut().enumerate() {
            if !matches!(&server.standing, Standing::Asking(asked) if asked.validity != Validity::Current)
            {
                continue;
            }
            self.system
                .handle_source_remove(SourceId(u32::try_from(index).unwrap_or(u32::MAX)));
            said_of_server(
                journal,
                (Priority::Info, &NTS_KEYS_AGREED_AGAIN),
                &server.name,
                format_args!(
                    "the clock is set: keys are agreed with {} again, its certificate judged by \
                     the clock",
                    server.name
                ),
            );
            server.reason = Some(UNSET_AGAIN.to_owned());
            server.standing = Standing::Waiting(now);
        }
    }

    /// Whether the clock was set before this process started, as the
    /// kernel's mark says it before the process marks the clock
    /// unsynchronised itself -- `marked`, the kernel's state -- or the
    /// marker `set` an earlier process of this boot left: a process
    /// started again on a machine whose clock was set finds it set, as the
    /// steerer does, and steps nothing and takes no lapsed certificate. A
    /// kernel that will not say counts as set: the strict side.
    pub fn found(&mut self, marked: Result<(bool, i64), Errno>, journal: &mut dyn Journal) {
        if marked.is_ok_and(|(unsynchronised, _)| unsynchronised)
            && !self.status.with_file_name(SET).exists()
        {
            return;
        }
        journal.say(
            Priority::Info,
            &CLOCK_FOUND_SET,
            "the clock was set before this process started: it is slewed, never stepped",
        );
        self.clock_set(journal);
    }

    /// The process's start, before its first key exchange: whether the
    /// clock was set before, by the kernel's mark `marked`, read before
    /// this process marks it unsynchronised ([`Synchroniser::found`]); then
    /// the kernel's own discipline giving way to the controller's, the
    /// clock counted as unsynchronised until the quorum holds, and raised
    /// to the time it was last saved at, `saved` at the moment `now`
    /// ([`Synchroniser::raise`]) -- so that a clock that lost its time
    /// across a power cut is judged by no older one than that.
    pub fn started(
        &mut self,
        marked: Result<(bool, i64), Errno>,
        (saved, now): (Result<Option<Moment>, saved::Error>, Moment),
        journal: &mut dyn Journal,
    ) {
        self.found(marked, journal);
        self.steer(Request::Release, journal);
        self.steer(Request::Leap(Leap::Unsynchronised), journal);
        self.raise(saved, now, journal);
    }

    /// The clock raised to the time it was last saved at -- `saved`, as
    /// [`saved::read`] read it -- where it is behind that time by a second
    /// at least at `now`, as systemd-timesyncd raises it as it starts:
    /// asked once, before the first key exchange, of a clock not set. A
    /// clock ahead of the time saved, the common case, is asked nothing, so
    /// that a refusal the steerer says is never the ordinary boot's. No file
    /// is nothing to raise to; one that cannot be read is said.
    pub fn raise(
        &mut self,
        saved: Result<Option<Moment>, saved::Error>,
        now: Moment,
        journal: &mut dyn Journal,
    ) {
        let to = match saved {
            Ok(Some(to)) => to,
            Ok(None) => return,
            Err(error) => {
                journal.say(
                    Priority::Warning,
                    &SAVED_TIME_FAILED,
                    format_args!(
                        "the time the clock was saved at is not raised to: {}",
                        said(&error)
                    ),
                );
                return;
            }
        };
        let behind = to
            .nanoseconds_since_1970()
            .saturating_sub(now.nanoseconds_since_1970());
        if self.set || behind < SMALLEST_RAISE {
            return;
        }
        self.steer(Request::Raise { to }, journal);
    }

    /// `stop` waited on with the servers' sockets from now on: once it is
    /// readable, the round's wait ends and [`Synchroniser::kept`] ends.
    pub fn stop_on(&mut self, stop: OwnedFd) {
        self.stop = Some(stop);
    }

    /// Whether the word to stop came: the descriptor [`Synchroniser::stop_on`]
    /// took readable now -- or closed, which says no less.
    #[must_use]
    pub fn stopping(&self) -> bool {
        self.stop.as_ref().is_some_and(|stop| {
            let mut descriptors = [PollFd::new(stop, PollFlags::IN)];
            let now = Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            poll(&mut descriptors, Some(&now)).is_ok_and(|ready| ready > 0)
        })
    }

    /// The clock kept, a round after another, until the word to stop came
    /// ([`Synchroniser::stopping`]), reading the hypervisor's clock through
    /// `hypervisor`; the time saved by `saver` while the clock is
    /// synchronised -- the kernel's state asked of `kernel` -- every
    /// [`crate::saved::SAVED_EVERY`], the round's wait cut short for it, and
    /// once more as it stops; the waiters' marker kept as the clock stands
    /// (`marked`); and `supervisor` told the loop is alive at every beat of
    /// its watchdog, which the round waits no longer than
    /// (D-20261224-1434-20).
    pub fn kept(
        &mut self,
        hypervisor: &mut dyn Reads,
        saver: &mut Saver,
        kernel: &mut dyn FnMut() -> Result<(bool, i64), Errno>,
        (journal, supervisor): (&mut dyn Journal, &mut dyn Supervisor),
    ) {
        let mut synchronised = self.synchronised(kernel());
        let mut heartbeat = Heartbeat::of(supervisor, Instant::now());
        while !self.stopping() {
            // The waiters' markers as the clock stands -- those left by a
            // process before taken away at the first -- and, while
            // synchronised, the round waits no longer than until the time
            // is due to be saved again, or the next beat.
            self.marked(synchronised, journal);
            let now = Instant::now();
            let longest = heartbeat.within(saver.within(synchronised, now, LAST_RETRY), now);
            self.round(hypervisor, longest, journal);
            synchronised = self.synchronised(kernel());
            saver.kept(synchronised, SystemTime::now(), Instant::now(), journal);
            heartbeat.beat(supervisor, Instant::now());
        }
        // Stopped, the process holds the clock no more.
        self.unmarked(journal);
        saver.stopped(
            self.synchronised(kernel()),
            SystemTime::now(),
            Instant::now(),
            journal,
        );
    }

    /// Whether the clock is synchronised, so that its time is saved: the
    /// quorum met, and the kernel -- `kernel`, its state -- saying it is,
    /// within a second ([`atomos_syscall::time::synchronised`]).
    #[must_use]
    pub fn synchronised(&self, kernel: Result<(bool, i64), Errno>) -> bool {
        self.system.system_snapshot().synchronised
            && kernel.is_ok_and(|(unsynchronised, maximum_error)| {
                atomos_syscall::time::synchronised(unsynchronised, maximum_error)
            })
    }

    /// The controller's `message` passed to every source.
    pub(super) fn sources_told(&mut self, message: &KalmanControllerMessage) {
        for server in &mut self.servers {
            if let Standing::Asking(asked) = &mut server.standing {
                asked.source.handle_system_update(message);
            }
        }
        if let Some(source) = self.guest.as_mut().and_then(|guest| guest.source.as_mut()) {
            source.handle_system_update(message);
        }
    }

    /// `request` asked of the steerer, the connection made again where it
    /// was lost; what came of it.
    pub fn steer(&mut self, request: Request, journal: &mut dyn Journal) -> Outcome {
        let asked = |mut steered: Steered| {
            let answer = steered.ask(request);
            (steered, answer)
        };
        let answered = match self.steered.take().map(asked) {
            // None kept, or one the steerer has closed since -- it was
            // restarted, and the request was never sent: asked on a new
            // connection.
            None | Some((_, Err(steered::Error::Unsent(_)))) => {
                Steered::connect(&self.socket).map(asked)
            }
            Some(kept) => Ok(kept),
        };
        match answered {
            Ok((steered, Ok(_))) => {
                self.steered = Some(steered);
                Outcome::Made
            }
            // A refusal keeps the connection; any failure lets it go, and
            // the next request makes it again.
            Ok((steered, Err(error @ steered::Error::Refused { source, .. }))) => {
                journal.say(
                    Priority::Warning,
                    crate::program::refusal_of(request),
                    said(&error),
                );
                self.steered = Some(steered);
                Outcome::Refused(source)
            }
            Ok((_, Err(error))) if error.in_doubt() => {
                journal.say(
                    Priority::Error,
                    &STEERER_UNANSWERED,
                    format_args!("{request} may have been made: {}", said(&error)),
                );
                Outcome::InDoubt
            }
            // No steerer to connect to, or a new connection it closed before
            // the request was sent: not asked.
            Ok((_, Err(error))) | Err(error) => {
                journal.say(
                    Priority::Error,
                    &STEERER_NOT_ASKED,
                    format_args!("{request} could not be asked: {}", said(&error)),
                );
                Outcome::NotMade
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::process::ExitCode;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use atomos_journal::message::time::{
        CLOCK_FOUND_SET, CLOCK_RAISED, CLOCK_STATUS_SET, CLOCK_STEP_REFUSED, SAVED_TIME_FAILED,
        STEERER_NOT_ASKED, STEERER_UNANSWERED, TIME_SERVICE_NOT_STARTED,
    };
    use atomos_journal::notify::Systemd;
    use atomos_journal::{Priority, Recording};
    use atomos_ntp::time::NtpDuration;
    use atomos_syscall::net::{
        AddressFamily, RecvFlags, Shutdown, SocketAddrUnix, SocketType, accept, bind, listen, recv,
        send, shutdown, socket,
    };
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;
    use atomos_time_record::{State, Status};

    use super::SET;
    use crate::steering::{Bounds, Change, Leap, Moment, Refusal, Reply, Request};
    use crate::synchronise::tests::{
        Ahead, EPOCH, NANOSECONDS, Prepared, agreed, answered_over, client, configuration, context,
        due, responder, said, steering, steering_marked, stopped, synchroniser, unrouted,
    };
    use crate::synchronise::{LAST_RETRY, Outcome, synchronise};

    /// Verifies: REQ-TIME-33, REQ-TIME-14. Technique: state-transition, scenario. Oracle: specification.
    ///
    /// The steerer's mark and the record (decision 0153 item 6): a process
    /// started again on a clock already set -- a breaker's restart, a
    /// crash's -- whose one server answers over 40 ms there and back is
    /// synchronised at that server's first answer, its source taken from
    /// the first as uncertain as half the round trip, and is never
    /// stepped. Upstream's form counted the round trip itself as the
    /// variance and took no source over some 15 ms before its eighth
    /// answer, two minutes on at the shortest interval, and the burst is
    /// granted only while the clock is not set -- the start again under
    /// load that stayed unsynchronised for 72 to 95 s.
    #[test]
    fn a_process_started_again_on_a_set_clock_is_synchronised_at_a_far_server_s_first_answer() {
        let directory = tempfile::tempdir().expect("a directory");
        let behind = Arc::new(Mutex::new(0));
        let (responder, address) = responder();
        let mut journal = Recording::default();
        let (status, changes, steerer) =
            steering_marked(directory.path(), (&behind, EPOCH, true), || {
                let mut synchroniser = synchroniser(&["ptbtime1.ptb.de"], false, directory.path());
                // The kernel marks the clock set: the process finds it so.
                synchroniser.started(
                    Ok((false, 16_000)),
                    (Ok(None), whole(1_800_000_000)),
                    &mut journal,
                );
                let (agreed, opening, sealing) = agreed(8);
                synchroniser.asking(0, agreed, address, &mut journal);
                synchroniser.timers(&mut journal);
                answered_over(
                    &responder,
                    (&opening, &sealing),
                    NtpDuration::from_seconds(0.040),
                );
                synchroniser.waited(Timeout::Answer.duration(), None, &mut journal);
                synchroniser.status()
            });
        assert!(status.synchronised, "{status:?}");
        assert_eq!(status.sources[0].state, State::Agreeing, "{status:?}");
        // Released and marked unsynchronised, as every start marks it, then
        // marked synchronised at the first answer; never stepped.
        let marks: Vec<&Change> = changes
            .iter()
            .filter(|change| matches!(change, Change::Release | Change::Status(_)))
            .collect();
        assert_eq!(
            marks,
            [
                &Change::Release,
                &Change::Status(Leap::Unsynchronised),
                &Change::Status(Leap::None),
            ],
            "{changes:?}"
        );
        assert!(
            !changes
                .iter()
                .any(|change| matches!(change, Change::Step(_))),
            "{changes:?}"
        );
        // The steerer said the status synchronised, and the process that
        // the clock was found set.
        assert!(
            steerer
                .of(&CLOCK_STATUS_SET)
                .iter()
                .any(|entry| entry.fields[0].1 == "synchronised"),
            "{steerer:?}"
        );
        assert_eq!(journal.of(&CLOCK_FOUND_SET).len(), 1, "{journal:?}");
    }

    /// Verifies: REQ-TIME-15, REQ-TIME-27. Technique: fault-injection, state-transition. Oracle: specification.
    #[test]
    fn a_step_the_steerer_refuses_leaves_the_clock_unsynchronised() {
        let directory = tempfile::tempdir().expect("a directory");
        let behind = Arc::new(Mutex::new(3 * NANOSECONDS));
        let mut journal = Recording::default();
        // An epoch past the model's wall clock: every step lands before it.
        let (status, changes, steerer) =
            steering(directory.path(), (&behind, 1_900_000_000), || {
                let mut synchroniser = synchroniser(&[], true, directory.path());
                let mut hypervisor = Ahead {
                    behind: Arc::clone(&behind),
                    second: 0,
                };
                for _ in 0..16 {
                    due(&mut synchroniser);
                    synchroniser.hypervisor(&mut hypervisor, &mut journal);
                }
                synchroniser.status()
            });
        // Asked, refused, and nothing of what assumed it said to the
        // kernel but that the clock is unsynchronised.
        assert!(!steerer.of(&CLOCK_STEP_REFUSED).is_empty(), "{steerer:?}");
        assert!(
            changes
                .iter()
                .all(|change| *change == Change::Status(Leap::Unsynchronised)),
            "{changes:?}"
        );
        assert_ne!(changes.len(), 0);
        assert!(!status.synchronised, "{status:?}");
        // The estimate still sees the clock three seconds behind.
        let offset = status.sources[0].offset.expect("an offset");
        assert!(
            (offset - 3 * NANOSECONDS).abs() < NANOSECONDS / 100,
            "{offset} ns"
        );
        // The synchroniser says the refusal as well, as it heard it.
        assert!(
            journal
                .of(&CLOCK_STEP_REFUSED)
                .iter()
                .all(|entry| entry.priority == Priority::Warning),
            "{journal:?}"
        );
        assert!(!journal.of(&CLOCK_STEP_REFUSED).is_empty(), "{journal:?}");
    }

    /// Verifies: REQ-TIME-28, REQ-TIME-235, REQ-TIME-44. Technique: state-transition, scenario. Oracle: specification.
    #[test]
    fn a_clock_set_before_is_slewed_once_the_steerer_refuses_its_step() {
        // The steerer finds the clock set by one before it -- the kernel
        // marks it synchronised -- and the synchroniser, started afresh,
        // finds the clock three seconds behind the hypervisor's: its step
        // is refused for a clock already set, and from then on it slews.
        let directory = tempfile::tempdir().expect("a directory");
        let behind = Arc::new(Mutex::new(3 * NANOSECONDS));
        let mut journal = Recording::default();
        let (status, changes, steerer) =
            steering_marked(directory.path(), (&behind, EPOCH, true), || {
                let mut synchroniser = synchroniser(&[], true, directory.path());
                let mut hypervisor = Ahead {
                    behind: Arc::clone(&behind),
                    second: 0,
                };
                for _ in 0..24 {
                    due(&mut synchroniser);
                    synchroniser.hypervisor(&mut hypervisor, &mut journal);
                }
                synchroniser.status()
            });
        // One step asked, and refused for what it is: none made.
        assert_eq!(steerer.of(&CLOCK_STEP_REFUSED).len(), 1, "{steerer:?}");
        assert!(
            steerer
                .of(&CLOCK_STEP_REFUSED)
                .iter()
                .all(|entry| entry.priority == Priority::Warning),
            "{steerer:?}"
        );
        assert!(
            !changes
                .iter()
                .any(|change| matches!(change, Change::Step(_))),
            "{changes:?}"
        );
        assert_eq!(*behind.lock().expect("the cell"), 3 * NANOSECONDS);
        // The clock slewed forward instead, at the controller's largest
        // slew, 200 parts per million, and the kernel told how far it is
        // still off: three seconds, more than `wait` takes for synchronised.
        assert!(
            changes
                .iter()
                .any(|change| matches!(change, Change::Frequency(fraction) if *fraction > 150e-6)),
            "{changes:?}"
        );
        assert!(
            changes.iter().any(|change| matches!(
                change,
                Change::Errors { maximum, .. } if *maximum >= 3_000_000
            )),
            "{changes:?}"
        );
        assert!(status.sources[0].offset.is_some(), "{status:?}");
    }

    /// The hypervisor's clock `behind` nanoseconds ahead of a steerer that
    /// answers every request as made but the first `unanswered` one: read,
    /// and its connection closed unanswered. The status once that request
    /// was asked, what the steerer heard, and the journal.
    fn unanswered(
        behind: i64,
        unanswered: fn(&Request) -> bool,
    ) -> (Status, Vec<Request>, Recording) {
        let directory = tempfile::tempdir().expect("a directory");
        let listener = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a socket");
        let path = directory.path().join("steer");
        bind(&listener, &SocketAddrUnix::new(&path).expect("an address")).expect("bound");
        listen(&listener, 4).expect("listening");
        let behind = Arc::new(Mutex::new(behind));
        let mut journal = Recording::default();
        let (status, heard) = std::thread::scope(|scope| {
            let answering = scope.spawn(|| {
                let mut heard: Vec<Request> = Vec::new();
                while let Ok(connection) = accept(&listener) {
                    let mut message = [0_u8; 32];
                    while let Ok((put, 1..)) = recv(&connection, &mut message, RecvFlags::empty()) {
                        let request = Request::read(&message[..put]).expect("a request");
                        let first = unanswered(&request) && !heard.iter().any(unanswered);
                        heard.push(request);
                        if first {
                            break;
                        }
                        let made = Reply::Applied(Moment {
                            seconds: 1_800_000_000,
                            nanoseconds: 0,
                        });
                        send(&connection, &made.written()).expect("answered");
                    }
                }
                heard
            });
            let mut synchroniser = synchroniser(&[], true, directory.path());
            let mut hypervisor = Ahead {
                behind: Arc::clone(&behind),
                second: 0,
            };
            for _ in 0..64 {
                if !journal.of(&STEERER_UNANSWERED).is_empty() {
                    break;
                }
                due(&mut synchroniser);
                synchroniser.hypervisor(&mut hypervisor, &mut journal);
            }
            let status = synchroniser.status();
            drop(synchroniser);
            shutdown(&listener, Shutdown::Both).expect("shut");
            (status, answering.join().expect("the steerer ends"))
        });
        (status, heard, journal)
    }

    /// What `heard` holds after the first request `which` picks.
    fn after(heard: &[Request], which: fn(&Request) -> bool) -> Option<&Request> {
        let at = heard.iter().position(which).expect("asked");
        heard.get(at + 1)
    }

    /// Verifies: REQ-TIME-31. Technique: fault-injection, state-transition. Oracle: specification.
    #[test]
    fn a_step_the_steerer_never_answers_is_neither_undone_nor_built_on() {
        let step = |request: &Request| matches!(request, Request::Step(_));
        let (status, heard, journal) = unanswered(3 * NANOSECONDS, step);
        let [in_doubt] = journal.of(&STEERER_UNANSWERED)[..] else {
            panic!("one in doubt: {journal:?}");
        };
        assert_eq!(in_doubt.priority, Priority::Error);
        // Nothing that assumed the step followed it, but that the clock is
        // unsynchronised.
        assert_eq!(
            after(&heard, step),
            Some(&Request::Leap(Leap::Unsynchronised)),
            "{heard:?}"
        );
        assert!(!status.synchronised, "{status:?}");
        // Not undone -- an estimate put back would read three seconds --
        // but measured afresh: the filter starts again with nothing.
        let offset = status.sources[0].offset.expect("an offset");
        assert!(offset.abs() < NANOSECONDS / 2, "{offset} ns");
    }

    /// Verifies: REQ-TIME-31. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_frequency_the_steerer_never_answers_leaves_the_clock_measured_afresh() {
        let frequency = |request: &Request| matches!(request, Request::Frequency(_));
        let (status, heard, journal) = unanswered(NANOSECONDS / 20, frequency);
        assert_eq!(journal.of(&STEERER_UNANSWERED).len(), 1, "{journal:?}");
        // The error estimates that assumed the slew are not told; the
        // clock is unsynchronised, and its estimate starts again.
        assert_eq!(
            after(&heard, frequency),
            Some(&Request::Leap(Leap::Unsynchronised)),
            "{heard:?}"
        );
        assert!(!status.synchronised, "{status:?}");
        let offset = status.sources[0].offset.expect("an offset");
        assert!(offset.abs() < NANOSECONDS / 100, "{offset} ns");
    }

    /// Verifies: REQ-TIME-14. Technique: scenario. Oracle: specification.
    #[test]
    fn a_small_offset_is_slewed_and_the_slew_ended_by_the_system_s_timer() {
        let directory = tempfile::tempdir().expect("a directory");
        let behind = Arc::new(Mutex::new(NANOSECONDS / 20));
        let (_responder, address) = responder();
        let mut journal = Recording::default();
        let ((slewing, ended), changes, _) = steering(directory.path(), (&behind, EPOCH), || {
            // A server asked beside the hypervisor hears the controller's
            // word too.
            // The clock set already, as a set clock alone is slewed.
            let mut synchroniser = synchroniser(&["localhost"], true, directory.path());
            synchroniser.clock_set(&mut journal);
            synchroniser.asking(0, agreed(8).0, address, &mut journal);
            let mut hypervisor = Ahead {
                behind: Arc::clone(&behind),
                second: 0,
            };
            for _ in 0..64 {
                if synchroniser.system_timer.is_some() {
                    break;
                }
                due(&mut synchroniser);
                synchroniser.hypervisor(&mut hypervisor, &mut journal);
            }
            let slewing = synchroniser.system_timer.is_some();
            // The slew's end is waited for, and comes.
            synchroniser.system_timer = Some(Instant::now());
            synchroniser.waited(LAST_RETRY, None, &mut journal);
            synchroniser.timers(&mut journal);
            (slewing, synchroniser.system_timer.is_none())
        });
        assert!(slewing, "{changes:?}");
        assert!(ended);
        // No step: 50 ms is slewed away, the frequency turned and turned
        // back.
        assert!(
            !changes
                .iter()
                .any(|change| matches!(change, Change::Step(_))),
            "{changes:?}"
        );
        let frequencies: Vec<f64> = changes
            .iter()
            .filter_map(|change| match change {
                Change::Frequency(frequency) => Some(*frequency),
                _ => None,
            })
            .collect();
        assert!(frequencies.len() >= 2, "{changes:?}");
        assert!(
            frequencies.iter().any(|frequency| *frequency > 0.0),
            "{changes:?}"
        );
        assert!(
            journal
                .entries
                .iter()
                .all(|entry| entry.priority > Priority::Warning),
            "{journal:?}"
        );
    }

    /// Verifies: REQ-TIME-31, REQ-TIME-29. Technique: fault-injection, partition. Oracle: specification.
    #[test]
    fn a_request_the_steerer_cannot_take_is_said_and_its_connection_made_again() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut journal = Recording::default();
        // No steerer: said, and asked anew next time.
        let mut alone = synchroniser(&[], false, directory.path());
        assert_eq!(
            alone.steer(Request::Release, &mut journal),
            Outcome::NotMade
        );
        assert!(alone.steered.is_none());
        assert_eq!(said(&journal), [STEERER_NOT_ASKED.name]);
        assert_eq!(journal.entries[0].priority, Priority::Error);

        let behind = Arc::new(Mutex::new(0));
        let mut journal = Recording::default();
        let (kept, changes, _) = steering(directory.path(), (&behind, EPOCH), || {
            let mut synchroniser = synchroniser(&[], false, directory.path());
            assert_eq!(
                synchroniser.steer(Request::Frequency(1.0), &mut journal),
                Outcome::Refused(Refusal::TooFast)
            );
            let kept = synchroniser.steered.is_some();
            assert_eq!(
                synchroniser.steer(Request::Frequency(1e-6), &mut journal),
                Outcome::Made
            );
            kept
        });
        assert!(kept);
        assert_eq!(changes, [Change::Frequency(1e-6)]);
        assert_eq!(said(&journal), ["clock-change-refused"]);
        assert_eq!(journal.entries[0].priority, Priority::Warning);

        // A steerer that reads the request and hangs up: what came of it is
        // not known, said, and the connection let go.
        let path = directory.path().join("closing");
        let listener = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a socket");
        bind(&listener, &SocketAddrUnix::new(&path).expect("an address")).expect("bound");
        listen(&listener, 4).expect("listening");
        let hanging_up = std::thread::spawn(move || {
            let connection = accept(&listener).expect("a connection");
            recv(&connection, &mut [0; 32], RecvFlags::empty()).expect("a request");
        });
        let mut synchroniser = synchroniser(&[], false, directory.path());
        synchroniser.socket = path;
        let mut journal = Recording::default();
        assert_eq!(
            synchroniser.steer(Request::Release, &mut journal),
            Outcome::InDoubt
        );
        hanging_up.join().expect("hung up");
        assert!(synchroniser.steered.is_none());
        assert_eq!(said(&journal), ["steerer-unanswered"]);
        assert_eq!(journal.of(&STEERER_UNANSWERED)[0].priority, Priority::Error);

        // A steerer restarted between two requests: the first answered on
        // one connection, the second, never sent on it, asked again on a
        // new one.
        let path = directory.path().join("restarted");
        let listener = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a socket");
        bind(&listener, &SocketAddrUnix::new(&path).expect("an address")).expect("bound");
        listen(&listener, 4).expect("listening");
        let (closed, wait) = std::sync::mpsc::channel();
        let answering = std::thread::spawn(move || {
            let made = Reply::Applied(Moment {
                seconds: 1_800_000_000,
                nanoseconds: 0,
            });
            for _ in 0..2 {
                let connection = accept(&listener).expect("a connection");
                recv(&connection, &mut [0; 32], RecvFlags::empty()).expect("a request");
                send(&connection, &made.written()).expect("answered");
                // Shut down, which acts on the socket however many
                // descriptors name it, then closed.
                shutdown(&connection, Shutdown::Both).expect("shut down");
                drop(connection);
                closed.send(()).expect("told");
            }
        });
        synchroniser.socket = path;
        let mut journal = Recording::default();
        assert_eq!(
            synchroniser.steer(Request::Release, &mut journal),
            Outcome::Made
        );
        wait.recv().expect("the first connection closed");
        assert_eq!(
            synchroniser.steer(Request::Frequency(1e-6), &mut journal),
            Outcome::Made
        );
        answering.join().expect("answered twice");
        assert!(journal.entries.is_empty(), "{journal:?}");
    }

    /// Verifies: REQ-TIME-33. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_clock_the_kernel_marks_set_or_will_not_say_of_is_found_set() {
        // A process started again on a machine whose clock was set judges
        // certificates by the clock and slews; one started on a clock
        // marked unsynchronised -- every boot's -- does not; a kernel that
        // will not say counts as set.
        for (marked, set) in [
            (Ok((true, 16_000_000)), false),
            (Ok((false, 1_000)), true),
            (Err(Errno::PERM), true),
        ] {
            let directory = tempfile::tempdir().expect("a directory");
            let mut synchroniser = synchroniser(&["ptbtime1.ptb.de"], false, directory.path());
            let mut journal = Recording::default();
            synchroniser.found(marked, &mut journal);
            assert_eq!(synchroniser.set, set, "{journal:?}");
            assert_eq!(journal.of(&CLOCK_FOUND_SET).len(), usize::from(set));
            assert_eq!(directory.path().join(SET).exists(), set);
        }
    }

    /// Verifies: REQ-TIME-33. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_process_started_again_in_the_boot_finds_the_clock_set_by_its_marker() {
        // Decision 0207, amended 2026-12-24 -- a process
        // started again after the clock was set asks for no step, though
        // the kernel's mark was cleared: by the process before it, cut off
        // from its sources by a breaker, as on line H+mend's clocked tests
        // (a refused step of 4.8 ms at 77 s). The inputs: a state transition
        // (set, the process stopped, the mark cleared, a process started
        // again). Judged by the steerer, which refuses a step of a clock set.
        let directory = tempfile::tempdir().expect("a directory");
        let mut first = synchroniser(&[], true, directory.path());
        let mut journal = Recording::default();
        first.clock_set(&mut journal);
        drop(first);
        let mut again = synchroniser(&[], true, directory.path());
        again.found(Ok((true, 16_000_000)), &mut journal);
        assert!(again.set);
        assert_eq!(journal.of(&CLOCK_FOUND_SET).len(), 1, "{journal:?}");
    }

    /// The moment `seconds` after 1970, as the system's time.
    fn system_time(seconds: i64) -> std::time::SystemTime {
        std::time::UNIX_EPOCH
            + std::time::Duration::from_secs(u64::try_from(seconds).expect("after 1970"))
    }

    /// A moment of whole `seconds`.
    const fn whole(seconds: i64) -> Moment {
        Moment {
            seconds,
            nanoseconds: 0,
        }
    }

    /// Verifies: REQ-TIME-72. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_clock_is_raised_to_the_time_saved_where_it_is_behind_it() {
        // The model's clock reads 2027-01-15T08:00:00Z, the time saved an
        // hour on: raised by the hour, as systemd-timesyncd raises it as it
        // starts, and not set by it -- the boot's step still to come.
        let directory = tempfile::tempdir().expect("a directory");
        let behind = Arc::new(Mutex::new(0));
        let mut journal = Recording::default();
        let (set, changes, steerer) = steering(directory.path(), (&behind, EPOCH), || {
            let mut synchroniser = synchroniser(&[], false, directory.path());
            synchroniser.raise(
                Ok(Some(whole(1_800_003_600))),
                whole(1_800_000_000),
                &mut journal,
            );
            let set = synchroniser.set;
            assert_eq!(
                synchroniser.steer(Request::Step(-1_800 * NANOSECONDS), &mut journal),
                Outcome::Made
            );
            set
        });
        assert!(!set);
        assert_eq!(
            changes,
            [
                Change::Step(3_600 * NANOSECONDS),
                Change::Step(-1_800 * NANOSECONDS)
            ]
        );
        let [raised] = steerer.of(&CLOCK_RAISED)[..] else {
            panic!("one raise: {steerer:?}");
        };
        assert_eq!(raised.priority, Priority::Notice);
        assert!(journal.entries.is_empty(), "{journal:?}");
    }

    /// Verifies: REQ-TIME-72, REQ-TIME-201. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_clock_ahead_of_the_time_saved_or_set_is_not_raised_and_an_unread_time_is_said() {
        // No steerer to ask: a request asked would be said as not asked.
        let directory = tempfile::tempdir().expect("a directory");
        let now = whole(1_800_000_000);
        let mut synchroniser = synchroniser(&[], false, directory.path());
        let mut journal = Recording::default();
        // No time saved; one behind the clock; one ahead of it by less than
        // the second a step takes at least.
        synchroniser.raise(Ok(None), now, &mut journal);
        synchroniser.raise(Ok(Some(whole(1_799_996_400))), now, &mut journal);
        synchroniser.raise(
            Ok(Some(Moment {
                seconds: 1_800_000_000,
                nanoseconds: 999_999_999,
            })),
            now,
            &mut journal,
        );
        assert!(journal.entries.is_empty(), "{journal:?}");
        // A clock set before this process started is slewed, never raised.
        synchroniser.found(Ok((false, 1_000)), &mut Recording::default());
        synchroniser.raise(Ok(Some(whole(1_800_003_600))), now, &mut journal);
        assert!(journal.entries.is_empty(), "{journal:?}");
        // A time that cannot be read is said, and nothing raised.
        let mut unset = self::synchroniser(&[], false, directory.path());
        unset.raise(crate::saved::read(directory.path()), now, &mut journal);
        assert_eq!(said(&journal), ["saved-time-failed"], "{journal:?}");
        assert_eq!(
            journal.of(&SAVED_TIME_FAILED)[0].priority,
            Priority::Warning
        );
    }

    /// Verifies: REQ-TIME-72, REQ-TIME-188. Technique: scenario. Oracle: specification.
    #[test]
    fn the_program_raises_the_clock_to_the_time_saved_before_it_asks_a_server() {
        let directory = tempfile::tempdir().expect("a directory");
        let context = context(directory.path());
        std::fs::write(
            &context.configuration,
            configuration(&["ptbtime1.ptb.de"], false).written(),
        )
        .expect("written");
        // 2031-10-17T10:40:00Z, within the horizon of the steerer's image.
        std::fs::File::create(&context.saved)
            .expect("made")
            .set_modified(system_time(1_950_000_000))
            .expect("dated");
        let behind = Arc::new(Mutex::new(0));
        // Started on a clock the kernel marks unsynchronised, every boot's:
        // released and marked unsynchronised, then -- before any round, so
        // before any key exchange -- raised from the model's clock to the
        // time the file says.
        let mut journal = Recording::default();
        let ((), changes, steerer) = steering(directory.path(), (&behind, EPOCH), || {
            let mut synchroniser = synchroniser(&["ptbtime1.ptb.de"], false, directory.path());
            synchroniser.started(
                Ok((true, 16_000_000)),
                (crate::saved::read(&context.saved), whole(1_800_000_000)),
                &mut journal,
            );
        });
        assert_eq!(
            changes,
            [
                Change::Release,
                Change::Status(Leap::Unsynchronised),
                Change::Step((1_950_000_000 - 1_800_000_000) * NANOSECONDS),
            ]
        );
        assert_eq!(steerer.of(&CLOCK_RAISED).len(), 1, "{steerer:?}");
        assert!(journal.entries.is_empty(), "{journal:?}");
        // The program starts so, on the kernel of the machine the test runs
        // on, whose mark says whether the raise is asked: released and
        // marked unsynchronised first, whatever it says -- of a steerer on a
        // socket made anew.
        std::fs::remove_file(&context.socket).expect("the first socket removed");
        let mut journal = Recording::default();
        let (code, changes, _) = steering(directory.path(), (&behind, EPOCH), || {
            synchronise(
                &context,
                (Ok(client()), stopped(), unrouted()),
                &mut Prepared(VecDeque::new()),
                (&mut journal, &mut Systemd::default()),
            )
        });
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            changes[..2],
            [Change::Release, Change::Status(Leap::Unsynchronised)]
        );
        // Never synchronised, it saved no time of its own as it stopped.
        assert_eq!(
            crate::saved::read(&context.saved).expect("read"),
            Some(whole(1_950_000_000))
        );
    }

    /// Verifies: REQ-TIME-71. Technique: decision-table, boundary. Oracle: specification.
    #[test]
    fn the_time_is_saved_only_while_the_quorum_and_the_kernel_say_the_clock_is_synchronised() {
        let directory = tempfile::tempdir().expect("a directory");
        let behind = Arc::new(Mutex::new(3 * NANOSECONDS));
        let path = directory.path().join("clock");
        let ((before, after, nothing, written), _, _) =
            steering(directory.path(), (&behind, EPOCH), || {
                let mut synchroniser = synchroniser(&[], true, directory.path());
                let mut saver = crate::saved::Saver::new(path.clone(), Bounds::of_the_image(EPOCH));
                let mut journal = Recording::default();
                // The kernel's word alone, before the quorum: nothing saved.
                let before = synchroniser.synchronised(Ok((false, 1_000)));
                saver.kept(
                    before,
                    system_time(1_800_000_000),
                    Instant::now(),
                    &mut journal,
                );
                let nothing = crate::saved::read(&path).expect("read");
                // The hypervisor's clock synchronises it.
                let mut hypervisor = Ahead {
                    behind: Arc::clone(&behind),
                    second: 0,
                };
                for _ in 0..64 {
                    if synchroniser.status().synchronised {
                        break;
                    }
                    due(&mut synchroniser);
                    synchroniser.hypervisor(&mut hypervisor, &mut journal);
                }
                // Synchronised as the quorum has it, and as the kernel says
                // it within a second -- not where the kernel marks it
                // unsynchronised, holds it further off, or will not say.
                let after = [
                    Ok((false, 1_000_000)),
                    Ok((true, 1_000)),
                    Ok((false, 1_000_001)),
                    Err(Errno::PERM),
                ]
                .map(|kernel| synchroniser.synchronised(kernel));
                saver.kept(
                    after[0],
                    system_time(1_800_000_060),
                    Instant::now(),
                    &mut journal,
                );
                let written = crate::saved::read(&path).expect("read");
                assert!(journal.entries.is_empty(), "{journal:?}");
                (before, after, nothing, written)
            });
        assert!(!before);
        assert_eq!(after, [true, false, false, false]);
        assert_eq!(nothing, None);
        assert_eq!(written, Some(whole(1_800_000_060)));
    }

    /// Verifies: REQ-TIME-197. Technique: scenario. Oracle: specification.
    #[test]
    fn the_word_to_stop_ends_a_round_s_long_wait_at_once() {
        // Nothing to ask and no timer: the round waits the longest there
        // is, 1024 s. The word to stop, coming while it waits -- whenever
        // it comes, as the descriptor stays readable -- ends the wait, and
        // the rounds, at once.
        let directory = tempfile::tempdir().expect("a directory");
        let mut synchroniser = synchroniser(&[], false, directory.path());
        assert!(!synchroniser.stopping());
        let (stop, stopping) = std::io::pipe().expect("a pipe");
        synchroniser.stop_on(stop.into());
        assert!(!synchroniser.stopping());
        let mut saver =
            crate::saved::Saver::new(directory.path().join("clock"), Bounds::of_the_image(EPOCH));
        let mut journal = Recording::default();
        let started = Instant::now();
        let said_to_stop = std::thread::spawn(move || {
            #[expect(
                clippy::disallowed_methods,
                reason = "the subject is a while: the stop said 200 ms into the synchroniser's run, so that it ends mid-round"
            )]
            std::thread::sleep(std::time::Duration::from_millis(200));
            drop(stopping);
        });
        let mut unwatched = Told::watching(None);
        synchroniser.kept(
            &mut Prepared(VecDeque::new()),
            &mut saver,
            &mut || Ok((true, 16_000_000)),
            (&mut journal, &mut unwatched),
        );
        said_to_stop.join().expect("said");
        // Unwatched, nothing is told and the round's wait is its own.
        assert_eq!(unwatched.told, Vec::<String>::new());
        let waited = started.elapsed();
        assert!(waited < Timeout::Answer.duration(), "{waited:?}");
        assert!(synchroniser.stopping());
        // A round ran -- its record written -- and, never synchronised, no
        // time saved.
        assert!(directory.path().join("status").exists());
        assert_eq!(
            crate::saved::read(&directory.path().join("clock")).expect("read"),
            None
        );
        assert!(journal.entries.is_empty(), "{journal:?}");
    }

    /// Verifies: REQ-TIME-197, REQ-TIME-71. Technique: scenario. Oracle: specification.
    #[test]
    fn the_time_is_saved_as_the_process_stops_however_soon_after_the_last() {
        let directory = tempfile::tempdir().expect("a directory");
        let behind = Arc::new(Mutex::new(3 * NANOSECONDS));
        let path = directory.path().join("clock");
        let (((), journal), _, _) = steering(directory.path(), (&behind, EPOCH), || {
            let mut synchroniser = synchroniser(&[], true, directory.path());
            let mut journal = Recording::default();
            let mut hypervisor = Ahead {
                behind: Arc::clone(&behind),
                second: 0,
            };
            for _ in 0..64 {
                if synchroniser.status().synchronised {
                    break;
                }
                due(&mut synchroniser);
                synchroniser.hypervisor(&mut hypervisor, &mut journal);
            }
            // Saved a moment ago, and the word to stop already come: no
            // round more, and the time saved once more all the same.
            let mut saver = crate::saved::Saver::new(path.clone(), Bounds::of_the_image(EPOCH));
            saver.kept(true, system_time(EPOCH), Instant::now(), &mut journal);
            synchroniser.stop_on(stopped().expect("a word to stop"));
            // The waiters' marker, made while synchronised, is taken away
            // as the process stops.
            synchroniser.marked(true, &mut journal);
            synchroniser.kept(
                &mut hypervisor,
                &mut saver,
                &mut || Ok((false, 1_000)),
                (&mut journal, &mut Told::watching(None)),
            );
            assert!(
                !directory
                    .path()
                    .join(atomos_time_record::waiting::MARKER)
                    .exists()
            );
            ((), journal)
        });
        assert!(journal.entries.is_empty(), "{journal:?}");
        let saved = crate::saved::read(&path)
            .expect("read")
            .expect("a time saved");
        // The moment it stopped, not the image's date saved before.
        let now = crate::saved::moment(std::time::SystemTime::now());
        assert!(saved <= now, "{saved:?} after {now:?}");
        assert!(
            now.seconds - saved.seconds < 60,
            "{saved:?} long before {now:?}"
        );
    }

    /// Verifies: REQ-TIME-247. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_word_to_stop_that_cannot_be_waited_for_ends_the_program() {
        let directory = tempfile::tempdir().expect("a directory");
        let context = context(directory.path());
        std::fs::write(&context.configuration, configuration(&[], false).written())
            .expect("written");
        let mut journal = Recording::default();
        assert_eq!(
            synchronise(
                &context,
                (Ok(client()), Err(Errno::MFILE), unrouted()),
                &mut Prepared(VecDeque::new()),
                (&mut journal, &mut Told::watching(None)),
            ),
            ExitCode::FAILURE
        );
        assert_eq!(said(&journal), ["time-service-not-started"]);
        assert_eq!(
            journal.of(&TIME_SERVICE_NOT_STARTED)[0].priority,
            Priority::Error
        );
    }

    /// What systemd is told, watching for a sign of life every `watchdog`.
    struct Told {
        watchdog: Option<std::time::Duration>,
        told: Vec<String>,
    }

    impl Told {
        fn watching(watchdog: Option<std::time::Duration>) -> Self {
            Self {
                watchdog,
                told: Vec::new(),
            }
        }
    }

    impl atomos_journal::notify::Supervisor for Told {
        fn tell(&mut self, state: &str) {
            self.told.push(state.to_owned());
        }

        fn watchdog(&self) -> Option<std::time::Duration> {
            self.watchdog
        }
    }

    /// Requirement: D-20261224-1434-20 item 1 -- the synchroniser tells
    /// systemd it is alive from its rounds, every half of its watchdog,
    /// though nothing is to be asked and no timer is due: the round's
    /// longest wait, 1024 s, is cut at the beat. Technique: the rounds run
    /// for 200 ms under a watchdog of 40 ms; the breaker is the stop test's
    /// unwatched run above, told nothing. Oracle: the words told.
    #[test]
    fn an_idle_round_is_cut_at_the_beat_and_systemd_told_it_is_alive() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut synchroniser = synchroniser(&[], false, directory.path());
        let (stop, stopping) = std::io::pipe().expect("a pipe");
        synchroniser.stop_on(stop.into());
        let mut saver =
            crate::saved::Saver::new(directory.path().join("clock"), Bounds::of_the_image(EPOCH));
        let said_to_stop = std::thread::spawn(move || {
            #[expect(
                clippy::disallowed_methods,
                reason = "the subject is a while: the rounds run 200 ms, five beats of 20 ms and more"
            )]
            std::thread::sleep(std::time::Duration::from_millis(200));
            drop(stopping);
        });
        let mut watched = Told::watching(Some(std::time::Duration::from_millis(40)));
        let mut journal = Recording::default();
        synchroniser.kept(
            &mut Prepared(VecDeque::new()),
            &mut saver,
            &mut || Ok((true, 16_000_000)),
            (&mut journal, &mut watched),
        );
        said_to_stop.join().expect("said");
        assert!(
            watched.told.len() >= 3 && watched.told.iter().all(|told| told == "WATCHDOG=1"),
            "{:?}",
            watched.told
        );
        assert_eq!(said(&journal), Vec::<&str>::new());
    }
}

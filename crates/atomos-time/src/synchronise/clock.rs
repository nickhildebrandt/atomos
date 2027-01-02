// SPDX-License-Identifier: Apache-2.0

//! The clock as the synchroniser keeps it: the controller's word handed to
//! the steerer and what came of it, the clock found set or raised at the
//! start to the time saved, the floor certificates are judged by, the time
//! saved while it is synchronised and the time kept as the latest the
//! machine vouches for, and the word to stop.

use std::os::fd::OwnedFd;
use std::time::{Duration, Instant, SystemTime};

use atomos_cryptography::tls::Validity;
use atomos_error::said;
use atomos_journal::message::time::{
    CLOCK_FOUND_SET, STEERER_NOT_ASKED, STEERER_UNANSWERED, VOUCH_HOUR,
};
use atomos_journal::{Journal, Priority};
use atomos_ntp::algorithm::kalman::ControllerMessage;
use atomos_ntp::configuration::SourceId;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use super::{KERNEL_READ_AGAIN, LAST_RETRY, Outcome, Standing, Synchroniser, UNSET_AGAIN};
use crate::hypervisor::Reads;
use crate::saved::{self, Saver, since_boot};
use crate::steered::{self, Steered};
use crate::steering::{Leap, Moment, Refusal, Request, SMALLEST_RAISE};

/// How often, while the clock is synchronised, the steerer is asked to keep
/// the time as the latest the machine vouches for: an hour,
/// [`crate::vouched::HELD`]. It keeps one a day at most
/// ([`crate::vouched::KEPT_EVERY`]), once its own hold passed, and refuses
/// the rest at the information's priority, so that the asking needs no
/// count of the day or the hold of its own -- and a time is kept at most an
/// hour after it is due.
/// The hour this process waits before its first asking is the moment to
/// ask, no more: the steerer holds the clock to its own.
pub(super) const VOUCH_ASKED_EVERY: Duration =
    Duration::from_secs(crate::vouched::HELD.cast_unsigned());

/// The marker the synchronising process leaves in its runtime directory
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
        self.marker(SET, journal);
        self.system.handle_clock_set();
        let now = Instant::now();
        for (index, server) in self.servers.iter_mut().enumerate() {
            if !matches!(&server.standing, Standing::Asking(asked) if asked.validity != Validity::Current)
            {
                continue;
            }
            self.system
                .handle_source_remove(SourceId(u32::try_from(index).unwrap_or(u32::MAX)));
            crate::journal::keys_agreed_again(
                journal,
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
            && !self.runtime.join(SET).exists()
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
    /// clock counted as unsynchronised until the quorum holds, the floor
    /// certificates are judged by asked of the steerer
    /// ([`Synchroniser::floored`]), and the clock raised to the time it was
    /// last saved at, `saved` at the moment `now` ([`Synchroniser::raise`])
    /// -- so that a clock that lost its time across a power cut is judged
    /// by no older one than that.
    pub fn started(
        &mut self,
        marked: Result<(bool, i64), Errno>,
        (saved, now): (Result<Option<Moment>, saved::Error>, Moment),
        journal: &mut dyn Journal,
    ) {
        self.found(marked, journal);
        self.steer(Request::Release, journal);
        self.steer(Request::Leap(Leap::Unsynchronised), journal);
        self.floored(journal);
        self.raise(saved, now, journal);
    }

    /// The floor certificates are judged by while the clock is not set,
    /// asked of the steerer, which read it as it started: the later of the
    /// image's date and the latest time the machine vouches for, kept in
    /// the TPM this process never reaches ([`crate::vouched`]). Where the
    /// steerer does not answer -- said by [`Self::steer`]'s ways -- the
    /// image's date alone. A clock set before this process started is
    /// judged by no floor and asks none.
    pub fn floored(&mut self, journal: &mut dyn Journal) {
        if self.set {
            return;
        }
        if let Ok(floor) = self.asked(Request::Floor, journal) {
            self.floor = self.floor.max(floor.seconds);
        }
    }

    /// The steerer asked to keep the time as the latest the machine
    /// vouches for -- where the clock has stayed synchronised, `held` by the
    /// quorum and the kernel alike, an hour, `VOUCH_ASKED_EVERY`, without a
    /// break as each round's end saw it, and the last asking lies an hour
    /// before `now` -- and never again once it says the TPM's record was
    /// not read as it started. The hour held lets the quorum's sources
    /// disagree and the kernel lose its mark before a time ahead of the
    /// world's is kept, which no later write may take back. The steerer
    /// keeps the time its own clock reads, once a day at most, and says
    /// what it kept or why it did not; this process says when the hour
    /// begins, when it begins again and what broke it, and each asking.
    pub fn vouch(
        &mut self,
        held: Result<(), &'static str>,
        now: Instant,
        journal: &mut dyn Journal,
    ) {
        if let Err(broken) = held {
            if let Some(since) = self.synchronised_since.take() {
                journal.say(
                    Priority::Info,
                    &VOUCH_HOUR,
                    format_args!(
                        "the hour before the time is kept as the latest the machine vouches \
                         for begins again once the clock is synchronised: {broken}, {} s into it",
                        now.saturating_duration_since(since).as_secs()
                    ),
                );
            }
            return;
        }
        let since = *self.synchronised_since.get_or_insert_with(|| {
            journal.say(
                Priority::Info,
                &VOUCH_HOUR,
                "the clock is synchronised by the quorum and the kernel's mark alike: the time is \
                 asked to be kept as the latest the machine vouches for once it stays so an hour",
            );
            now
        });
        if now.saturating_duration_since(since) < VOUCH_ASKED_EVERY
            || self.vouch_next.is_none_or(|next| now < next)
        {
            return;
        }
        journal.say(
            Priority::Info,
            &VOUCH_HOUR,
            format_args!(
                "the clock stayed synchronised {} s without a break: the steerer is asked to keep \
                 the time as the latest the machine vouches for",
                now.saturating_duration_since(since).as_secs()
            ),
        );
        self.vouch_next = match self.asked(Request::Vouch, journal) {
            Err(Outcome::Refused(Refusal::Unanchored)) => None,
            _ => Some(now + VOUCH_ASKED_EVERY),
        };
    }

    /// The clock raised to the later of the time it was last saved at --
    /// `saved`, as [`saved::read`] read it -- and its floor, the latest time
    /// the machine vouches for as the steerer said it
    /// ([`Synchroniser::floored`]), where it is behind that by a second at
    /// least at `now`, as systemd-timesyncd raises it to the time saved and
    /// PID 1 to the image's date as they start: asked once, before the first
    /// key exchange, of a clock not set -- so that an unset clock never
    /// reads before a time the machine itself saw. A clock ahead of both,
    /// the common case, is asked nothing, so that a refusal the steerer says
    /// is never the ordinary boot's. No file is no time saved; one that
    /// cannot be read is said, and the floor alone raises it.
    pub fn raise(
        &mut self,
        saved: Result<Option<Moment>, saved::Error>,
        now: Moment,
        journal: &mut dyn Journal,
    ) {
        let saved = saved.unwrap_or_else(|error| {
            crate::journal::saved_time_failed(
                journal,
                format_args!(
                    "the time the clock was saved at is not raised to: {}",
                    said(&error)
                ),
            );
            None
        });
        let floor = Moment::whole(self.floor);
        let to = saved.map_or(floor, |saved| saved.max(floor));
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
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
    )]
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
    /// once more as it stops; and what it knows published to the
    /// interface's watchers after every round, where it changed.
    pub fn kept(
        &mut self,
        hypervisor: &mut dyn Reads,
        saver: &mut Saver,
        kernel: &mut dyn FnMut() -> Result<(bool, i64), Errno>,
        journal: &mut dyn Journal,
    ) {
        let mut synchronised = self.synchronised(kernel());
        while !self.stopping() {
            // What it knows published as the clock stands, and, while
            // synchronised, the round waits no longer than until the time
            // is due to be saved again.
            self.published(synchronised, journal);
            let longest = round_bound(synchronised, saver, SystemTime::now(), since_boot());
            self.round(hypervisor, longest, journal);
            let held = self.held(kernel());
            synchronised = held.is_ok();
            saver.kept(synchronised, SystemTime::now(), since_boot(), journal);
            self.vouch(held, Instant::now(), journal);
        }
        // Stopped, the process holds the clock no more: its connections end
        // with it, and a watcher watches the next.
        saver.stopped(
            self.synchronised(kernel()),
            SystemTime::now(),
            since_boot(),
            journal,
        );
    }

    /// Whether the clock is synchronised, so that its time is saved: the
    /// quorum met, and the kernel -- `kernel`, its state -- saying it is,
    /// within a second ([`atomos_syscall::time::synchronised`]).
    #[must_use]
    pub fn synchronised(&self, kernel: Result<(bool, i64), Errno>) -> bool {
        self.held(kernel).is_ok()
    }

    /// Whether the clock is synchronised ([`Self::synchronised`]), or what
    /// it is not by: the quorum, the kernel's mark, or a mark that could not
    /// be read.
    fn held(&self, kernel: Result<(bool, i64), Errno>) -> Result<(), &'static str> {
        if !self.system.system_snapshot().synchronised {
            return Err("the quorum no longer holds");
        }
        match kernel {
            Err(_) => Err("the kernel's mark could not be read"),
            Ok((unsynchronised, maximum_error))
                if !atomos_syscall::time::synchronised(unsynchronised, maximum_error) =>
            {
                Err("the kernel no longer marks the clock synchronised")
            }
            Ok(_) => Ok(()),
        }
    }

    /// The controller's `message` passed to every source.
    pub(super) fn sources_told(&mut self, message: &ControllerMessage) {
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
    /// was lost; what came of it, a refusal said.
    pub fn steer(&mut self, request: Request, journal: &mut dyn Journal) -> Outcome {
        match self.asked(request, journal) {
            Ok(_) => Outcome::Made,
            Err(outcome @ Outcome::Refused(refusal)) => {
                journal.say(
                    Priority::Warning,
                    crate::program::refusal_of(request),
                    said(&steered::Error::Refused {
                        request,
                        source: refusal,
                    }),
                );
                outcome
            }
            Err(outcome) => outcome,
        }
    }

    /// `request` asked of the steerer, the connection made again where it
    /// was lost: the moment it answered with.
    ///
    /// # Errors
    ///
    /// What came of it otherwise: a refusal unsaid, the steerer having said
    /// it, and a steerer not asked or not answering said.
    pub fn asked(
        &mut self,
        request: Request,
        journal: &mut dyn Journal,
    ) -> Result<Moment, Outcome> {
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
            Ok((steered, Ok(moment))) => {
                self.steered = Some(steered);
                Ok(moment)
            }
            // A refusal keeps the connection; any failure lets it go, and
            // the next request makes it again.
            Ok((steered, Err(steered::Error::Refused { source, .. }))) => {
                self.steered = Some(steered);
                Err(Outcome::Refused(source))
            }
            Ok((_, Err(error))) if error.in_doubt() => {
                journal.say(
                    Priority::Error,
                    &STEERER_UNANSWERED,
                    format_args!("{request} may have been made: {}", said(&error)),
                );
                Err(Outcome::InDoubt)
            }
            // No steerer to connect to, or a new connection it closed before
            // the request was sent: not asked.
            Ok((_, Err(error))) | Err(error) => {
                journal.say(
                    Priority::Error,
                    &STEERER_NOT_ASKED,
                    format_args!("{request} could not be asked: {}", said(&error)),
                );
                Err(Outcome::NotMade)
            }
        }
    }
}

/// How long the next round may wait at most at `at`, the boot's clock
/// reading `boot`: while the clock is
/// `synchronised`, until the kernel's word on it is read again
/// ([`KERNEL_READ_AGAIN`]) or the time is due to be saved, whichever comes
/// first; otherwise the round's own bound, [`LAST_RETRY`].
fn round_bound(
    synchronised: bool,
    saver: &Saver,
    at: SystemTime,
    boot: std::time::Duration,
) -> std::time::Duration {
    let longest = if synchronised {
        KERNEL_READ_AGAIN
    } else {
        LAST_RETRY
    };
    saver.within(synchronised, at, boot, longest)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::process::ExitCode;
    use std::sync::{Arc, Mutex};
    use std::time::{Instant, SystemTime};

    use atomos_journal::entry::FieldName;
    use atomos_journal::message::time::{
        CLOCK_FOUND_SET, CLOCK_RAISED, CLOCK_STATUS_SET, CLOCK_STEP_REFUSED, SAVED_TIME_FAILED,
        STEERER_NOT_ASKED, STEERER_UNANSWERED, TIME_SERVICE_NOT_STARTED, VOUCH_HOUR,
    };
    use atomos_journal::{Priority, Recording};
    use atomos_ntp::time::SignedDuration;
    use atomos_syscall::net::{
        AddressFamily, RecvFlags, Shutdown, SocketAddrUnix, SocketType, accept, bind, listen, recv,
        send, shutdown, socket,
    };
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;
    use atomos_time_interface::{Standing, State, Synchronisation};

    use super::SET;
    use super::VOUCH_ASKED_EVERY;
    use crate::steering::{Bounds, Change, Leap, Moment, Refusal, Reply, Request};
    use crate::synchronise::tests::{
        Ahead, EPOCH, NANOSECONDS, Prepared, agreed, answered_over, at_debug, client,
        configuration, context, due, listening, responder, said, steering, steering_keeping,
        steering_marked, stopped, synchroniser, unrouted,
    };
    use crate::synchronise::{
        FREQUENCY, FREQUENCY_MADE, LAST_RETRY, Outcome, RECORDED, RECORDED_AT, RECORDED_OFFSET,
        RECORDED_ROUND_TRIP, TIME_SERVER, synchronise,
    };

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
        let directory = atomos_testkit::shallow::directory("time-clock").expect("a directory");
        let behind = Arc::new(Mutex::new(0));
        let (responder, address) = responder();
        let mut journal = at_debug();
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
                    SignedDuration::from_seconds(0.040),
                );
                synchroniser.waited(Timeout::Answer.duration(), None, &mut journal);
                synchroniser.status()
            });
        assert_eq!(status.standing, Standing::Synchronised, "{status:?}");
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
        assert_eq!(journal.journal.of(&CLOCK_FOUND_SET).len(), 1, "{journal:?}");
        // The answer's measurement, said at debug for a diagnosis (M5.239):
        // its round trip the 40 ms the answer adds and the loopback's, its
        // offset within half of it, its moment the wall clock's now.
        let measured: Vec<[i128; 3]> = journal
            .journal
            .entries
            .iter()
            .filter(|entry| entry.message.is_none() && entry.text == RECORDED)
            .map(|entry| {
                let field = |name: FieldName| {
                    entry
                        .fields
                        .iter()
                        .find(|(field, _)| field.as_str() == name.word())
                        .map_or_else(
                            || panic!("no {}: {entry:?}", name.word()),
                            |(_, value)| value.as_str(),
                        )
                };
                assert_eq!(field(TIME_SERVER), "ptbtime1.ptb.de", "{entry:?}");
                [RECORDED_OFFSET, RECORDED_ROUND_TRIP, RECORDED_AT]
                    .map(|name| field(name).parse().expect("a number"))
            })
            .collect();
        let [[offset, delay, moment]] = measured.as_slice() else {
            panic!("one measurement said: {journal:?}");
        };
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("after 1970")
            .as_nanos();
        assert!((40_000_000..1_000_000_000).contains(delay), "{journal:?}");
        assert!(offset.abs() <= delay / 2, "{journal:?}");
        assert!(
            (now.cast_signed() - moment).abs() < 60 * i128::from(NANOSECONDS),
            "{journal:?}"
        );
    }

    /// Verifies: REQ-TIME-15, REQ-TIME-27. Technique: fault-injection, state-transition. Oracle: specification.
    #[test]
    fn a_step_the_steerer_refuses_leaves_the_clock_unsynchronised() {
        let directory = atomos_testkit::shallow::directory("time-clock").expect("a directory");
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
        assert_ne!(status.standing, Standing::Synchronised, "{status:?}");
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
        let directory = atomos_testkit::shallow::directory("time-clock").expect("a directory");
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
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn unanswered(
        behind: i64,
        unanswered: fn(&Request) -> bool,
    ) -> (Synchronisation, Vec<Request>, Recording) {
        let directory = atomos_testkit::shallow::directory("time-clock").expect("a directory");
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
        assert_ne!(status.standing, Standing::Synchronised, "{status:?}");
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
        assert_ne!(status.standing, Standing::Synchronised, "{status:?}");
        let offset = status.sources[0].offset.expect("an offset");
        assert!(offset.abs() < NANOSECONDS / 100, "{offset} ns");
    }

    /// Verifies: REQ-TIME-14. Technique: scenario. Oracle: specification.
    #[test]
    fn a_small_offset_is_slewed_and_the_slew_ended_by_the_system_s_timer() {
        let directory = atomos_testkit::shallow::directory("time-clock").expect("a directory");
        let behind = Arc::new(Mutex::new(NANOSECONDS / 20));
        let (_responder, address) = responder();
        let mut journal = at_debug();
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
                .journal
                .entries
                .iter()
                .all(|entry| entry.priority > Priority::Warning),
            "{journal:?}"
        );
        // Each frequency the steerer made said at debug for a replay
        // (M5.239), in the order it was made.
        let made: Vec<&str> = journal
            .journal
            .entries
            .iter()
            .filter(|entry| entry.message.is_none() && entry.text == FREQUENCY_MADE)
            .map(|entry| {
                let [(name, value)] = entry.fields.as_slice() else {
                    panic!("one field: {entry:?}");
                };
                assert_eq!(name.as_str(), FREQUENCY.word(), "{entry:?}");
                value.as_str()
            })
            .collect();
        let expected: Vec<String> = frequencies
            .iter()
            .map(|frequency| Request::Frequency(*frequency).to_string())
            .collect();
        assert_eq!(made, expected);
    }

    /// Verifies: REQ-TIME-31, REQ-TIME-29. Technique: fault-injection, partition. Oracle: specification.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_request_the_steerer_cannot_take_is_said_and_its_connection_made_again() {
        let directory = atomos_testkit::shallow::directory("time-clock").expect("a directory");
        let mut journal = Recording::default();
        // No steerer: said, and asked anew next time.
        let mut alone = synchroniser(&[], false, directory.path());
        assert_eq!(
            alone.steer(Request::Release, &mut journal),
            Outcome::NotMade
        );
        assert!(alone.steered.is_none());
        assert_eq!(said(&journal), [STEERER_NOT_ASKED.id]);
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
            let directory = atomos_testkit::shallow::directory("time-clock").expect("a directory");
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
        let directory = atomos_testkit::shallow::directory("time-clock").expect("a directory");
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
        let directory = atomos_testkit::shallow::directory("time-clock").expect("a directory");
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
        let directory = atomos_testkit::shallow::directory("time-clock").expect("a directory");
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
        let directory = atomos_testkit::shallow::directory("time-clock").expect("a directory");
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
                (
                    Ok(client()),
                    None,
                    stopped(),
                    unrouted(),
                    listening(&context),
                ),
                &mut Prepared(VecDeque::new()),
                &mut journal,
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

    /// Verifies: REQ-TIME-198, REQ-TIME-203. Technique: boundary. Oracle: specification.
    #[test]
    fn a_synchronised_round_reads_the_kernel_again_within_a_minute_whenever_the_time_is_saved() {
        // The time saved every hour, the round no longer for it: while
        // synchronised the kernel's word is read again within a minute all
        // the same, so that the marker goes within a minute of its going.
        let directory = tempfile::tempdir().expect("a directory");
        let mut saver =
            crate::saved::Saver::new(directory.path().join("clock"), Bounds::of_the_image(EPOCH));
        let saved_at = system_time(1_800_000_000);
        // Never saved: due at once, synchronised; the round's own bound
        // otherwise.
        assert_eq!(
            super::round_bound(true, &saver, saved_at, std::time::Duration::ZERO),
            std::time::Duration::ZERO
        );
        assert_eq!(
            super::round_bound(false, &saver, saved_at, std::time::Duration::ZERO),
            LAST_RETRY
        );
        saver.kept(
            true,
            saved_at,
            std::time::Duration::ZERO,
            &mut Recording::default(),
        );
        // Saved: the kernel's next reading while synchronised, the hour's
        // rest once that is shorter -- half a minute before the hour, half
        // a minute.
        let again = crate::synchronise::KERNEL_READ_AGAIN;
        assert_eq!(
            super::round_bound(true, &saver, saved_at, std::time::Duration::ZERO),
            again
        );
        let before_the_hour = saved_at + crate::saved::SAVED_EVERY - again / 2;
        assert_eq!(
            super::round_bound(true, &saver, before_the_hour, std::time::Duration::ZERO),
            again / 2
        );
        assert_eq!(
            super::round_bound(false, &saver, saved_at, std::time::Duration::ZERO),
            LAST_RETRY
        );
    }

    /// Verifies: REQ-TIME-71. Technique: decision-table, boundary. Oracle: specification.
    #[test]
    fn the_time_is_saved_only_while_the_quorum_and_the_kernel_say_the_clock_is_synchronised() {
        let directory = atomos_testkit::shallow::directory("time-clock").expect("a directory");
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
                    std::time::Duration::ZERO,
                    &mut journal,
                );
                let nothing = crate::saved::read(&path).expect("read");
                // The hypervisor's clock synchronises it.
                let mut hypervisor = Ahead {
                    behind: Arc::clone(&behind),
                    second: 0,
                };
                for _ in 0..64 {
                    if synchroniser.status().standing == Standing::Synchronised {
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
                    std::time::Duration::ZERO,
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
        let directory = atomos_testkit::shallow::directory("time-clock").expect("a directory");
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
        synchroniser.kept(
            &mut Prepared(VecDeque::new()),
            &mut saver,
            &mut || Ok((true, 16_000_000)),
            &mut journal,
        );
        said_to_stop.join().expect("said");
        let waited = started.elapsed();
        assert!(waited < Timeout::Answer.duration(), "{waited:?}");
        assert!(synchroniser.stopping());
        // Never synchronised, no time saved.
        assert_eq!(
            crate::saved::read(&directory.path().join("clock")).expect("read"),
            None
        );
        assert!(journal.entries.is_empty(), "{journal:?}");
    }

    /// Verifies: REQ-TIME-197, REQ-TIME-71. Technique: scenario. Oracle: specification.
    #[test]
    fn the_time_is_saved_as_the_process_stops_however_soon_after_the_last() {
        let directory = atomos_testkit::shallow::directory("time-clock").expect("a directory");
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
                if synchroniser.status().standing == Standing::Synchronised {
                    break;
                }
                due(&mut synchroniser);
                synchroniser.hypervisor(&mut hypervisor, &mut journal);
            }
            // Saved a moment ago, and the word to stop already come: no
            // round more, and the time saved once more all the same.
            let mut saver = crate::saved::Saver::new(path.clone(), Bounds::of_the_image(EPOCH));
            saver.kept(
                true,
                system_time(EPOCH),
                std::time::Duration::ZERO,
                &mut journal,
            );
            synchroniser.stop_on(stopped().expect("a word to stop"));
            synchroniser.kept(
                &mut hypervisor,
                &mut saver,
                &mut || Ok((false, 1_000)),
                &mut journal,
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
        let directory = atomos_testkit::shallow::directory("time-clock").expect("a directory");
        let context = context(directory.path());
        std::fs::write(&context.configuration, configuration(&[], false).written())
            .expect("written");
        let mut journal = Recording::default();
        assert_eq!(
            synchronise(
                &context,
                (
                    Ok(client()),
                    None,
                    Err(Errno::MFILE),
                    unrouted(),
                    listening(&context)
                ),
                &mut Prepared(VecDeque::new()),
                &mut journal,
            ),
            ExitCode::FAILURE
        );
        assert_eq!(said(&journal), ["time-service-not-started"]);
        assert_eq!(
            journal.of(&TIME_SERVICE_NOT_STARTED)[0].priority,
            Priority::Error
        );
    }

    /// The TPM's record of the time the machine vouches for, as a model
    /// shared with the test: every count written into it.
    #[derive(Debug, Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u64>>>);

    impl crate::vouched::Anchor for Kept {
        fn read(&mut self) -> Result<Option<u64>, atomos_tpm::Error> {
            Ok(self.0.lock().expect("the record").last().copied())
        }

        fn write(&mut self, count: u64) -> Result<(), atomos_tpm::Error> {
            self.0.lock().expect("the record").push(count);
            Ok(())
        }
    }

    /// `kept`, holding `count`, as the steerer takes it at its start.
    fn kept_by_the_steerer(
        kept: &Kept,
        count: Option<u64>,
    ) -> (Box<dyn crate::vouched::Anchor>, crate::vouched::Judged) {
        *kept.0.lock().expect("the record") = count.into_iter().collect();
        let mut anchor = kept.clone();
        let judged = crate::vouched::judged(
            crate::vouched::Anchor::read(&mut anchor),
            Bounds::of_the_image(EPOCH),
        );
        (Box::new(anchor), judged)
    }

    /// Verifies: REQ-TIME-269. Technique: decision-table -- a steerer that
    /// keeps a time later than the image's date, one that keeps none, and
    /// none to ask. Oracle: specification (decision 0207, *The floor the
    /// machine vouches for*): certificates are judged, while the clock is
    /// not set, by no time before the floor the steerer says; with no
    /// steerer to say it, by the image's date.
    #[test]
    fn certificates_are_judged_by_the_floor_the_steerer_says() {
        let directory = atomos_testkit::shallow::directory("time-clock").expect("a directory");
        let behind = Arc::new(Mutex::new(0));
        let vouched = EPOCH + 90 * 86_400;
        let kept = Kept::default();
        for (record, floor) in [
            (
                Some(kept_by_the_steerer(&kept, Some(vouched.cast_unsigned()))),
                vouched,
            ),
            (Some(kept_by_the_steerer(&kept, None)), EPOCH),
            (None, EPOCH),
        ] {
            let mut journal = Recording::default();
            let (dates, _, steerer) =
                steering_keeping(directory.path(), (&behind, EPOCH, false), record, || {
                    let mut synchroniser = synchroniser(&[], false, directory.path());
                    // The configuration's date, before the steerer is asked.
                    assert_eq!(synchroniser.dates().floor, 0);
                    synchroniser.floored(&mut journal);
                    synchroniser.dates()
                });
            assert_eq!(
                dates,
                atomos_cryptography::tls::Dates {
                    floor,
                    unsynchronised: true
                }
            );
            assert!(journal.entries.is_empty(), "{journal:?}");
            // The steerer says nothing but its end, as the test shuts it.
            assert_eq!(steerer.said(), ["time-service-ended"], "{steerer:?}");
            // Its socket taken away, for the next one's.
            std::fs::remove_file(directory.path().join("steer")).expect("the socket removed");
        }
        // No steerer to ask: said, and the configuration's date holds.
        let mut alone = synchroniser(&[], false, directory.path());
        let mut journal = Recording::default();
        alone.floored(&mut journal);
        assert_eq!(alone.dates().floor, 0);
        assert_eq!(said(&journal), ["steerer-not-asked"]);
    }

    /// Verifies: REQ-TIME-267. Technique: state-transition. Oracle:
    /// specification: the steerer is asked to keep the time only once the
    /// clock has stayed synchronised an hour without a break, an hour after
    /// the last asking at the earliest, and keeps one a day; one that keeps
    /// none this boot is never asked again. The hour's beginning, its
    /// beginning again with what broke it, and each asking are said, and so
    /// is each refusal of a time not yet due.
    #[test]
    fn the_steerer_is_asked_to_keep_the_time_once_synchronised_an_hour_and_hourly() {
        let directory = atomos_testkit::shallow::directory("time-clock").expect("a directory");
        let behind = Arc::new(Mutex::new(0));
        let kept = Kept::default();
        let record = Some(kept_by_the_steerer(&kept, None));
        let mut journal = Recording::default();
        let ((), _, steerer) =
            steering_keeping(directory.path(), (&behind, EPOCH, true), record, || {
                let mut synchroniser = synchroniser(&[], false, directory.path());
                let start = Instant::now();
                let half = VOUCH_ASKED_EVERY / 2;
                synchroniser.vouch(Err("a break"), start, &mut journal);
                assert_eq!(synchroniser.synchronised_since, None);
                // Synchronised, but not yet an hour: not asked.
                synchroniser.vouch(Ok(()), start, &mut journal);
                synchroniser.vouch(Ok(()), start + half, &mut journal);
                assert_eq!(synchroniser.synchronised_since, Some(start));
                assert!(kept.0.lock().expect("the record").is_empty());
                // A break begins the hour anew, an hour after the first
                // sight not enough.
                synchroniser.vouch(Err("a break"), start + half + half / 2, &mut journal);
                assert_eq!(synchroniser.synchronised_since, None);
                synchroniser.vouch(Ok(()), start + VOUCH_ASKED_EVERY, &mut journal);
                synchroniser.vouch(Ok(()), start + VOUCH_ASKED_EVERY + half, &mut journal);
                assert!(kept.0.lock().expect("the record").is_empty());
                // An hour without a break: asked, and refused by the
                // steerer at the information's priority, whose own hold began with this, its first
                // request.
                synchroniser.vouch(Ok(()), start + 2 * VOUCH_ASKED_EVERY, &mut journal);
                assert!(kept.0.lock().expect("the record").is_empty());
                assert_eq!(synchroniser.vouch_next, Some(start + 3 * VOUCH_ASKED_EVERY));
                // An hour on -- the model's boot an hour on at every
                // reading -- asked and kept.
                synchroniser.vouch(Ok(()), start + 3 * VOUCH_ASKED_EVERY, &mut journal);
                assert_eq!(*kept.0.lock().expect("the record"), [1_800_000_000]);
                // Within the hour, not asked; an hour on, asked and refused
                // as a day has not passed.
                synchroniser.vouch(Ok(()), start + 3 * VOUCH_ASKED_EVERY + half, &mut journal);
                synchroniser.vouch(Ok(()), start + 4 * VOUCH_ASKED_EVERY, &mut journal);
                assert_eq!(synchroniser.vouch_next, Some(start + 5 * VOUCH_ASKED_EVERY));
            });
        assert_eq!(*kept.0.lock().expect("the record"), [1_800_000_000]);
        // Begun, begun again, begun, and asked three times.
        assert_eq!(said(&journal), [VOUCH_HOUR.id; 6], "{journal:?}");
        assert!(
            journal
                .entries
                .iter()
                .all(|entry| entry.priority == Priority::Info),
            "{journal:?}"
        );
        let again = &journal.of(&VOUCH_HOUR)[1];
        assert!(
            again.text.contains("begins again") && again.text.contains("a break"),
            "{again:?}"
        );
        assert_eq!(
            steerer.said(),
            [
                "vouch-deferred",
                "time-vouched",
                "vouch-deferred",
                "time-service-ended"
            ],
            "{steerer:?}"
        );
        // A steerer that keeps none this boot, on a socket made anew: asked
        // once, never again.
        std::fs::remove_file(directory.path().join("steer")).expect("the socket removed");
        let mut journal = Recording::default();
        let ((), _, steerer) =
            steering_keeping(directory.path(), (&behind, EPOCH, true), None, || {
                let mut synchroniser = synchroniser(&[], false, directory.path());
                let start = Instant::now();
                synchroniser.vouch(Ok(()), start, &mut journal);
                synchroniser.vouch(Ok(()), start + VOUCH_ASKED_EVERY, &mut journal);
                assert_eq!(synchroniser.vouch_next, None);
                synchroniser.vouch(Ok(()), start + 3 * VOUCH_ASKED_EVERY, &mut journal);
            });
        // Begun and asked once.
        assert_eq!(said(&journal), [VOUCH_HOUR.id; 2], "{journal:?}");
        // Its start said the record unread; the refusal is not said again.
        assert_eq!(steerer.said(), ["time-service-ended"], "{steerer:?}");
    }

    /// Verifies: REQ-TIME-269, REQ-TIME-72. Technique: boundary -- a time
    /// saved before the floor, one after it, and none. Oracle:
    /// specification: an unset clock behind its floor is raised to the
    /// later of the floor and the time saved, once.
    #[test]
    fn an_unset_clock_is_raised_to_the_later_of_its_floor_and_the_time_saved() {
        let directory = atomos_testkit::shallow::directory("time-clock").expect("a directory");
        let behind = Arc::new(Mutex::new(0));
        // The model's clock reads 1_800_000_000, the floor an hour on.
        let vouched = 1_800_003_600;
        for (saved, raised) in [
            (Some(whole(1_800_001_000)), 3_600),
            (None, 3_600),
            (Some(whole(1_800_007_200)), 7_200),
        ] {
            let kept = Kept::default();
            let record = Some(kept_by_the_steerer(&kept, Some(vouched)));
            let mut journal = Recording::default();
            let ((), changes, steerer) =
                steering_keeping(directory.path(), (&behind, EPOCH, false), record, || {
                    let mut synchroniser = synchroniser(&[], false, directory.path());
                    synchroniser.floored(&mut journal);
                    synchroniser.raise(Ok(saved), whole(1_800_000_000), &mut journal);
                });
            assert_eq!(changes, [Change::Step(raised * NANOSECONDS)], "{saved:?}");
            assert!(journal.entries.is_empty(), "{journal:?}");
            let [raise] = steerer.of(&CLOCK_RAISED)[..] else {
                panic!("one raise: {steerer:?}");
            };
            assert_eq!(
                raise
                    .text
                    .contains("the latest time the machine vouches for"),
                raised == 3_600,
                "{raise:?}"
            );
            std::fs::remove_file(directory.path().join("steer")).expect("the socket removed");
        }
    }
}

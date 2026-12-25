// SPDX-License-Identifier: Apache-2.0

//! The starvation canary, on RealtimeKit's model: a thread of the
//! service's own at the top of ordinary scheduling, nice
//! [`CANARY_NICE`], that cheeps every [`CHEEP`]; and a watchdog thread,
//! realtime above every thread granted ([`grant::watching`]), that looks
//! as often. Where the canary goes unheard past [`STARVED`], realtime
//! threads have kept the processors from ordinary ones: every thread
//! granted is demoted to `SCHED_OTHER` at once, grants are refused for
//! [`REFUSE`] -- RealtimeKit's `canary-refuse-sec` -- and the journal is
//! told, after the demotion, so that nothing waits on the journal first.
//!
//! **Why the threshold is under a second.** The kernel throttles realtime
//! scheduling on each processor to 950 ms of every second
//! (`sched_rt_runtime_us`), so that ordinary threads -- the canary among
//! them -- are given at least the rest. RealtimeKit's ten seconds are
//! never reached under that throttle; a canary unheard for [`STARVED`]
//! when it asks to run every [`CHEEP`] has waited through most of a
//! throttled second, which no ordinary load does to a thread at nice -20.
//!
//! **What the canary sees, and what it does not.** It sees processors
//! taken from ordinary threads: on a machine with no more processors than
//! the threads granted that keep them busy, it waits until the throttle
//! lets it run, and the grants end. It does not see a share cut short: a
//! granted thread that leaves its processor at times, or more processors
//! than such threads, lets it run between, and the machine keeps the
//! rest. That case is bounded by the threads a person holds
//! ([`crate::held`]): the two a sound server uses.
//!
//! **A machine that stood still is not starvation.** A look of the
//! watchdog's more than twice [`CHEEP`] after its last says that it did
//! not run either -- the machine was suspended, or a virtual machine's
//! processors were not run -- and the canary's silence counts from then
//! (`Watchdog::looks`).
//!
//! **The watchdog shares one lock with the grant**, `Guard`: a grant is
//! judged and made holding it, and the demotion takes every thread held
//! holding it, so that no thread is granted unseen while threads are
//! demoted. A grant holds the lock for the few reads and the call it
//! makes; the watchdog waits that long at most, and a grant waits for the
//! demotion.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use atomos_journal::Priority;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

use crate::caller::Asker;
use crate::grant::{self, CANARY_NICE, MOST_PRIORITY, ORDINARY, Scheduler};
use crate::held::{Held, Threads};
use crate::service::Journal;

/// How often the canary cheeps, and the watchdog looks.
pub const CHEEP: Duration = Duration::from_millis(250);

/// How long the canary may go unheard before the threads granted are
/// demoted.
pub const STARVED: Duration = Duration::from_millis(750);

/// How long grants are refused once they were demoted, RealtimeKit's.
pub const REFUSE: Duration = Duration::from_secs(300);

/// When the canary cheeps and is found starved, and for how long grants
/// are refused then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watch {
    /// How often the canary cheeps, and the watchdog looks.
    pub cheep: Duration,
    /// How long the canary may go unheard.
    pub starved: Duration,
    /// How long grants are refused once they were demoted.
    pub refuse: Duration,
}

impl Default for Watch {
    /// [`CHEEP`], [`STARVED`] and [`REFUSE`].
    fn default() -> Self {
        Self {
            cheep: CHEEP,
            starved: STARVED,
            refuse: REFUSE,
        }
    }
}

/// Why nothing guards the grants: the canary or its watchdog could not be
/// scheduled as they must be, and no thread is granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unguarded {
    /// The canary's nice value could not be set.
    #[error("the canary could not be set to nice {CANARY_NICE}")]
    Canary(#[source] Errno),
    /// The watchdog's realtime scheduling could not be set.
    #[error("the watchdog could not be set to SCHED_FIFO at priority {}", MOST_PRIORITY + 1)]
    Watchdog(#[source] Errno),
}

/// When the canary was last heard: nanoseconds after its start, which
/// the watchdog reads without a lock.
#[derive(Debug)]
pub(crate) struct Song {
    start: Instant,
    heard: AtomicU64,
}

impl Song {
    /// A song heard at `now`.
    pub(crate) const fn new(now: Instant) -> Self {
        Self {
            start: now,
            heard: AtomicU64::new(0),
        }
    }

    /// The canary heard at `now`.
    fn cheep(&self, now: Instant) {
        let since = now.saturating_duration_since(self.start).as_nanos();
        // Ordering: Release -- pairs with the Acquire load in `Song::heard`; only the
        // time's own value passes between them, `start` being immutable.
        self.heard
            .store(u64::try_from(since).unwrap_or(u64::MAX), Ordering::Release);
    }

    /// When the canary was last heard.
    fn heard(&self) -> Instant {
        // Ordering: Acquire -- pairs with the Release store in `Song::cheep`; only the
        // time's own value passes between them, `start` being immutable.
        self.start + Duration::from_nanos(self.heard.load(Ordering::Acquire))
    }
}

/// What the watchdog keeps from one look to the next.
#[derive(Debug, Clone, Copy)]
struct Watchdog {
    /// When it last looked.
    looked: Instant,
    /// Since when the canary's silence counts: its start, the end of the
    /// machine's standing still, or the last starvation found.
    since: Instant,
}

impl Watchdog {
    /// A watchdog that starts looking at `now`.
    const fn new(now: Instant) -> Self {
        Self {
            looked: now,
            since: now,
        }
    }

    /// How long the canary, last heard at `heard`, has gone unheard at
    /// `now`, where that is past `watch.starved`: the silence then counts
    /// afresh. A look more than twice `watch.cheep` after the last says
    /// the machine stood still, the watchdog with it; the silence counts
    /// from then.
    fn looks(&mut self, now: Instant, heard: Instant, watch: &Watch) -> Option<Duration> {
        if now.saturating_duration_since(self.looked) > watch.cheep.saturating_mul(2) {
            self.since = now;
        }
        self.looked = now;
        let unheard = now.saturating_duration_since(heard.max(self.since));
        let starved = unheard > watch.starved;
        if starved {
            self.since = now;
        }
        starved.then_some(unheard)
    }
}

/// What the grant and the watchdog share, under one lock: the threads
/// held at realtime, by asker, and until when grants are refused.
#[derive(Debug)]
pub(crate) struct Guard {
    /// The threads the sound servers hold.
    pub(crate) sound_servers: Held,
    /// The threads the compositors hold.
    pub(crate) compositors: Held,
    /// Until when grants are refused, after a demotion.
    refused_until: Option<Instant>,
}

impl Guard {
    /// Nothing held, each asker held to `threads`.
    pub(crate) const fn new(threads: Threads) -> Self {
        Self {
            sound_servers: Held::new(threads.sound_server),
            compositors: Held::new(threads.compositor),
            refused_until: None,
        }
    }

    /// The threads `asker`'s kind holds.
    pub(crate) const fn of(&mut self, asker: &Asker) -> &mut Held {
        match asker {
            Asker::Compositor { .. } => &mut self.compositors,
            Asker::SoundServer => &mut self.sound_servers,
        }
    }

    /// How long grants are refused yet at `now`, where they are.
    pub(crate) fn refusing(&self, now: Instant) -> Option<Duration> {
        self.refused_until
            .filter(|until| now < *until)
            .map(|until| until.duration_since(now))
    }
}

/// `guard` locked; a lock whose holder panicked is taken as it is, as no
/// holder leaves it half changed.
pub(crate) fn locked(guard: &Mutex<Guard>) -> MutexGuard<'_, Guard> {
    guard.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What came of demoting one thread.
#[derive(Debug)]
struct Demoted {
    /// Whose it was.
    uid: u32,
    /// Its number.
    thread: u32,
    /// Whether it was demoted, or had ended; or why not.
    outcome: Result<bool, grant::Refusal>,
}

/// Every thread `guard` holds let go and demoted to ordinary scheduling
/// by `scheduler`, and every grant refused for `refuse` from `now`.
fn demote(
    scheduler: &dyn Scheduler,
    guard: &mut Guard,
    now: Instant,
    refuse: Duration,
) -> Vec<Demoted> {
    guard.refused_until = Some(now + refuse);
    let mut taken = guard.compositors.taken();
    taken.extend(guard.sound_servers.taken());
    taken
        .into_iter()
        .filter_map(|(uid, thread, pidfd)| {
            let number = i32::try_from(thread).ok().and_then(Pid::from_raw)?;
            let outcome = grant::set_running(scheduler, number, &pidfd, ORDINARY);
            Some(Demoted {
                uid,
                thread,
                outcome,
            })
        })
        .collect()
}

/// The demotion said to `journal`: the canary unheard for `unheard`, what
/// came of each thread in `demoted`, grants refused for `refuse`.
fn report(journal: &Journal<'_>, unheard: Duration, demoted: &[Demoted], refuse: Duration) {
    let lowered: Vec<String> = demoted
        .iter()
        .filter(|demoted| matches!(demoted.outcome, Ok(true)))
        .map(|demoted| format!("thread {} of user {}", demoted.thread, demoted.uid))
        .collect();
    let what = if lowered.is_empty() {
        "no thread granted ran to demote".to_owned()
    } else {
        format!("demoted to SCHED_OTHER {}", lowered.join(", "))
    };
    journal.say(
        Priority::Warning,
        format_args!(
            "the canary went unheard for {} ms: {what}; realtime scheduling is refused for {} s",
            unheard.as_millis(),
            refuse.as_secs()
        ),
    );
    for (demoted, why) in demoted
        .iter()
        .filter_map(|demoted| demoted.outcome.as_ref().err().map(|why| (demoted, why)))
    {
        journal.say(
            Priority::Error,
            format_args!(
                "thread {} of user {} could not be demoted: {}",
                demoted.thread,
                demoted.uid,
                atomos_error::said(why)
            ),
        );
    }
}

/// The canary: cheeps into `song` every `cheep`, at the time `clock`
/// says, until `stop` ends.
#[expect(
    clippy::disallowed_methods,
    reason = "the canary cheeps every `cheep`, its own period, until it is told to stop"
)]
pub(crate) fn sing(song: &Song, cheep: Duration, clock: fn() -> Instant, stop: &Receiver<()>) {
    song.cheep(clock());
    while stop.recv_timeout(cheep) == Err(RecvTimeoutError::Timeout) {
        song.cheep(clock());
    }
}

/// The watchdog: looks at `song` as `watch` says, at the time `clock`
/// says, until `stop` ends, and demotes every thread `guard` holds by
/// `scheduler` where the canary starved, said to `journal` where the
/// refusal begins.
#[expect(
    clippy::disallowed_methods,
    reason = "the watchdog looks every `cheep`, the canary's own period, until it is told to stop"
)]
pub(crate) fn watch(
    (scheduler, clock): (&dyn Scheduler, fn() -> Instant),
    song: &Song,
    guard: &Mutex<Guard>,
    watch: &Watch,
    journal: &Journal<'_>,
    stop: &Receiver<()>,
) {
    let mut watchdog = Watchdog::new(clock());
    while stop.recv_timeout(watch.cheep) == Err(RecvTimeoutError::Timeout) {
        let now = clock();
        let Some(unheard) = watchdog.looks(now, song.heard(), watch) else {
            continue;
        };
        let (begun, demoted) = {
            let mut guard = locked(guard);
            let begun = guard.refusing(now).is_none();
            (begun, demote(scheduler, &mut guard, now, watch.refuse))
        };
        // Starved still while refusing: the refusal is longer, and said
        // once, as it began.
        if begun {
            report(journal, unheard, &demoted, watch.refuse);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Condvar, Mutex, PoisonError, mpsc};
    use std::time::{Duration, Instant};

    use atomos_syscall::process::{PidfdFlags, Scheduling};
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Pid;
    use atomos_testkit::timeout::Timeout;

    use super::{
        CHEEP, Demoted, Guard, ORDINARY, REFUSE, STARVED, Scheduler, Song, Unguarded, Watch,
        Watchdog, report, watch as watch_over,
    };
    use crate::grant::Refusal;
    use crate::held::Threads;
    use crate::service::Journal;

    #[test]
    fn the_canary_is_found_starved_past_the_threshold_and_not_where_the_machine_stood_still() {
        let watch = Watch::default();
        assert_eq!(
            watch,
            Watch {
                cheep: CHEEP,
                starved: STARVED,
                refuse: REFUSE
            }
        );
        let start = Instant::now();
        let at = |milliseconds| start + Duration::from_millis(milliseconds);
        let mut watchdog = Watchdog::new(start);
        // Heard a moment ago: nothing.
        assert_eq!(watchdog.looks(at(250), at(240), &watch), None);
        assert_eq!(watchdog.looks(at(500), at(240), &watch), None);
        assert_eq!(watchdog.looks(at(750), at(240), &watch), None);
        // Unheard past the threshold, the watchdog punctual: starved.
        assert_eq!(
            watchdog.looks(at(1000), at(240), &watch),
            Some(Duration::from_millis(760))
        );
        // The silence counts afresh from there.
        assert_eq!(watchdog.looks(at(1250), at(240), &watch), None);
        // The watchdog itself late by more than twice the cheep: the
        // machine stood still, and the silence counts from its return.
        let mut stood = Watchdog::new(start);
        assert_eq!(stood.looks(at(5000), at(0), &watch), None);
        assert_eq!(stood.looks(at(5250), at(0), &watch), None);
        assert_eq!(stood.looks(at(5500), at(0), &watch), None);
        assert_eq!(
            stood.looks(at(5760), at(0), &watch),
            Some(Duration::from_millis(760))
        );
    }

    /// A scheduler that keeps what it was asked to set: no test holds
    /// `CAP_SYS_NICE`.
    #[derive(Debug, Default)]
    struct Kept(Mutex<Vec<(Pid, Scheduling)>>);

    impl Scheduler for Kept {
        fn get(&self, _: Pid) -> Result<Scheduling, Errno> {
            Ok(ORDINARY)
        }

        fn set(&self, thread: Pid, scheduling: Scheduling) -> Result<(), Errno> {
            self.0.lock().expect("the list").push((thread, scheduling));
            Ok(())
        }

        fn canary(&self) -> Result<(), Errno> {
            Ok(())
        }

        fn watchdog(&self) -> Result<(), Errno> {
            Ok(())
        }
    }

    /// How often the watchdog of the test that counts them read its clock,
    /// each read told to the test, waiting for the next.
    static LOOKS: (Mutex<u64>, Condvar) = (Mutex::new(0), Condvar::new());

    /// The machine's clock, each read of it counted and told
    /// ([`LOOKS`]). The watchdog reads it as it starts, and at each look
    /// before anything else: a read says the look before it is done.
    fn counted() -> Instant {
        let (looks, looked) = &LOOKS;
        *looks.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        looked.notify_all();
        Instant::now()
    }

    /// What `found` finds in `guard`, looked at now and again after each
    /// look of the watchdog that reads [`counted`], until it finds
    /// something or [`Timeout::Answer`] has passed: then the test fails,
    /// saying that the canary was never `what`.
    fn looked_until<T>(guard: &Mutex<Guard>, what: &str, found: impl Fn(&Guard) -> Option<T>) -> T {
        let until = Instant::now() + Timeout::Answer.duration();
        let (looks, looked) = &LOOKS;
        loop {
            let seen = *looks.lock().expect("the looks");
            if let Some(found) = found(&guard.lock().expect("the guard")) {
                return found;
            }
            assert!(Instant::now() < until, "never {what}");
            let (later, waited) = atomos_testkit::waited::notified(
                looked,
                looks.lock().expect("the looks"),
                Timeout::Answer,
                |looks| *looks == seen,
            )
            .expect("the looks");
            drop(later);
            assert!(!waited.timed_out(), "never {what}");
        }
    }

    #[test]
    fn a_canary_that_stays_unheard_is_said_once_and_its_refusal_made_longer() {
        // A song never cheeped after its start: the watchdog finds the
        // canary starved again and again. The first demotes the thread
        // held -- this one -- and begins the refusal, said; each later one
        // makes the refusal longer, said no more.
        let thread = crate::grant::thread_of(u64::from(
            atomos_syscall::thread::gettid()
                .expect("this thread")
                .as_raw_nonzero()
                .get()
                .cast_unsigned(),
        ))
        .expect("a thread");
        let named =
            atomos_syscall::process::pidfd_open(thread, PidfdFlags::THREAD).expect("a pidfd");
        let mut guard = Guard::new(Threads::default());
        guard
            .sound_servers
            .keep(1000, thread.as_raw_nonzero().get().cast_unsigned(), named);
        let guard = Mutex::new(guard);
        let song = Song::new(Instant::now());
        let watch = Watch {
            cheep: CHEEP / 25,
            starved: STARVED / 25,
            refuse: REFUSE,
        };
        let kept = Kept::default();
        let mut written = Vec::new();
        {
            let journal = Journal::new(&mut written);
            let (stop, stops) = mpsc::channel::<()>();
            std::thread::scope(|scope| {
                let (kept, song, guard, watch, journal) = (&kept, &song, &guard, &watch, &journal);
                scope.spawn(move || {
                    watch_over((kept, counted), song, guard, watch, journal, &stops);
                });
                // Refused, then refused longer.
                let first = looked_until(guard, "found starved", |guard| guard.refused_until);
                looked_until(guard, "found starved again", |guard| {
                    guard.refused_until.filter(|until| *until != first)
                });
                drop(stop);
            });
        }
        assert_eq!(*kept.0.lock().expect("the list"), [(thread, ORDINARY)]);
        let written = String::from_utf8(written).expect("text");
        assert_eq!(written.lines().count(), 1, "{written}");
        assert!(
            written.starts_with("<4>atomos-realtime: the canary went unheard for ")
                && written.contains(&format!(
                    "demoted to SCHED_OTHER thread {} of user 1000;",
                    thread.as_raw_nonzero()
                )),
            "{written}"
        );
    }

    #[test]
    fn a_song_says_when_it_was_last_heard() {
        let start = Instant::now();
        let song = Song::new(start);
        assert_eq!(song.heard(), start);
        let later = start + CHEEP;
        song.cheep(later);
        assert_eq!(song.heard(), later);
        // A time before its start is heard as its start.
        song.cheep(start.checked_sub(CHEEP).unwrap_or(start));
        assert_eq!(song.heard(), start);
    }

    #[test]
    fn grants_are_refused_until_the_refusal_ends() {
        let mut guard = Guard::new(Threads::default());
        let now = Instant::now();
        assert_eq!(guard.refusing(now), None);
        guard.refused_until = Some(now + Duration::from_secs(5));
        assert_eq!(guard.refusing(now), Some(Duration::from_secs(5)));
        assert_eq!(guard.refusing(now + Duration::from_secs(5)), None);
    }

    #[test]
    fn a_demotion_is_said_once_with_each_thread_that_could_not_be_demoted() {
        let mut written = Vec::new();
        {
            let journal = Journal::new(&mut written);
            let demoted = [
                Demoted {
                    uid: 1000,
                    thread: 7,
                    outcome: Ok(true),
                },
                Demoted {
                    uid: 1000,
                    thread: 8,
                    outcome: Ok(false),
                },
                Demoted {
                    uid: 1001,
                    thread: 9,
                    outcome: Err(Refusal::Gone),
                },
            ];
            report(
                &journal,
                Duration::from_millis(812),
                &demoted,
                Duration::from_secs(300),
            );
            report(
                &journal,
                Duration::from_millis(760),
                &[],
                Duration::from_secs(300),
            );
        }
        assert_eq!(
            String::from_utf8(written).expect("text"),
            "<4>atomos-realtime: the canary went unheard for 812 ms: demoted to SCHED_OTHER \
             thread 7 of user 1000; realtime scheduling is refused for 300 s\n\
             <3>atomos-realtime: thread 9 of user 1001 could not be demoted: the caller or its \
             thread ended while it was judged\n\
             <4>atomos-realtime: the canary went unheard for 760 ms: no thread granted ran to \
             demote; realtime scheduling is refused for 300 s\n"
        );
    }

    #[test]
    fn why_nothing_guards_the_grants_is_said() {
        let refused = std::io::Error::from_raw_os_error(Errno::ACCESS.raw_os_error());
        assert_eq!(
            atomos_error::said(&Unguarded::Canary(Errno::ACCESS)),
            format!("the canary could not be set to nice -20: {refused}")
        );
        let refused = std::io::Error::from_raw_os_error(Errno::PERM.raw_os_error());
        assert_eq!(
            atomos_error::said(&Unguarded::Watchdog(Errno::PERM)),
            format!("the watchdog could not be set to SCHED_FIFO at priority 21: {refused}")
        );
    }
}

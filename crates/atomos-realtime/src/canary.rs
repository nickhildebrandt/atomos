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
//!
//! **The canary and the watchdog share no lock.** The canary takes
//! nothing but its own wait's lock; the watchdog takes its own and the
//! guard's. Were one lock both took, a canary preempted while it held it
//! -- as realtime threads take its processor -- would keep the watchdog
//! from looking, which std's locks, inheriting no priority, would not
//! mend: the watchdog would look late, take its own lateness for a machine
//! that stood still, and count the silence afresh. The canary's song is
//! one atomic word, and so is the duty's shift (`Duty`).
//!
//! **On duty only while there is something to guard** (`Duty`). Both
//! threads are started with the service and set their scheduling then, so
//! that a service that cannot guard says so as it starts; then each waits
//! on a condition of its own, which no timer wakes, until a grant is held.
//! The grant that holds a thread puts them on duty, under the guard's lock,
//! and rings them once it has let that lock go; the watchdog, at a look
//! that finds no thread held running -- each one's pidfd asked at the look
//! it makes anyway, which wakes nothing of its own -- and no refusal under
//! way, takes them off it, under the same lock, so that no grant comes
//! between. Off duty neither thread wakes; the thread that answers waits on
//! the bus. What is given up is nothing the canary could act on: it sees
//! starvation by any realtime thread, the kernel's and other services'
//! among them, but its remedy reaches only the threads granted, and a
//! refusal of grants. With none held there is nothing to demote; and the
//! next grant puts it on duty again, so that starvation which goes on is
//! found at the watchdog's first look past [`STARVED`] of silence after
//! that grant, and the grant demoted and refused, as any is. Nor is a
//! starvation with nothing held said any more: the warning "no thread
//! granted ran to demote" was the machine's one word of realtime
//! starvation no grant caused, which is the node's health readout's to say
//! (roadmap M7.80), not a canary's that polls at rest. While a thread is
//! held, and through a refusal, its watch is the same as ever.

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use atomos_journal::Priority;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::message::realtime::{REALTIME_NOT_DEMOTED, REALTIME_STARVATION};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

use crate::caller::Asker;
use crate::grant::{self, CANARY_NICE, MOST_PRIORITY, ORDINARY, Scheduler};
use crate::held::{Held, Threads};
use crate::service::{Shared, THREAD, USER};

/// The field of a [`REALTIME_STARVATION`] entry that says how long the
/// canary went unheard, in milliseconds.
pub const UNHEARD: FieldName = FieldName::new("ATOMOS_REALTIME_UNHEARD_MS");

/// How often the canary cheeps, and the watchdog looks.
pub const CHEEP: Duration = Duration::from_millis(250);

/// How long the canary may go unheard before the threads granted are
/// demoted.
pub const STARVED: Duration = Duration::from_millis(750);

/// How long grants are refused once they were demoted, RealtimeKit's.
pub const REFUSE: Duration = Duration::from_secs(300);

/// How the journal's warning of a starvation found begins, after the
/// program's name, and what each refusal during it says why with: the
/// words a reader of the journal finds a starvation by.
pub const UNHEARD_WORDS: &str = "the canary went unheard";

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

atomos_error::error! {
    /// Why nothing guards the grants: the canary or its watchdog could not be
    /// scheduled as they must be, and no thread is granted.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unguarded {
        /// The canary's nice value could not be set.
        #[error("the canary could not be set to nice {CANARY_NICE}")]
        Canary(#[source] Errno),
        /// The watchdog's realtime scheduling could not be set.
        #[error("the watchdog could not be set to SCHED_FIFO at priority {}", MOST_PRIORITY + 1)]
        Watchdog(#[source] Errno),
    }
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

    /// Whether there is something to watch at `now`: a thread held that
    /// runs -- those that ended are let go -- or a refusal under way, which
    /// a starvation that goes on makes longer.
    fn watched(&mut self, now: Instant) -> bool {
        let compositors = self.compositors.holds();
        let sound_servers = self.sound_servers.holds();
        compositors || sound_servers || self.refusing(now).is_some()
    }
}

/// `guard` locked; a lock whose holder panicked is taken as it is, as no
/// holder leaves it half changed.
pub(crate) fn locked(guard: &Mutex<Guard>) -> MutexGuard<'_, Guard> {
    guard.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The shift's bit of a duty under way, from a grant held until a look
/// finds nothing to watch.
const ON: u8 = 1;

/// The shift's bit of the service's end, which ends both threads.
const ENDED: u8 = 2;

/// Which of the two threads waits on its [`Duty`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Watcher {
    /// The canary, at the top of ordinary scheduling.
    Canary,
    /// Its watchdog, realtime above every grant.
    Watchdog,
}

/// A thread's own wait: a lock that guards nothing but the wait, and the
/// condition rung on it.
#[derive(Debug, Default)]
struct Bell {
    lock: Mutex<()>,
    rung: Condvar,
}

impl Bell {
    /// The lock, as [`locked`] takes a lock.
    fn held(&self) -> MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every wait on it told to look at the shift again: rung under its
    /// lock, so that a waiter that read the shift before it changed is
    /// waiting by then, and is woken.
    fn ring(&self) {
        let _held = self.held();
        self.rung.notify_all();
    }
}

/// When the canary and its watchdog are on duty: put on it by the grant
/// that holds a thread, taken off it by the watchdog where nothing is to be
/// watched (both under [`Guard`]'s lock), and ended with the service.
///
/// **The canary and the watchdog share no lock.** The shift is one atomic
/// word; each thread waits on a [`Bell`] of its own, which the other never
/// takes. A canary starved while it holds its own lock keeps nobody from
/// it but those who ring it -- the grant, which rings once it has let the
/// guard's lock go, and the service's end -- never the watchdog, which
/// looks and demotes on its own lock and the guard's alone.
#[derive(Debug, Default)]
pub(crate) struct Duty {
    shift: AtomicU8,
    canary: Bell,
    watchdog: Bell,
}

impl Duty {
    /// `watcher`'s own bell.
    const fn bell(&self, watcher: Watcher) -> &Bell {
        match watcher {
            Watcher::Canary => &self.canary,
            Watcher::Watchdog => &self.watchdog,
        }
    }

    /// The canary and its watchdog put on duty: whether they were off it,
    /// so that the caller rings them ([`Duty::ring`]) once it holds no lock.
    pub(crate) fn begin(&self) -> bool {
        // Ordering: AcqRel -- pairs with the shift's Acquire loads in `on_duty` and
        // `ended`, and with its other changes; the shift is all that passes
        // between the threads -- what a grant holds passes under the guard's
        // lock -- and each change reads the shift before it.
        self.shift.fetch_or(ON, Ordering::AcqRel) & ON == 0
    }

    /// Both threads told the shift changed.
    pub(crate) fn ring(&self) {
        self.canary.ring();
        self.watchdog.ring();
    }

    /// The canary and its watchdog off duty, each once its current wait
    /// ends. The watchdog's own bell is rung, which the watchdog alone
    /// waits on; the canary's is never taken here.
    fn rest(&self) {
        // Ordering: AcqRel -- as in `begin`: pairs with the shift's Acquire loads
        // and its other changes, the shift all that passes.
        self.shift.fetch_and(!ON, Ordering::AcqRel);
        self.watchdog.ring();
    }

    /// The service ended: both threads end as soon as they wait.
    fn end(&self) {
        // Ordering: AcqRel -- as in `begin`: pairs with the shift's Acquire loads
        // and its other changes, the shift all that passes.
        self.shift.fetch_or(ENDED, Ordering::AcqRel);
        self.ring();
    }

    /// Whether the service has ended.
    fn ended(&self) -> bool {
        // Ordering: Acquire -- pairs with the AcqRel change in `end`; only the
        // shift's own value passes.
        self.shift.load(Ordering::Acquire) & ENDED != 0
    }

    /// Waits, as `watcher`, while off duty: whether the service goes on.
    fn on_duty(&self, watcher: Watcher) -> bool {
        let bell = self.bell(watcher);
        // Ordering: Acquire -- pairs with the AcqRel changes in `begin` and `end`;
        // only the shift's own value passes.
        let _held = bell
            .rung
            .wait_while(bell.held(), |()| self.shift.load(Ordering::Acquire) == 0)
            .unwrap_or_else(PoisonError::into_inner);
        !self.ended()
    }

    /// Waits, as `watcher`, `span`, or until the service ends: whether it
    /// goes on.
    fn waited(&self, watcher: Watcher, span: Duration) -> bool {
        let bell = self.bell(watcher);
        let _held = bell
            .rung
            .wait_timeout_while(bell.held(), span, |()| !self.ended())
            .unwrap_or_else(PoisonError::into_inner);
        !self.ended()
    }
}

/// Ends its [`Duty`] as it is dropped: the service's threads end however
/// the service does.
pub(crate) struct Ending<'a>(pub(crate) &'a Duty);

impl Drop for Ending<'_> {
    fn drop(&mut self) {
        self.0.end();
    }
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
fn report(journal: &Shared<'_>, unheard: Duration, demoted: &[Demoted], refuse: Duration) {
    let lowered: Vec<&Demoted> = demoted
        .iter()
        .filter(|demoted| matches!(demoted.outcome, Ok(true)))
        .collect();
    let what = if lowered.is_empty() {
        "no thread granted ran to demote".to_owned()
    } else {
        let named: Vec<String> = lowered
            .iter()
            .map(|demoted| format!("thread {} of user {}", demoted.thread, demoted.uid))
            .collect();
        format!("demoted to SCHED_OTHER {}", named.join(", "))
    };
    let threads: Vec<String> = lowered
        .iter()
        .map(|demoted| demoted.thread.to_string())
        .collect();
    let unheard_ms = unheard.as_millis().to_string();
    let mut fields = vec![(UNHEARD, unheard_ms.as_str())];
    fields.extend(threads.iter().map(|thread| (THREAD, thread.as_str())));
    let text = format!(
        "{UNHEARD_WORDS} for {unheard_ms} ms: {what}; realtime scheduling is refused for {} s",
        refuse.as_secs()
    );
    journal
        .locked()
        .record(&Entry::new(Priority::Warning, &REALTIME_STARVATION, &text).with(&fields));
    for (demoted, why) in demoted
        .iter()
        .filter_map(|demoted| demoted.outcome.as_ref().err().map(|why| (demoted, why)))
    {
        let (thread, user) = (demoted.thread.to_string(), demoted.uid.to_string());
        journal.locked().record(
            &Entry::new(
                Priority::Error,
                &REALTIME_NOT_DEMOTED,
                &format!(
                    "thread {thread} of user {user} could not be demoted: {}",
                    atomos_error::said(why)
                ),
            )
            .with(&[(THREAD, thread.as_str()), (USER, user.as_str())]),
        );
    }
}

/// The canary: while `duty` holds it on, cheeps into `song` every `cheep`,
/// at the time `clock` says -- the first as it comes on duty -- until the
/// service ends.
pub(crate) fn sing(song: &Song, cheep: Duration, clock: fn() -> Instant, duty: &Duty) {
    while duty.on_duty(Watcher::Canary) {
        song.cheep(clock());
        if !duty.waited(Watcher::Canary, cheep) {
            break;
        }
    }
}

/// The watchdog: while `duty` holds it on, looks at `song` as `watch`
/// says, at the time `clock` says, and demotes every thread `guard` holds
/// by `scheduler` where the canary starved, said to `journal` where the
/// refusal begins; takes itself and the canary off duty at a look that
/// finds nothing to watch; until the service ends.
pub(crate) fn watch(
    (scheduler, clock): (&dyn Scheduler, fn() -> Instant),
    song: &Song,
    (guard, duty): (&Mutex<Guard>, &Duty),
    watch: &Watch,
    journal: &Shared<'_>,
) {
    while duty.on_duty(Watcher::Watchdog) {
        // The canary's silence counts from the duty's start: a song from
        // an earlier duty is no silence of this one's.
        let mut watchdog = Watchdog::new(clock());
        let mut watched = true;
        while watched && duty.waited(Watcher::Watchdog, watch.cheep) {
            let now = clock();
            let unheard = watchdog.looks(now, song.heard(), watch);
            let starved = {
                let mut guard = locked(guard);
                let starved = unheard.map(|unheard| {
                    let begun = guard.refusing(now).is_none();
                    (
                        unheard,
                        begun,
                        demote(scheduler, &mut guard, now, watch.refuse),
                    )
                });
                watched = guard.watched(now);
                if !watched {
                    duty.rest();
                }
                starved
            };
            // Starved still while refusing: the refusal is longer, and said
            // once, as it began.
            if let Some((unheard, true, demoted)) = starved {
                report(journal, unheard, &demoted, watch.refuse);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::sync::atomic::Ordering;
    use std::sync::{Condvar, Mutex, PoisonError, mpsc};
    use std::time::{Duration, Instant};

    use atomos_journal::entry::FieldName;
    use atomos_journal::message::realtime::{REALTIME_NOT_DEMOTED, REALTIME_STARVATION};
    use atomos_journal::{Priority, Recorded, Recording};
    use atomos_syscall::process::{PidfdFlags, Scheduling};
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Pid;
    use atomos_testkit::timeout::Timeout;

    use super::{
        CHEEP, Demoted, Duty, Ending, Guard, ON, ORDINARY, REFUSE, STARVED, Scheduler, Song,
        UNHEARD, Unguarded, Watch, Watchdog, Watcher, report, sing, watch as watch_over,
    };
    use crate::grant::Refusal;
    use crate::held::Threads;
    use crate::service::{Shared, THREAD, USER};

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

    /// This thread, and a pidfd of it.
    fn this_thread() -> (Pid, OwnedFd) {
        let thread = atomos_syscall::thread::gettid().expect("this thread");
        let named =
            atomos_syscall::process::pidfd_open(thread, PidfdFlags::THREAD).expect("a pidfd");
        (thread, named)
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
            let left = until.saturating_duration_since(Instant::now());
            let (later, waited) = looked
                .wait_timeout_while(looks.lock().expect("the looks"), left, |looks| {
                    *looks == seen
                })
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
        let (thread, named) = this_thread();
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
        let duty = Duty::default();
        duty.begin();
        let mut written = Recording::default();
        {
            let journal = Shared::new(&mut written);
            std::thread::scope(|scope| {
                let _ending = Ending(&duty);
                let (kept, song, guard, watch, journal) = (&kept, &song, &guard, &watch, &journal);
                let duty = &duty;
                scope.spawn(move || {
                    watch_over((kept, counted), song, (guard, duty), watch, journal);
                });
                // Refused, then refused longer.
                let first = looked_until(guard, "found starved", |guard| guard.refused_until);
                looked_until(guard, "found starved again", |guard| {
                    guard.refused_until.filter(|until| *until != first)
                });
            });
        }
        assert_eq!(*kept.0.lock().expect("the list"), [(thread, ORDINARY)]);
        assert_eq!(written.said(), [REALTIME_STARVATION.name], "{written:?}");
        let said = &written.entries[0];
        assert_eq!(said.priority, Priority::Warning);
        assert_eq!(
            values(said, &THREAD),
            [thread.as_raw_nonzero().to_string()],
            "{said:?}"
        );
        assert_eq!(values(said, &UNHEARD).len(), 1, "{said:?}");
    }

    /// The values of the field `name` of `entry`, in order.
    fn values(entry: &Recorded, name: &FieldName) -> Vec<String> {
        entry
            .fields
            .iter()
            .filter(|(field, _)| field == name.word())
            .map(|(_, value)| value.clone())
            .collect()
    }

    #[test]
    fn something_is_watched_while_a_thread_held_runs_or_a_refusal_is_under_way() {
        let mut guard = Guard::new(Threads::default());
        let now = Instant::now();
        assert!(!guard.watched(now));
        // A thread held that runs, this one, by either asker.
        let (thread, named) = this_thread();
        let number = thread.as_raw_nonzero().get().cast_unsigned();
        guard
            .compositors
            .keep(1000, number, named.try_clone().expect("a copy"));
        assert!(guard.watched(now));
        assert_eq!(guard.compositors.taken().len(), 1);
        assert!(!guard.watched(now));
        guard.sound_servers.keep(1000, number, named);
        assert!(guard.watched(now));
        assert_eq!(guard.sound_servers.taken().len(), 1);
        // A refusal under way, nothing held: watched until it ends.
        guard.refused_until = Some(now + Duration::from_secs(5));
        assert!(guard.watched(now));
        assert!(!guard.watched(now + Duration::from_secs(5)));
    }

    #[test]
    fn a_duty_begins_rests_and_ends_and_each_wait_says_whether_the_service_goes_on() {
        let duty = Duty::default();
        std::thread::scope(|scope| {
            let _ending = Ending(&duty);
            // A wait for the duty is answered once it begins and is rung.
            // (That it waits until then, with no timer, the kernel says of
            // the service's threads: tests/service.rs.)
            let (told, heard) = mpsc::channel();
            let waiting = told.clone();
            let duty = &duty;
            scope.spawn(move || {
                waiting.send(duty.on_duty(Watcher::Canary)).expect("told");
            });
            assert!(duty.begin());
            duty.ring();
            assert_eq!(heard.recv_timeout(Timeout::Answer.duration()), Ok(true));
            // Begun again, it was on: a wait for it is answered at once, by
            // either thread, and a span waited says the service goes on.
            assert!(!duty.begin());
            assert!(duty.on_duty(Watcher::Canary) && duty.on_duty(Watcher::Watchdog));
            assert!(duty.waited(Watcher::Watchdog, Duration::ZERO));
            // Rested, a wait for it is answered once the service ends, and
            // says so; then every wait says it at once, however long.
            duty.rest();
            scope.spawn(move || {
                told.send(duty.on_duty(Watcher::Watchdog)).expect("told");
            });
            duty.end();
            assert_eq!(heard.recv_timeout(Timeout::Answer.duration()), Ok(false));
            assert!(!duty.on_duty(Watcher::Canary));
            assert!(!duty.waited(Watcher::Canary, Timeout::Answer.duration()));
        });
    }

    #[test]
    fn the_watchdog_takes_both_off_duty_at_a_look_that_finds_nothing_to_watch() {
        // On duty with nothing held and nothing refused: a look of the
        // watchdog's takes both off duty, rung on its own bell.
        let guard = Mutex::new(Guard::new(Threads::default()));
        let song = Song::new(Instant::now());
        let duty = Duty::default();
        let watch = Watch {
            cheep: CHEEP / 25,
            ..Watch::default()
        };
        let kept = Kept::default();
        let mut written = Recording::default();
        {
            let journal = Shared::new(&mut written);
            std::thread::scope(|scope| {
                let _ending = Ending(&duty);
                let (kept, song, guard, duty, watch, journal) =
                    (&kept, &song, &guard, &duty, &watch, &journal);
                scope.spawn(move || {
                    watch_over((kept, Instant::now), song, (guard, duty), watch, journal);
                });
                scope.spawn(move || sing(song, watch.cheep, Instant::now, duty));
                assert!(duty.begin());
                duty.ring();
                let bell = &duty.watchdog;
                let (_held, waited) = bell
                    .rung
                    .wait_timeout_while(bell.held(), Timeout::Answer.duration(), |()| {
                        // Ordering: Acquire -- pairs with `Duty::rest`'s AcqRel: the duty is seen
                        // off it only after all it did on duty.
                        duty.shift.load(Ordering::Acquire) & ON != 0
                    })
                    .expect("the watchdog's bell");
                assert!(!waited.timed_out(), "never taken off duty");
                // Ordering: Acquire -- as the wait's: pairs with `Duty::rest`'s AcqRel.
                assert_eq!(duty.shift.load(Ordering::Acquire), 0);
            });
        }
    }

    /// A scheduler that tells each scheduling it was asked to set.
    #[derive(Debug)]
    struct Telling(Mutex<mpsc::Sender<(Pid, Scheduling)>>);

    impl Scheduler for Telling {
        fn get(&self, _: Pid) -> Result<Scheduling, Errno> {
            Ok(ORDINARY)
        }

        fn set(&self, thread: Pid, scheduling: Scheduling) -> Result<(), Errno> {
            let _ = self
                .0
                .lock()
                .expect("the teller")
                .send((thread, scheduling));
            Ok(())
        }

        fn canary(&self) -> Result<(), Errno> {
            Ok(())
        }

        fn watchdog(&self) -> Result<(), Errno> {
            Ok(())
        }
    }

    #[test]
    fn the_watchdog_finds_the_canary_starved_while_the_canary_s_side_is_locked() {
        // A canary starved with its own lock held -- preempted inside its
        // wait's lock -- keeps the watchdog from nothing: held here for
        // the whole look, the watchdog finds the silence and demotes the
        // thread held, this one, as it would with the canary's side free.
        let (thread, named) = this_thread();
        let mut guard = Guard::new(Threads::default());
        guard
            .sound_servers
            .keep(1000, thread.as_raw_nonzero().get().cast_unsigned(), named);
        let guard = Mutex::new(guard);
        let song = Song::new(Instant::now());
        let duty = Duty::default();
        let watch = Watch {
            cheep: CHEEP / 25,
            starved: STARVED / 25,
            refuse: REFUSE,
        };
        let (told, demotions) = mpsc::channel();
        let telling = Telling(Mutex::new(told));
        let mut written = Recording::default();
        {
            let journal = Shared::new(&mut written);
            std::thread::scope(|scope| {
                let _ending = Ending(&duty);
                assert!(duty.begin());
                let canary_side = duty.canary.held();
                let (telling, song, guard, duty, watch, journal) =
                    (&telling, &song, &guard, &duty, &watch, &journal);
                scope.spawn(move || {
                    watch_over((telling, Instant::now), song, (guard, duty), watch, journal);
                });
                let demoted = demotions.recv_timeout(Timeout::Answer.duration());
                // Let go before the end rings the canary's bell.
                drop(canary_side);
                assert_eq!(demoted, Ok((thread, ORDINARY)));
            });
        }
        assert_eq!(written.said()[0], REALTIME_STARVATION.name, "{written:?}");
        assert_eq!(written.entries[0].priority, Priority::Warning);
    }

    /// Where the clock of
    /// [`the_canary_cheeps_as_it_comes_on_duty_not_a_cheep_later`] tells
    /// each time it is read.
    static CHEEPED: Mutex<Option<mpsc::Sender<Instant>>> = Mutex::new(None);

    /// The machine's clock, telling [`CHEEPED`] each time it is read.
    fn telling_cheeps() -> Instant {
        let now = Instant::now();
        if let Some(told) = CHEEPED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            let _ = told.send(now);
        }
        now
    }

    #[test]
    fn the_canary_cheeps_as_it_comes_on_duty_not_a_cheep_later() {
        // A cheep no test reaches: the canary's first cheep comes as its
        // duty begins, or not within the test at all.
        let song = Song::new(Instant::now());
        let duty = Duty::default();
        let (told, cheeps) = mpsc::channel();
        *CHEEPED.lock().expect("the cheeps") = Some(told);
        let cheeped = std::thread::scope(|scope| {
            let _ending = Ending(&duty);
            let (song, duty) = (&song, &duty);
            scope.spawn(move || sing(song, Duration::from_secs(3600), telling_cheeps, duty));
            assert!(duty.begin());
            duty.ring();
            cheeps.recv_timeout(Timeout::Answer.duration())
        });
        *CHEEPED.lock().expect("the cheeps") = None;
        let cheeped = cheeped.expect("a cheep as the duty began");
        // The canary's song says it, once the canary has ended.
        assert_eq!(song.heard(), cheeped);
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
        let mut written = Recording::default();
        {
            let journal = Shared::new(&mut written);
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
            written.said(),
            [
                REALTIME_STARVATION.name,
                REALTIME_NOT_DEMOTED.name,
                REALTIME_STARVATION.name
            ]
        );
        let [first, failed, second] = written.entries.as_slice() else {
            panic!("three entries: {written:?}");
        };
        // The thread demoted named, the one that needed none not, the one
        // that failed said apart.
        assert_eq!(first.priority, Priority::Warning);
        assert_eq!(values(first, &UNHEARD), ["812"]);
        assert_eq!(values(first, &THREAD), ["7"]);
        assert_eq!(failed.priority, Priority::Error);
        assert_eq!(values(failed, &THREAD), ["9"]);
        assert_eq!(values(failed, &USER), ["1001"]);
        assert_eq!(values(second, &UNHEARD), ["760"]);
        assert!(values(second, &THREAD).is_empty(), "{second:?}");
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

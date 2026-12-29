// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The deadline of one client's dispatch: a thread of its own that shuts
//! the client's socket for reading once a dispatch has used
//! [`crate::quota::DISPATCH_TIME`] of the processor.
//!
//! The protocol's backend reads a client until its socket is empty
//! (`atomos_wayland_server::Display::dispatch_client`), so a client that
//! writes faster than the compositor handles -- a loop of any request, even
//! one the backend answers itself, such as `wl_display.get_registry` --
//! holds the compositor's one thread for as long as it writes, and every
//! other client's frames stop. Nothing on that thread can end the read: it
//! is the backend's loop. A second thread can. It shuts the socket's read
//! side (`shutdown(2)`) on a duplicate of the client's descriptor, and
//! reads through the duplicate what the client had queued -- up to the
//! socket's buffer, some 200 KiB, thousands of requests -- and discards it,
//! the kernel closing the descriptors sent with it. The backend then reads
//! the end of the file at once and disconnects the client, having handled
//! no more than what its own buffer already held, 4 KiB
//! (`atomos_wayland_server::bounds::INCOMING_BYTES`); the client's next
//! write fails with `EPIPE`. libwayland reads a client once per wake-up
//! and has no such loop; the bound belongs in the backend's own read, now
//! that the backend is atomos's (roadmap M22.5) -- still open -- and this
//! thread goes then.
//!
//! The deadline counts the processor time the dispatching thread used, as
//! the kernel keeps it for that thread (`clock_gettime(2)` of the thread's
//! clock), and not the time that passed: a compositor that the machine's
//! load or a stop under a debugger kept waiting has used none of a
//! client's budget. The thread's clock counts more than the thread's own
//! work, though: what the machine took while the thread was on its
//! processor -- memory stalls, the hypervisor's and the interrupts' time
//! ([`super::machine`]). So the clock alone decides only that a dispatch
//! is near its end: once it read the budget less
//! [`crate::quota::JUDGED_TIME`], the thread samples what the machine took
//! and from then on counts the dispatch's own time, the clock less the
//! machine's share; the socket is shut once that reaches
//! [`crate::quota::JUDGED_TIME`]. Where the machine takes nothing the shut
//! comes at the budget, as the clock alone would have it; where the
//! machine took the dispatch's time -- a client's two small requests read
//! 286 ms on a thrashing machine, 250 ms of it the kernel's reclaim -- the
//! dispatch ends by itself long before its own time comes near.
//!
//! The deadline watches more than the client's requests: the display runs
//! the clean-up -- the objects the compositor was done with, and those of
//! a client its dispatch ended -- at the end of a dispatch, on the same
//! thread and within the same call
//! (`atomos_wayland_server::Display::dispatch_client`), work that is no
//! client's ([`super::account`]). The first handler of that clean-up
//! releases the dispatch ([`Dispatch::release`]):
//! what the client dispatched is charged ends there, and its socket is
//! never shut for the time after. A call that is only such a clean-up is
//! watched without a client to charge ([`Deadline::watch`]).
//!
//! The thread also tells the dispatching thread when to keep the call's
//! account ([`super::account`]): once the call used
//! [`crate::quota::ACCOUNTED_TIME`], it sets the call's [`Mark`] to the
//! clock it read, where the account begins, which every handler reads
//! before it reads a clock.
//!
//! The thread looks when the account could at the earliest be due or the
//! budget near, and again as long as either is ahead, at least a
//! sixteenth of the budget apart, so that it makes no more than sixteen
//! reads of the clock a budget while the compositor stands still, and,
//! once it judges, a sample of the machine with each. On a machine that
//! takes nothing a dispatch therefore holds the compositor for at most
//! the budget, an eighth more -- a sixteenth late to judge, a sixteenth
//! late to shut -- and the requests of one backend buffer, 4 KiB of them:
//! of a request that costs the compositor a copy,
//! `wl_surface.set_opaque_region` of a region of 1,024 rectangles, at most
//! 341 more, each 12 bytes.
//!
//! The thread is woken by nothing but its alarm, one timer of the
//! monotonic clock (`timerfd_create(2)`), always at the armed call's next
//! look -- whichever of its account and its budget is due first. Arming
//! sets it to the call's first look, and disarming takes it back: a call
//! that ends before its account could be due -- every dispatch of a client
//! that keeps to the protocol -- never wakes the thread at all, and the
//! compositor's process wakes for its clients' requests alone (block
//! restwakes: the thread had been woken at each dispatch and again a
//! moment after it, two of the session's wakeups for every request a
//! client made at an untouched desktop). The thread sets the alarm again
//! for each later look, and leaves it off once nothing is left to look
//! for. Arming asks the kernel for the dispatching thread's number, reads
//! its clock and sets the alarm, and disarming takes the alarm back and
//! reads the clock again, for the processor time the call used: five
//! system calls for each client dispatched with something to read.
//! Arming, releasing and disarming take a lock the thread holds only to
//! look, to sample the machine, to set its alarm, and to shut and drain a
//! socket; the alarm is set and taken back only under it, so that it is
//! always the armed call's next look, or off with nothing to look for --
//! until the deadline is dropped, which sets it to go off at once and end
//! the thread.
//!
//! The thread's clock is read through a [`ProcessorClock`]: the kernel's,
//! [`ThreadClocks`], in the compositor. A test hands the clients one of its
//! own ([`super::Clients::on`]), which moves only by what its requests
//! cost: the kernel's counts, besides the steal and the stalls the machine
//! measures, the interrupts handled on the thread's processor, which no
//! source says, and on a kernel without `CONFIG_PARAVIRT_TIME_ACCOUNTING`
//! the hypervisor's time where `/proc/stat` says no steal, as a Hyper-V
//! guest's does. A stall of 100 ms the kernel charged to the thread inside
//! a test's burst of 150 ms ended its client by this deadline (M0.434).

use std::cell::Cell;
use std::io::Read as _;
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_syscall::time::{
    self, ClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

use super::Judged;
use super::machine::{Machine, Observation};
use crate::access::ClientAccess;
use crate::locking::locked;

/// A clock of the processor time a thread used: what a dispatch's
/// deadline counts, and what the clients' windows add up.
pub trait ProcessorClock: std::fmt::Debug + Send + Sync {
    /// The processor time the thread whose clock is `clock` used.
    ///
    /// # Errors
    ///
    /// What the clock answered where it could not be read: the kernel's of
    /// a thread that ended.
    fn used(&self, clock: ClockId) -> Result<Duration, Errno>;
}

/// The kernel's clock of each thread, `CLOCK_THREAD_CPUTIME_ID` as
/// `clock_gettime(2)` reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ThreadClocks;

impl ProcessorClock for ThreadClocks {
    fn used(&self, clock: ClockId) -> Result<Duration, Errno> {
        used(clock)
    }
}

/// A dispatch's deadline, kept by a thread of its own: the thread ends,
/// and is joined, as the deadline is dropped.
#[derive(Debug)]
pub(crate) struct Deadline {
    bound: Bound,
    shared: Arc<Shared>,
    /// The deadline's thread, until it is joined.
    keeping: Option<JoinHandle<()>>,
}

/// What a dispatch may use: its budget, the last part of it judged, and
/// from where its account is kept.
#[derive(Debug, Clone, Copy)]
struct Bound {
    /// The processor time a dispatch may use.
    budget: Duration,
    /// The last part of it a dispatch must have used as its own.
    judged: Duration,
    /// The processor time a call uses before its account is kept.
    accounted: Duration,
}

impl Bound {
    /// When a call is looked at first: where its account is to begin, or
    /// its budget is near, whichever comes first.
    fn first(self) -> Duration {
        self.accounted.min(self.budget.saturating_sub(self.judged))
    }
}

/// What the compositor's thread and the deadline's share.
#[derive(Debug)]
struct Shared {
    slot: Mutex<Slot>,
    /// The thread's alarm, which it sleeps in the read of: set to the
    /// armed call's next look, off while there is nothing to look for.
    alarm: OwnedFd,
    /// Where what the machine took is read.
    machine: Arc<Machine>,
    /// The clock the dispatching thread's processor time is read on.
    processor: Arc<dyn ProcessorClock>,
}

/// The call under way, and what the deadline did about it.
#[derive(Debug, Default)]
struct Slot {
    armed: Option<Armed>,
    /// How the armed dispatch was judged, where its socket was shut.
    shut: Option<Judged>,
    stopping: bool,
}

/// A call of the backend watched, as its thread holds it: a dispatch of a
/// client's requests ([`Deadline::arm`]), or the clean-up after clients
/// gone ([`Deadline::watch`]).
#[derive(Debug)]
pub(crate) struct Dispatch {
    /// The thread that dispatches.
    pub(crate) thread: Pid,
    /// Its processor clock.
    clock: ClockId,
    /// That clock when the call began.
    began: Duration,
    /// Where the call's account begins, once it is to be kept.
    mark: Arc<Mark>,
    /// Where the deadline keeps the call.
    shared: Arc<Shared>,
    /// That clock when what the client is charged ended
    /// ([`Dispatch::release`]).
    released: Cell<Option<Duration>>,
}

/// How a call ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Disarmed {
    /// Where its socket was shut because it used its budget, how it was
    /// judged.
    pub(crate) shut: Option<Judged>,
    /// The processor time the client dispatched is charged, as the
    /// thread's clock counts it: the call's up to its release.
    pub(crate) used: Duration,
    /// The processor time of the whole call, the clean-up after its
    /// release among it.
    pub(crate) whole: Duration,
}

/// The client a dispatch is charged to: a duplicate of its socket, shut
/// for reading once the dispatch used its budget, and what the display
/// holds of it, told so first -- the words it is told as the display reads
/// the end the shut made ([`ClientAccess::shut_for_time`]).
#[derive(Debug, Clone)]
pub(crate) struct Charged {
    /// A duplicate of its socket.
    pub(crate) socket: Arc<UnixStream>,
    /// What the display holds of it.
    pub(crate) access: Arc<ClientAccess>,
}

#[cfg(test)]
impl Charged {
    /// A public client of `socket`.
    pub(crate) fn public(socket: Arc<UnixStream>) -> Self {
        Self {
            socket,
            access: Arc::new(ClientAccess::public()),
        }
    }
}

/// One call under way.
#[derive(Debug)]
struct Armed {
    /// The client charged, until the call is released.
    charged: Option<Charged>,
    /// The thread that dispatches it.
    thread: Pid,
    /// Its processor clock.
    clock: ClockId,
    /// That clock when the call began.
    began: Duration,
    /// When the thread looks at the clock next, where anything is left to
    /// look for.
    look: Option<Instant>,
    /// Once the clock neared the budget, how the dispatch is judged.
    judging: Option<Judging>,
    /// Where the call's account begins, set once it is to be kept: the
    /// dispatch's mark.
    mark: Arc<Mark>,
}

/// Where a call's account begins, on its thread's processor clock: set by
/// the deadline's thread once the call used its part of the processor, or
/// at the arming of a call accounted from its start, and read by every
/// handler before it reads a clock -- one load of one word.
#[derive(Debug)]
pub(crate) struct Mark(AtomicU64);

impl Mark {
    /// What the word holds while the account is not kept.
    const UNSET: u64 = u64::MAX;

    /// A mark at `at`, or unset.
    pub(crate) fn new(at: Option<Duration>) -> Self {
        Self(AtomicU64::new(at.map_or(Self::UNSET, Self::word)))
    }

    /// `at` as the word holds it: nanoseconds of the clock, short of the
    /// unset word -- 584 years of a thread's processor time.
    fn word(at: Duration) -> u64 {
        u64::try_from(at.as_nanos())
            .unwrap_or(Self::UNSET)
            .min(Self::UNSET - 1)
    }

    /// The account begins at `at`.
    pub(crate) fn set(&self, at: Duration) {
        // Ordering: Relaxed -- the word is all it publishes: a handler that
        // reads it reads nothing else the deadline's thread wrote before it.
        self.0.store(Self::word(at), Ordering::Relaxed);
    }

    /// Where the account begins, once it is kept.
    pub(crate) fn get(&self) -> Option<Duration> {
        // Ordering: Relaxed -- the word's own value is all that is read: nothing
        // the deadline's thread wrote before it is read on seeing it.
        match self.0.load(Ordering::Relaxed) {
            Self::UNSET => None,
            nanoseconds => Some(Duration::from_nanos(nanoseconds)),
        }
    }
}

/// A dispatch judged: from when, and what the machine took since.
#[derive(Debug)]
struct Judging {
    /// What the clock read when it neared the budget.
    from: Duration,
    /// The dispatching thread, observed from then on.
    observation: Observation,
}

impl Deadline {
    /// A deadline of `budget` of processor time, the last `judged` of
    /// which a dispatch must have used as its own, the machine's share read
    /// from `machine`, of each call's account kept once it used
    /// `accounted`, and the processor time on the kernel's clock of the
    /// dispatching thread; its thread started: the deadline its tests
    /// count, the clients counting on the clock they are given
    /// ([`Deadline::on`]).
    ///
    /// # Errors
    ///
    /// When the thread or its alarm cannot be made.
    #[cfg(test)]
    pub(crate) fn new(
        budget: Duration,
        judged: Duration,
        accounted: Duration,
        machine: Arc<Machine>,
    ) -> Result<Self, std::io::Error> {
        Self::on(budget, judged, accounted, machine, Arc::new(ThreadClocks))
    }

    /// A deadline of `budget` of processor time, the last `judged` of
    /// which a dispatch must have used as its own, the machine's share read
    /// from `machine`, of each call's account kept once it used
    /// `accounted`, and the processor time read on `processor`; its thread
    /// started.
    ///
    /// # Errors
    ///
    /// When the thread or its alarm cannot be made.
    pub(crate) fn on(
        budget: Duration,
        judged: Duration,
        accounted: Duration,
        machine: Arc<Machine>,
        processor: Arc<dyn ProcessorClock>,
    ) -> Result<Self, std::io::Error> {
        let bound = Bound {
            budget,
            judged,
            accounted,
        };
        // Blocking: the thread sleeps in the alarm's read.
        let alarm = time::timerfd_create(TimerfdClockId::Monotonic, TimerfdFlags::empty())
            .map_err(std::io::Error::from)?;
        let shared = Arc::new(Shared {
            slot: Mutex::default(),
            alarm,
            machine,
            processor,
        });
        let keeping = Arc::clone(&shared);
        let keeping = std::thread::Builder::new()
            .name("client deadline".to_owned())
            .spawn(move || keep(&keeping, bound))?;
        Ok(Self {
            bound,
            shared,
            keeping: Some(keeping),
        })
    }

    /// A dispatch, on the calling thread, of the client `charged`
    /// begins, its account kept from its start where
    /// `accounted`: what [`Deadline::disarm`] takes at its end.
    ///
    /// # Errors
    ///
    /// What the kernel answered for the calling thread's number or clock,
    /// or for the alarm's setting, none of which it is known to refuse.
    pub(crate) fn arm(&self, charged: Charged, accounted: bool) -> Result<Dispatch, Errno> {
        self.begin(Some(charged), accounted)
    }

    /// A call, on the calling thread, that destroys the objects of clients
    /// gone begins: no client is charged, and its account is kept once it
    /// used the part of the processor any call's is.
    ///
    /// # Errors
    ///
    /// As [`Deadline::arm`].
    pub(crate) fn watch(&self) -> Result<Dispatch, Errno> {
        self.begin(None, false)
    }

    /// A call begins, charged to the client `charged` where one is given.
    fn begin(&self, charged: Option<Charged>, accounted: bool) -> Result<Dispatch, Errno> {
        let thread = atomos_syscall::thread::gettid()?;
        let clock = ClockId::ThreadCpuTime(thread);
        let began = self.shared.processor.used(clock)?;
        let mark = Arc::new(Mark::new(accounted.then_some(began)));
        // A call no client is charged is released from its start.
        let released = Cell::new(charged.is_none().then_some(began));
        let first = self.bound.first();
        let look = Instant::now() + first;
        let mut slot = locked(&self.shared.slot);
        alarmed(&self.shared.alarm, Some(first))?;
        slot.armed = Some(Armed {
            charged,
            thread,
            clock,
            began,
            look: Some(look),
            judging: None,
            mark: Arc::clone(&mark),
        });
        slot.shut = None;
        Ok(Dispatch {
            thread,
            clock,
            began,
            mark,
            shared: Arc::clone(&self.shared),
            released,
        })
    }

    /// The call `dispatch` ended: how it was judged, where its socket was
    /// shut, and the processor time it used.
    pub(crate) fn disarm(&self, dispatch: &Dispatch) -> Disarmed {
        let shut = {
            let mut slot = locked(&self.shared.slot);
            slot.armed = None;
            // An alarm not taken back -- the kernel refuses no setting of
            // it -- would wake the thread once, to find nothing armed.
            let _off = alarmed(&self.shared.alarm, None);
            slot.shut.take()
        };
        // The calling thread's own clock, which it read at the arming:
        // there to be read again.
        let now = self
            .shared
            .processor
            .used(dispatch.clock)
            .unwrap_or(dispatch.began);
        let charged = dispatch.released.get().unwrap_or(now);
        Disarmed {
            shut,
            used: charged.saturating_sub(dispatch.began),
            whole: now.saturating_sub(dispatch.began),
        }
    }
}

impl Dispatch {
    /// Where the call's account begins, once it is to be kept.
    pub(crate) fn mark(&self) -> &Mark {
        &self.mark
    }

    /// The dispatching thread's processor clock, which the accounts' tests
    /// read on their own: the clients read it through [`Dispatch::used`].
    #[cfg(test)]
    pub(crate) fn clock(&self) -> ClockId {
        self.clock
    }

    /// The processor time the dispatching thread used, read on the clock
    /// the deadline counts.
    ///
    /// # Errors
    ///
    /// What the clock answered where it could not be read.
    pub(crate) fn used(&self) -> Result<Duration, Errno> {
        self.shared.processor.used(self.clock)
    }

    /// What the client is charged ends here: the call goes on with work
    /// that is not the client's -- the clean-up after clients gone --, and
    /// its socket is never shut for it. The thread's clock now, once;
    /// what it read at the first release after. The alarm stays as it is:
    /// the call's account is still looked for.
    pub(crate) fn release(&self) -> Duration {
        if let Some(released) = self.released.get() {
            return released;
        }
        let mut slot = locked(&self.shared.slot);
        // Read with the lock held, which the deadline's thread holds as it
        // looks: the dispatch was shut before this, or is never shut.
        let now = self.used().unwrap_or(self.began);
        if let Some(armed) = slot
            .armed
            .as_mut()
            .filter(|armed| Arc::ptr_eq(&armed.mark, &self.mark))
        {
            armed.charged = None;
        }
        drop(slot);
        self.released.set(Some(now));
        now
    }
}

impl Drop for Deadline {
    /// Tells the thread to stop, and joins it: it ends once it takes the
    /// lock, at once where it waits, or once it let go of the socket it
    /// shuts. A thread that panicked is joined as well, its panic its own.
    fn drop(&mut self) {
        {
            let mut slot = locked(&self.shared.slot);
            slot.stopping = true;
            // The alarm due at once: the thread wakes from its read. The
            // kernel refuses no such setting.
            let _now = alarmed(&self.shared.alarm, Some(Duration::ZERO));
        }
        let _ended = self.keeping.take().map(JoinHandle::join);
    }
}

/// Sets `alarm` to go off `after` from now -- at once for no time at all,
/// since a timer of none is off -- or takes it back where `after` is none.
fn alarmed(alarm: &OwnedFd, after: Option<Duration>) -> Result<(), Errno> {
    let none = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let value = after.map_or(none, |after| Timespec {
        tv_sec: i64::try_from(after.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(after.subsec_nanos().max(u32::from(after.is_zero()))),
    });
    time::timerfd_settime(
        alarm,
        TimerfdTimerFlags::empty(),
        &Itimerspec {
            it_interval: none,
            it_value: value,
        },
    )
}

/// The processor time `clock` counted.
pub(crate) fn used(clock: ClockId) -> Result<Duration, Errno> {
    let read = time::clock_gettime(clock)?;
    // A processor clock is never negative, nor its nanoseconds a second.
    Ok(Duration::from_secs(read.tv_sec.unsigned_abs())
        + Duration::from_nanos(read.tv_nsec.unsigned_abs()))
}

/// Reads `socket`, shut for reading, to its end, and discards what it
/// read: once shut, a read of an empty socket answers the end of the file
/// rather than waiting. Read without room for descriptors, those sent with
/// the bytes are closed by the kernel.
fn drain(socket: &UnixStream) {
    let mut discarded = [0_u8; 4096];
    while let Ok(1..) = (&*socket).read(&mut discarded) {}
}

/// What a look at the armed call `armed`, at `now`, decides.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Look again then; never, where nothing is left to look for.
    Later(Option<Instant>),
    /// Its socket was shut for reading and what was queued discarded: it
    /// used its budget, judged so.
    Shut(Judged),
}

/// Looks at `armed` at `now`, when its thread's clock says it `used` that
/// much processor time: that against `bound`'s point where the call's
/// account is kept, and, until the call is released, against its budget,
/// and once that is near, what of its time since was its own, `machine`
/// saying the rest; where that used the budget, its socket shut for
/// reading and what was queued discarded -- the backend reads the end of
/// the file next. The next look is whichever of the two comes first.
fn look(
    armed: &mut Armed,
    now: Instant,
    used: Duration,
    bound: Bound,
    machine: &Machine,
) -> Verdict {
    let Bound {
        budget,
        judged,
        accounted,
    } = bound;
    let at = |left: Duration| now + left.max(budget / 16);
    let mut account = None;
    if armed.mark.get().is_none() {
        match accounted.checked_sub(used).filter(|left| !left.is_zero()) {
            Some(left) => account = Some(left),
            None => armed.mark.set(armed.began.saturating_add(used)),
        }
    }
    let Some(charged) = &armed.charged else {
        return Verdict::Later(account.map(at));
    };
    let charge = match &mut armed.judging {
        None => {
            let near = budget.saturating_sub(judged);
            if let Some(left) = near.checked_sub(used).filter(|left| !left.is_zero()) {
                left
            } else {
                armed.judging = Some(Judging {
                    from: used,
                    observation: Observation::new(machine.sample(armed.thread)),
                });
                judged
            }
        }
        Some(judging) => {
            let measured = used.saturating_sub(judging.from);
            let own =
                measured.saturating_sub(judging.observation.taken(&machine.sample(armed.thread)));
            if let Some(left) = judged.checked_sub(own).filter(|left| !left.is_zero()) {
                left
            } else {
                // Told first, as the display reads the end the shut makes.
                charged.access.shut_for_time();
                // The read side alone: a socket already shut or gone
                // answers an error, which changes nothing.
                let _shut = charged.socket.shutdown(Shutdown::Read);
                drain(&charged.socket);
                return Verdict::Shut(Judged {
                    used,
                    measured,
                    own,
                });
            }
        }
    };
    Verdict::Later(Some(at(account.map_or(charge, |left| left.min(charge)))))
}

impl Slot {
    /// What the deadline's thread does at `now`, a dispatching thread's
    /// clock read by `read`, its calls bounded by `bound` and the
    /// machine's share read from `machine`: looks at the armed call once
    /// its look is due, shutting its socket where it used the budget,
    /// judged so. Answers how long from `now` its next look is, the time
    /// to set the alarm to; none where no call is armed, nothing is left to
    /// look for, or the one armed was shut, and the alarm stays off until a
    /// call is armed. Called with the slot's lock held: what it decides is
    /// the slot's, `now`'s and the clock's alone, in whatever order the
    /// thread came to the lock against arming, releasing and disarming --
    /// an alarm that went off just as its call was disarmed finds none
    /// armed, and one that went off for a call armed since finds its look
    /// not yet due.
    fn next(
        &mut self,
        now: Instant,
        read: impl Fn(ClockId) -> Result<Duration, Errno>,
        bound: Bound,
        machine: &Machine,
    ) -> Option<Duration> {
        let armed = self.armed.as_mut()?;
        let due = armed.look?;
        if due > now {
            return Some(due.saturating_duration_since(now));
        }
        // A clock that cannot be read is of a thread that ended, whose
        // call is over: nothing is left to bound.
        let used =
            read(armed.clock).map_or(Duration::ZERO, |used| used.saturating_sub(armed.began));
        match look(armed, now, used, bound, machine) {
            Verdict::Later(next) => {
                armed.look = next;
                next.map(|next| next.saturating_duration_since(now))
            }
            Verdict::Shut(judged) => {
                self.armed = None;
                self.shut = Some(judged);
                None
            }
        }
    }
}

/// The thread: sleeps in the read of its alarm, and at each, looks at the
/// armed call -- shutting its socket once its dispatch used the budget,
/// judged so, and setting its mark once its account is to be kept, the
/// dispatching thread's clock read on the shared processor clock
/// ([`Slot::next`]) -- and sets
/// the alarm to its next look. It ends once the deadline is dropped, or
/// should its alarm ever fail to be read, which nothing but a wrong
/// descriptor makes it.
fn keep(shared: &Shared, bound: Bound) {
    let read = |clock| shared.processor.used(clock);
    loop {
        let mut expirations = [0_u8; 8];
        match atomos_syscall::io::read(&shared.alarm, &mut expirations) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(_) => return,
        }
        let mut slot = locked(&shared.slot);
        if slot.stopping {
            return;
        }
        if let Some(after) = slot.next(Instant::now(), read, bound, &shared.machine) {
            // The kernel refuses no such setting.
            let _set = alarmed(&shared.alarm, Some(after));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read as _, Write as _};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use atomos_syscall::time::ClockId;
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;

    use super::{
        Armed, Bound, Charged, Deadline, Judged, Machine, Mark, Shared, Slot, ThreadClocks,
        Verdict, keep, locked, look,
    };

    /// The bound of the tests that decide a step themselves: a budget of
    /// 80 ms, its last 20 judged, the account kept from 10 ms on.
    const BOUND: Bound = Bound {
        budget: Duration::from_millis(80),
        judged: Duration::from_millis(20),
        accounted: Duration::from_millis(10),
    };

    /// A machine that says nothing was taken: none of its sources is
    /// there. What a machine takes is the subject of
    /// `a_look_judges_the_dispatch_s_own_time_from_near_its_budget_on`, and
    /// of `tests/clients.rs` through the whole dispatch.
    fn taking_nothing(directory: &Path) -> Arc<Machine> {
        Arc::new(Machine::at(
            directory.join("no-stat"),
            directory.join("no-tasks"),
            None,
        ))
    }

    /// A deadline of `budget`, its last quarter judged, accounting from
    /// an eighth of it, on a machine that takes nothing.
    fn deadline(budget: Duration, directory: &Path) -> Deadline {
        Deadline::new(budget, budget / 4, budget / 8, taking_nothing(directory)).expect("thread")
    }

    /// The calling thread's processor time.
    fn own_clock() -> ClockId {
        ClockId::ThreadCpuTime(atomos_syscall::thread::gettid().expect("own"))
    }

    /// Keeps the calling thread busy for `time` of its processor.
    fn busy(time: Duration) {
        let clock = own_clock();
        let began = super::used(clock).expect("read");
        while super::used(clock).expect("read").saturating_sub(began) < time {
            std::hint::spin_loop();
        }
    }

    /// The clock of a thread that ended, as the kernel answers it.
    fn ended(_: ClockId) -> Result<Duration, Errno> {
        Err(Errno::SRCH)
    }

    /// When the budget could at the earliest be near.
    fn near() -> Duration {
        BOUND.budget.saturating_sub(BOUND.judged)
    }

    /// A dispatch of the calling thread armed as [`Deadline::arm`] arms
    /// one, its clock counted from zero, its account not yet kept and its
    /// first look due at `look`; and the client's end of its socket.
    fn armed(look: Instant) -> (Armed, UnixStream) {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let thread = atomos_syscall::thread::gettid().expect("own");
        let armed = Armed {
            charged: Some(Charged::public(Arc::new(ours))),
            thread,
            clock: ClockId::ThreadCpuTime(thread),
            began: Duration::ZERO,
            look: Some(look),
            judging: None,
            mark: Arc::new(Mark::new(None)),
        };
        (armed, theirs)
    }

    /// Writes in `directory` what the machine took as the kernel says it:
    /// each processor's steal in `/proc/stat`'s ticks of 10 ms, and the
    /// processor the calling thread is on in its `stat`.
    fn say(directory: &Path, stolen: [u64; 2], on: usize) {
        let thread = atomos_syscall::thread::gettid().expect("own");
        let task = directory
            .join("task")
            .join(thread.as_raw_nonzero().to_string());
        std::fs::create_dir_all(&task).expect("made");
        let [first, second] = stolen;
        std::fs::write(
            directory.join("stat"),
            format!("cpu0 0 0 0 0 0 0 0 {first}\ncpu1 0 0 0 0 0 0 0 {second}\n"),
        )
        .expect("written");
        let fields = |count: usize| vec!["0"; count].join(" ");
        std::fs::write(
            task.join("stat"),
            format!("7 (x) R {} 0 {} {on} 0 0\n", fields(11), fields(23)),
        )
        .expect("written");
    }

    #[test]
    fn a_call_is_first_looked_at_where_its_account_or_its_budget_comes_first() {
        assert_eq!(BOUND.first(), BOUND.accounted);
        let late = Bound {
            accounted: BOUND.budget,
            ..BOUND
        };
        assert_eq!(late.first(), near());
    }

    #[test]
    fn the_alarm_is_set_to_the_armed_dispatch_s_look_and_stays_off_with_none_armed() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = taking_nothing(directory.path());
        let now = Instant::now();
        // None armed -- also where the alarm went off just as its call was
        // disarmed: the alarm stays off.
        let mut slot = Slot::default();
        assert_eq!(slot.next(now, ended, BOUND, &machine), None);
        // One armed since, its look not yet due -- also where the alarm went
        // off for the call before it: the alarm is set to the look.
        let (dispatch, _theirs) = armed(now + BOUND.first());
        slot.armed = Some(dispatch);
        assert_eq!(slot.next(now, ended, BOUND, &machine), Some(BOUND.first()));
        assert_eq!(
            slot.next(now + BOUND.budget / 16, ended, BOUND, &machine),
            Some(BOUND.first().saturating_sub(BOUND.budget / 16))
        );
        let waiting = slot.armed.as_ref().expect("armed");
        assert!(waiting.mark.get().is_none());
        assert!(waiting.judging.is_none());
        assert_eq!(slot.shut, None);
    }

    #[test]
    fn an_armed_dispatch_due_is_looked_at_and_the_alarm_set_to_its_next_look() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = taking_nothing(directory.path());
        let due = Instant::now() + BOUND.first();
        let (dispatch, _theirs) = armed(due);
        let mut slot = Slot {
            armed: Some(dispatch),
            ..Slot::default()
        };
        // Due, it is looked at: its thread's clock says twice the
        // accounted part, so its account is kept from now on, and the next
        // look -- the alarm's -- is when the budget could at the earliest
        // be near.
        let used = BOUND.accounted * 2;
        let read = |_: ClockId| Ok(BOUND.accounted * 2);
        let left = near().saturating_sub(used);
        assert_eq!(slot.next(due, read, BOUND, &machine), Some(left));
        let looked = slot.armed.as_ref().expect("armed");
        assert_eq!(looked.look, Some(due + left));
        assert!(looked.mark.get().is_some());
        assert!(looked.judging.is_none());
        assert_eq!(slot.shut, None);
    }

    #[test]
    fn a_dispatch_whose_thread_s_clock_cannot_be_read_is_counted_as_having_used_nothing() {
        // The clock of a thread that ended: its dispatch is over, and
        // nothing of it is left to bound or to account.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = taking_nothing(directory.path());
        let now = Instant::now();
        let (dispatch, _theirs) = armed(now);
        let mut slot = Slot {
            armed: Some(dispatch),
            ..Slot::default()
        };
        assert_eq!(
            slot.next(now, ended, BOUND, &machine),
            Some(BOUND.accounted)
        );
        let looked = slot.armed.as_ref().expect("armed");
        assert_eq!(looked.look, Some(now + BOUND.accounted));
        assert!(looked.mark.get().is_none());
        assert!(looked.judging.is_none());
        assert_eq!(slot.shut, None);
    }

    #[test]
    fn a_look_keeps_the_account_from_its_part_on_and_never_looks_sooner_than_a_sixteenth() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = taking_nothing(directory.path());
        let now = Instant::now();
        let (mut armed, _theirs) = armed(now);
        let later = |after: u64| Verdict::Later(Some(now + Duration::from_millis(after)));
        // Short of it, looked at again when it could at the earliest be
        // due, no sooner than a sixteenth of the budget.
        assert_eq!(
            look(&mut armed, now, Duration::from_millis(2), BOUND, &machine),
            later(8)
        );
        assert_eq!(
            look(&mut armed, now, Duration::from_millis(8), BOUND, &machine),
            later(5)
        );
        assert!(armed.mark.get().is_none());
        // At it, the account is kept, and the budget is what is ahead.
        assert_eq!(
            look(&mut armed, now, BOUND.accounted, BOUND, &machine),
            later(50)
        );
        assert!(armed.mark.get().is_some());
    }

    #[test]
    fn a_released_call_is_never_shut_and_is_looked_at_only_until_its_account_is_kept() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = taking_nothing(directory.path());
        let now = Instant::now();
        let (mut armed, _theirs) = armed(now);
        armed.charged = None;
        // Short of its account, looked at again for it alone, however near
        // the budget.
        assert_eq!(
            look(&mut armed, now, Duration::from_millis(4), BOUND, &machine),
            Verdict::Later(Some(now + Duration::from_millis(6)))
        );
        // Past the budget twice over: its account kept, nothing more to
        // look for, and never shut.
        assert_eq!(
            look(&mut armed, now, BOUND.budget * 2, BOUND, &machine),
            Verdict::Later(None)
        );
        assert!(armed.mark.get().is_some());
        assert!(armed.judging.is_none());
        // The alarm stays off then, until the next call sets it.
        let mut slot = Slot {
            armed: Some(armed),
            ..Slot::default()
        };
        slot.armed.as_mut().expect("armed").look = None;
        assert_eq!(slot.next(now, ended, BOUND, &machine), None);
        assert_eq!(slot.shut, None);
        // So, too, where the thread itself finds nothing left at a look.
        let (mut released, _theirs) = self::armed(now);
        released.charged = None;
        released.mark.set(Duration::ZERO);
        slot.armed = Some(released);
        assert_eq!(slot.next(now, ended, BOUND, &machine), None);
        assert_eq!(slot.armed.as_ref().expect("armed").look, None);
        assert_eq!(slot.shut, None);
    }

    #[test]
    fn a_look_judges_the_dispatch_s_own_time_from_near_its_budget_on() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        say(at, [0, 0], 0);
        let machine = Machine::at(at.join("stat"), at.join("task"), None);
        let now = Instant::now();
        let (mut armed, _theirs) = armed(now);
        // Far from the budget, looked at again when it could at the
        // earliest be near; close to it, no sooner than a sixteenth of it.
        let later = |after: u64| Verdict::Later(Some(now + Duration::from_millis(after)));
        let used = Duration::from_millis;
        assert_eq!(look(&mut armed, now, used(10), BOUND, &machine), later(50));
        assert_eq!(look(&mut armed, now, used(58), BOUND, &machine), later(5));
        assert!(armed.judging.is_none());
        // Near it, judged from here on: looked at again when the last
        // quarter could at the earliest be its own.
        assert_eq!(look(&mut armed, now, used(60), BOUND, &machine), later(20));
        // The thread moved to the other processor, and each stole 10 ms:
        // both counted, all of the 15 ms measured the machine's.
        say(at, [1, 1], 1);
        assert_eq!(look(&mut armed, now, used(75), BOUND, &machine), later(20));
        // 15 ms of 35 its own, and 5 ms left: looked at again no sooner
        // than a sixteenth of the budget.
        assert_eq!(look(&mut armed, now, used(95), BOUND, &machine), later(5));
        // Back on the first processor, which is not counted twice: 25 ms of
        // 45 its own, and its socket is shut.
        say(at, [1, 1], 0);
        assert_eq!(
            look(&mut armed, now, used(105), BOUND, &machine),
            Verdict::Shut(Judged {
                used: used(105),
                measured: used(45),
                own: used(25),
            })
        );
    }

    #[test]
    fn a_deadline_dropped_has_its_thread_ended_and_joined() {
        let directory = tempfile::tempdir().expect("a directory");
        let deadline = deadline(BOUND.budget, directory.path());
        let shared = Arc::downgrade(&deadline.shared);
        drop(deadline);
        // The thread held the other share of what the two shared: joined,
        // it had let go of it when the drop returned.
        assert!(shared.upgrade().is_none());
    }

    #[test]
    fn a_dispatch_that_ends_in_time_leaves_its_socket_open_and_says_what_it_used() {
        let directory = tempfile::tempdir().expect("a directory");
        // A budget no dispatch of the test comes near.
        let deadline = deadline(Timeout::Answer.duration(), directory.path());
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let ours = Arc::new(ours);
        for _ in 0..3 {
            let armed = Instant::now();
            let dispatch = deadline
                .arm(Charged::public(Arc::clone(&ours)), false)
                .expect("armed");
            busy(Duration::from_millis(5));
            let disarmed = deadline.disarm(&dispatch);
            assert_eq!(disarmed.shut, None);
            // The processor time of the dispatch, and no more than it
            // could have used; all of it charged, nothing released.
            assert!(
                disarmed.used > Duration::ZERO && disarmed.used <= armed.elapsed(),
                "{disarmed:?}"
            );
            assert_eq!(disarmed.used, disarmed.whole);
            // Never kept: far from its part.
            assert!(dispatch.mark().get().is_none());
        }
        theirs.write_all(b"x").expect("the socket is open");
        let mut read = [0_u8; 1];
        assert_eq!((&*ours).read(&mut read).expect("read"), 1);
    }

    #[test]
    fn a_dispatch_armed_accounted_is_accounted_from_its_start() {
        let directory = tempfile::tempdir().expect("a directory");
        let deadline = deadline(Timeout::Answer.duration(), directory.path());
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        let dispatch = deadline
            .arm(Charged::public(Arc::new(ours)), true)
            .expect("armed");
        assert!(dispatch.mark().get().is_some());
        let _disarmed = deadline.disarm(&dispatch);
    }

    #[test]
    fn a_dispatch_past_its_part_has_its_account_kept_by_the_thread() {
        let directory = tempfile::tempdir().expect("a directory");
        let budget = Duration::from_millis(400);
        let deadline = deadline(budget, directory.path());
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        let dispatch = deadline
            .arm(Charged::public(Arc::new(ours)), false)
            .expect("armed");
        // Busy until the thread set the mark, which it does once the
        // dispatch used an eighth of the budget, looked at no later than a
        // sixteenth after.
        let opened = Instant::now();
        while dispatch.mark().get().is_none() {
            busy(Duration::from_millis(1));
            assert!(
                opened.elapsed() < Timeout::Answer.duration(),
                "the account was never kept"
            );
        }
        let disarmed = deadline.disarm(&dispatch);
        assert!(disarmed.used >= budget / 8, "{disarmed:?}");
        assert_eq!(disarmed.shut, None);
        // Set where the clock stood as the thread looked: past the part.
        let mark = dispatch.mark().get().expect("kept");
        assert!(
            mark.saturating_sub(dispatch.began) >= budget / 8,
            "{mark:?} of a dispatch begun at {:?}",
            dispatch.began
        );
    }

    #[test]
    fn a_dispatch_that_uses_its_budget_has_its_socket_shut_and_its_backlog_discarded() {
        let directory = tempfile::tempdir().expect("a directory");
        let budget = Duration::from_millis(80);
        let deadline = deadline(budget, directory.path());
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        ours.set_nonblocking(true).expect("nonblocking");
        theirs.set_nonblocking(true).expect("nonblocking");
        let ours = Arc::new(ours);
        // A backlog the dispatch has not read, as a flooding client leaves.
        theirs.write_all(&vec![7_u8; 65_536]).expect("queued");
        let clock = own_clock();
        let began = super::used(clock).expect("read");
        let dispatch = deadline
            .arm(Charged::public(Arc::clone(&ours)), false)
            .expect("armed");
        // The compositor's thread, held busy by the client, which writes on
        // until it is refused: the socket is shut.
        let opened = Instant::now();
        loop {
            match theirs.write(b"more") {
                Ok(_) => {}
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(error) => {
                    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
                    break;
                }
            }
            assert!(
                opened.elapsed() < Timeout::Answer.duration(),
                "the socket was never shut"
            );
        }
        let spent = super::used(clock).expect("read").saturating_sub(began);
        assert!(spent >= budget, "shut after {spent:?} of the processor");
        // Disarmed once the thread let go of the dispatch, which it holds
        // as it shuts and drains: what was queued is gone, and the next
        // read is the end of the file. Judged on a machine that took
        // nothing, the last quarter measured was all the dispatch's own;
        // its account was kept from an eighth of the budget on.
        let disarmed = deadline.disarm(&dispatch);
        let judged = disarmed.shut.expect("shut");
        assert!(judged.used >= budget, "{judged:?}");
        assert!(
            judged.own >= budget / 4 && judged.own == judged.measured,
            "{judged:?}"
        );
        assert!(disarmed.used >= judged.used, "{disarmed:?}");
        assert!(dispatch.mark().get().is_some());
        let mut read = Vec::new();
        assert_eq!((&*ours).read_to_end(&mut read).expect("read"), 0);
        // The next dispatch starts unshut, and so is it said.
        let dispatch = deadline
            .arm(Charged::public(Arc::clone(&ours)), false)
            .expect("armed");
        assert_eq!(deadline.disarm(&dispatch).shut, None);
    }

    #[test]
    fn a_dispatch_released_is_charged_to_its_release_and_its_socket_is_never_shut_for_the_rest() {
        let directory = tempfile::tempdir().expect("a directory");
        let budget = Duration::from_millis(80);
        let deadline = deadline(budget, directory.path());
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let ours = Arc::new(ours);
        let dispatch = deadline
            .arm(Charged::public(Arc::clone(&ours)), false)
            .expect("armed");
        busy(budget / 8);
        let released = dispatch.release();
        // Released once: a second release changes nothing.
        assert_eq!(dispatch.release(), released);
        // Busy for three budgets after: the clean-up, which no client is
        // charged.
        busy(budget * 3);
        let disarmed = deadline.disarm(&dispatch);
        assert_eq!(disarmed.shut, None);
        assert!(
            disarmed.used >= budget / 8 && disarmed.used < budget,
            "{disarmed:?}"
        );
        assert!(disarmed.whole >= budget * 3 + budget / 8, "{disarmed:?}");
        // Its account kept all the same, the thread having looked.
        assert!(dispatch.mark().get().is_some());
        theirs.write_all(b"x").expect("the socket is open");
        let mut read = [0_u8; 1];
        assert_eq!((&*ours).read(&mut read).expect("read"), 1);
    }

    #[test]
    fn a_clean_up_watched_charges_no_one_and_shuts_nothing() {
        let directory = tempfile::tempdir().expect("a directory");
        let budget = Duration::from_millis(40);
        let deadline = deadline(budget, directory.path());
        let watched = deadline.watch().expect("watched");
        busy(budget * 2);
        let disarmed = deadline.disarm(&watched);
        assert_eq!(disarmed.shut, None);
        assert_eq!(disarmed.used, Duration::ZERO);
        assert!(disarmed.whole >= budget * 2, "{disarmed:?}");
        assert!(watched.mark().get().is_some());
    }

    #[test]
    fn a_dispatch_held_still_past_its_budget_keeps_its_socket() {
        // A compositor stopped by the machine, not busy for the client: the
        // budget's time passes several times, its processor time does not.
        let directory = tempfile::tempdir().expect("a directory");
        let budget = Duration::from_millis(20);
        let deadline = deadline(budget, directory.path());
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let ours = Arc::new(ours);
        let dispatch = deadline
            .arm(Charged::public(Arc::clone(&ours)), false)
            .expect("armed");
        #[expect(
            clippy::disallowed_methods,
            reason = "the case's subject: a dispatch held still for four budgets, past its own"
        )]
        std::thread::sleep(budget * 4);
        assert_eq!(deadline.disarm(&dispatch).shut, None);
        theirs.write_all(b"x").expect("the socket is open");
        let mut read = [0_u8; 1];
        assert_eq!((&*ours).read(&mut read).expect("read"), 1);
    }

    /// When `deadline`'s alarm goes off next, as the kernel says of the
    /// timer (`/proc/self/fdinfo`, its `it_value`): none where it is off.
    fn alarm(deadline: &Deadline) -> Option<Duration> {
        use std::os::fd::AsRawFd as _;
        let said = std::fs::read_to_string(format!(
            "/proc/self/fdinfo/{}",
            deadline.shared.alarm.as_raw_fd()
        ))
        .expect("the alarm's state");
        let value = said
            .lines()
            .find_map(|line| line.strip_prefix("it_value: ("))
            .and_then(|value| value.strip_suffix(')'))
            .expect("its value");
        let (seconds, nanoseconds) = value.split_once(", ").expect("seconds and nanoseconds");
        let after = Duration::from_secs(seconds.parse().expect("seconds"))
            + Duration::from_nanos(nanoseconds.parse().expect("nanoseconds"));
        (!after.is_zero()).then_some(after)
    }

    #[test]
    fn a_thread_whose_alarm_cannot_be_read_ends() {
        // A descriptor that reads nothing -- a file opened for writing
        // alone -- in the alarm's place: the read fails at once, and the
        // thread ends rather than turn on a read that can never sleep.
        let directory = tempfile::tempdir().expect("a directory");
        let unreadable = std::fs::File::create(directory.path().join("alarm")).expect("made");
        let shared = Arc::new(Shared {
            slot: std::sync::Mutex::default(),
            alarm: unreadable.into(),
            machine: taking_nothing(directory.path()),
            // Never read: the thread ends at its first read of the alarm.
            processor: Arc::new(ThreadClocks),
        });
        // On a thread of its own, so that a thread that turned on its read
        // fails the test in its time rather than hanging it.
        let (done, ended_in_time) = std::sync::mpsc::channel();
        let kept = Arc::clone(&shared);
        let thread = std::thread::spawn(move || {
            keep(&kept, BOUND);
            let _sent = done.send(());
        });
        assert_eq!(
            ended_in_time.recv_timeout(Timeout::Answer.duration()),
            Ok(()),
            "the thread did not end on an alarm it cannot read"
        );
        thread.join().expect("ended");
        assert!(!locked(&shared.slot).stopping);
    }

    #[test]
    fn a_dispatch_sets_the_thread_s_alarm_and_its_end_takes_it_back() {
        // The thread is woken by its alarm alone, and a call that ends in
        // time leaves it off: the thread sleeps on, with no wakeup after a
        // call, until the next one comes near its account or its budget.
        let directory = tempfile::tempdir().expect("a directory");
        let budget = Timeout::Answer.duration();
        let deadline = deadline(budget, directory.path());
        assert_eq!(alarm(&deadline), None);
        for _ in 0..3 {
            let (ours, _theirs) = UnixStream::pair().expect("a pair");
            let dispatch = deadline
                .arm(Charged::public(Arc::new(ours)), false)
                .expect("armed");
            let set = alarm(&deadline).expect("set while the dispatch is armed");
            assert!(set <= budget / 8, "{set:?}");
            assert!(locked(&deadline.shared.slot).armed.is_some());
            // A release leaves the alarm for the call's account.
            let _released = dispatch.release();
            assert!(alarm(&deadline).is_some());
            assert_eq!(deadline.disarm(&dispatch).shut, None);
            assert_eq!(alarm(&deadline), None);
        }
        let watched = deadline.watch().expect("watched");
        assert!(alarm(&deadline).is_some());
        let _disarmed = deadline.disarm(&watched);
        assert_eq!(alarm(&deadline), None);
    }
}

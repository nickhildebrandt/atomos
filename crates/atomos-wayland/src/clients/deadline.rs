// SPDX-License-Identifier: Apache-2.0

//! The deadline of one client's dispatch: a thread of its own that shuts
//! the client's socket for reading once a dispatch has used
//! [`crate::quota::DISPATCH_TIME`] of the processor.
//!
//! The protocol's backend reads a client until its socket is empty
//! (`wayland-backend` 0.3.17's `dispatch_events_for`), so a client that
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
//! (`wayland-backend` 0.3.17's `DEFAULT_MAX_BUFFER_SIZE`); the client's
//! next write fails with `EPIPE`. libwayland reads a client once per
//! wake-up and has no such loop; the bound belongs in the backend's own
//! read once the backend is atomos's (roadmap M22.5), and this thread goes
//! then.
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
//! The thread looks when the budget could at the earliest be reached, and
//! again as long as it is not, at least a sixteenth of the budget apart, so
//! that it makes no more than sixteen reads of the clock a budget while
//! the compositor stands still, and, once it judges, a sample of the
//! machine with each. On a machine that takes nothing a dispatch
//! therefore holds the compositor for at most the budget, an eighth more --
//! a sixteenth late to judge, a sixteenth late to shut -- and the requests
//! of one backend buffer, 4 KiB of them: of a request that costs the
//! compositor a copy, `wl_surface.set_opaque_region` of a region of 1,024
//! rectangles, at most 341 more, each 12 bytes.
//!
//! The thread costs nothing while the compositor is idle: it sleeps until
//! a dispatch is armed, stays awake for one budget after the last one --
//! after one it shut, not at all -- and is woken again only from that
//! sleep. Arming asks the kernel for the dispatching thread's number and
//! reads its clock, and disarming reads the clock again, for the processor
//! time the dispatch used: three system calls for each client dispatched
//! with something to read. Arming and disarming take a lock the thread
//! holds only to look, to sample the machine, and to shut and drain a
//! socket.

use std::io::Read as _;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_syscall::time::{self, ClockId};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

use super::Judged;
use super::machine::{Machine, Sample};
use crate::locking::locked;

/// A dispatch's deadline, kept by a thread of its own: the thread ends by
/// itself once the deadline is dropped.
#[derive(Debug)]
pub(crate) struct Deadline {
    bound: Bound,
    shared: Arc<Shared>,
}

/// What a dispatch may use: its budget, and the last part of it judged.
#[derive(Debug, Clone, Copy)]
struct Bound {
    /// The processor time a dispatch may use.
    budget: Duration,
    /// The last part of it a dispatch must have used as its own.
    judged: Duration,
}

/// What the compositor's thread and the deadline's share.
#[derive(Debug)]
struct Shared {
    slot: Mutex<Slot>,
    changed: Condvar,
    /// Where what the machine took is read.
    machine: Arc<Machine>,
}

/// The dispatch under way, and what the deadline did about it.
#[derive(Debug, Default)]
struct Slot {
    armed: Option<Armed>,
    /// How many dispatches were armed: what tells the thread, back from a
    /// wait, whether the compositor was busy meanwhile.
    dispatches: u64,
    /// Whether the thread sleeps without a time, and must be woken.
    asleep: bool,
    /// How the armed dispatch was judged, where its socket was shut.
    shut: Option<Judged>,
    stopping: bool,
}

/// A dispatch armed, as its thread holds it.
#[derive(Debug)]
pub(crate) struct Dispatch {
    /// The thread that dispatches.
    pub(crate) thread: Pid,
    /// Its processor clock.
    clock: ClockId,
    /// That clock when the dispatch began.
    began: Duration,
}

/// How a dispatch ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Disarmed {
    /// Where its socket was shut because it used its budget, how it was
    /// judged.
    pub(crate) shut: Option<Judged>,
    /// The processor time it used, as the thread's clock counts it.
    pub(crate) used: Duration,
}

/// One dispatch under way.
#[derive(Debug)]
struct Armed {
    /// The socket of the client being dispatched.
    socket: Arc<UnixStream>,
    /// The thread that dispatches it.
    thread: Pid,
    /// Its processor clock.
    clock: ClockId,
    /// That clock when the dispatch began.
    began: Duration,
    /// When the thread looks at the clock next.
    look: Instant,
    /// Once the clock neared the budget, how the dispatch is judged.
    judging: Option<Judging>,
}

/// A dispatch judged: from when, and what the machine took since.
#[derive(Debug)]
struct Judging {
    /// What the clock read when it neared the budget.
    from: Duration,
    /// The machine's times then.
    first: Sample,
    /// The processors the thread was seen on since.
    seen: Vec<usize>,
}

impl Deadline {
    /// A deadline of `budget` of processor time, the last `judged` of
    /// which a dispatch must have used as its own, the machine's share read
    /// from `machine`; its thread started.
    ///
    /// # Errors
    ///
    /// When the thread cannot be started.
    pub(crate) fn new(
        budget: Duration,
        judged: Duration,
        machine: Arc<Machine>,
    ) -> Result<Self, std::io::Error> {
        let bound = Bound { budget, judged };
        let shared = Arc::new(Shared {
            slot: Mutex::default(),
            changed: Condvar::new(),
            machine,
        });
        let keeping = Arc::clone(&shared);
        // Not joined: it ends at its next look once told to stop, holding
        // nothing but what it shares with this.
        let _keeping = std::thread::Builder::new()
            .name("client deadline".to_owned())
            .spawn(move || keep(&keeping, bound))?;
        Ok(Self { bound, shared })
    }

    /// A dispatch, on the calling thread, of the client whose socket
    /// `socket` duplicates begins: what [`Deadline::disarm`] takes at its
    /// end.
    ///
    /// # Errors
    ///
    /// What the kernel answered for the calling thread's number or clock,
    /// neither of which it is known to refuse.
    pub(crate) fn arm(&self, socket: Arc<UnixStream>) -> Result<Dispatch, Errno> {
        let thread = atomos_syscall::thread::gettid()?;
        let clock = ClockId::ThreadCpuTime(thread);
        let began = used(clock)?;
        let look = Instant::now() + self.bound.budget.saturating_sub(self.bound.judged);
        let mut slot = locked(&self.shared.slot);
        slot.armed = Some(Armed {
            socket,
            thread,
            clock,
            began,
            look,
            judging: None,
        });
        slot.dispatches = slot.dispatches.wrapping_add(1);
        slot.shut = None;
        if slot.asleep {
            slot.asleep = false;
            self.shared.changed.notify_one();
        }
        Ok(Dispatch {
            thread,
            clock,
            began,
        })
    }

    /// The dispatch `dispatch` ended: how it was judged, where its socket
    /// was shut, and the processor time it used.
    pub(crate) fn disarm(&self, dispatch: &Dispatch) -> Disarmed {
        let shut = {
            let mut slot = locked(&self.shared.slot);
            slot.armed = None;
            slot.shut.take()
        };
        Disarmed {
            shut,
            // The calling thread's own clock, which it read at the arming:
            // there to be read again.
            used: used(dispatch.clock)
                .map_or(Duration::ZERO, |now| now.saturating_sub(dispatch.began)),
        }
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        locked(&self.shared.slot).stopping = true;
        self.shared.changed.notify_one();
    }
}

/// The processor time `clock` counted.
fn used(clock: ClockId) -> Result<Duration, Errno> {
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

/// What a look at the armed dispatch `armed`, at `now`, decides.
enum Verdict {
    /// Look again then.
    Later(Instant),
    /// Shut its socket: it used its budget, judged so.
    Shut(Judged),
}

/// Looks at `armed` at `now`: its clock against `bound`'s budget, and once
/// that is near, what of its time since was its own, `machine` saying the
/// rest.
fn look(armed: &mut Armed, now: Instant, bound: Bound, machine: &Machine) -> Verdict {
    let Bound { budget, judged } = bound;
    // A clock that cannot be read is of a thread that ended, whose dispatch
    // is over: nothing is left to bound.
    let used = used(armed.clock).map_or(Duration::ZERO, |used| used.saturating_sub(armed.began));
    let again = |left: Duration| Verdict::Later(now + left.max(budget / 16));
    let Some(judging) = &mut armed.judging else {
        let near = budget.saturating_sub(judged);
        if let Some(left) = near.checked_sub(used).filter(|left| !left.is_zero()) {
            return again(left);
        }
        let first = machine.sample(armed.thread);
        armed.judging = Some(Judging {
            from: used,
            seen: first.on().into_iter().collect(),
            first,
        });
        return again(judged);
    };
    // Measured against the first sample, the processors the thread was
    // seen on at any look counted whole since: no processor's steal is
    // counted twice, nor its ticks' rounding.
    let now = machine.sample(armed.thread);
    if let Some(on) = now.on().filter(|on| !judging.seen.contains(on)) {
        judging.seen.push(on);
    }
    let measured = used.saturating_sub(judging.from);
    let own = measured.saturating_sub(now.taken_since(&judging.first, &judging.seen));
    match judged.checked_sub(own).filter(|left| !left.is_zero()) {
        Some(left) => again(left),
        None => Verdict::Shut(Judged {
            used,
            measured,
            own,
        }),
    }
}

/// The thread: shuts the armed socket once its dispatch used the budget,
/// judged so; sleeps without a time once a whole budget passed with no
/// dispatch armed.
fn keep(shared: &Shared, bound: Bound) {
    let mut slot = locked(&shared.slot);
    let mut seen = slot.dispatches;
    while !slot.stopping {
        let now = Instant::now();
        // The guard's fields, each borrowed on its own.
        let fields = &mut *slot;
        let wait = match &mut fields.armed {
            Some(armed) if armed.look <= now => {
                match look(armed, now, bound, &shared.machine) {
                    Verdict::Later(next) => armed.look = next,
                    Verdict::Shut(judged) => {
                        // The read side alone, and what was queued
                        // discarded: the backend reads the end of the file
                        // next. A socket already shut or gone answers an
                        // error, which changes nothing.
                        let _shut = armed.socket.shutdown(Shutdown::Read);
                        drain(&armed.socket);
                        fields.armed = None;
                        fields.shut = Some(judged);
                    }
                }
                continue;
            }
            Some(armed) => Some(armed.look.saturating_duration_since(now)),
            None if fields.dispatches == seen => None,
            None => Some(bound.budget),
        };
        seen = slot.dispatches;
        slot = if let Some(wait) = wait {
            shared
                .changed
                .wait_timeout(slot, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0
        } else {
            slot.asleep = true;
            shared
                .changed
                .wait(slot)
                .unwrap_or_else(PoisonError::into_inner)
        };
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
    use atomos_testkit::timeout::Timeout;

    use super::{Deadline, Machine, locked};

    /// A machine that says nothing was taken: none of its sources is
    /// there. What a machine takes is the subject of `tests/clients.rs`,
    /// through the whole dispatch.
    fn taking_nothing(directory: &Path) -> Arc<Machine> {
        Arc::new(Machine::at(
            directory.join("no-stat"),
            directory.join("no-tasks"),
            None,
        ))
    }

    /// The calling thread's processor time.
    fn own_clock() -> ClockId {
        ClockId::ThreadCpuTime(atomos_syscall::thread::gettid().expect("own"))
    }

    #[test]
    fn a_dispatch_that_ends_in_time_leaves_its_socket_open_and_says_what_it_used() {
        let directory = tempfile::tempdir().expect("a directory");
        // A budget no dispatch of the test comes near.
        let budget = Timeout::Answer.duration();
        let deadline =
            Deadline::new(budget, budget / 4, taking_nothing(directory.path())).expect("thread");
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let ours = Arc::new(ours);
        for _ in 0..3 {
            let armed = Instant::now();
            let dispatch = deadline.arm(Arc::clone(&ours)).expect("armed");
            let busy = Instant::now();
            while busy.elapsed() < Duration::from_millis(5) {
                std::hint::spin_loop();
            }
            let disarmed = deadline.disarm(&dispatch);
            assert_eq!(disarmed.shut, None);
            // The processor time of the dispatch, and no more than it
            // could have used.
            assert!(
                disarmed.used > Duration::ZERO && disarmed.used <= armed.elapsed(),
                "{disarmed:?}"
            );
        }
        theirs.write_all(b"x").expect("the socket is open");
        let mut read = [0_u8; 1];
        assert_eq!((&*ours).read(&mut read).expect("read"), 1);
    }

    #[test]
    fn a_dispatch_that_uses_its_budget_has_its_socket_shut_and_its_backlog_discarded() {
        let directory = tempfile::tempdir().expect("a directory");
        let budget = Duration::from_millis(80);
        let deadline =
            Deadline::new(budget, budget / 4, taking_nothing(directory.path())).expect("thread");
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        ours.set_nonblocking(true).expect("nonblocking");
        theirs.set_nonblocking(true).expect("nonblocking");
        let ours = Arc::new(ours);
        // A backlog the dispatch has not read, as a flooding client leaves.
        theirs.write_all(&vec![7_u8; 65_536]).expect("queued");
        let clock = own_clock();
        let began = super::used(clock).expect("read");
        let dispatch = deadline.arm(Arc::clone(&ours)).expect("armed");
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
        // nothing, the last quarter measured was all the dispatch's own.
        let disarmed = deadline.disarm(&dispatch);
        let judged = disarmed.shut.expect("shut");
        assert!(judged.used >= budget, "{judged:?}");
        assert!(
            judged.own >= budget / 4 && judged.own == judged.measured,
            "{judged:?}"
        );
        assert!(disarmed.used >= judged.used, "{disarmed:?}");
        let mut read = Vec::new();
        assert_eq!((&*ours).read_to_end(&mut read).expect("read"), 0);
        // The next dispatch starts unshut, and so is it said.
        let dispatch = deadline.arm(Arc::clone(&ours)).expect("armed");
        assert_eq!(deadline.disarm(&dispatch).shut, None);
    }

    #[test]
    fn a_dispatch_held_still_past_its_budget_keeps_its_socket() {
        // A compositor stopped by the machine, not busy for the client: the
        // budget's time passes several times, its processor time does not.
        let directory = tempfile::tempdir().expect("a directory");
        let budget = Duration::from_millis(20);
        let deadline =
            Deadline::new(budget, budget / 4, taking_nothing(directory.path())).expect("thread");
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let ours = Arc::new(ours);
        let dispatch = deadline.arm(Arc::clone(&ours)).expect("armed");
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

    #[test]
    fn the_thread_sleeps_without_a_time_once_a_budget_passed_idle() {
        let directory = tempfile::tempdir().expect("a directory");
        let budget = Duration::from_millis(20);
        let deadline =
            Deadline::new(budget, budget / 4, taking_nothing(directory.path())).expect("thread");
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        let dispatch = deadline.arm(Arc::new(ours)).expect("armed");
        assert_eq!(deadline.disarm(&dispatch).shut, None);
        // Awake for a budget after the dispatch, then asleep: a dispatch
        // must wake it, and does.
        let asleep = Instant::now();
        while !locked(&deadline.shared.slot).asleep {
            assert!(
                asleep.elapsed() < Timeout::Answer.duration(),
                "the thread never slept"
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the deadline thread asleep, its slot looked at every budget; the event it should wait on instead: a condition variable the thread signals as it goes to sleep, waited on within the bound"
            )]
            std::thread::sleep(budget);
        }
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        let dispatch = deadline.arm(Arc::new(ours)).expect("armed");
        assert!(!locked(&deadline.shared.slot).asleep);
        assert_eq!(deadline.disarm(&dispatch).shut, None);
    }
}

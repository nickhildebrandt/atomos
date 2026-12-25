// SPDX-License-Identifier: Apache-2.0

//! A helper's system calls, traced as it does its work (decision 0139):
//! what its list is made from, and what tells a new call from one it
//! always made.
//!
//! The helper is started from a thread of the tracer's own that first put
//! itself under a seccomp filter handing every call to a listener; the
//! helper inherits the filter, and a second thread of the tracer receives
//! each call it makes, notes it, and lets it run. Nothing of the helper's
//! is changed: it is the program it is, confined as it confines itself, on
//! the kernel and the C library the machine runs. Its own filter stacks on
//! the tracer's, and the stricter answer is taken, so a call its list
//! allows is seen and run, and one it does not ends it, unseen. A list is
//! therefore made from a run of the helper whose list allows every call --
//! a tracing run -- and checked by a run with its own.
//!
//! The calls of the tracer's starting thread are let run and not noted:
//! the trace is the helper's, from its first call in the child on --
//! duplicating its descriptors, executing the program, loading its
//! libraries -- and [`Trace::after_confinement`] is what it made after
//! the last `seccomp` call it made, which installs its own filter. The
//! starting thread lives until the trace is asked for: a confined helper
//! ends with the thread that started it (`layers::limit_resources`).
//!
//! The listening thread ends once no process is under the filter any
//! more; a helper that left a process of its own under it is waited for
//! no longer than [`Traced::finish`] is told, and the trace is then
//! refused as one that may not be whole. It looks at the clock at least
//! every 20 ms, and goes on letting the starting thread's calls run until
//! that thread is gone, whatever the clock says or the listener answered:
//! a call of it left unanswered would wait for ever. The listening thread notes the calls
//! into room it took before the helper started, so that, up to [`ROOM`]
//! calls, it allocates nothing while a thread it holds may hold the
//! allocator's lock.

use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::seccomp::{
    self, Action, Instruction, SystemCall, seccomp_notify_continue, seccomp_notify_receive,
};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::launch::{self, Helper, Owned, Program};

/// A trace that could not be made.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The thread the helper is started from could not be put under the
    /// tracer's filter.
    #[error("the tracer's filter could not be installed")]
    Filter(#[source] Errno),
    /// The helper's descriptors could not be copied for the thread that
    /// starts it.
    #[error("the traced helper's descriptors could not be copied")]
    Copied(#[source] std::io::Error),
    /// The helper could not be started.
    #[error("the traced helper could not be started")]
    Start(#[source] launch::Error),
    /// The listener could not be read.
    #[error("the tracer could not receive the helper's calls")]
    Listen(#[source] Errno),
    /// A thread of the tracer's ended by a panic.
    #[error("a thread of the tracer's ended by a panic")]
    Panicked,
    /// A process the helper started was still under the tracer's filter
    /// when the wait for the trace ran out: the trace may not be whole. The
    /// process is left running, untraced -- each call it makes under the
    /// filter now fails with `ENOSYS` -- and is its caller's to end.
    #[error("a process the helper started was still traced {within:?} after the helper ended")]
    Lingering {
        /// How long it was waited for.
        within: Duration,
    },
    /// The helper made a call no name is known for: of another
    /// architecture, x32's ABI, or a kernel newer than 6.12's.
    #[error("the helper made the call numbered {number}, which Linux 6.12 does not name on x86-64")]
    Unnamed {
        /// Its number.
        number: i32,
    },
}

/// The calls the listening thread has room for before it starts: a
/// trace longer than this allocates as it grows.
pub const ROOM: usize = 1 << 16;

/// How long the listening thread waits for a call at a time before it
/// looks at the clock again.
const SLICE: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 20_000_000,
};

/// What the tracer's threads share.
struct Shared {
    /// The listener, once the starting thread installed its filter.
    listener: OnceLock<OwnedFd>,
    /// The starting thread's ID, whose calls are not noted.
    starter: AtomicI32,
    /// Set once the starting thread gave up before its filter, so that the
    /// listening thread does not wait for one.
    abandoned: AtomicBool,
    /// When the trace is no longer waited for, once it is asked for.
    deadline: OnceLock<Instant>,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Shared")
            .field("deadline", &self.deadline.get())
            .finish_non_exhaustive()
    }
}

/// What the listening thread hands over: each call, by the thread that
/// made it, and whether the listening ended with the last process under
/// the filter -- the trace whole -- rather than at the deadline.
type Calls = Result<(Vec<(u32, i32)>, bool), Errno>;

/// A helper running under the tracer.
#[derive(Debug)]
pub struct Traced {
    helper: Helper,
    shared: Arc<Shared>,
    listening: JoinHandle<Calls>,
    starting: JoinHandle<()>,
    /// Dropped to end the starting thread.
    ending: Sender<()>,
}

/// The calls a helper made, in the order the tracer received them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    numbers: Vec<i32>,
}

/// `program` started under the tracer.
///
/// # Errors
///
/// [`Error::Copied`], [`Error::Filter`] or [`Error::Start`], with why;
/// [`Error::Panicked`] where the starting thread ended by a panic.
pub fn traced(program: &Program<'_>) -> Result<Traced, Error> {
    let owned = Owned::of(program).map_err(Error::Copied)?;
    let shared = Arc::new(Shared {
        listener: OnceLock::new(),
        starter: AtomicI32::new(0),
        abandoned: AtomicBool::new(false),
        deadline: OnceLock::new(),
    });
    let listening = {
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || listen(&shared))
    };
    let (handing, handed) = std::sync::mpsc::channel();
    let (ending, ended) = std::sync::mpsc::channel();
    let starting = {
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || starter(shared, owned, &handing, &ended))
    };
    match handed.recv().map_err(panicked)? {
        Ok(helper) => Ok(Traced {
            helper,
            shared,
            listening,
            starting,
            ending,
        }),
        Err(error) => {
            drop(ending);
            let _ = starting.join();
            shared.abandoned.store(true, Ordering::SeqCst);
            // What the listener had seen goes with the error.
            let _ = listening.join();
            Err(error)
        }
    }
}

/// The starting thread: the helper started under its filter and handed
/// over, and the thread kept until it is told to end: the helper's parent
/// for as long as the helper lives.
fn starter(
    shared: Arc<Shared>,
    owned: Owned,
    handing: &Sender<Result<Helper, Error>>,
    ended: &Receiver<()>,
) {
    let started = start(&shared, owned);
    drop(shared);
    let _ = handing.send(started);
    let _ = ended.recv();
}

/// The starting thread's work: its filter, then the helper, started by
/// this thread itself, under it.
fn start(shared: &Shared, owned: Owned) -> Result<Helper, Error> {
    let thread = atomos_syscall::thread::gettid().map_err(Error::Filter)?;
    shared
        .starter
        .store(thread.as_raw_nonzero().get(), Ordering::SeqCst);
    atomos_syscall::thread::set_no_new_privs(true).map_err(Error::Filter)?;
    let listener = seccomp::seccomp_set_mode_filter_listener(&[Instruction::give(Action::Notify)])
        .map_err(Error::Filter)?;
    // From here on every call of this thread waits for the listening
    // thread, which takes the listener from where it is set: setting it
    // the first time makes no call.
    let _ = shared.listener.set(listener);
    owned.started().map_err(Error::Start)
}

/// The listening thread's work: every call of the filter's threads let
/// run, and those of the helper's noted with the thread that made them,
/// until no thread is under the filter any more, or the deadline passed or
/// the listener refused and the starting thread is gone.
fn listen(shared: &Shared) -> Calls {
    let mut calls = Vec::with_capacity(ROOM);
    // The starting thread does not say when its listener is there: once
    // its filter is installed, any call of its waits for this thread. A
    // filter could let one call through unasked -- a futex(2) wake on a
    // cell of this thread's, matched by its arguments -- but the helper
    // inherits that filter, and the call let through would be a hole in
    // its trace that no note records. So this one looks, a moment at a
    // time.
    let looked = std::iter::repeat_with(|| {
        #[expect(
            clippy::disallowed_methods,
            reason = "the listener's arrival is looked for: the starting thread, its filter \
                      installed, could wake this one only by a call the filter lets through \
                      unasked, which the helper would inherit as a hole in its trace that no \
                      note records"
        )]
        std::thread::sleep(Duration::from_micros(100));
        (
            shared.listener.get(),
            shared.abandoned.load(Ordering::SeqCst),
        )
    })
    .find(|&(listener, abandoned)| listener.is_some() || abandoned);
    let Some((Some(listener), _)) = looked else {
        return Ok((calls, true));
    };
    let starter = shared.starter.load(Ordering::SeqCst).cast_unsigned();
    let starting = PathBuf::from(format!("/proc/self/task/{starter}"));
    // The first refusal of the listener, which ends the trace -- once the
    // starting thread, whose calls are still let run, is gone.
    let mut refused = None;
    loop {
        let passed = shared
            .deadline
            .get()
            .is_some_and(|&deadline| Instant::now() >= deadline);
        if (passed || refused.is_some()) && !starting.exists() {
            return refused.map_or(Ok((calls, false)), Err);
        }
        // Ready to read for a call, hung up once no thread is under the
        // filter, which is the end of the work; a slice that passed with
        // nothing, or a signal that interrupted the wait, is no end of it.
        let mut ready = [PollFd::new(listener, PollFlags::IN)];
        let polled = kept(
            &mut refused,
            unless(poll(&mut ready, Some(&SLICE)), Errno::INTR),
        );
        if polled.is_some_and(|count| count > 0) {
            if !ready[0].revents().contains(PollFlags::IN) {
                return refused.map_or(Ok((calls, true)), Err);
            }
            // A call received, noted unless the starting thread's, and let
            // run; one whose thread was killed in between is gone with it.
            let answered =
                unless(seccomp_notify_receive(listener), Errno::NOENT).and_then(|received| {
                    received.map_or(Ok(None), |notification| {
                        if notification.pid != starter {
                            calls.push((notification.pid, notification.number));
                        }
                        let answered = seccomp_notify_continue(listener, notification.id);
                        unless(answered, Errno::NOENT)
                    })
                });
            kept(&mut refused, answered);
        }
    }
}

/// A listener's answer, as the listening thread goes on with it: the
/// value, if any, and a refusal kept in `refused` -- the first of them --
/// and no value.
fn kept<T>(refused: &mut Option<Errno>, answer: Result<Option<T>, Errno>) -> Option<T> {
    match answer {
        Ok(value) => value,
        Err(error) => {
            refused.get_or_insert(error);
            None
        }
    }
}

/// What a thread of the tracer's that ended by a panic, or the channel it
/// would have answered on, is said as.
fn panicked<T>(_: T) -> Error {
    Error::Panicked
}

/// A listener's answer, where `passed` is no end of the trace: `ENOENT`
/// for a thread killed between its call and the receipt or the answer,
/// gone with its call, and `EINTR` for a wait a signal interrupted; any
/// other refusal ends the trace.
fn unless<T>(answer: Result<T, Errno>, passed: Errno) -> Result<Option<T>, Errno> {
    match answer {
        Ok(value) => Ok(Some(value)),
        Err(error) if error == passed => Ok(None),
        Err(error) => Err(error),
    }
}

impl Traced {
    /// The helper, to be spoken to, waited for and ended as any other.
    pub fn helper(&mut self) -> &mut Helper {
        &mut self.helper
    }

    /// The helper ended where it still runs, and its trace once the
    /// tracer has let its last call run, waiting `within` at most for the
    /// last process under the filter to end -- for as long as it takes
    /// where `within` reaches past the clock's end.
    ///
    /// # Errors
    ///
    /// [`Error::Listen`] where the listener could not be read;
    /// [`Error::Lingering`] where a process the helper started was still
    /// under the filter after `within`; [`Error::Panicked`] where a thread
    /// of the tracer's ended by a panic.
    pub fn finish(self, within: Duration) -> Result<Trace, Error> {
        let Self {
            helper,
            shared,
            listening,
            starting,
            ending,
        } = self;
        if let Some(deadline) = Instant::now().checked_add(within) {
            let _ = shared.deadline.set(deadline);
        }
        drop(helper);
        drop(ending);
        starting.join().map_err(panicked)?;
        let (calls, whole) = listening.join().map_err(panicked)?.map_err(Error::Listen)?;
        if !whole {
            return Err(Error::Lingering { within });
        }
        Ok(Trace {
            numbers: calls.into_iter().map(|(_, number)| number).collect(),
        })
    }
}

impl Trace {
    /// Every call's number, in order.
    #[must_use]
    pub fn numbers(&self) -> &[i32] {
        &self.numbers
    }

    /// The calls the helper made after its last `seccomp` call, which
    /// installed its own filter: what its list must allow. All of them,
    /// where it made none.
    ///
    /// # Errors
    ///
    /// [`Error::Unnamed`] for a call no name is known for.
    pub fn after_confinement(&self) -> Result<Vec<SystemCall>, Error> {
        let named = |number: i32| u32::try_from(number).ok().and_then(SystemCall::from_number);
        let installs = |&number: &i32| named(number).is_some_and(|call| call.word() == "seccomp");
        let after = self
            .numbers
            .iter()
            .rposition(installs)
            .map_or(0, |at| at + 1);
        self.numbers
            .iter()
            .skip(after)
            .map(|&number| named(number).ok_or(Error::Unnamed { number }))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall::seccomp::SystemCall;
    use atomos_syscall_process::Errno;

    use super::{Error, Trace, kept, panicked, unless};

    #[test]
    fn a_thread_gone_or_a_wait_interrupted_is_passed_over_and_any_other_refusal_ends_the_trace() {
        assert!(matches!(panicked(Box::new("a panic")), Error::Panicked));
        assert!(matches!(
            panicked(std::sync::mpsc::RecvError),
            Error::Panicked
        ));
        assert_eq!(unless(Ok(7), Errno::NOENT), Ok(Some(7)));
        // A refusal is kept, the first of them, and goes on as no answer.
        let mut refused = None;
        assert_eq!(kept(&mut refused, Ok(Some(3))), Some(3));
        assert_eq!(kept::<u8>(&mut refused, Ok(None)), None);
        assert_eq!(refused, None);
        assert_eq!(kept::<u8>(&mut refused, Err(Errno::BADF)), None);
        assert_eq!(kept::<u8>(&mut refused, Err(Errno::INVAL)), None);
        assert_eq!(refused, Some(Errno::BADF));
        assert_eq!(unless::<u8>(Err(Errno::NOENT), Errno::NOENT), Ok(None));
        assert_eq!(unless::<u8>(Err(Errno::INTR), Errno::INTR), Ok(None));
        assert_eq!(
            unless::<u8>(Err(Errno::INTR), Errno::NOENT),
            Err(Errno::INTR)
        );
        assert_eq!(
            unless::<u8>(Err(Errno::BADF), Errno::NOENT),
            Err(Errno::BADF)
        );
        assert_eq!(
            Error::Lingering {
                within: std::time::Duration::ZERO
            }
            .to_string(),
            "a process the helper started was still traced 0ns after the helper ended"
        );
    }

    /// A call's number.
    fn numbered(name: &str) -> i32 {
        let call: SystemCall = name.parse().expect("known");
        i32::try_from(call.number()).expect("small")
    }

    #[test]
    fn the_calls_after_the_last_filter_are_the_helper_s_work() {
        let trace = Trace {
            numbers: [
                "execve", "seccomp", "brk", "seccomp", "read", "write", "read",
            ]
            .iter()
            .map(|name| numbered(name))
            .collect(),
        };
        let after: Vec<&str> = trace
            .after_confinement()
            .expect("named")
            .into_iter()
            .map(SystemCall::word)
            .collect();
        assert_eq!(after, ["read", "write", "read"]);
        assert_eq!(trace.numbers().len(), 7);
        let unconfined = Trace {
            numbers: vec![numbered("read")],
        };
        assert_eq!(unconfined.after_confinement().expect("named").len(), 1);
    }

    #[test]
    fn a_call_no_name_is_known_for_is_said_by_its_number() {
        let trace = Trace {
            numbers: vec![numbered("seccomp"), 0x4000_0000, -1],
        };
        let unnamed = trace.after_confinement();
        assert!(
            matches!(
                unnamed,
                Err(Error::Unnamed {
                    number: 0x4000_0000
                })
            ),
            "{unnamed:?}"
        );
        assert_eq!(
            Error::Unnamed { number: -1 }.to_string(),
            "the helper made the call numbered -1, which Linux 6.12 does not name on x86-64"
        );
    }
}

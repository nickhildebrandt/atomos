// SPDX-License-Identifier: Apache-2.0

//! Follows `calloop`: `src/sources/signals.rs`; on atomos-syscall's signalfd
//! rather than nix's, the source made only in a process of one thread, the
//! mask restored to exactly what it was where the descriptor cannot be made
//! and never lifted after, a signal said by atomos-syscall's own type, at
//! most 32 signals read at a dispatch rather than every one pending, and
//! the one signal waited for with no loop (`Signals::waited`).
//!
//! Signals as a source: blocked in the process's one thread and read from
//! a signalfd, so that their default action never runs -- handed to a
//! loop's callback, or, for a program with no loop that waits for its end,
//! the first of them waited for ([`Signals::waited`]).

use std::os::fd::{BorrowedFd, OwnedFd};

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::signal::{self, Masking, SignalSet, SignalfdFlags};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;

use crate::poll::EVENTS_A_WAIT;
use crate::token::{Token, TokenFactory};
use crate::{Error, EventSource, Generic, Poll, PostAction, Readiness};

/// The directory of the calling process's threads, one entry each.
const THREADS: &str = "/proc/self/task";

/// Signals blocked from the moment the source is made until the process
/// ends, each one that arrives handed to the callback.
///
/// The mask is a thread's own: a thread made after it inherits it, one made
/// before does not, and a signal sent to the process goes to a thread that
/// does not block it, which takes its default action -- the end of the
/// process, for `SIGTERM`. So the source is made only while the process
/// runs its one thread, before it starts any other ([`Error::Threads`]),
/// and every thread it starts after blocks the signals too.
///
/// **A dispatch reads at most 32 of them**, as many as a wait takes in
/// ready descriptors; the rest are read at the next dispatches. A flood --
/// threads or processes that may signal this one sending without a pause
/// -- is read in shares, and keeps no timer or other source waiting for
/// its end: read until none was left, one flood held a dispatch for 2.5 s
/// with two senders, and for some 298 s with four (roadmap M4.342).
///
/// **The signals stay blocked once the source is dropped.** A signal that
/// came after the last dispatch is pending then: lifted, the block would
/// hand it to its default action at once, and end a program in the middle
/// of its own ending -- its goodbyes unsaid, its state unwritten. Kept,
/// the signal is never acted on, and the process ends as it means to. A
/// program makes one source of its signals for its whole life; a second
/// source of the same signals reads them as well as the first.
///
/// **A child inherits the mask.** A program started by
/// `std::process::Command` while the signals are blocked starts with them
/// blocked, and is deaf to them until it lifts the block itself, as few
/// programs do: the standard library leaves the mask as it is, in both of
/// its ways of starting a child. A program that holds this source starts
/// its children by `atomos_syscall::spawn::pidfd_spawn`, which starts each
/// with no signal blocked and every signal's action the default.
#[derive(Debug)]
pub struct Signals {
    descriptor: Generic<OwnedFd, Errno>,
}

impl Signals {
    /// `signals` blocked in the calling thread, which is the process's only
    /// one, and a signalfd made for them. An empty set blocks nothing, so
    /// no thread could take one of its signals: it is made in a process of
    /// any number of threads -- a loop that waits for no signal.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] for a number a set cannot hold (`sigaddset`), before
    /// anything else is asked; [`Error::Threads`] where `signals` is not
    /// empty and the process runs another thread besides the calling one, and [`Error::Uncounted`]
    /// where its threads cannot be counted; [`Error::Kernel`] where they
    /// cannot be blocked or the signalfd made -- the mask is then exactly
    /// as it was, the signals it blocked already still blocked.
    pub fn new(signals: &[Signal]) -> Result<Self, Error> {
        let set = signals
            .iter()
            .try_fold(SignalSet::empty(), |set, &signal| set.with(signal))
            .map_err(Error::kernel("sigaddset"))?;
        if !signals.is_empty() {
            let running = threads(THREADS)?;
            if running > 1 {
                return Err(Error::Threads { running });
            }
        }
        let descriptor = blocked_for(set, || {
            signal::signalfd(set, SignalfdFlags::NONBLOCK | SignalfdFlags::CLOEXEC)
        })?;
        Ok(Self {
            descriptor: Generic::new(descriptor),
        })
    }

    /// One signal that arrived and was not read yet, read without waiting
    /// and without a loop: none where none is pending. For a program that
    /// asks at its own points whether a stop came -- the act of creating a
    /// pool, which holds a stop off until it may end -- rather than waiting
    /// for it.
    ///
    /// # Errors
    ///
    /// What the kernel answered a read of the signalfd, but that nothing
    /// is pending.
    pub fn pending(&self) -> Result<Option<Signal>, Errno> {
        pending_on(self.descriptor.get_ref())
    }

    /// The first of its signals that arrives, waited for in the calling
    /// thread with no loop made: the descriptor waited for once by
    /// `poll(2)`, then read once. For a program whose one wait is its end
    /// -- systemd's `SIGTERM` -- and which runs no loop for it.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] where the kernel refuses the wait (`ppoll`) or the
    /// read (`read`).
    #[expect(
        clippy::disallowed_methods,
        reason = "the event loop's own wait, a program's one wait for its end where it runs no loop (ci/owners.tsv, decision 0149)"
    )]
    pub fn waited(&mut self) -> Result<Signal, Error> {
        let descriptor = self.descriptor.get_ref();
        let mut ready = [PollFd::new(descriptor, PollFlags::IN)];
        atomos_syscall::event::poll(&mut ready, None).map_err(Error::kernel("ppoll"))?;
        signal::signalfd_read(descriptor).map_err(Error::kernel("read"))
    }
}

/// `set` blocked in the calling thread, and the signalfd `make` makes for
/// it; where it cannot be made, the signals the block added unblocked
/// again, so that the mask is exactly as it was.
fn blocked_for(
    set: SignalSet,
    make: impl FnOnce() -> Result<OwnedFd, Errno>,
) -> Result<OwnedFd, Error> {
    let before =
        signal::pthread_sigmask(Masking::Block, set).map_err(Error::kernel("pthread_sigmask"))?;
    make().map_err(|errno| {
        // As it was: nothing reads the signals it blocked. It cannot fail:
        // the one error pthread_sigmask(3) has is a way of masking it does
        // not know.
        let _ = signal::pthread_sigmask(Masking::Unblock, set.without(before));
        Error::kernel("signalfd")(errno)
    })
}

/// How many threads the process runs: the entries of `path`, the directory
/// of its threads, one for each.
fn threads(path: &'static str) -> Result<usize, Error> {
    let uncounted = |error| Error::Uncounted { path, error };
    std::fs::read_dir(path)
        .map_err(uncounted)?
        .try_fold(0, |counted, entry| {
            entry.map(|_| counted + 1).map_err(uncounted)
        })
}

impl EventSource for Signals {
    /// One signal that arrived.
    type Event = Signal;
    type Ret = ();
    /// What the kernel answered a read of the signalfd.
    type Error = Errno;

    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> Result<PostAction, Errno>
    where
        F: FnMut(Signal),
    {
        let mut pending = false;
        self.descriptor.process_events(readiness, token, |_| {
            pending = true;
            Ok(PostAction::Continue)
        })?;
        if !pending {
            return Ok(PostAction::Continue);
        }
        // As many as a wait takes in ready descriptors, at most: a flood
        // read until none is left would hold the dispatch for as long as it
        // lasts, and every other source with it. The rest keeps the
        // descriptor ready, and is read at the next dispatch.
        for _ in 0..EVENTS_A_WAIT {
            match signal::signalfd_read(self.descriptor.get_ref()) {
                Ok(signal) => callback(signal),
                Err(Errno::AGAIN) => break,
                Err(errno) => return Err(errno),
            }
        }
        Ok(PostAction::Continue)
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.descriptor.register(poll, tokens)
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.descriptor.reregister(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        self.descriptor.unregister(poll)
    }
}

/// Signals held for a scope: blocked in the calling thread while it lives,
/// read from a signalfd of its own, and the thread's mask put back exactly
/// as it was found when it goes -- for a program that must act on a signal
/// as it would have been acted on once its own work is undone: a secret's
/// prompt, which puts the terminal back and then lets `SIGINT` end the
/// program or `SIGTSTP` stop it (decision 0149, amended 2026-12-30).
///
/// The mask is a thread's own, and a signal sent to the process goes to any
/// thread that does not block it. So it is made only where every other
/// thread of the process blocks each signal of the set already -- read from
/// each thread's `SigBlk` in `/proc/self/task` (proc(5)), never assumed --
/// and only one is held in a thread at a time: a second made while one
/// lives would find the first's block and put it back with its own.
///
/// A signal of the set the thread blocked before is the caller's: it is
/// neither read nor lifted. It is `!Send`: the mask it puts back is the
/// thread's that made it.
#[derive(Debug)]
pub struct ScopedSignals {
    descriptor: OwnedFd,
    /// The mask found, put back when the scope ends.
    found: SignalSet,
    /// The mask is the making thread's.
    _thread: std::marker::PhantomData<*const ()>,
}

/// What a wait of [`ScopedSignals::waited_beside`] ended for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Woken {
    /// One of the scope's signals, read.
    Signal(Signal),
    /// The other descriptor, ready for what it was waited for, or hung up
    /// or failed: its holder reads it to say which.
    Ready,
}

thread_local! {
    /// Whether the thread holds a scope of signals now.
    static HELD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl ScopedSignals {
    /// `signals` held for the scope of what is returned: the thread's mask
    /// read, the signals of the set it does not block already blocked, and
    /// a signalfd made for them.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] for a number a set cannot hold (`sigaddset`), before
    /// anything else is asked; [`Error::Nested`] where the thread holds a
    /// scope already; [`Error::Unblocked`] where another thread of the
    /// process does not block one of `signals`, and [`Error::MaskUnread`]
    /// where a thread's mask cannot be read; [`Error::Kernel`] where the
    /// mask cannot be read or set or the signalfd made -- the mask is then
    /// exactly as it was.
    pub fn new(signals: &[Signal]) -> Result<Self, Error> {
        let set = signals
            .iter()
            .try_fold(SignalSet::empty(), |set, &signal| set.with(signal))
            .map_err(Error::kernel("sigaddset"))?;
        if HELD.get() {
            return Err(Error::Nested);
        }
        let own = atomos_syscall::thread::gettid().map_err(Error::kernel("gettid"))?;
        if let Some((thread, signal)) = unblocking(
            std::path::Path::new(THREADS),
            own.as_raw_nonzero().get(),
            signals,
        )? {
            return Err(Error::Unblocked { thread, signal });
        }
        let found = signal::pthread_sigmask(Masking::Block, SignalSet::empty())
            .map_err(Error::kernel("pthread_sigmask"))?;
        let added = set.without(found);
        let descriptor = blocked_for(added, || {
            signal::signalfd(added, SignalfdFlags::NONBLOCK | SignalfdFlags::CLOEXEC)
        })?;
        HELD.set(true);
        Ok(Self {
            descriptor,
            found,
            _thread: std::marker::PhantomData,
        })
    }

    /// The first of the scope's signals to arrive, or `other` ready for
    /// `interest`, whichever comes first, waited for by `poll(2)` with no
    /// loop made: a wait an unrelated signal's handler interrupts is taken
    /// up again.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] where the kernel refuses the wait (`ppoll`) or the
    /// read of a signal it said was there (`read`).
    pub fn waited_beside(
        &self,
        other: BorrowedFd<'_>,
        interest: PollFlags,
    ) -> Result<Woken, Error> {
        // Waited again where a wait woke for neither: a handler's signal,
        // or a signal another read took first.
        std::iter::repeat_with(|| self.woken_once(other, interest))
            .find_map(Result::transpose)
            .unwrap_or(Ok(Woken::Ready))
    }

    /// One wait of [`ScopedSignals::waited_beside`]: what it woke for, or
    /// none where it woke for neither.
    #[expect(
        clippy::disallowed_methods,
        reason = "the event loop's own wait, a scope's signals beside one descriptor where no loop runs: a secret's prompt (ci/owners.tsv, decision 0149)"
    )]
    fn woken_once(
        &self,
        other: BorrowedFd<'_>,
        interest: PollFlags,
    ) -> Result<Option<Woken>, Error> {
        let mut ready = [
            PollFd::new(&self.descriptor, PollFlags::IN),
            PollFd::new(&other, interest),
        ];
        atomos_syscall::event::poll(&mut ready, None)
            .map(drop)
            .or_else(taken_up_again)
            .map_err(Error::kernel("ppoll"))?;
        if ready[0].revents().contains(PollFlags::IN)
            && let Some(signal) = pending_on(&self.descriptor).map_err(Error::kernel("read"))?
        {
            return Ok(Some(Woken::Signal(signal)));
        }
        Ok((!ready[1].revents().is_empty()).then_some(Woken::Ready))
    }
}

impl Drop for ScopedSignals {
    /// The mask put back exactly as it was found: what the scope blocked
    /// lifted -- a signal of it that came and was not read acts now, as it
    /// would have -- and anything else changed in it undone.
    fn drop(&mut self) {
        // They cannot fail: the one error pthread_sigmask(3) has is a way
        // of masking it does not know. Were the mask unread, it is taken as
        // found, and nothing is changed.
        let now = signal::pthread_sigmask(Masking::Block, SignalSet::empty()).unwrap_or(self.found);
        let _ = signal::pthread_sigmask(Masking::Block, self.found.without(now));
        let _ = signal::pthread_sigmask(Masking::Unblock, now.without(self.found));
        HELD.set(false);
    }
}

/// One signal the signalfd `descriptor` holds, read without waiting: none
/// where none is pending.
///
/// # Errors
///
/// What the kernel answered the read, but that nothing is pending.
fn pending_on(descriptor: &OwnedFd) -> Result<Option<Signal>, Errno> {
    match signal::signalfd_read(descriptor) {
        Ok(signal) => Ok(Some(signal)),
        Err(Errno::AGAIN) => Ok(None),
        Err(errno) => Err(errno),
    }
}

/// A wait a signal's handler interrupted, as one to take up again: any
/// other refusal as it is.
///
/// # Errors
///
/// `errno`, but [`Errno::INTR`].
fn taken_up_again(errno: Errno) -> Result<(), Errno> {
    if errno == Errno::INTR {
        Ok(())
    } else {
        Err(errno)
    }
}

/// The first thread in `threads` -- a process's `/proc/<pid>/task` -- but
/// `own` that does not block one of `signals`, and the signal: none where
/// every one blocks them all. A thread that ended takes no signal, and is
/// passed over: one whose status is gone, or says it is a zombie or dead.
fn unblocking(
    threads: &std::path::Path,
    own: i32,
    signals: &[Signal],
) -> Result<Option<(i32, Signal)>, Error> {
    let unread = |path: std::path::PathBuf| move |error| Error::MaskUnread { path, error };
    for entry in std::fs::read_dir(threads).map_err(unread(threads.to_owned()))? {
        let entry = entry.map_err(unread(threads.to_owned()))?;
        let Some(thread) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        if thread == own {
            continue;
        }
        let path = entry.path().join("status");
        let status = match std::fs::read_to_string(&path) {
            Ok(status) => status,
            // Gone as it was listed: ended, and takes no signal.
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(Errno::SRCH.raw_os_error()) =>
            {
                continue;
            }
            Err(error) => return Err(Error::MaskUnread { path, error }),
        };
        let blocked = match blocked_by(&status) {
            Some(Mask::Ended) => continue,
            Some(Mask::Blocks(blocked)) => blocked,
            None => {
                return Err(Error::MaskUnread {
                    path,
                    error: std::io::Error::from(std::io::ErrorKind::InvalidData),
                });
            }
        };
        if let Some(signal) = signals.iter().find(|signal| !blocks(blocked, **signal)) {
            return Ok(Some((thread, *signal)));
        }
    }
    Ok(None)
}

/// What a thread's status says of its mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mask {
    /// It ended -- a zombie, or dead -- and takes no signal.
    Ended,
    /// The signals it blocks, bit `n - 1` for signal `n` (proc(5)'s
    /// `SigBlk`).
    Blocks(u64),
}

/// The mask a thread's `status` says it has: none where it says neither
/// that the thread ended nor what it blocks.
fn blocked_by(status: &str) -> Option<Mask> {
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
    };
    if field("State:").is_some_and(|state| state.starts_with('Z') || state.starts_with('X')) {
        return Some(Mask::Ended);
    }
    field("SigBlk:")
        .and_then(|mask| u64::from_str_radix(mask, 16).ok())
        .map(Mask::Blocks)
}

/// Whether the mask `blocked` -- bit `n - 1` for signal `n` -- blocks
/// `signal`: never, for a number no mask holds.
fn blocks(blocked: u64, signal: Signal) -> bool {
    u32::try_from(signal.as_raw() - 1)
        .ok()
        .and_then(|shift| 1_u64.checked_shl(shift))
        .is_some_and(|bit| blocked & bit != 0)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::OwnedFd;

    use atomos_syscall::event::PollFlags;
    use atomos_syscall::signal::{self, Masking, SignalSet, SignalfdFlags};
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Signal;

    use super::{ScopedSignals, Signals};
    use crate::token::Token;
    use crate::{Error, EventSource as _, Generic, Poll, PostAction, Readiness, TokenFactory};

    /// A source over what is no signalfd, with no signal blocked: a pipe
    /// with a byte in it, which reads short of a whole record.
    fn over_a_pipe() -> (Signals, std::io::PipeWriter) {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"x").expect("written");
        let signals = Signals {
            descriptor: Generic::new(OwnedFd::from(reader)),
        };
        (signals, writer)
    }

    #[test]
    fn a_descriptor_that_reads_no_signal_is_the_source_s_failure() {
        let mut poll = Poll::new().expect("a poll");
        let (mut signals, _writer) = over_a_pipe();
        let mut tokens = TokenFactory::new(Token::first(1, 0).registration());
        signals
            .register(&mut poll, &mut tokens)
            .expect("registered");
        let failed = signals.process_events(Readiness::EMPTY, Token::first(1, 0), |_| {});
        assert_eq!(failed, Err(Errno::INVAL));
    }

    /// Verifies: decision 0149 §4 ("every failure is returned"), for the
    /// read without a loop. Technique: fault-injection, a descriptor that
    /// reads short of a whole record. Oracle: specification, signalfd(2).
    #[test]
    fn a_descriptor_that_reads_no_signal_is_a_failure_of_the_read_without_a_loop() {
        let (signals, _writer) = over_a_pipe();
        assert_eq!(signals.pending(), Err(Errno::INVAL));
    }

    #[test]
    fn an_event_of_another_part_reads_nothing() {
        let mut poll = Poll::new().expect("a poll");
        let (mut signals, _writer) = over_a_pipe();
        let mut tokens = TokenFactory::new(Token::first(1, 0).registration());
        signals
            .register(&mut poll, &mut tokens)
            .expect("registered");
        let handed = signals.process_events(Readiness::EMPTY, Token::first(2, 0), |_| {});
        assert_eq!(handed, Ok(PostAction::Continue));
        let mut tokens = TokenFactory::new(Token::first(3, 0).registration());
        signals.reregister(&mut poll, &mut tokens).expect("again");
        signals.unregister(&mut poll).expect("out");
    }

    /// Verifies: decision 0149 §3. Technique: partition, the invalid class
    /// of the numbers first. Oracle: specification, sigaddset(3) -- the
    /// number is refused before the threads are counted, so the refusal is
    /// the number's here too, where libtest runs threads of its own.
    #[test]
    fn a_number_no_signal_has_is_refused_before_anything_is_asked() {
        let refused = Signals::new(&[Signal::TERM, Signal::from_raw(0)]);
        assert!(matches!(
            refused,
            Err(Error::Kernel {
                call: "sigaddset",
                errno: Errno::INVAL
            })
        ));
    }

    /// Verifies: decision 0149 §3 (signals read from a descriptor, never
    /// acted on). Technique: partition, a process of more than one thread.
    /// Oracle: observation, the kernel's list of the process's threads --
    /// libtest runs this test on a thread of its own besides its main one.
    #[test]
    fn a_process_that_runs_another_thread_is_refused_a_source_of_signals() {
        let running = std::fs::read_dir(super::THREADS)
            .expect("the kernel's /proc")
            .count();
        assert!(running > 1, "libtest's threads: {running}");
        let refused = Signals::new(&[Signal::TERM]);
        let Err(Error::Threads { running }) = refused else {
            panic!("made beside another thread: {refused:?}");
        };
        assert!(running > 1, "{running}");
    }

    /// Verifies: decision 0149 §3 (the mask as it was where the signalfd
    /// cannot be made). Technique: fault-injection, the descriptor refused
    /// with one of the signals blocked before. Oracle: observation, the
    /// kernel's word of this test thread's mask -- a thread's own, which no
    /// other test's changes.
    #[test]
    fn a_signalfd_that_cannot_be_made_leaves_the_mask_exactly_as_it_was() {
        let blocked = || {
            let status =
                std::fs::read_to_string("/proc/thread-self/status").expect("the kernel's /proc");
            let mask = status
                .lines()
                .find_map(|line| line.strip_prefix("SigBlk:"))
                .expect("the blocked signals");
            u64::from_str_radix(mask.trim(), 16).expect("a hexadecimal mask")
        };
        // SIGUSR2, 12 on x86-64, blocked by the thread itself before;
        // SIGHUP, 1, not.
        let own = SignalSet::empty()
            .with(Signal::from_raw(12))
            .expect("a signal");
        let found = signal::pthread_sigmask(Masking::Block, own).expect("blocked");
        let before = blocked();
        assert_eq!(before & 1, 0);
        let set = own.with(Signal::HUP).expect("a signal");
        let refused = super::blocked_for(set, || Err(Errno::MFILE));
        assert!(matches!(
            refused,
            Err(Error::Kernel {
                call: "signalfd",
                errno: Errno::MFILE
            })
        ));
        assert_eq!(blocked(), before);
        // Made, the set is blocked whole.
        let made = super::blocked_for(set, || signal::signalfd(set, SignalfdFlags::CLOEXEC));
        assert!(made.is_ok());
        assert_eq!(blocked(), before | 1);
        signal::pthread_sigmask(Masking::Unblock, set.without(found)).expect("as found");
    }

    /// Verifies: decision 0149 §4 ("every failure is returned").
    /// Technique: fault-injection, a directory that cannot be read.
    /// Oracle: specification.
    #[test]
    fn threads_that_cannot_be_counted_are_said_with_the_directory() {
        let refused = super::threads("/proc/self/no-such-directory");
        let Err(Error::Uncounted { path, error }) = refused else {
            panic!("counted: {refused:?}");
        };
        assert_eq!(path, "/proc/self/no-such-directory");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        assert!(super::threads(super::THREADS).is_ok_and(|running| running >= 1));
    }

    /// Verifies: decision 0149 §4, the amendment of 2026-12-23 (signals
    /// blocked in every thread). Technique: boundary -- the empty set in a
    /// process of the harness's several threads. Oracle: specification: a
    /// set that blocks nothing leaves no thread a signal of it to take.
    #[test]
    fn an_empty_set_is_made_in_a_process_of_many_threads() {
        let (ending, ended) = std::sync::mpsc::channel::<()>();
        let other = std::thread::spawn(move || ended.recv());
        assert!(super::threads(super::THREADS).is_ok_and(|running| running > 1));
        let signals = Signals::new(&[]);
        drop(ending);
        assert!(other.join().is_ok());
        assert!(signals.is_ok(), "{signals:?}");
    }

    /// Verifies: REQ-SYSCALL-129. Technique: partition. Oracle: specification.
    /// The entries of a process's threads: its own, a name that is no thread,
    /// a thread gone, one ended, one whose mask blocks the set, one that does
    /// not, one whose status cannot be read, one whose status says no mask --
    /// held to proc(5)'s `State` and `SigBlk`.
    #[test]
    fn a_thread_that_does_not_block_a_signal_of_the_scope_is_found_and_one_that_ended_is_not() {
        let at = tempfile::tempdir().expect("a directory");
        let thread = |name: &str, status: Option<&str>| {
            let directory = at.path().join(name);
            std::fs::create_dir(&directory).expect("a thread's directory");
            if let Some(status) = status {
                std::fs::write(directory.join("status"), status).expect("its status");
            }
        };
        // SIGINT is 2 and SIGTERM 15: bits 1 and 14.
        let both = format!(
            "State:\tS (sleeping)\nSigBlk:\t{:016x}\n",
            (1_u64 << 1) | (1 << 14)
        );
        let int_only = format!("State:\tS (sleeping)\nSigBlk:\t{:016x}\n", 1_u64 << 1);
        thread(
            "100",
            Some("State:\tR (running)\nSigBlk:\t0000000000000000\n"),
        );
        thread("not-a-thread", None);
        thread("101", None);
        thread(
            "102",
            Some("State:\tZ (zombie)\nSigBlk:\t0000000000000000\n"),
        );
        thread("103", Some(&both));
        let signals = [Signal::INT, Signal::TERM];
        let found = super::unblocking(at.path(), 100, &signals);
        assert!(matches!(found, Ok(None)), "{found:?}");
        thread("104", Some(&int_only));
        let found = super::unblocking(at.path(), 100, &signals);
        assert!(matches!(found, Ok(Some((104, Signal::TERM)))), "{found:?}");
        // Its own thread is never asked, whatever it blocks.
        let found = super::unblocking(at.path(), 104, &signals);
        let Ok(Some((100, Signal::INT))) = found else {
            panic!("its own thread asked, or the other passed over: {found:?}");
        };
        std::fs::remove_dir_all(at.path().join("100")).expect("gone");
        std::fs::remove_dir_all(at.path().join("104")).expect("gone");
        thread("105", Some("State:\tS (sleeping)\n"));
        let found = super::unblocking(at.path(), 1, &signals);
        let Err(Error::MaskUnread { path, error }) = found else {
            panic!("a status with no mask passed: {found:?}");
        };
        assert_eq!(path, at.path().join("105/status"));
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(at.path().join("105")).expect("gone");
        std::fs::create_dir_all(at.path().join("106/status")).expect("a status that is no file");
        let found = super::unblocking(at.path(), 1, &signals);
        let unreadable = at.path().join("106/status");
        assert!(
            matches!(&found, Err(Error::MaskUnread { path, .. }) if *path == unreadable),
            "{found:?}"
        );
        let missing = at.path().join("no-such-directory");
        let found = super::unblocking(&missing, 1, &signals);
        assert!(
            matches!(&found, Err(Error::MaskUnread { path, .. }) if *path == missing),
            "{found:?}"
        );
    }

    /// Verifies: REQ-SYSCALL-129. Technique: boundary. Oracle: specification.
    /// The lowest and the highest signal a mask holds, and the numbers beyond
    /// them: proc(5)'s bit `n - 1` for signal `n`.
    #[test]
    fn a_mask_blocks_a_signal_by_its_bit_and_no_number_beyond_it() {
        assert!(super::blocks(1, Signal::from_raw(1)));
        assert!(!super::blocks(1, Signal::from_raw(2)));
        assert!(super::blocks(1 << 63, Signal::from_raw(64)));
        assert!(!super::blocks(u64::MAX, Signal::from_raw(65)));
        assert!(!super::blocks(u64::MAX, Signal::from_raw(0)));
        assert_eq!(
            super::blocked_by("State:\tX (dead)\n"),
            Some(super::Mask::Ended)
        );
        assert_eq!(super::blocked_by("SigBlk:\tzz\n"), None);
    }

    /// Verifies: REQ-SYSCALL-129. Technique: state-transition. Oracle: specification.
    /// None held, one held, a second asked, the first gone, asked again: one
    /// scope a thread at a time. The empty set, which blocks nothing, is held
    /// in a process of libtest's several threads.
    #[test]
    fn a_scope_of_signals_inside_another_is_refused_and_taken_once_the_first_is_gone() {
        let first = ScopedSignals::new(&[]).expect("held");
        let second = ScopedSignals::new(&[]);
        assert!(matches!(second, Err(Error::Nested)), "{second:?}");
        drop(first);
        let again = ScopedSignals::new(&[]);
        assert!(again.is_ok(), "{again:?}");
        // A number no set holds is refused before anything else is asked.
        drop(again);
        let refused = ScopedSignals::new(&[Signal::from_raw(0)]);
        assert!(matches!(
            refused,
            Err(Error::Kernel {
                call: "sigaddset",
                ..
            })
        ));
    }

    /// Verifies: REQ-SYSCALL-129. Technique: partition. Oracle: observation.
    /// A scope asked while a thread that blocks nothing runs, as libtest's
    /// own do: refused, naming the signal, by the kernel's word of the
    /// threads' masks.
    #[test]
    fn a_scope_beside_a_thread_that_does_not_block_its_signals_is_refused() {
        let (ending, ended) = std::sync::mpsc::channel::<()>();
        let other = std::thread::spawn(move || ended.recv());
        let refused = ScopedSignals::new(&[Signal::from_raw(10)]);
        drop(ending);
        assert!(other.join().is_ok());
        let usr1 = Signal::from_raw(10);
        assert!(
            matches!(refused, Err(Error::Unblocked { signal, .. }) if signal == usr1),
            "{refused:?}"
        );
    }

    /// Verifies: REQ-SYSCALL-129. Technique: fault-injection. Oracle: specification.
    /// A scope over what is no signalfd -- a pipe with a byte in it, which reads
    /// short of a whole record -- fails the wait with the read refused; a wait
    /// a handler interrupted is taken up again, and any other refusal is the
    /// wait's failure (poll(2), signalfd(2)).
    #[test]
    fn a_wait_whose_read_or_poll_the_kernel_refuses_fails_and_an_interrupted_one_goes_on() {
        use std::os::fd::AsFd as _;
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"x").expect("written");
        let found =
            signal::pthread_sigmask(Masking::Block, SignalSet::empty()).expect("the mask read");
        let scope = ScopedSignals {
            descriptor: OwnedFd::from(reader),
            found,
            _thread: std::marker::PhantomData,
        };
        let (other, _keep) = std::io::pipe().expect("another pipe");
        let failed = scope.waited_beside(other.as_fd(), PollFlags::IN);
        assert!(
            matches!(
                failed,
                Err(Error::Kernel {
                    call: "read",
                    errno: Errno::INVAL
                })
            ),
            "{failed:?}"
        );
        drop(scope);
        assert_eq!(super::taken_up_again(Errno::INTR), Ok(()));
        assert_eq!(super::taken_up_again(Errno::INVAL), Err(Errno::INVAL));
    }
}

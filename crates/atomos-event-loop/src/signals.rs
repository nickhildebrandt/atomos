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

use std::os::fd::OwnedFd;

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
        match signal::signalfd_read(self.descriptor.get_ref()) {
            Ok(signal) => Ok(Some(signal)),
            Err(Errno::AGAIN) => Ok(None),
            Err(errno) => Err(errno),
        }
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

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::OwnedFd;

    use atomos_syscall::signal::{self, Masking, SignalSet, SignalfdFlags};
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Signal;

    use super::Signals;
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
}

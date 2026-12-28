// SPDX-License-Identifier: Apache-2.0
//
// From calloop 0.14.5's `sources::signals` by Elinor Berger and the calloop
// contributors, under the MIT licence (ATTRIBUTION.md); on atomos-syscall's
// signalfd rather than nix's, the mask restored where the descriptor cannot
// be made, a signal said by atomos-syscall's own type, and the one signal
// waited for with no loop (`Signals::waited`), are atomos's own.

//! Signals as a source: blocked in the calling thread and read from a
//! signalfd, so that their default action never runs -- handed to a loop's
//! callback, or, for a program with no loop that waits for its end, the
//! first of them waited for ([`Signals::waited`]).

use std::io;
use std::os::fd::OwnedFd;

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::signal::{self, Masking, SignalSet, SignalfdFlags};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;

use crate::token::{Token, TokenFactory};
use crate::{Error, EventSource, Generic, Poll, PostAction};

/// Signals blocked in the calling thread from the moment the source is made
/// until it is dropped, each one that arrives handed to the callback.
///
/// The mask is the calling thread's: a thread made after it inherits it,
/// one made before does not, and a signal sent to the process goes to a
/// thread that does not block it. So a program makes the source before it
/// starts any thread. Dropped, the source unblocks its signals -- in the
/// dropping thread, and for every other source of the same signals in it.
#[derive(Debug)]
pub struct Signals {
    set: SignalSet,
    descriptor: Generic<OwnedFd>,
}

impl Signals {
    /// `signals` blocked in the calling thread, and a signalfd made for
    /// them.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] for a number a set cannot hold (`sigaddset`), or where
    /// they cannot be blocked or the signalfd made; the mask is then as it
    /// was.
    pub fn new(signals: &[Signal]) -> Result<Self, Error> {
        let set = signals
            .iter()
            .try_fold(SignalSet::empty(), |set, &signal| set.with(signal))
            .map_err(Error::kernel("sigaddset"))?;
        signal::pthread_sigmask(Masking::Block, set).map_err(Error::kernel("pthread_sigmask"))?;
        match signal::signalfd(set, SignalfdFlags::NONBLOCK | SignalfdFlags::CLOEXEC) {
            Ok(descriptor) => Ok(Self {
                set,
                descriptor: Generic::new(descriptor),
            }),
            Err(errno) => {
                // As it was: nothing reads them now.
                let _ = signal::pthread_sigmask(Masking::Unblock, set);
                Err(Error::kernel("signalfd")(errno))
            }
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
    pub fn waited(&mut self) -> Result<Signal, Error> {
        let descriptor = self.descriptor.get_ref();
        let mut ready = [PollFd::new(descriptor, PollFlags::IN)];
        atomos_syscall::event::poll(&mut ready, None).map_err(Error::kernel("ppoll"))?;
        signal::signalfd_read(descriptor).map_err(Error::kernel("read"))
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        // Unblocking the set the source blocked cannot fail: the one error
        // pthread_sigmask(3) has is a way of masking it does not know.
        let _ = signal::pthread_sigmask(Masking::Unblock, self.set);
    }
}

impl EventSource for Signals {
    /// One signal that arrived.
    type Event = Signal;
    type Ret = ();

    fn process_events<F>(&mut self, token: Token, mut callback: F) -> Result<PostAction, io::Error>
    where
        F: FnMut(Signal),
    {
        let mut pending = false;
        self.descriptor.process_events(token, |()| {
            pending = true;
            Ok(PostAction::Continue)
        })?;
        if !pending {
            return Ok(PostAction::Continue);
        }
        loop {
            match signal::signalfd_read(self.descriptor.get_ref()) {
                Ok(signal) => callback(signal),
                Err(Errno::AGAIN) => return Ok(PostAction::Continue),
                Err(errno) => return Err(errno.into()),
            }
        }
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

    use atomos_syscall::signal::SignalSet;
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Signal;

    use super::Signals;
    use crate::token::Token;
    use crate::{Error, EventSource as _, Generic, Poll, PostAction, TokenFactory};

    /// A source over what is no signalfd, with no signal blocked: a pipe
    /// with a byte in it, which reads short of a whole record.
    fn over_a_pipe() -> (Signals, std::io::PipeWriter) {
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"x").expect("written");
        let signals = Signals {
            set: SignalSet::empty(),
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
        let failed = signals.process_events(Token::first(1, 0), |_| {});
        let error = failed.expect_err("no signal read");
        assert_eq!(Errno::from_io_error(&error), Some(Errno::INVAL));
    }

    #[test]
    fn an_event_of_another_part_reads_nothing() {
        let mut poll = Poll::new().expect("a poll");
        let (mut signals, _writer) = over_a_pipe();
        let mut tokens = TokenFactory::new(Token::first(1, 0).registration());
        signals
            .register(&mut poll, &mut tokens)
            .expect("registered");
        let handed = signals.process_events(Token::first(2, 0), |_| {});
        assert_eq!(handed.ok(), Some(PostAction::Continue));
        let mut tokens = TokenFactory::new(Token::first(3, 0).registration());
        signals.reregister(&mut poll, &mut tokens).expect("again");
        signals.unregister(&mut poll).expect("out");
    }

    #[test]
    fn a_number_no_signal_has_is_refused_before_anything_is_blocked() {
        let refused = Signals::new(&[Signal::TERM, Signal::from_raw(0)]);
        assert!(matches!(
            refused,
            Err(Error::Kernel {
                call: "sigaddset",
                errno: Errno::INVAL
            })
        ));
    }
}

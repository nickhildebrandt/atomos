// SPDX-License-Identifier: Apache-2.0

//! An installation stopped as its service is stopped (roadmap M8.50; the
//! setupconsent review, finding 2): `SIGTERM`, systemd's stop -- a halt, a
//! restart, or the service's time limit -- ends it at once, as a power cut
//! would. It never waits for the end of a write that may take an hour, and
//! tidies nothing: what was written stands, and neither the mark that the
//! machine was installed ([`super::INSTALLED`]) nor a boot entry is
//! written, as both come last. Before it ends, it says how far it came, in
//! the words its front end keeps up to date as it goes ([`AtItsStop`]).
//!
//! The signal is blocked first of all, while the program is its one
//! thread, so that every thread made after inherits the block, and it is
//! read from a signal descriptor of its own (`signalfd(2)`) on a thread of
//! its own ([`Stop`]). Its service runs it as the first process of a PID
//! namespace of its own, which the kernel gives no signal it has no
//! handler for but `SIGKILL` (`pid_namespaces(7)`): a `SIGTERM` that a
//! thread not blocking it took would be dropped there, and one read from
//! the descriptor reaches it. Its unit says so for the build's audit
//! (`X-AtomosStopAnswered=`, `atomos_program_manifest::Root::answers_its_stop`).

use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::{Arc, Mutex, PoisonError};

use atomos_output::Output;
use atomos_syscall::signal::{
    Masking, SignalSet, SignalfdFlags, pthread_sigmask, signalfd, signalfd_read,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;

/// The status a stopped installation ends with: a failure, as it did not
/// install the machine.
pub const STATUS: i32 = 1;

/// Why the stop cannot be heard.
#[derive(Debug, thiserror::Error)]
#[error(
    "systemd's stop, SIGTERM, could not be made one the installation hears (signalfd(2)), and \
     nothing has been written"
)]
pub struct Unheard(#[from] std::io::Error);

impl From<Errno> for Unheard {
    fn from(errno: Errno) -> Self {
        Self(errno.into())
    }
}

/// What an installation says as it is stopped -- how far it came -- kept
/// up to date by its front end as it goes, and read by the thread that
/// hears the stop. Cheap to clone: every clone is the same words.
#[derive(Debug, Clone)]
pub struct AtItsStop(Arc<Mutex<String>>);

impl AtItsStop {
    /// What it says where it is stopped before anything else is said.
    #[must_use]
    pub fn new(said: String) -> Self {
        Self(Arc::new(Mutex::new(said)))
    }

    /// What it says from now on where it is stopped.
    pub fn now(&self, said: String) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = said;
    }

    /// What it says where it is stopped now.
    #[must_use]
    pub fn said(&self) -> String {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// systemd's stop, `SIGTERM`, blocked and read from a descriptor of its
/// own.
#[derive(Debug)]
pub struct Stop {
    /// The descriptor the stop is read from.
    signals: OwnedFd,
}

impl Stop {
    /// `SIGTERM` blocked in the calling thread, and a descriptor to read it
    /// from: called first of all, while the program is its one thread, so
    /// that every thread it makes after blocks it too.
    ///
    /// # Errors
    ///
    /// [`Unheard`] where it cannot be blocked or read.
    pub fn blocked() -> Result<Self, Unheard> {
        let stop = SignalSet::empty().with(Signal::TERM)?;
        pthread_sigmask(Masking::Block, stop)?;
        let signals = signalfd(stop, SignalfdFlags::CLOEXEC)?;
        Ok(Self { signals })
    }

    /// Heard on a thread of its own: once the stop comes, what
    /// `at_its_stop` says then is said on `output`, and the process ends at
    /// once, with [`STATUS`] -- whatever its other threads are doing.
    ///
    /// # Errors
    ///
    /// [`Unheard`] where the thread cannot be made.
    pub fn heard_beside(self, at_its_stop: AtItsStop, output: Output) -> Result<(), Unheard> {
        std::thread::Builder::new()
            .name("stop".to_owned())
            .spawn(move || self.ended(&at_its_stop, &output))
            .map(drop)
            .map_err(Unheard::from)
    }

    /// Waits for the stop; once it comes, says `at_its_stop` on `output` and
    /// ends the process with [`STATUS`]. Returns only where the descriptor
    /// cannot be read, said: the installation then goes on, and a stop
    /// ends it as `SIGKILL` would.
    fn ended(self, at_its_stop: &AtItsStop, output: &Output) {
        match signalfd_read(self.signals.as_fd()) {
            // The descriptor reads only the one signal it was made for.
            Ok(_) => {
                output.error(&at_its_stop.said());
                std::process::exit(STATUS);
            }
            Err(error) => output.error(&atomos_error::said(&Unheard::from(error))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AtItsStop, Stop};

    #[test]
    fn what_a_stop_says_is_what_was_said_last() {
        // Requirement: the stop says how far the installation came, as its
        // front end said it last, from any thread. Technique: example.
        // Oracle: the words handed.
        let at_its_stop = AtItsStop::new("before".to_owned());
        let beside = at_its_stop.clone();
        assert_eq!(beside.said(), "before");
        at_its_stop.now("while".to_owned());
        assert_eq!(beside.said(), "while");
    }

    #[test]
    fn a_descriptor_that_reads_no_stop_is_said_and_ends_nothing() {
        // Requirement: a stop that cannot be read never ends the
        // installation as a stop would. Technique: error guessing, a
        // descriptor that is no signal descriptor. Oracle: signalfd(2),
        // whose records only its own descriptor reads -- the call returns,
        // and the test's process goes on.
        let file = std::fs::File::open("/dev/null").expect("a file that is no signal descriptor");
        Stop {
            signals: file.into(),
        }
        .ended(
            &AtItsStop::new("stopped".to_owned()),
            &atomos_output::Output::new(false),
        );
    }
}

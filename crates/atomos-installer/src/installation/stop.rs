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
//! read from a signal descriptor of its own (`signalfd(2)`), the one source
//! of signals (atomos-event-loop's `Signals`), waited for by the program's
//! main thread while the installation runs on a thread of its own
//! ([`Stop`]): the source is the thread's that made it, never sent to
//! another. Its service runs it as the first process of a PID
//! namespace of its own, which the kernel gives no signal it has no
//! handler for but `SIGKILL` (`pid_namespaces(7)`): a `SIGTERM` that a
//! thread not blocking it took would be dropped there, and one read from
//! the descriptor reaches it. Its unit says so for the build's audit
//! (`X-AtomosStopAnswered=`, `atomos_program_manifest::Root::answers_its_stop`).

use std::convert::Infallible;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex, PoisonError};

use atomos_event_loop::Signals;
use atomos_output::Output;
use atomos_syscall_process::process::Signal;

/// The status a stopped installation ends with: a failure, as it did not
/// install the machine.
pub const STATUS: i32 = 1;

atomos_error::error! {
    /// Why the stop cannot be heard.
    #[derive(Debug)]
    pub enum Unheard {
        /// It cannot be blocked, or its descriptor made.
        #[error(
            "systemd's stop, SIGTERM, could not be made one the installation hears (signalfd(2)), \
             and nothing has been written"
        )]
        Signals(#[from] atomos_event_loop::Error),
        /// The thread the installation runs on while the stop is waited for
        /// cannot be made.
        #[error(
            "the installation has no thread to run on while systemd's stop, SIGTERM, is waited for, \
             and nothing has been written"
        )]
        Thread(#[from] std::io::Error),
        /// The wait for it failed, after the installation may have begun to
        /// write.
        #[error(
            "systemd's stop, SIGTERM, could not be waited for: the installation goes on, and a stop \
             ends it as SIGKILL would"
        )]
        Unread(#[source] atomos_event_loop::Error),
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

/// The status a panic of the installation ends the process with, as a
/// panic of a program's main thread ends it.
const PANICKED: i32 = 101;

/// systemd's stop, `SIGTERM`, blocked and read from a descriptor of its
/// own: atomos-event-loop's one source of signals, which stays on the
/// thread that made it.
#[derive(Debug)]
pub struct Stop {
    /// Where the stop is waited for.
    signals: Signals,
}

impl Stop {
    /// `SIGTERM` blocked in the calling thread, and a descriptor to read it
    /// from: called first of all, while the program is its one thread, so
    /// that every thread it makes after blocks it too.
    ///
    /// # Errors
    ///
    /// [`Unheard::Signals`] where it cannot be blocked or read, or the
    /// program runs a thread besides the calling one.
    pub fn blocked() -> Result<Self, Unheard> {
        let signals = Signals::new(&[Signal::TERM])?;
        Ok(Self { signals })
    }

    /// `install` run on a thread of its own while the calling thread waits
    /// for the stop, and the process ended by whichever comes first: the
    /// end of `install`, with the status it returns (101 where it panics,
    /// as a panic of a program's main thread ends it), or the stop -- what `at_its_stop` says then said on
    /// `output`, and [`STATUS`], whatever the installation is doing. Where
    /// the stop cannot be waited for, that is said, and the installation's
    /// end alone ends the process.
    ///
    /// # Errors
    ///
    /// [`Unheard::Thread`] where the thread cannot be made: nothing of
    /// `install` has run. It returns nothing else.
    pub fn heard_while(
        self,
        at_its_stop: &AtItsStop,
        output: &Output,
        install: impl FnOnce() -> i32 + Send + 'static,
    ) -> Result<Infallible, Unheard> {
        let Self { mut signals } = self;
        let installing = std::thread::Builder::new()
            .name("installation".to_owned())
            // The process ends as the installation does: nothing after it
            // reads what a panic left half done.
            .spawn(move || {
                std::process::exit(
                    std::panic::catch_unwind(AssertUnwindSafe(install)).unwrap_or(PANICKED),
                )
            })?;
        ended(signals.waited(), at_its_stop, output);
        // The installation's thread ends the process, whatever `install`
        // does, so the join never returns.
        let _never = installing.join();
        std::process::exit(PANICKED)
    }
}

/// What a wait for the stop came to: once it came, says `at_its_stop` on
/// `output` and ends the process with [`STATUS`]. Returns only where the
/// wait failed, said: the installation then goes on, and a stop ends it as
/// `SIGKILL` would.
fn ended(
    heard: Result<Signal, atomos_event_loop::Error>,
    at_its_stop: &AtItsStop,
    output: &Output,
) {
    match heard {
        // The descriptor reads only the one signal it was made for.
        Ok(_) => {
            output.error(&at_its_stop.said());
            std::process::exit(STATUS);
        }
        Err(error) => output.error(&atomos_error::said(&Unheard::Unread(error))),
    }
}

#[cfg(test)]
mod tests {
    use super::AtItsStop;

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
    fn a_wait_that_reads_no_stop_is_said_and_ends_nothing() {
        // Requirement: a stop that cannot be read never ends the
        // installation as a stop would. Technique: error guessing, the
        // read refused as signalfd(2) refuses a read of what is no whole
        // record. Oracle: the call returns, and the test's process goes on.
        super::ended(
            Err(atomos_event_loop::Error::Kernel {
                call: "read",
                errno: atomos_syscall_process::Errno::INVAL,
            }),
            &AtItsStop::new("stopped".to_owned()),
            &atomos_output::Output::new(false),
        );
    }
}

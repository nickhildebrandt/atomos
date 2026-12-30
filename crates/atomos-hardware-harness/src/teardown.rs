// SPDX-License-Identifier: Apache-2.0

//! What a run undoes on every way out (decision 0263, amended 2026-12-24):
//! every key and button the harness pressed is let go -- when its claim
//! ends, when it fails, and when the program is stopped by a signal
//! (`SIGTERM`, as `systemctl stop` ends its unit; `SIGINT`, `SIGHUP`).
//!
//! **Why the harness does it itself.** The kernel takes a virtual device
//! away as the program ends, and lets go of what the device held as it
//! goes; but a run that failed half-way through a chord, or was stopped in
//! it, left the person's session meanwhile with a key held by a device
//! about to go. On 2026-12-24 a
//! run at 00:49 failed in the test laptop's live session, and hours later
//! its person's buttons took no clicks (the laptop's journal, pointergrab):
//! whatever the cause there, a harness that leaves nothing held is never
//! one.
//!
//! **How.** Each thing to undo is an [`Undo`], registered while it holds:
//! dropped -- the claim's end, or a failure that returns through it -- it
//! is done and taken off. [`on_signals`] blocks the stopping signals in the
//! program's one thread before any other starts, and starts one thread that
//! waits for them (`sigwait`, an event, never a poll): when one comes, it
//! does every undo still registered, the newest first, and ends the
//! program with the status a shell gives a program a signal ended, 128 and
//! its number. An undo runs under the registry's lock, so that the signal's
//! thread never ends the program half-way through one. `SIGKILL` cannot be
//! caught: then the kernel's own release on the device's removal is all
//! there is for the keys (`input_dev_release_keys`, `drivers/input/input.c`).
//! The harness changes none of the person's settings, so none is left to
//! set back.

use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use atomos_syscall::process::{SignalSet, block_signals, sigwait};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;

/// The signals that stop a run: `systemctl stop`'s, a terminal's and a lost
/// connection's.
pub const STOPPING: [Signal; 3] = [Signal::TERM, Signal::INT, Signal::HUP];

/// Something to undo.
type Action = Box<dyn FnMut() + Send>;

/// The undos registered, each by its number.
#[derive(Default)]
struct Entries {
    /// The next undo's number.
    next: u64,
    /// The undos, the oldest first.
    actions: Vec<(u64, Action)>,
}

/// A registry of undos.
#[derive(Default)]
pub struct Registry {
    entries: Mutex<Entries>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Registry")
            .field("pending", &self.entries().actions.len())
            .finish()
    }
}

/// The program's one registry: a signal's thread reaches it without being
/// handed anything.
pub static PROGRAM: Registry = Registry {
    entries: Mutex::new(Entries {
        next: 0,
        actions: Vec::new(),
    }),
};

impl Registry {
    /// Its entries, locked; a holder that panicked left them whole, as
    /// every change to them is one push or one removal.
    fn entries(&self) -> MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every undo still registered done, the newest first, and taken off:
    /// what a stopping signal's thread does before the program ends.
    pub fn undo_all(&self) {
        let mut entries = self.entries();
        while let Some((_, mut action)) = entries.actions.pop() {
            action();
        }
    }
}

/// A thing to undo, registered while the value lives: done once, when it
/// is dropped or when a stopping signal comes, whichever is first.
#[derive(Debug)]
#[must_use = "an undo is done when it is dropped"]
pub struct Undo {
    registry: &'static Registry,
    id: u64,
}

impl Undo {
    /// `action` registered with the program, to be done once on the run's
    /// way out.
    pub fn registered(action: impl FnMut() + Send + 'static) -> Self {
        Self::registered_with(&PROGRAM, action)
    }

    /// `action` registered with `registry`.
    pub fn registered_with(
        registry: &'static Registry,
        action: impl FnMut() + Send + 'static,
    ) -> Self {
        let mut entries = registry.entries();
        let id = entries.next;
        entries.next += 1;
        entries.actions.push((id, Box::new(action)));
        Self { registry, id }
    }

    /// Whether it is still to be done: registered, and no signal's thread
    /// did it.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.registry
            .entries()
            .actions
            .iter()
            .any(|(id, _)| *id == self.id)
    }
}

impl Drop for Undo {
    fn drop(&mut self) {
        // Done under the lock, so that a signal's thread waits for it and
        // never ends the program half-way through it.
        let mut entries = self.registry.entries();
        if let Some(at) = entries.actions.iter().position(|(id, _)| *id == self.id) {
            let (_, mut action) = entries.actions.remove(at);
            action();
        }
    }
}

/// The status a program a signal ended ends with, as a shell says it: 128
/// and the signal's number.
#[must_use]
pub const fn status(signal: Signal) -> i32 {
    128 + signal.as_raw()
}

/// The program's stopping signals taken, once: blocked in the calling
/// thread, and so in every thread it starts after, and one thread started
/// that waits for them -- when one comes, every undo of the program is
/// done and the program ends with [`status`]. Asked again, it answers as
/// it did the first time. A claim that acts in a person's session asks it
/// before it acts, from the program's one thread.
///
/// # Errors
///
/// What the C library answered, which for these signals is nothing, or
/// [`Errno::AGAIN`] where no thread could be started.
pub fn on_signals() -> Result<(), Errno> {
    static TAKEN: OnceLock<Result<(), Errno>> = OnceLock::new();
    *TAKEN.get_or_init(|| {
        let set = SignalSet::of(&STOPPING)?;
        block_signals(&set)?;
        std::thread::Builder::new()
            .name("teardown".to_owned())
            .spawn(move || ended(sigwait(&set)))
            .map(drop)
            .map_err(|_| Errno::AGAIN)
    })
}

/// The program ended once a stopping signal came (`waited`): every undo
/// still registered done, and the status a shell gives a program the
/// signal ended. A wait that failed -- which the kernel never answers for
/// a set made here -- ends it so too, with 1: a run that could no longer be
/// stopped cleanly does not go on.
fn ended(waited: Result<Signal, Errno>) -> ! {
    PROGRAM.undo_all();
    std::process::exit(waited.map_or(1, status))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use atomos_syscall_process::process::Signal;

    use super::{Registry, STOPPING, Undo, on_signals, status};

    /// Positive: an undo is done once, as it is dropped, and taken off; the
    /// undos a signal's thread does are done the newest first, and are not
    /// done again as their values are dropped.
    #[test]
    fn an_undo_is_done_once_when_it_is_dropped_or_by_the_signal_s_thread_first() {
        let registry: &'static Registry = Box::leak(Box::default());
        let done = Arc::new(Mutex::new(Vec::new()));
        let noted = |number: u32| {
            let done = Arc::clone(&done);
            Undo::registered_with(registry, move || {
                done.lock().expect("unpoisoned").push(number);
            })
        };
        let first = noted(1);
        assert!(first.pending());
        drop(first);
        assert_eq!(*done.lock().expect("unpoisoned"), [1]);
        let second = noted(2);
        let third = noted(3);
        assert_eq!(format!("{registry:?}"), "Registry { pending: 2 }");
        registry.undo_all();
        assert!(!second.pending());
        assert!(!third.pending());
        drop(third);
        drop(second);
        assert_eq!(*done.lock().expect("unpoisoned"), [1, 3, 2]);
        // The program's own registry is the one a signal's thread empties.
        let program = Undo::registered(|| ());
        assert!(program.pending());
    }

    /// The stopping signals are `systemctl stop`'s, a terminal's and a lost
    /// connection's; a program they end says so as a shell does, 128 and
    /// the signal's number. They are taken once, and asked again answer
    /// the same.
    #[test]
    fn a_stopped_run_ends_as_a_shell_says_a_signal_ended_it() {
        assert_eq!(STOPPING, [Signal::TERM, Signal::INT, Signal::HUP]);
        assert_eq!(status(Signal::TERM), 143);
        assert_eq!(status(Signal::INT), 130);
        assert_eq!(on_signals(), Ok(()));
        assert_eq!(on_signals(), Ok(()));
    }
}

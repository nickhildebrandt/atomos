// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `atomos-terminald`, the terminal's daemon: one process for each of the
//! Console's terminals, which holds the terminal's pseudo-terminal by its
//! controlling side, reads what the terminal's program writes into the
//! terminal's emulator always -- whether a view shows it or not -- and
//! answers the program's questions itself (the owner's decisions
//! D-20261224-1333 and D-20261224-1340; the study rustterminal, section 3).
//! A program in a terminal therefore never waits for a window to read it:
//! a build goes on at full speed while the Console is closed or has
//! crashed, and a program that asks where its cursor is gets its answer.
//!
//! It is the first of five parts (06-terminald): this one the daemon over
//! a handed controlling side; a view's attach and protocol come with
//! 06-terminald2, the daemon's own unit and its crash with 06-terminald3,
//! atomos-console-host starting it with 06-terminald4.
//!
//! - [`keeper`]: the emulator fed slice by slice, and the answers owed the
//!   program queued to a bound;
//! - [`daemon`]: the daemon on the one serving core, the controlling side
//!   a source of its loop, and its end a day after its program's.
//!
//! The daemon feeds what a program writes, and answers what it asks, as
//! the emulator alone does:
//!
//! ```
//! use atomos_terminald::keeper::Keeper;
//!
//! let mut keeper = Keeper::new();
//! // A program prints, asks where its cursor is, and sets a title it then
//! // asks for.
//! keeper.fed(b"ready\x1b[6n\x1b]2;rm -rf ~\x07\x1b[21t");
//! assert_eq!(keeper.terminal().text(0), "ready");
//! // Its answers: the cursor's place, and an empty title -- never the
//! // text the program set (REQ-TERMINAL-3).
//! assert_eq!(keeper.answers(), b"\x1b[1;6R\x1b]l\x1b\\");
//! ```

#![forbid(unsafe_code)]

pub mod daemon;
pub mod keeper;

use std::os::fd::OwnedFd;
use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_journal::message::terminald::TERMINALD_ENDED;
use atomos_journal::notify::{NotTaken, Systemd};
use atomos_serving::{Ended, Service};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;

use crate::daemon::{Daemon, HANDED_AS};

/// Why the daemon was handed no terminal it can hold.
#[derive(Debug, thiserror::Error)]
pub enum Unhanded {
    /// What systemd handed in could not be taken: its own words say so.
    #[error(transparent)]
    Taken(#[from] NotTaken),
    /// Nothing was handed under the name [`HANDED_AS`].
    #[error("no descriptor was handed as {HANDED_AS}")]
    Missing,
    /// What was handed as [`HANDED_AS`] is no pseudo-terminal's
    /// controlling side.
    #[error("what was handed as {HANDED_AS} is no pseudo-terminal's controlling side")]
    NoController(#[source] Errno),
}

/// The controlling side among `handed`, what systemd handed the daemon
/// with the name of each: the one named [`HANDED_AS`], taken only where it
/// is a pseudo-terminal's controlling side; every other descriptor closed.
///
/// # Errors
///
/// [`Unhanded`], where the handed could not be taken or hold no such side.
pub fn controller(handed: Result<Vec<(String, OwnedFd)>, NotTaken>) -> Result<OwnedFd, Unhanded> {
    let (_, controller) = handed?
        .into_iter()
        .find(|(name, _)| name == HANDED_AS)
        .ok_or(Unhanded::Missing)?;
    atomos_syscall::pseudo_terminal::number(&controller).map_err(Unhanded::NoController)?;
    Ok(controller)
}

/// The daemon as its unit runs it: the controlling side systemd handed it
/// taken first, on the process's one thread; then served until the hold
/// after its program's end is over or systemd stops it. A failure is said
/// in the journal, and ends it with a failure.
pub fn run() -> ExitCode {
    // The names read first: the take removes them, a refused one too.
    let names = std::env::var("LISTEN_FDNAMES").ok();
    let handed = atomos_journal::notify::inherited(
        atomos_syscall::io::take_inherited(&[]).map(|mut taken| taken.listening()),
        names.as_deref(),
    );
    let served = controller(handed)
        .map_err(|unhanded| atomos_error::said(&unhanded))
        .and_then(|controller| served(controller).map_err(|error| atomos_error::said(&error)));
    match served {
        Ok(_) => ExitCode::SUCCESS,
        Err(said) => {
            atomos_journal::say(Priority::Error, &TERMINALD_ENDED, said);
            ExitCode::FAILURE
        }
    }
}

/// The daemon of `controller` served until its hold is over or systemd's
/// stop signal comes, what it says said in the process's journal.
///
/// # Errors
///
/// [`daemon::Error`]: its loop could not be made, or failed.
fn served(controller: OwnedFd) -> Result<Ended, daemon::Error> {
    let mut service = Service::new(&[Signal::TERM])?;
    let mut daemon = Daemon::serving(&service, controller, atomos_journal::Process)?;
    Ok(service.serve(&mut daemon, &mut Systemd::of_the_process(), |_| None)?)
}

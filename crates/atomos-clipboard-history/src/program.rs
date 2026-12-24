// SPDX-License-Identifier: Apache-2.0

//! The program: `atomos-clipboard-history`, with no argument but
//! `--version`, started by its own unit in the person's session slice
//! (`atomos-clipboard-history.service`), which the compositor grants the
//! clipboard history's role by.
//!
//! Before it reads anything copied it makes itself not dumpable
//! (`PR_SET_DUMPABLE`): no core of its memory -- the text it keeps -- is
//! written when it crashes, and no process of the person's may read its
//! memory or trace it; its unit lets none of its memory be swapped out
//! either, so that what was copied is held in memory alone
//! (D-20261224-1413-13: "held in memory"). Not before the compositor has
//! taken its connection: the compositor grants the role by the unit of
//! the process that connects, read from `/proc/<pid>/cgroup` as it takes
//! the connection, and its own unit shows it only the processes it may
//! trace (`ProtectProc=invisible`), which a process not dumpable is not --
//! so a holder undumpable from its start is served as a public client,
//! shown no data-control, and ends. Until the first round trip is
//! answered, which [`Holder::new`] makes, the holder holds nothing.
//!
//! That moment of being dumpable is safe only because of Yama's ptrace
//! scope (its hardening's `ptrace` row), 1 on every machine with a desktop
//! session (Q-577): a process without `CAP_SYS_PTRACE` attaches to
//! another -- `ptrace`, its memory through `/proc/<pid>/mem` -- only where
//! that one is its descendant or named it its tracer, dumpable or not. The
//! holder is started by the system's service manager, so no process of the
//! person's is among its ancestors, and it names no tracer: nothing of the
//! person's can reach it in the moment before. It holds only with a scope
//! of 1 or more: under 0 a process of the person's could attach in that
//! moment and stay.

use std::convert::Infallible;
use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_journal::message::clipboard_history::{
    CLIPBOARD_HISTORY_KEEPING, CLIPBOARD_HISTORY_NOT_SERVED,
};
use wayland_client::{ConnectError, Connection};

use crate::holder::{Error, Holder};

/// The program's name, as `--version` says it.
pub const PROGRAM: &str = "atomos-clipboard-history";

/// Why the program did not run.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// It was given arguments, which it takes none of.
    #[error("usage: {PROGRAM} takes no argument but --version")]
    Usage,
    /// It could not make itself undumpable, and keeps nothing so.
    #[error("the process could not be made undumpable, so it keeps nothing")]
    Dumpable(#[source] atomos_syscall_process::Errno),
    /// The holder could not run.
    #[error(transparent)]
    Holder(#[from] Error),
}

/// Runs the program with the process's arguments; its exit code.
pub fn run() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, PROGRAM) {
        return ExitCode::from(status);
    }
    let Err(refused) = served(&arguments, Connection::connect_to_env);
    atomos_journal::say(
        Priority::Error,
        &CLIPBOARD_HISTORY_NOT_SERVED,
        atomos_error::said(&refused),
    );
    ExitCode::FAILURE
}

/// The holder served on the compositor's socket `connect` gives -- the one
/// the environment names, as [`run`] has it --, the process made
/// undumpable once the compositor has taken the connection and before
/// anything copied is read, until it cannot go on.
///
/// # Errors
///
/// [`Refused`] for arguments, a process that stays dumpable, or a holder
/// that cannot start or stops: the only way it returns.
pub fn served(
    arguments: &[String],
    connect: impl FnOnce() -> Result<Connection, ConnectError>,
) -> Result<Infallible, Refused> {
    if !arguments.is_empty() {
        return Err(Refused::Usage);
    }
    let connection = connect().or(Err(Error::Connect))?;
    // The round trip of `new` answered: the compositor has judged the
    // connection by the process's unit, and nothing copied is read yet.
    let mut holder = Holder::new(connection)?;
    atomos_syscall::process::set_dumpable(false).map_err(Refused::Dumpable)?;
    atomos_journal::say(
        Priority::Info,
        &CLIPBOARD_HISTORY_KEEPING,
        "keeps what is copied after its program closes",
    );
    let Err(stopped) = holder.run();
    Err(Refused::Holder(stopped))
}

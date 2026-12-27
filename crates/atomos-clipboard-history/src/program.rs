// SPDX-License-Identifier: Apache-2.0

//! The program: `atomos-clipboard-history`, with no argument but
//! `--version`, started by its own unit in the person's session slice
//! (`atomos-clipboard-history.service`), which the compositor grants the
//! clipboard history's role by.
//!
//! Before it reads anything it makes itself not dumpable
//! (`PR_SET_DUMPABLE`): no core of its memory -- the text it keeps -- is
//! written when it crashes, and no process of the person's may read its
//! memory or trace it; its unit lets none of its memory be swapped out
//! either, so that what was copied is held in memory alone
//! (D-20261224-1413-13: "held in memory").

use std::convert::Infallible;
use std::process::ExitCode;

use atomos_journal::Priority;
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
    atomos_journal::say(Priority::Error, &atomos_error::said(&refused));
    ExitCode::FAILURE
}

/// The holder served on the compositor's socket `connect` gives -- the one
/// the environment names, as [`run`] has it --, once the process is
/// undumpable, until it cannot go on.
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
    atomos_syscall::process::set_dumpable(false).map_err(Refused::Dumpable)?;
    let connection = connect().or(Err(Error::Connect))?;
    let mut holder = Holder::new(connection)?;
    atomos_journal::say(
        Priority::Info,
        "keeps what is copied after its program closes",
    );
    let Err(stopped) = holder.run();
    Err(Refused::Holder(stopped))
}

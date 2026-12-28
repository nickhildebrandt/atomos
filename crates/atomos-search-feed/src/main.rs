// SPDX-License-Identifier: Apache-2.0

//! `atomos-search-feed`, the central search's one privileged step (decision
//! 0205): a socket-activated service (`Accept=yes`, the connection its
//! standard input) that holds `CAP_SYS_ADMIN` alone, answers the person's
//! search service's `de.ts13.atomos.SearchFeed.Grant`, and, where the home is
//! the person's home dataset, gives up every capability and passes on the
//! events of a fanotify group marking it and its child datasets beneath it
//! whole ([`atomos_search_feed::service`]) for as long as the connection
//! lasts; what it refused it says to the journal and to the peer.
//!
//! It takes no word of its own ([`atomos_search_feed::command_line`]) and
//! answers `--help` and `--version`.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_search_feed::command_line::COMMAND_LINE;
use atomos_search_feed::service::{self, Scope};

/// Says `text` to the journal at `priority`, through the process's
/// journal (decision 0256), from the line that calls it: the one place the
/// program writes a line (§5d rule 27).
#[track_caller]
fn say(priority: Priority, text: impl std::fmt::Display) {
    atomos_journal::say(priority, &format!("atomos-search-feed: {text}"));
}

fn main() -> ExitCode {
    // It ends when its work is done, often right after its last line -- a
    // refused command line's too: journald learns a datagram's unit from
    // its sender's /proc, which an ended process no longer has, and a
    // stream's as it is opened (decision 0256).
    let _ = atomos_journal::keep_the_stream();
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_arguments::invoked_with(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::Lines::new(&mut atomos_journal::Process, Priority::Error),
    ) {
        return ExitCode::from(status);
    }
    match served() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            say(Priority::Warning, atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// Why the connection was not served.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// Standard input, the connection, could not be taken.
    #[error("standard input, the connection, could not be taken")]
    Connection(#[source] std::io::Error),
    /// The connection was not served.
    #[error(transparent)]
    Served(#[from] atomos_search_feed::Error),
}

/// The connection on standard input served.
fn served() -> Result<(), Error> {
    let connection = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(Error::Connection)?;
    // The table of the namespace the service's own thread opens each
    // mount point in: the unit's, of its own.
    service::serve(
        UnixStream::from(connection),
        atomos_mounts::thread_table,
        Scope::FileSystem,
    )?;
    Ok(())
}

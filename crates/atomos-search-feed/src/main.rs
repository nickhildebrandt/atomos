// SPDX-License-Identifier: Apache-2.0

//! `atomos-search-feed`, the central search's one privileged step (decision
//! 0205): a socket-activated service (`Accept=yes`, the connection its
//! standard input) that holds `CAP_SYS_ADMIN` alone, answers the person's
//! search service's `de.ts13.atomos.SearchFeed.Grant`, and, where the home is
//! the person's home dataset, gives up every capability and passes on the
//! events of a fanotify group marking it and its child datasets beneath it
//! whole ([`atomos_search_feed::service`]) for as long as the connection
//! lasts; what it refused it says to the journal and to the peer, and
//! ends with success: only a fault of its own fails its unit
//! (`atomos_journal::per_connection`).

#![forbid(unsafe_code)]

use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_search_feed::service::{self, Scope};

/// What the program is asked, where it is asked anything else.
const USAGE: &str =
    "usage: atomos-search-feed (its socket unit runs it, a connection on standard input)";

/// Says `text` to the journal at `priority`, through the process's
/// journal (decision 0256), from the line that calls it: the one place the
/// program writes a line (§5d rule 27).
#[track_caller]
#[expect(
    clippy::disallowed_methods,
    reason = "free text of a program not yet converted to the journal's catalogue: a debt of ci/journal-unidentified.tsv (CONTRIBUTING.md §5d rule 27)"
)]
fn say(priority: Priority, text: impl std::fmt::Display) {
    atomos_journal::record(&atomos_journal::entry::Entry::unidentified(
        priority,
        &format!("atomos-search-feed: {text}"),
    ));
}

fn main() -> ExitCode {
    // It ends when its work is done, often right after its last line:
    // journald learns a datagram's unit from its sender's /proc, which an
    // ended process no longer has, and a stream's as it is opened (decision
    // 0256).
    let _ = atomos_journal::keep_the_stream();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    if !arguments.is_empty() {
        say(Priority::Error, USAGE);
        return ExitCode::from(2);
    }
    match served() {
        Ok(()) => ExitCode::SUCCESS,
        // What the peer asked and was answered -- a home refused, a call
        // not known, a message that is none, a peer gone or silent -- ends
        // the instance with success, its unit never failed by whoever may
        // connect; only a fault of the service's own fails it.
        Err(error) => {
            let (priority, status) = atomos_journal::per_connection::ended(&error);
            say(priority, atomos_error::said(&error));
            ExitCode::from(status)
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

impl atomos_error::Sided for Error {
    /// Standard input not taken is the service's own; the rest is as the
    /// library's error says it.
    fn side(&self) -> atomos_error::Side {
        match self {
            Self::Connection(_) => atomos_error::Side::Own,
            Self::Served(error) => error.side(),
        }
    }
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

#[cfg(test)]
mod tests {
    use atomos_error::{Side, Sided as _};

    use super::Error;

    #[test]
    fn a_connection_not_taken_is_the_service_s_own_fault() {
        let untaken = Error::Connection(std::io::Error::from_raw_os_error(24));
        assert_eq!(untaken.side(), Side::Own);
        assert_eq!(
            atomos_error::said(&untaken),
            "standard input, the connection, could not be taken: Too many open files (os \
             error 24)"
        );
    }
}

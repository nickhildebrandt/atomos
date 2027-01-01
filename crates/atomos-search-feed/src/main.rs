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
//!
//! It takes no word of its own ([`atomos_search_feed::command_line`]) and
//! answers `--help` and `--version`.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_journal::message::search_feed::SEARCH_FEED_CONNECTION_NOT_SERVED;
use atomos_journal::notify::{Systemd, last_words};
use atomos_search_feed::command_line::COMMAND_LINE;
use atomos_search_feed::service::{self, Scope};

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    // Its whole work is its last words, as it ends right after: each line
    // goes by its stream, which keeps its unit (decision 0256 §1); its
    // journal alone hears the stop, which no service manager waits for.
    last_words(&mut Systemd::default(), || {
        if let ControlFlow::Break(status) = atomos_output::invoked_with_refusals(
            &COMMAND_LINE,
            &identity,
            &mut atomos_journal::command_line_refusals(
                &mut atomos_journal::Process,
                Priority::Error,
            ),
        ) {
            return ExitCode::from(status);
        }
        match served() {
            Ok(()) => ExitCode::SUCCESS,
            // What the peer asked and was answered -- a home refused, a call
            // not known, a message that is none, a peer gone or silent -- ends
            // the instance with success, its unit never failed by whoever may
            // connect; only a fault of the service's own fails it.
            Err(error) => {
                let (priority, status) = atomos_journal::per_connection::ended(&error);
                atomos_journal::say(
                    priority,
                    &SEARCH_FEED_CONNECTION_NOT_SERVED,
                    format_args!(
                        "the connection was not served: {}",
                        atomos_error::said(&error)
                    ),
                );
                ExitCode::from(status)
            }
        }
    })
}

atomos_error::error! {
    /// Why the connection was not served.
    #[derive(Debug)]
    enum Error {
        /// Standard input, the connection, could not be taken.
        #[error("standard input, the connection, could not be taken")]
        Connection(#[source] std::io::Error),
        /// The connection was not served.
        #[error(transparent)]
        Served(#[from] atomos_search_feed::Error),
    }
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

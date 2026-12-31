// SPDX-License-Identifier: Apache-2.0

//! `atomos-idmap`, the map service of a person's user namespaces
//! (decisions 0298 §6 and 0325 point 7): a socket-activated service
//! (`Accept=yes`, the connection its standard input) that holds
//! `CAP_SETUID` and `CAP_SETGID` alone and answers `de.ts13.atomos.IdMap.Map`
//! for its one caller ([`atomos_idmap::instance`]); what it refused it says
//! to the journal and to the peer, and ends with success: only a fault of
//! its own fails its unit (`atomos_journal::per_connection`).

#![forbid(unsafe_code)]

use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;

use atomos_accounts::subid;
use atomos_idmap::instance::{self, Machine};
use atomos_idmap::judgement::Texts;
use atomos_journal::Priority;
use atomos_journal::message::idmap::{IDMAP_CONNECTION_NOT_SERVED, IDMAP_NOT_STARTED};

/// What the program is asked, where it is asked anything else.
const USAGE: &str = "usage: atomos-idmap (its socket unit runs it, a connection on standard input)";

/// Where the accounts are named, passwd(5).
const PASSWD: &str = "/etc/passwd";

fn main() -> ExitCode {
    // Its lines go to standard error, the journal's stream: the instance's
    // filter holds no call of a socket's, which journald's own socket
    // would need at the first line said after it is confined.
    let _ = atomos_journal::keep_the_stream();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    if !arguments.is_empty() {
        atomos_journal::say(Priority::Error, &IDMAP_NOT_STARTED, USAGE);
        return ExitCode::from(2);
    }
    match served() {
        Ok(()) => ExitCode::SUCCESS,
        // What the caller asked and was refused ends the instance with
        // success, its unit never failed by whoever may connect; only a
        // fault of the service's own fails it.
        Err(error) => {
            let (priority, status) = atomos_journal::per_connection::ended(&error);
            atomos_journal::say(
                priority,
                &IDMAP_CONNECTION_NOT_SERVED,
                format_args!(
                    "the connection was not served: {}",
                    atomos_error::said(&error)
                ),
            );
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
    /// A file the ranges are read from could not be read.
    #[error("{path} could not be read")]
    Unread {
        /// The file.
        path: &'static str,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
    /// The connection was not served.
    #[error(transparent)]
    Served(#[from] instance::Error),
}

impl atomos_error::Sided for Error {
    /// Standard input not taken and a file not read are the service's own;
    /// the rest is as the instance's error says it.
    fn side(&self) -> atomos_error::Side {
        match self {
            Self::Connection(_) | Self::Unread { .. } => atomos_error::Side::Own,
            Self::Served(error) => error.side(),
        }
    }
}

/// The text of `path`; empty where there is no such file -- a machine
/// without `/etc/nsswitch.conf`, or without a range of one kind.
fn text(path: &'static str) -> Result<String, Error> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(source) => Err(Error::Unread { path, source }),
    }
}

/// The connection on standard input served.
fn served() -> Result<(), Error> {
    let connection = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(Error::Connection)?;
    let [nsswitch, passwd, users, groups] =
        [subid::NSSWITCH, PASSWD, subid::SUBUID, subid::SUBGID].map(text);
    let (nsswitch, passwd, users, groups) = (nsswitch?, passwd?, users?, groups?);
    let machine = Machine {
        texts: Texts {
            nsswitch: &nsswitch,
            passwd: &passwd,
            subuid: &users,
            subgid: &groups,
        },
        processes: Path::new("/proc"),
        initial: &|namespace| atomos_syscall::namespace::initial(namespace),
    };
    instance::serve(UnixStream::from(connection), &machine)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_error::{Side, Sided as _};

    use super::{Error, text};

    /// Verifies: REQ-ENV-9. Technique: partition. Oracle: specification.
    ///
    /// Standard input not taken and a file of the ranges not read are the
    /// service's own fault (§5d rule 39), said with their cause.
    #[test]
    fn a_connection_not_taken_and_a_file_not_read_are_the_service_s_own_fault() {
        let untaken = Error::Connection(std::io::Error::from_raw_os_error(24));
        assert_eq!(untaken.side(), Side::Own);
        let unread = Error::Unread {
            path: "/etc/subuid",
            source: std::io::Error::from_raw_os_error(13),
        };
        assert_eq!(unread.side(), Side::Own);
        assert_eq!(
            atomos_error::said(&unread),
            "/etc/subuid could not be read: Permission denied (os error 13)"
        );
    }

    /// Verifies: REQ-ENV-10. Technique: partition. Oracle: specification.
    ///
    /// A file of the ranges that is not there is read as empty: a machine
    /// without `/etc/nsswitch.conf`, or without a range of one kind. One
    /// that is there but cannot be read is no empty file: its path is said.
    #[test]
    fn a_file_that_is_not_there_is_read_as_empty() {
        assert_eq!(
            text("/nonexistent/atomos-idmap/subuid").expect("read"),
            String::new()
        );
        let unread = text("/").expect_err("a directory is no text");
        assert!(
            matches!(unread, Error::Unread { path: "/", .. }),
            "{}",
            atomos_error::said(&unread)
        );
    }
}

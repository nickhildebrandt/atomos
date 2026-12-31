// SPDX-License-Identifier: Apache-2.0

//! The map asked of the service ([`mapped`]), and the one `main` of its
//! client programs ([`run`]): `atomos-newuidmap` and `atomos-newgidmap`,
//! linked at `/usr/bin/newuidmap` and `/usr/bin/newgidmap`, newuidmap(1)'s
//! interface, which every rootless tool executes by name. Neither holds a
//! bit or a capability: the process is named by the pidfd the client
//! opens itself, and judged by the service, which holds the capabilities.
//! A refusal is one line, `newuidmap: <why>`, which the program says on
//! standard error as every atomos program says its last word -- an entry
//! of the journal's catalogue --, and the status 1, as shadow's programs
//! say theirs to the tool that ran them.

use std::ffi::OsString;
use std::os::fd::OwnedFd;
use std::path::Path;

use atomos_syscall::process::{PidfdFlags, pidfd_open};
use atomos_syscall_process::process::Pid;
use atomos_syscall_process::thread::{Extent, Ids};
use atomos_varlink::client::Client;

use crate::refusal::Refusal;
use crate::{Error, LIMIT, PATIENCE, SOCKET, arguments, request};

/// `extents` written as the map of `ids` of the user namespace of the
/// process `process` names, a pidfd, by the service at the socket `path`;
/// the pidfd passed to it, the call's one descriptor.
///
/// # Errors
///
/// [`Error::Unreachable`] where no service listens there,
/// [`Error::Varlink`] where the exchange failed, [`Error::Refused`] with
/// the refusal the service answered, and [`Error::Answer`] for a reply
/// that names anything.
pub fn mapped(path: &Path, process: OwnedFd, ids: Ids, extents: &[Extent]) -> Result<(), Error> {
    mapped_over(connected(path)?, process, ids, extents)
}

/// A connection to the service at `path`.
fn connected(path: &Path) -> Result<Client, Error> {
    Client::connect(path, LIMIT).map_err(|source| Error::Unreachable {
        path: path.to_path_buf(),
        source,
    })
}

/// `extents` written as the map of `ids` of the user namespace of the
/// process `process` names, by the service `client` is connected to.
///
/// # Errors
///
/// As [`mapped`]'s, but for the service's socket, which was reached.
pub fn mapped_over(
    mut client: Client,
    process: OwnedFd,
    ids: Ids,
    extents: &[Extent],
) -> Result<(), Error> {
    let answer = client
        .call(&request::call(ids, extents), vec![process], PATIENCE)
        .map_err(Error::Varlink)?;
    if answer.reply.error.is_some() {
        return Err(Error::Refused(Refusal::of(&answer.reply)));
    }
    if !answer.reply.parameters.is_empty() || !answer.descriptors.is_empty() {
        return Err(Error::Answer);
    }
    Ok(())
}

/// The command newuidmap(1) names for `ids`: `newuidmap` for a namespace's
/// users, `newgidmap` for its groups -- what the client says its refusals
/// as.
#[must_use]
pub fn command(ids: Ids) -> &'static str {
    match ids {
        Ids::Users => "newuidmap",
        Ids::Groups => "newgidmap",
    }
}

/// Why the client asked nothing, or had nothing mapped.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// An argument is no text.
    #[error("an argument is no text")]
    Unreadable,
    /// The arguments are not newuidmap(1)'s.
    #[error(transparent)]
    Malformed(#[from] arguments::Malformed),
    /// The process could not be named by a pidfd.
    #[error("process {pid} cannot be named")]
    Process {
        /// Its number.
        pid: i32,
        /// What the kernel answered.
        #[source]
        source: atomos_syscall_process::Errno,
    },
    /// The map was not written.
    #[error(transparent)]
    Mapped(#[from] Error),
}

/// The client of `ids` run with `arguments`, its own name not among them:
/// the map they ask asked of the service at [`SOCKET`].
///
/// # Errors
///
/// Why the map was not written, which the program says as its last word
/// ([`said`]) and ends with status 1.
pub fn run(ids: Ids, arguments: &[OsString]) -> Result<(), Failure> {
    asked(ids, arguments, Path::new(SOCKET))
}

/// The map `arguments` ask, asked of the service at `socket`.
fn asked(ids: Ids, arguments: &[OsString], socket: &Path) -> Result<(), Failure> {
    let words = arguments
        .iter()
        .map(|argument| argument.to_str())
        .collect::<Option<Vec<&str>>>()
        .ok_or(Failure::Unreadable)?;
    let asked = arguments::read(&words)?;
    let process = Pid::from_raw(asked.pid)
        .ok_or(Failure::Malformed(arguments::Malformed::Process(
            asked.pid.to_string(),
        )))
        .and_then(|pid| {
            pidfd_open(pid, PidfdFlags::empty()).map_err(|source| Failure::Process {
                pid: asked.pid,
                source,
            })
        })?;
    mapped(socket, process, ids, &asked.extents).map_err(Failure::Mapped)
}

/// `failure` of the client of `ids` said: `<command>: <why>`, every cause
/// after it, and newuidmap(1)'s synopsis after arguments that are not its
/// own -- in one line.
#[must_use]
pub fn said(ids: Ids, failure: &Failure) -> String {
    let command = command(ids);
    let why = atomos_error::said(failure);
    let usage = if matches!(failure, Failure::Malformed(_)) {
        format!(
            "; usage: {command} <pid> <inside> <outside> <count> [<inside> <outside> <count>]..."
        )
    } else {
        String::new()
    };
    format!("{command}: {why}{usage}")
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;
    use std::path::Path;

    use atomos_syscall_process::thread::Ids;

    use super::{Failure, asked, command, said};

    /// `words` as a program's arguments.
    fn arguments(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    /// Verifies: REQ-ENV-41. Technique: exhaustive. Oracle: specification.
    ///
    /// Each client says its refusals as the command a tool executed: both
    /// kinds, held to newuidmap(1) and newgidmap(1).
    #[test]
    fn each_client_is_the_command_its_kind_names() {
        assert_eq!(command(Ids::Users), "newuidmap");
        assert_eq!(command(Ids::Groups), "newgidmap");
    }

    /// Verifies: REQ-ENV-41. Technique: partition. Oracle: specification.
    ///
    /// Arguments that ask nothing are said, with the usage, before anything
    /// is opened or asked: an argument that is no text, and arguments of no
    /// extent -- one line, the command first, the synopsis after the
    /// reason.
    #[test]
    fn arguments_that_ask_nothing_are_said_with_the_usage() {
        let unreadable = vec![OsString::from_vec(vec![0xff]), OsString::from("0")];
        let nowhere = Path::new("/nonexistent/socket");
        let failure = asked(Ids::Users, &unreadable, nowhere).expect_err("refused");
        assert_eq!(
            said(Ids::Users, &failure),
            "newuidmap: an argument is no text"
        );

        let failure = asked(Ids::Groups, &arguments(&["42"]), nowhere).expect_err("refused");
        assert_eq!(
            said(Ids::Groups, &failure),
            "newgidmap: no extent follows the process; usage: newgidmap <pid> <inside> \
             <outside> <count> [<inside> <outside> <count>]..."
        );
    }

    /// Verifies: REQ-ENV-41. Technique: fault-injection. Oracle:
    /// observation.
    ///
    /// A process that cannot be named and a service that cannot be reached
    /// are said, each with its cause: a process number nobody has (the
    /// largest), and this process's own asked of a socket that is not there
    /// -- the kernel's `ESRCH`, and the path named.
    #[test]
    fn a_process_not_there_and_a_service_not_reached_are_said() {
        let nowhere = Path::new("/nonexistent/atomos-idmap/socket");
        let failure = asked(
            Ids::Users,
            &arguments(&["2147483647", "0", "1000", "1"]),
            nowhere,
        )
        .expect_err("refused");
        assert!(matches!(failure, Failure::Process { pid: i32::MAX, .. }));
        let own = std::process::id().to_string();
        let failure =
            asked(Ids::Users, &arguments(&[&own, "0", "1000", "1"]), nowhere).expect_err("refused");
        let line = said(Ids::Users, &failure);
        assert!(
            line.starts_with(
                "newuidmap: the map service at /nonexistent/atomos-idmap/socket cannot be reached"
            ),
            "{line}"
        );
        assert_eq!(line.lines().count(), 1, "{line}");
    }
}

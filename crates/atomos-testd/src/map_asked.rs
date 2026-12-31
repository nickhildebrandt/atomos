// SPDX-License-Identifier: Apache-2.0

//! `ask-map <socket> <file>`: one call of the map service's `Map` made at
//! `<socket>`, as the person who runs it, with `<file>` opened as the
//! call's one descriptor where a client passes the process's pidfd -- what
//! no client of the image can make: the clients open the pidfd themselves,
//! and Debian 13's `varlinkctl` hands no descriptor. The map asked is the
//! caller's own user id. A map written is said as `written` on `out`; a
//! refusal fails the program, said as `refused: <its error's name>`, as
//! the clients fail where the service refused (decision 0325 point 7, the
//! class-S breaker "a descriptor that is no pidfd").

use std::io::Write;
use std::os::fd::OwnedFd;
use std::path::Path;

use atomos_error::said;
use atomos_idmap_interface::client::mapped_over;
use atomos_idmap_interface::{Error, LIMIT};
use atomos_syscall::process::getuid;
use atomos_syscall_process::thread::{Extent, Ids};
use atomos_varlink::client::Client;

/// The call `arguments` name made, and a map written said on `out`.
///
/// # Errors
///
/// Arguments that are not `<socket> <file>`, a file that could not be
/// opened, a service that could not be reached, the map refused, an
/// exchange that broke off, and a line that could not be said.
pub(crate) fn ask(arguments: &[String], out: &mut impl Write) -> Result<(), String> {
    let [socket, file] = arguments else {
        return Err("usage: ask-map <socket> <file>".to_owned());
    };
    let descriptor =
        std::fs::File::open(file).map_err(|error| format!("{file}: {}", said(&error)))?;
    asked(connected(socket)?, descriptor.into(), out)
}

/// A connection to the service at `socket`, or why not.
fn connected(socket: &str) -> Result<Client, String> {
    Client::connect(Path::new(socket), LIMIT).map_err(|error| format!("{socket}: {}", said(&error)))
}

/// The map of the caller's own user id asked over `client`, `descriptor`
/// the call's one descriptor, and a map written said on `out`.
fn asked(client: Client, descriptor: OwnedFd, out: &mut impl Write) -> Result<(), String> {
    let own = Extent {
        inside: 0,
        outside: getuid().as_raw(),
        count: 1,
    };
    match mapped_over(client, descriptor, Ids::Users, &[own]) {
        Ok(()) => writeln!(out, "written").map_err(|error| said(&error)),
        Err(Error::Refused(refusal)) => Err(format!("refused: {}", refusal.word())),
        Err(error) => Err(said(&error)),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixStream;
    use std::thread::JoinHandle;

    use atomos_idmap_interface::LIMIT;
    use atomos_idmap_interface::refusal::Refusal;
    use atomos_varlink::client::Client;

    use super::{ask, asked};

    /// A service of the test's own on the other end of a connected pair,
    /// and a client on this end: the service reads one call to its NUL
    /// and answers `answer`, or closes unanswered where it is `None`; it
    /// hands back the call it read.
    fn answering(answer: Option<Vec<u8>>) -> (Client, JoinHandle<Vec<u8>>) {
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let service = std::thread::spawn(move || {
            let mut call = Vec::new();
            let mut byte = [0; 1];
            while theirs.read(&mut byte).expect("the call") == 1 && byte[0] != 0 {
                call.push(byte[0]);
            }
            if let Some(answer) = answer {
                theirs.write_all(&answer).expect("answered");
                theirs.write_all(&[0]).expect("its end");
            }
            call
        });
        (Client::over(ours, LIMIT), service)
    }

    /// A descriptor that is no pidfd.
    fn no_pidfd() -> std::os::fd::OwnedFd {
        std::fs::File::open("/dev/null").expect("/dev/null").into()
    }

    /// Verifies: REQ-ENV-30. Technique: partition. Oracle: specification.
    ///
    /// The service's answer is said as it came: a refusal fails, named by
    /// its error's name, a map written is said on `out`; the call is
    /// `Map`'s; and a service that ends the conversation unanswered fails
    /// too, never a line.
    #[test]
    fn a_refusal_fails_by_its_name_and_only_a_map_written_is_said() {
        let (client, service) = answering(Some(Refusal::NotAProcess.reply().json()));
        let mut out = Vec::new();
        let refused = asked(client, no_pidfd(), &mut out).expect_err("refused");
        let call = String::from_utf8(service.join().expect("served")).expect("text");
        assert!(call.contains(atomos_idmap_interface::MAP), "{call}");
        assert_eq!(refused, "refused: de.ts13.atomos.IdMap.NotAProcess");
        assert_eq!(out, b"");

        let (client, service) = answering(Some(b"{\"parameters\":{}}".to_vec()));
        let mut out = Vec::new();
        asked(client, no_pidfd(), &mut out).expect("answered");
        service.join().expect("served");
        assert_eq!(out, b"written\n");

        let (client, service) = answering(None);
        let mut out = Vec::new();
        assert!(asked(client, no_pidfd(), &mut out).is_err());
        service.join().expect("served");
        assert_eq!(out, b"");
    }

    /// Verifies: REQ-ENV-30. Technique: partition. Oracle: specification.
    ///
    /// Arguments that are not `<socket> <file>`, a file that is not there
    /// and a socket nobody listens at fail with what failed named.
    #[test]
    fn what_cannot_be_asked_fails_naming_it() {
        let mut out = Vec::new();
        let words = |words: &[&str]| -> Vec<String> {
            words.iter().map(|word| (*word).to_owned()).collect()
        };
        assert!(
            ask(&words(&["one"]), &mut out)
                .expect_err("usage")
                .starts_with("usage")
        );
        let why = ask(
            &words(&["/nonexistent/socket", "/nonexistent/file"]),
            &mut out,
        )
        .expect_err("no file");
        assert!(why.starts_with("/nonexistent/file: "), "{why}");
        let why = ask(&words(&["/nonexistent/socket", "/dev/null"]), &mut out).expect_err("nobody");
        assert!(why.starts_with("/nonexistent/socket: "), "{why}");
        assert_eq!(out, b"");
    }
}

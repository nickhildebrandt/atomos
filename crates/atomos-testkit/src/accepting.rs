// SPDX-License-Identifier: Apache-2.0

//! Whether a program a test started accepts connections on its Unix stream
//! socket: listening, not only bound.
//!
//! **The race this ends.** A server makes its socket's file at `bind(2)`
//! and accepts connections only after `listen(2)`; a client that connects
//! between the two is refused (`ECONNREFUSED`). A test that took the file's
//! existence for the server's readiness was refused so under load:
//! atomos-keyring's bus (2026-12-21), and, by the same reading, Weston's
//! and the test bus's sockets of the desktop test kit's display and
//! `swtpm`'s of the harness and of the update and delivery tests. With
//! `listen(2)` held back 200 ms in the server (strace's fault injection),
//! the keyring's tests were refused every run (measurement 0170).
//!
//! **The ways, and when each is the one.** A server that says it listens
//! -- a unit's `READY=1` -- is waited for by that word, an event. A socket
//! the test binds and listens on itself and hands the server -- the test's
//! bus ([`crate::bus`]), the machine's TPM, given `swtpm` as its standard
//! input (`atomos_qemu::tpm::Tpm::listening`) -- needs no wait. For a server that says nothing and binds by itself -- Weston,
//! `swtpm` serving a tool -- [`accepts`] asks the kernel: a connection to
//! the socket is accepted into its backlog once, and only once, it
//! listens. The connection is closed at once; each of those servers takes
//! a client that leaves before its first word as one that left. [`waited`]
//! asks it until the server's sockets accept, its wait in between the
//! server's end -- an event, its pidfd readable -- so that a server that
//! failed is said at once and not after the bound.

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_syscall_process::Errno;

use crate::own_time::Within;

/// How long a server's end is waited for between two asks whether its
/// sockets accept: the kernel says nothing when a socket starts to listen.
const ASKED_AGAIN: Duration = Duration::from_millis(20);

/// Why a server's sockets were not waited for to accept.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unready {
    /// The server ended first.
    #[error("the server ended before its sockets accepted")]
    Ended,
    /// The bound passed first.
    #[error("the server's sockets did not accept within {0:?} of the test's own time")]
    Silent(Duration),
    /// Whether the server ended could not be asked of the kernel.
    #[error("whether the server ended could not be asked")]
    Asked(#[source] Errno),
}

/// Whether the Unix stream socket at `socket` accepts a connection now:
/// bound and listened on. Reached through its directory's descriptor
/// (CONTRIBUTING §5d rule 40), so however deep the directory lies. False
/// where nothing is bound there yet, where it is bound and not listened
/// on, and where its directory is not there.
#[must_use]
pub fn accepts(socket: &Path) -> bool {
    let Some(directory) = socket.parent() else {
        return false;
    };
    atomos_qemu::directory::Directory::open(directory).is_ok_and(|directory| {
        directory
            .address(socket)
            .is_ok_and(|address| UnixStream::connect(address).is_ok())
    })
}

/// Waits until every socket of `sockets` accepts ([`accepts`]), the server
/// that binds them the process `server`, `within` at most: between two
/// asks the server's end is waited for, 20 ms at most.
///
/// # Errors
///
/// [`Unready::Ended`] where the server ended first, [`Unready::Silent`]
/// where `within` passed first, [`Unready::Asked`] where the kernel would
/// not say whether it ended.
pub fn waited(sockets: &[PathBuf], server: u32, within: &Within) -> Result<(), Unready> {
    while !sockets.iter().all(|socket| accepts(socket)) {
        let ended = crate::processes::ended_within(server, ASKED_AGAIN).map_err(Unready::Asked)?;
        if ended || within.passed() {
            return Err(if ended {
                Unready::Ended
            } else {
                Unready::Silent(within.bound())
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::{UnixDatagram, UnixListener};
    use std::process::Stdio;
    use std::time::Duration;

    use super::{Unready, accepts, waited};
    use crate::own_time::Within;
    use crate::timeout::Timeout;

    /// Verifies: STD-TEST-12. Technique: state-transition -- a server
    /// listening, one that ends before it listens, and one that never
    /// listens. Oracle: `listen(2)`'s and `pidfd_open(2)`'s contracts:
    /// listening ends the wait at once, the server's end ends it as it
    /// comes, and the bound ends it where neither comes.
    #[test]
    fn a_server_is_waited_for_until_it_listens_ends_or_the_bound_passes() {
        let directory =
            crate::shallow::directory("testkit-accepting").expect("a directory of the test's own");
        let socket = directory.path().join("server");
        let absent = directory.path().join("absent");
        let running = std::process::id();
        let _listening = UnixListener::bind(&socket).expect("bound and listened on");
        let forever = Within::new(Timeout::Answer);
        assert_eq!(
            waited(std::slice::from_ref(&socket), running, &forever),
            Ok(())
        );
        let mut ending = crate::run::command("/bin/true")
            .stdin(Stdio::null())
            .spawn()
            .expect("true runs");
        assert_eq!(
            waited(&[socket.clone(), absent.clone()], ending.id(), &forever),
            Err(Unready::Ended)
        );
        let _ended = ending.wait().expect("reaped");
        let spent = Within::new_by(Duration::ZERO);
        assert_eq!(
            waited(&[absent], running, &spent),
            Err(Unready::Silent(Duration::ZERO))
        );
        assert_eq!(
            atomos_error::said(&Unready::Silent(Duration::ZERO)),
            "the server's sockets did not accept within 0ns of the test's own time"
        );
        assert_eq!(
            atomos_error::said(&Unready::Ended),
            "the server ended before its sockets accepted"
        );
        assert_eq!(
            atomos_error::said(&Unready::Asked(atomos_syscall_process::Errno::PERM)),
            format!(
                "whether the server ended could not be asked: {}",
                atomos_syscall_process::Errno::PERM
            )
        );
    }

    #[test]
    fn a_socket_listened_on_accepts() {
        let directory =
            crate::shallow::directory("accepting").expect("a directory of the test's own");
        let socket = directory.path().join("server");
        let _listening = UnixListener::bind(&socket).expect("bound and listened on");
        assert!(accepts(&socket));
    }

    #[test]
    fn a_socket_only_bound_does_not_accept_though_its_file_is_there() {
        // A datagram socket stands for a stream socket between bind(2) and
        // listen(2): bound, its file there, and a stream connection to it
        // refused -- the moment a test that looked for the file connected
        // in, and was refused.
        let directory =
            crate::shallow::directory("accepting").expect("a directory of the test's own");
        let socket = directory.path().join("server");
        let _bound = UnixDatagram::bind(&socket).expect("bound");
        assert!(socket.exists());
        assert!(!accepts(&socket));
    }

    #[test]
    fn nothing_bound_and_no_directory_do_not_accept() {
        let directory =
            crate::shallow::directory("accepting").expect("a directory of the test's own");
        assert!(!accepts(&directory.path().join("server")));
        assert!(!accepts(&directory.path().join("absent/server")));
        assert!(!accepts(std::path::Path::new("/")));
    }

    #[test]
    fn a_socket_deeper_than_an_address_holds_is_reached_by_its_directory() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let deep = crate::qemu::deeper_than_an_address(temporary.path());
        let socket = deep.join("server");
        assert!(
            socket.as_os_str().len() > atomos_qemu::directory::ADDRESS_LENGTH,
            "{}",
            socket.display()
        );
        let directory = atomos_qemu::directory::Directory::open(&deep).expect("opened");
        let _listening =
            UnixListener::bind(directory.address(&socket).expect("an address")).expect("bound");
        assert!(accepts(&socket));
    }
}

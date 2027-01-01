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
//! a client that leaves before its first word as one that left.

use std::os::unix::net::UnixStream;
use std::path::Path;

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

#[cfg(test)]
mod tests {
    use std::os::unix::net::{UnixDatagram, UnixListener};

    use super::accepts;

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

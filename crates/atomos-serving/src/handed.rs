// SPDX-License-Identifier: Apache-2.0

//! The listening socket systemd hands a service (`systemd.socket(5)`),
//! taken as what it must be before the service serves on it: a Unix
//! stream socket that listens, and nothing else. systemd binds it from
//! `sockets.target` on and keeps it while the service is started again, so
//! that a connection made while the service is not running waits for it
//! rather than fails; the service binds nothing itself.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;

use atomos_syscall::net::{AddressFamily, SocketType, sockopt};
use atomos_syscall_process::Errno;

atomos_error::error! {
    /// Why what systemd handed the service is not its socket.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Handed {
        /// The kernel could not say what it is: `ENOTSOCK` for a descriptor of
        /// no socket, `EBADF` for none open.
        #[error("what it is could not be asked")]
        Asked(#[source] Errno),
        /// A socket, but no Unix stream socket that listens.
        #[error("it is no Unix stream socket that listens")]
        Other,
    }
}

/// `socket`, what systemd handed the service, taken as its listening
/// socket: a Unix stream socket that listens.
///
/// # Errors
///
/// [`Handed`], where `socket` is not such a socket.
pub fn handed(socket: OwnedFd) -> Result<UnixListener, Handed> {
    let family = sockopt::socket_domain(&socket).map_err(Handed::Asked)?;
    let kind = sockopt::socket_type(&socket).map_err(Handed::Asked)?;
    let listens = sockopt::socket_is_listening(&socket).map_err(Handed::Asked)?;
    if family != AddressFamily::UNIX || kind != SocketType::STREAM || !listens {
        return Err(Handed::Other);
    }
    Ok(UnixListener::from(socket))
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};

    use atomos_syscall_process::Errno;

    use super::{Handed, handed};

    /// Verifies: REQ-SERVING-15. Technique: partition, a listening Unix
    /// stream socket, a stream that does not listen, a datagram socket and
    /// no socket. Oracle: specification, systemd.socket(5).
    /// Only a Unix stream socket that listens is taken; another socket is
    /// refused as such, and a descriptor of no socket with the kernel's
    /// errno.
    #[test]
    fn only_a_listening_unix_stream_socket_is_taken() {
        let directory = atomos_testkit::shallow::directory("serving-handed").expect("a directory");
        let listener = UnixListener::bind(directory.path().join("socket")).expect("listening");
        assert!(handed(OwnedFd::from(listener)).is_ok());
        let (stream, _peer) = UnixStream::pair().expect("a pair");
        assert_eq!(handed(OwnedFd::from(stream)).err(), Some(Handed::Other));
        let (datagram, _peer) = UnixDatagram::pair().expect("a pair");
        assert_eq!(handed(OwnedFd::from(datagram)).err(), Some(Handed::Other));
        let file = std::fs::File::open("/dev/null").expect("opened");
        assert_eq!(
            handed(OwnedFd::from(file)).err(),
            Some(Handed::Asked(Errno::NOTSOCK))
        );
        assert_eq!(
            Handed::Other.to_string(),
            "it is no Unix stream socket that listens"
        );
    }
}

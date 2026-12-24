// SPDX-License-Identifier: GPL-3.0-or-later

//! The compositor's connection to the login daemon, `io.atomos.Login`
//! (`docs/desktop/login.md`): the daemon answers a session's leader alone
//! -- the compositor, judged by the kernel's word of the process that
//! connected (`atomos-peer`, decision 0216) -- so the compositor connects
//! and hands the connection on to the role that speaks to the daemon, as it
//! hands each role its own pre-connected Wayland socket. In greeter mode
//! that is the greeter ([`crate::shell::greeter`]).
//!
//! Every connection the compositor makes to the daemon is made here, by
//! [`connected`]: one way, whoever it is for.

use std::io;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

/// Why the daemon could not be reached.
#[derive(Debug, thiserror::Error)]
#[error("the login daemon could not be reached at {path}")]
pub struct Unreachable {
    /// Where it was asked.
    pub path: PathBuf,
    /// What the kernel answered.
    #[source]
    pub error: io::Error,
}

/// A connection to the login daemon on its socket at `path`, made by this
/// process -- the session's leader -- and closed on `exec`: the compositor
/// places it in the program it hands it to, and closes its own copy.
///
/// # Errors
///
/// [`Unreachable`] where nothing listens at `path`, or the connection is
/// refused.
pub fn connected(path: &Path) -> Result<UnixStream, Unreachable> {
    UnixStream::connect(path).map_err(|error| Unreachable {
        path: path.to_owned(),
        error,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixListener;

    use super::connected;

    #[test]
    fn the_connection_is_the_daemon_s_and_made_by_this_process() {
        // A shallow directory: a socket's path is short (§5d rule 31).
        let directory = atomos_testkit::shallow::directory("login").expect("a directory");
        let path = directory.path().join("io.atomos.Login");
        let listener = UnixListener::bind(&path).expect("a daemon's socket");
        let mut connection = connected(&path).expect("connected");
        let (mut accepted, _) = listener.accept().expect("accepted");
        // The kernel's word of who connected: this process.
        let peer = atomos_syscall::net::sockopt::socket_peercred(&accepted).expect("its peer");
        assert_eq!(
            peer.pid.map(|pid| pid.as_raw_nonzero().get()),
            i32::try_from(std::process::id()).ok()
        );
        connection.write_all(b"call").expect("written");
        let mut heard = [0; 4];
        accepted.read_exact(&mut heard).expect("read");
        assert_eq!(&heard, b"call");
    }

    #[test]
    fn nobody_listening_is_said_with_the_path() {
        // A shallow directory: a socket's path is short (§5d rule 31).
        let directory = atomos_testkit::shallow::directory("login").expect("a directory");
        let path = directory.path().join("io.atomos.Login");
        let refused = connected(&path).expect_err("nobody listens");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the login daemon could not be reached at {}: No such file or directory (os error 2)",
                path.display()
            )
        );
    }
}

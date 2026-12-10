// SPDX-License-Identifier: Apache-2.0

//! Telling systemd how the keyring is: ready once the vault is open, so that
//! whatever waits for the keyring waits for an open vault, and a status line
//! `systemctl status` shows in the meantime.
//!
//! The protocol is one datagram to the socket systemd names in
//! `NOTIFY_SOCKET` (`sd_notify(3)`), a path or, after an `@`, a name in the
//! abstract namespace.

use std::io;
use std::os::unix::net::{SocketAddr, UnixDatagram};

/// Sends `state` -- lines such as `READY=1` or `STATUS=...` -- to `socket`,
/// the value of `NOTIFY_SOCKET`. Without one, as when the keyring is not run by
/// systemd, there is nobody to tell and nothing is sent.
pub(crate) fn notify(socket: Option<&str>, state: &str) -> io::Result<()> {
    let Some(socket) = socket.filter(|socket| !socket.is_empty()) else {
        return Ok(());
    };
    let address = match socket.strip_prefix('@') {
        Some(name) => {
            use std::os::linux::net::SocketAddrExt as _;
            SocketAddr::from_abstract_name(name)?
        }
        None => SocketAddr::from_pathname(socket)?,
    };
    UnixDatagram::unbound()?.send_to_addr(state.as_bytes(), &address)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::{SocketAddr, UnixDatagram};

    use super::notify;

    #[test]
    fn nobody_to_tell_is_nothing_sent() {
        notify(None, "READY=1").expect("nothing to do");
        notify(Some(""), "READY=1").expect("nothing to do");
    }

    #[test]
    fn the_state_reaches_a_socket_by_its_path() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-keyring-notify-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = temporary.path().join("notify");
        let listening = UnixDatagram::bind(&path).expect("a socket to tell");
        notify(path.to_str(), "READY=1\nSTATUS=open").expect("told");
        let mut said = [0u8; 64];
        let read = listening.recv(&mut said).expect("heard");
        assert_eq!(&said[..read], b"READY=1\nSTATUS=open");
    }

    #[test]
    fn the_state_reaches_a_socket_by_its_abstract_name() {
        use std::os::linux::net::SocketAddrExt as _;
        let name = format!("atomos-keyring-notify-{}", std::process::id());
        let listening = UnixDatagram::bind_addr(
            &SocketAddr::from_abstract_name(name.as_bytes()).expect("a name"),
        )
        .expect("a socket to tell");
        notify(Some(&format!("@{name}")), "READY=1").expect("told");
        let mut said = [0u8; 16];
        let read = listening.recv(&mut said).expect("heard");
        assert_eq!(&said[..read], b"READY=1");
    }
}

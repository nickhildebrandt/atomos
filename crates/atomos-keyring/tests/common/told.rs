// SPDX-License-Identifier: Apache-2.0

//! What the keyring's tests that read what systemd is told share.

use std::os::unix::net::UnixDatagram;

/// What systemd was told at `socket` since it was last read: each datagram.
pub(crate) fn told(socket: &UnixDatagram) -> Vec<String> {
    let mut said = Vec::new();
    let mut datagram = [0_u8; 512];
    while let Ok(length) = socket.recv(&mut datagram) {
        said.push(String::from_utf8_lossy(&datagram[..length]).into_owned());
    }
    said
}

// SPDX-License-Identifier: Apache-2.0

//! An instance's connection as the listener's tests see it: the address
//! the kernel writes for its peer when it accepts a guest's connection,
//! and whether the listener closed it unanswered.

use std::io::Read;
use std::os::unix::net::UnixStream;

use atomos_syscall::net::{AddressFamily, SocketAddrAny};

/// The address the kernel writes for a vsock peer: `struct sockaddr_vm`.
pub(crate) fn vsock_peer(cid: u32, port: u32) -> SocketAddrAny {
    let mut bytes = AddressFamily::VSOCK.raw().to_ne_bytes().to_vec();
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(&port.to_ne_bytes());
    bytes.extend_from_slice(&cid.to_ne_bytes());
    bytes.extend_from_slice(&[0; 4]);
    SocketAddrAny::read(&bytes).expect("an address's length")
}

/// Whether the test's end of a connection was closed by the listener with
/// nothing written to it.
pub(crate) fn closed_unanswered(mut instance: UnixStream) -> bool {
    let mut heard = Vec::new();
    instance.read_to_end(&mut heard).is_ok() && heard.is_empty()
}

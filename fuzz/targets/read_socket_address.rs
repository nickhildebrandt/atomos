// SPDX-License-Identifier: Apache-2.0

//! A socket's address as the kernel writes it (`getsockname(2)`,
//! `recvfrom(2)`), as atomos-syscall's `net::SocketAddrAny` reads it (§7:
//! every parser boundary, decision 0125): the family in the machine's order,
//! then the family's fields -- for IPv4 and IPv6 a port and an address in
//! the network's order, the flow information and the scope in the machine's
//! order, as the standard library writes them. An IP, netlink or vsock
//! address is read only from an address of its family and of its
//! structure's whole length, and reads as the bytes say.
//!
//! Checksums: none.

use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};

use atomos_syscall::net::netlink::SocketAddrNetlink;
use atomos_syscall::net::{AddressFamily, SocketAddrAny, SocketAddrVsock};

/// One run: the bytes as an address the kernel wrote.
fn exercise(data: &[u8]) {
    let Ok(address) = SocketAddrAny::read(data) else {
        assert!(data.len() > 128, "{} bytes refused", data.len());
        return;
    };
    let family = address.family();
    assert_eq!(
        family.map(AddressFamily::raw),
        data.get(..2)
            .map(|family| u16::from_ne_bytes([family[0], family[1]]))
    );
    let port = || u16::from_be_bytes([data[2], data[3]]);
    let word = |at: usize| u32::from_ne_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
    match SocketAddrV4::try_from(address) {
        Ok(v4) => {
            assert_eq!(family, Some(AddressFamily::INET));
            assert_eq!(data.len(), 16);
            assert_eq!(v4.port(), port());
            assert_eq!(v4.ip().octets(), data[4..8]);
        }
        Err(_) => assert!(family != Some(AddressFamily::INET) || data.len() != 16),
    }
    match SocketAddrV6::try_from(address) {
        Ok(v6) => {
            assert_eq!(family, Some(AddressFamily::INET6));
            assert_eq!(data.len(), 28);
            assert_eq!(v6.port(), port());
            assert_eq!(v6.ip().octets(), data[8..24]);
            // The flow information and the scope as the standard library
            // writes them: their values in the machine's order.
            assert_eq!(v6.flowinfo(), word(4));
            assert_eq!(v6.scope_id(), word(24));
        }
        Err(_) => assert!(family != Some(AddressFamily::INET6) || data.len() != 28),
    }
    match SocketAddrNetlink::try_from(address) {
        Ok(netlink) => {
            assert_eq!(family, Some(AddressFamily::NETLINK));
            assert_eq!(data.len(), 12);
            assert_eq!(netlink, SocketAddrNetlink::new(word(4), word(8)));
        }
        Err(_) => assert!(family != Some(AddressFamily::NETLINK) || data.len() != 12),
    }
    match SocketAddrVsock::try_from(address) {
        Ok(vsock) => {
            assert_eq!(family, Some(AddressFamily::VSOCK));
            assert_eq!(data.len(), 16);
            assert_eq!(vsock, SocketAddrVsock::new(word(8), word(4)));
        }
        Err(_) => assert!(family != Some(AddressFamily::VSOCK) || data.len() != 16),
    }
    if let Ok(ip) = SocketAddr::try_from(address) {
        assert_eq!(ip.port(), port());
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

// SPDX-License-Identifier: Apache-2.0

//! A socket's address as the kernel writes it (`getsockname(2)`,
//! `recvfrom(2)`), as atomos-syscall's `net::SocketAddrAny` reads it (§7:
//! every parser boundary, decision 0125): the family in the machine's order,
//! then the family's fields -- for IPv4 and IPv6 a port and an address in
//! the network's order, the flow information and the scope. An IP address
//! is read only from an address of its family that is long enough, and
//! reads as the bytes say.
//!
//! Checksums: none.

use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};

use atomos_syscall::net::{AddressFamily, SocketAddrAny};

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
    match SocketAddrV4::try_from(address) {
        Ok(v4) => {
            assert_eq!(family, Some(AddressFamily::INET));
            assert!(data.len() >= 8);
            assert_eq!(v4.port(), port());
            assert_eq!(v4.ip().octets(), data[4..8]);
        }
        Err(_) => assert!(family != Some(AddressFamily::INET) || data.len() < 8),
    }
    match SocketAddrV6::try_from(address) {
        Ok(v6) => {
            assert_eq!(family, Some(AddressFamily::INET6));
            assert!(data.len() >= 28);
            assert_eq!(v6.port(), port());
            assert_eq!(v6.ip().octets(), data[8..24]);
        }
        Err(_) => assert!(family != Some(AddressFamily::INET6) || data.len() < 28),
    }
    if let Ok(ip) = SocketAddr::try_from(address) {
        assert_eq!(ip.port(), port());
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_socket_address: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

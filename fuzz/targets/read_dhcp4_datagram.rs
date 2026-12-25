// SPDX-License-Identifier: Apache-2.0

//! What a DHCPv4 client reads off its link on a packet socket before it
//! holds an address (§7: every parser boundary; M21.8): an IPv4 packet, its
//! header's checksum, its fragmentation, the UDP datagram inside and its
//! checksum; then the DHCP message it carries. Anybody on the segment may
//! send one; the reading ends in a datagram or in an error.
//!
//! A datagram read is written again with the same addresses and payload,
//! and reads back as itself; and whatever the checksum holds, read with it
//! passed over -- as the kernel says it is not ready -- it is the same
//! datagram, or none for the same reason but the checksum.
//!
//! Checksums: the IPv4 header's checksum, and the UDP checksum over its
//! pseudo-header where the field is not nought, both before the DHCP message
//! is read.

use atomos_dhcp::datagram::{self, Checksum, Error};
use atomos_dhcp::message;

/// The largest payload IPv4 holds behind its header and UDP's.
const MOST_PAYLOAD: usize = 65_507;

/// One run: the bytes as what the packet socket handed over.
fn exercise(data: &[u8]) {
    let unready = datagram::read(data, Checksum::NotReady);
    let read = match datagram::read(data, Checksum::Ready) {
        Ok(read) => read,
        Err(Error::Checksum) => {
            assert!(unready.is_ok());
            return;
        }
        Err(error) => {
            assert_eq!(unready, Err(error));
            return;
        }
    };
    assert_eq!(unready, Ok(read));
    assert!(read.payload.len() <= MOST_PAYLOAD);
    let written = datagram::bytes(read.source, read.destination, read.payload);
    assert_eq!(datagram::read(&written, Checksum::Ready), Ok(read));
    let _ = message::read(read.payload);
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_dhcp4_datagram: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

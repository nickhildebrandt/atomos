// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-DHCP-2, REQ-DHCP-3, REQ-DHCP-1. Technique: fuzz. Oracle:
//! relation (a datagram read is written again and reads back as itself;
//! read with its checksum passed over, it is the same datagram; a payload
//! is carried up to RFC 791's total length and refused beyond it, naming
//! its length).
//!
//! What a DHCPv4 client reads off its link on a packet socket before it
//! holds an address (§7: every parser boundary; M21.8): an IPv4 packet, its
//! header's checksum, its fragmentation, the UDP datagram inside and its
//! checksum; then the DHCP message it carries. Anybody on the segment may
//! send one; the reading ends in a datagram or in an error.
//!
//! A datagram read is written again with the same addresses and payload,
//! and reads back as itself; and whatever the checksum holds, read with it
//! passed over -- as the kernel says it is not ready -- it is the same
//! datagram, or none for the same reason but the checksum. And the input
//! as what a datagram is to carry: its first three bytes say a length from
//! none to twice the most a datagram carries, so that both sides of the
//! bound are reached at any input's size, and the rest fills it -- a
//! payload where it fits, written and read back as itself, and refused,
//! naming its length, where it does not.

use std::net::{Ipv4Addr, SocketAddrV4};

use atomos_dhcp::datagram::{self, Checksum, Datagram, Error, LARGEST_PAYLOAD, Oversized, Payload};
use atomos_dhcp::message;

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
    assert_eq!(datagram::read(&read.bytes(), Checksum::Ready), Ok(read));
    let _ = message::read(read.payload.bytes());
}

/// The payload `data` says: as long as its first three bytes say, big-endian,
/// modulo one more than twice [`LARGEST_PAYLOAD`], filled by its other
/// bytes over and over, or by noughts where there are none.
fn payload_of(data: &[u8]) -> Vec<u8> {
    let (said, fill) = data.split_at(data.len().min(3));
    let length = said
        .iter()
        .fold(0, |length, byte| length * 256 + usize::from(*byte))
        % (2 * LARGEST_PAYLOAD + 1);
    if fill.is_empty() {
        vec![0; length]
    } else {
        fill.iter().copied().cycle().take(length).collect()
    }
}

/// One run: the bytes as what a datagram is to carry.
fn carry(data: &[u8]) {
    let data = payload_of(data);
    let data = data.as_slice();
    match Payload::new(data) {
        Ok(payload) => {
            let carried = Datagram {
                source: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68),
                destination: SocketAddrV4::new(Ipv4Addr::BROADCAST, 67),
                payload,
            };
            assert_eq!(
                datagram::read(&carried.bytes(), Checksum::Ready),
                Ok(carried)
            );
        }
        Err(refused) => assert_eq!(refused, Oversized(data.len())),
    }
    assert_eq!(Payload::new(data).is_ok(), data.len() <= LARGEST_PAYLOAD);
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
        carry(data);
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
    carry(&data);
}

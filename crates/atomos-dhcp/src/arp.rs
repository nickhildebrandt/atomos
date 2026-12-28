// SPDX-License-Identifier: Apache-2.0

//! ARP's packets for IPv4 over Ethernet (RFC 826), as conflict detection
//! sends and hears them (RFC 5227) -- from ARP's header on, the link's
//! header the kernel's (`SOCK_DGRAM`, packet(7)).
//!
//! A packet of other hardware or another protocol, or of an operation other
//! than a request or a reply, is no packet conflict detection reads.

use std::net::Ipv4Addr;

use atomos_hardware_address::HardwareAddress;

/// ARP's header and its addresses for IPv4 over Ethernet: 28 bytes.
const LENGTH: usize = 28;

/// What an ARP packet asks or answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Operation {
    /// Who has the target's address?
    Request,
    /// The sender has it.
    Reply,
}

/// An ARP packet for IPv4 over Ethernet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet {
    /// What it asks or answers.
    pub operation: Operation,
    /// The sender's card.
    pub sender_hardware: HardwareAddress,
    /// The sender's address; the unspecified address in a probe.
    pub sender_address: Ipv4Addr,
    /// The target's card, nought in a request.
    pub target_hardware: HardwareAddress,
    /// The address asked about.
    pub target_address: Ipv4Addr,
}

impl Packet {
    /// A probe from `hardware` for `address` (RFC 5227, section 2.1.1): a
    /// request from the unspecified address, so that no host's cache learns
    /// an address that is not yet the sender's.
    #[must_use]
    pub fn probe(hardware: HardwareAddress, address: Ipv4Addr) -> Self {
        Self {
            operation: Operation::Request,
            sender_hardware: hardware,
            sender_address: Ipv4Addr::UNSPECIFIED,
            target_hardware: HardwareAddress::default(),
            target_address: address,
        }
    }

    /// An announcement from `hardware` of `address` (RFC 5227, section 2.3):
    /// a request whose sender and target are the address.
    #[must_use]
    pub fn announcement(hardware: HardwareAddress, address: Ipv4Addr) -> Self {
        Self {
            operation: Operation::Request,
            sender_hardware: hardware,
            sender_address: address,
            target_hardware: HardwareAddress::default(),
            target_address: address,
        }
    }

    /// The packet on the wire.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(LENGTH);
        // Ethernet (1), IPv4 (0x0800), six and four bytes of address.
        bytes.extend_from_slice(&[0, 1, 0x08, 0x00, 6, 4, 0]);
        bytes.push(match self.operation {
            Operation::Request => 1,
            Operation::Reply => 2,
        });
        bytes.extend_from_slice(&self.sender_hardware.0);
        bytes.extend_from_slice(&self.sender_address.octets());
        bytes.extend_from_slice(&self.target_hardware.0);
        bytes.extend_from_slice(&self.target_address.octets());
        bytes
    }
}

/// Why bytes are no ARP packet conflict detection reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Shorter than a packet for IPv4 over Ethernet.
    #[error("{0} bytes are shorter than ARP's 28 for IPv4 over Ethernet")]
    Short(usize),
    /// Of other hardware or another protocol.
    #[error("not ARP for IPv4 (0x0800) over Ethernet (1) with addresses of six and four bytes")]
    Kind,
    /// Neither a request nor a reply.
    #[error("operation {0}, neither a request (1) nor a reply (2)")]
    Operation(u16),
}

/// The ARP packet `input` holds; bytes after it -- a frame's padding -- are
/// not its.
///
/// # Errors
///
/// Where it is none for IPv4 over Ethernet, or neither asks nor answers.
pub fn read(input: &[u8]) -> Result<Packet, Error> {
    let packet: &[u8; LENGTH] = input
        .get(..LENGTH)
        .and_then(|packet| packet.try_into().ok())
        .ok_or(Error::Short(input.len()))?;
    if packet[..6] != [0, 1, 0x08, 0x00, 6, 4] {
        return Err(Error::Kind);
    }
    let operation = match u16::from_be_bytes([packet[6], packet[7]]) {
        1 => Operation::Request,
        2 => Operation::Reply,
        other => return Err(Error::Operation(other)),
    };
    let hardware = |at: usize| {
        HardwareAddress([
            packet[at],
            packet[at + 1],
            packet[at + 2],
            packet[at + 3],
            packet[at + 4],
            packet[at + 5],
        ])
    };
    let address =
        |at: usize| Ipv4Addr::new(packet[at], packet[at + 1], packet[at + 2], packet[at + 3]);
    Ok(Packet {
        operation,
        sender_hardware: hardware(8),
        sender_address: address(14),
        target_hardware: hardware(18),
        target_address: address(24),
    })
}

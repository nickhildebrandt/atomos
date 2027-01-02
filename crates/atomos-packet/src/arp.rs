// SPDX-License-Identifier: Apache-2.0

//! ARP's packets for IPv4 over Ethernet (RFC 826): hardware type 1, protocol
//! type IPv4's, addresses of six and four bytes, a request or a reply, and
//! the sender's and the target's addresses -- 28 bytes after the frame's
//! header -- and the probe and announcement of IPv4 address conflict
//! detection (RFC 5227). A packet of other hardware or another protocol, or of an
//! operation other than a request or a reply, is no packet read here.

use std::net::Ipv4Addr;

use crate::ethernet::{self, Address};

/// ARP's header and its addresses for IPv4 over Ethernet: 28 bytes.
pub const LENGTH: usize = 28;

/// The fixed first six bytes: Ethernet (1), IPv4 ([`ethernet::IPV4`]), six
/// and four bytes of address.
const KIND: [u8; 6] = [0, 1, 0x08, 0x00, 6, 4];

/// What an ARP packet asks or answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Operation {
    /// Who has the target's address? (1)
    Request,
    /// The sender has it. (2)
    Reply,
}

/// An ARP packet for IPv4 over Ethernet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet {
    /// What it asks or answers.
    pub operation: Operation,
    /// The sender's card.
    pub sender_hardware: Address,
    /// The sender's address; the unspecified address in a probe (RFC 5227).
    pub sender_address: Ipv4Addr,
    /// The target's card, nought in a request.
    pub target_hardware: Address,
    /// The address asked about.
    pub target_address: Ipv4Addr,
}

impl Packet {
    /// A probe from `hardware` for `address` (RFC 5227 section 2.1.1): a
    /// request from the unspecified address, so that no host's cache learns
    /// an address that is not yet the sender's.
    #[must_use]
    pub fn probe(hardware: Address, address: Ipv4Addr) -> Self {
        Self {
            operation: Operation::Request,
            sender_hardware: hardware,
            sender_address: Ipv4Addr::UNSPECIFIED,
            target_hardware: [0; 6],
            target_address: address,
        }
    }

    /// An announcement from `hardware` of `address` (RFC 5227 section 2.3):
    /// a request whose sender and target are the address.
    #[must_use]
    pub fn announcement(hardware: Address, address: Ipv4Addr) -> Self {
        Self {
            operation: Operation::Request,
            sender_hardware: hardware,
            sender_address: address,
            target_hardware: [0; 6],
            target_address: address,
        }
    }

    /// The packet on the wire, after the frame's header.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(LENGTH);
        bytes.extend(KIND);
        bytes.extend(
            match self.operation {
                Operation::Request => 1_u16,
                Operation::Reply => 2,
            }
            .to_be_bytes(),
        );
        bytes.extend(self.sender_hardware);
        bytes.extend(self.sender_address.octets());
        bytes.extend(self.target_hardware);
        bytes.extend(self.target_address.octets());
        bytes
    }
}

atomos_error::error! {
    /// Why bytes are no ARP packet for IPv4 over Ethernet.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
}

/// The ARP packet `input` holds; bytes after it -- a frame's padding -- are
/// not its.
///
/// # Errors
///
/// [`Error`], where it is none for IPv4 over Ethernet, or neither asks nor
/// answers.
pub fn read(input: &[u8]) -> Result<Packet, Error> {
    let short = || Error::Short(input.len());
    if input.len() < LENGTH {
        return Err(short());
    }
    let (kind, rest) = input.split_first_chunk::<6>().ok_or_else(short)?;
    if *kind != KIND {
        return Err(Error::Kind);
    }
    let (operation, rest) = rest.split_first_chunk::<2>().ok_or_else(short)?;
    let operation = match u16::from_be_bytes(*operation) {
        1 => Operation::Request,
        2 => Operation::Reply,
        other => return Err(Error::Operation(other)),
    };
    let (sender_hardware, rest) = rest.split_first_chunk::<6>().ok_or_else(short)?;
    let (sender_address, rest) = rest.split_first_chunk::<4>().ok_or_else(short)?;
    let (target_hardware, rest) = rest.split_first_chunk::<6>().ok_or_else(short)?;
    let target_address = rest.first_chunk::<4>().ok_or_else(short)?;
    Ok(Packet {
        operation,
        sender_hardware: *sender_hardware,
        sender_address: Ipv4Addr::from(*sender_address),
        target_hardware: *target_hardware,
        target_address: Ipv4Addr::from(*target_address),
    })
}

/// A frame of `packet` from `source` to `destination`: what a host sends.
#[must_use]
pub fn frame(destination: Address, source: Address, packet: &Packet) -> Vec<u8> {
    ethernet::write(destination, source, ethernet::ARP, &packet.bytes())
}

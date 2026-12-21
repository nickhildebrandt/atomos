// SPDX-License-Identifier: Apache-2.0

//! The virtual router's MAC address and the gratuitous ARP an active
//! router announces its addresses with (RFC 9568, sections 7.3 and
//! 6.4.2).
//!
//! Every virtual router has one MAC address, `00-00-5E-00-01-{id}`, IANA's
//! for VRRP over IPv4: the active router sends from it and answers ARP for
//! the virtual addresses with it, so that a client's cache and a switch's
//! table name the address the same whichever member holds it. On becoming
//! active a member broadcasts, for each virtual address, a gratuitous ARP
//! request (RFC 5227, section 3): sender and target the virtual address,
//! the sender's hardware address the virtual router's -- a switch learns
//! the port the address is now behind from its source.

use std::net::Ipv4Addr;

/// The Ethernet frame's length of an announcement, without its padding.
pub const ANNOUNCEMENT: usize = 42;

/// The virtual router's MAC address for IPv4 (RFC 9568, section 7.3).
#[must_use]
pub fn virtual_mac(id: u8) -> [u8; 6] {
    [0x00, 0x00, 0x5e, 0x00, 0x01, id]
}

/// The gratuitous ARP request that announces `address` as the virtual
/// router `id`'s, as a whole Ethernet frame to the broadcast.
#[must_use]
pub fn announcement(id: u8, address: Ipv4Addr) -> [u8; ANNOUNCEMENT] {
    let mac = virtual_mac(id);
    let mut frame = [0u8; ANNOUNCEMENT];
    // Ethernet: to everyone, from the virtual router, ARP (0x0806).
    frame[..6].copy_from_slice(&[0xff; 6]);
    frame[6..12].copy_from_slice(&mac);
    frame[12..14].copy_from_slice(&[0x08, 0x06]);
    // ARP (RFC 826): Ethernet's hardware (1), IPv4 (0x0800), lengths 6 and
    // 4, a request (1).
    frame[14..22].copy_from_slice(&[0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01]);
    frame[22..28].copy_from_slice(&mac);
    frame[28..32].copy_from_slice(&address.octets());
    // The target's hardware address unknown, nought (RFC 5227, section 3).
    frame[38..42].copy_from_slice(&address.octets());
    frame
}

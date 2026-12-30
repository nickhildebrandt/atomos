// SPDX-License-Identifier: Apache-2.0

//! The virtual router's MAC address and the gratuitous ARP an active
//! member announces its addresses with (RFC 9568, sections 7.3 and 6.4.2).
//!
//! Every virtual router has one MAC address, `00-00-5E-00-01-{id}`, IANA's
//! for VRRP over IPv4: the active member answers ARP for the virtual
//! addresses with it, so that a client's cache and a switch's table name
//! the address the same whichever member holds it. On becoming active a
//! member broadcasts, for each virtual address, an announcement (RFC 5227,
//! section 2.3): a request whose sender and target are the address, from
//! the virtual router's MAC address -- a switch learns from its source the
//! port the address is now behind. The frame is written by the one writer
//! of a packet's headers (decision 0440).

use std::net::Ipv4Addr;

use atomos_packet::arp::{self, Packet};
use atomos_packet::ethernet::{Address, BROADCAST};

/// The virtual router `id`'s MAC address for IPv4 (RFC 9568, section 7.3).
#[must_use]
pub fn virtual_mac(id: u8) -> Address {
    [0x00, 0x00, 0x5e, 0x00, 0x01, id]
}

/// The announcement of `address` as the virtual router `id`'s, as a whole
/// Ethernet frame to the broadcast address, from the virtual router's MAC
/// address.
#[must_use]
pub fn announcement(id: u8, address: Ipv4Addr) -> Vec<u8> {
    let mac = virtual_mac(id);
    arp::frame(BROADCAST, mac, &Packet::announcement(mac, address))
}

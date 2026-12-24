// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NETLINK-4, REQ-NETLINK-6. Technique: property. Oracle: invariant.
//!
//! What `atomos-dyndns` reads of the kernel's addresses (§7: every parser
//! boundary, decision 0312): a datagram of the answer to its dump of IPv4
//! addresses over route netlink, as `atomos_netlink` reads it and
//! `atomos_netlink::route` reads an address -- of the interface asked for,
//! this end's address of each, the local one where the link has another
//! end beside it.
//!
//! What reads is IPv4 addresses each of which an address message of the
//! input held, none more than the messages read.
//!
//! Checksums: none.

use std::net::Ipv4Addr;

use atomos_dyndns::address::read;
use atomos_netlink::Requests;
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::address::AddressMessage;

/// The interface the seeds' addresses are asked of.
const INDEX: u32 = 3;

/// One run: read the input as a datagram of the answer to a socket's first
/// request -- the dump, which the seeds' messages answer.
fn exercise(data: &[u8]) {
    let mut answer = Requests::default()
        .framed(
            RouteNetlinkMessage::GetAddress(AddressMessage::default()),
            0,
        )
        .answer();
    let mut found: Vec<Ipv4Addr> = Vec::new();
    if read(&mut answer, data, INDEX, &mut found).is_ok() {
        // Each address is a message of a netlink header, `ifaddrmsg` and
        // an attribute of four bytes at least.
        assert!(found.len() * (16 + 8 + 8) <= data.len());
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

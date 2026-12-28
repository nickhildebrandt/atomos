// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NETLINK-30, REQ-NETLINK-21. Technique: property. Oracle: invariant.
//!
//! What atomos reads of WireGuard's generic family (§7: every parser
//! boundary; roadmap M21.10): a datagram of the kernel's answer to the dump
//! of one device -- its own attributes, its keys, its peers with their
//! preshared keys, endpoints, handshakes and allowed addresses, a peer
//! continued from one part into the next --, as `atomos_netlink` frames
//! and reads it, the parts made one device.
//!
//! What reads is a device within the bounds, each peer once in a row, and
//! every allowed address a prefix of its family.
//!
//! Checksums: none.

use atomos_netlink::Requests;
use atomos_netlink::generic::Generic;
use atomos_netlink::wireguard::{self, Interface, MOST_ALLOWED, MOST_PEERS, Part};

/// One run: read the input as a datagram of the answer to a socket's first
/// request -- the dump of one device, which the seed answers.
fn exercise(data: &[u8]) {
    let mut requests = Requests::default();
    let asked = wireguard::device(Interface::Name("wg0"))
        .expect("a request")
        .to(0x1e);
    let mut answer = requests.framed(&asked, 0).answer();
    let mut parts: Vec<Part> = Vec::new();
    if answer
        .read(data, |message: Generic<Part>| parts.push(message.message))
        .is_err()
    {
        return;
    }
    let Ok(device) = wireguard::whole(parts) else {
        return;
    };
    assert!(device.peers.len() <= MOST_PEERS);
    let allowed: usize = device.peers.iter().map(|peer| peer.allowed.len()).sum();
    assert!(allowed <= MOST_ALLOWED);
    assert!(
        device
            .peers
            .windows(2)
            .all(|pair| pair[0].public_key != pair[1].public_key)
    );
    for peer in &device.peers {
        for prefix in &peer.allowed {
            let longest = if prefix.address.is_ipv4() { 32 } else { 128 };
            assert!(prefix.length <= longest);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

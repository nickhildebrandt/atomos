// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NETLINK-4, REQ-NETLINK-7. Technique: property. Oracle: invariant.
//!
//! What `atomos-feeds settle` and the Network Manager read of the kernel's
//! connection tracker (§7: every parser boundary, decisions 0092 and
//! 0312): a datagram of the answer to a `ctnetlink` dump, as
//! `atomos_netlink` frames it and its `conntrack` reads the tracker's
//! messages, and the deletion of each entry read.
//!
//! What reads is an entry with both ends of its original direction --
//! its number, status, protocol, TCP state, counters and start beside --
//! named by attributes the datagram held, and the request that deletes it
//! carries them after its headers.
//!
//! Checksums: none.

use atomos_netlink::Requests;
use atomos_netlink::conntrack::{Asked, read};

/// The length of the headers before a deletion's attributes: netlink's
/// and netfilter's.
const HEADERS: usize = 16 + 4;

/// One run: read the input as a datagram of the answer to a socket's first
/// request -- the dump, which the seeds' messages answer.
fn exercise(data: &[u8]) {
    let mut requests = Requests::default();
    let mut answer = requests.framed(&Asked::dump(), 0).answer();
    let mut found = Vec::new();
    if read(&mut answer, data, &mut found).is_ok() {
        for entry in &found {
            assert!(entry.named.len() <= data.len());
            let asked = requests.framed(&Asked::deletion(entry), 0);
            // The message's length counts its attributes as read; the
            // frame pads it to netlink's four bytes.
            let length = HEADERS + entry.named.len();
            let said = asked
                .bytes()
                .get(..4)
                .and_then(|bytes| bytes.try_into().ok());
            assert_eq!(said.map(u32::from_ne_bytes), u32::try_from(length).ok());
            assert_eq!(asked.bytes().len(), length.next_multiple_of(4));
            assert_eq!(&asked.bytes()[HEADERS..length], entry.named.as_slice());
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

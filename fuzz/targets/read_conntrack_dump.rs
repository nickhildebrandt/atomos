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

use atomos_netlink::Requests;
use atomos_netlink::conntrack::{Asked, read};

/// The length of the headers before a deletion's attributes: netlink's
/// and netfilter's.
const HEADERS: usize = 16 + 4;

/// One run: read the input as a datagram of the answer to a socket's first
/// request -- the dump, which the seeds' messages answer.
fn exercise(data: &[u8]) {
    let mut requests = Requests::default();
    let mut answer = requests.framed(Asked::dump(), 0).answer();
    let mut found = Vec::new();
    if read(&mut answer, data, &mut found).is_ok() {
        for entry in &found {
            assert!(entry.named.len() <= data.len());
            let asked = requests.framed(Asked::deletion(entry), 0);
            assert_eq!(asked.bytes().len(), HEADERS + entry.named.len());
            assert_eq!(&asked.bytes()[HEADERS..], entry.named.as_slice());
        }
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
        eprintln!("read_conntrack_dump: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

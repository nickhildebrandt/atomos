// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NETLINK-21, REQ-NETLINK-23. Technique: property. Oracle: invariant.
//!
//! What the Network Manager reads of ethtool's family (§7: every parser
//! boundary, decision 0360): a datagram of the kernel's answer to a request
//! of ethtool's -- a card's features, link modes, link state, channels or
//! rings, each with the header naming its card and its bit sets verbose or
//! compact -- as `atomos_netlink` frames and reads it.
//!
//! What reads is messages whose every bit set says no bit at or beyond its
//! size, and whose counts are each of a kind once.

use atomos_netlink::Requests;
use atomos_netlink::ethtool::{self, Bitset, Channel, Device, Ethtool, Kind as _, Ring};
use atomos_netlink::generic::Generic;

/// Whether `set` says only bits inside its size.
fn inside(set: &Bitset) -> bool {
    set.bits.keys().all(|index| *index < set.size)
}

/// One run: read the input as a datagram of the answer to a socket's first
/// request -- a card's features, which the seeds' messages answer.
fn exercise(data: &[u8]) {
    let mut requests = Requests::default();
    let asked = ethtool::features_of(Device::Index(2))
        .expect("a header")
        .to(0x14);
    let mut answer = requests.framed(asked, 0).answer();
    let mut said: Vec<Ethtool> = Vec::new();
    if answer
        .read(data, |message: Generic<Ethtool>| said.push(message.message))
        .is_err()
    {
        return;
    }
    for message in &said {
        match message {
            Ethtool::Features(features) => {
                for set in [
                    &features.changeable,
                    &features.wanted,
                    &features.active,
                    &features.fixed,
                ] {
                    assert!(inside(set));
                    assert!(set.on().count() <= set.bits.len());
                }
            }
            Ethtool::LinkModes(modes) => {
                for set in modes.ours.iter().chain(&modes.peer) {
                    assert!(inside(set));
                }
            }
            Ethtool::LinkState(_) => {}
            Ethtool::Channels(counts) => assert!(counts.counts.len() <= Channel::ALL.len()),
            Ethtool::Rings(counts) => assert!(counts.counts.len() <= Ring::ALL.len()),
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
        eprintln!("read_ethtool_message: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

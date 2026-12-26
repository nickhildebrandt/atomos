// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NETLINK-4, REQ-NETLINK-6. Technique: property. Oracle: invariant.
//!
//! What every reader of the kernel's network reads of its route netlink
//! answers (§7: every parser boundary, decisions 0121 and 0312): a datagram
//! of a dump of links, addresses, routes, rules or neighbours, as
//! `atomos_netlink` reads it -- the messages of the dump's sequence, a
//! refusal, an end -- and what the objects it hands on say, as
//! `atomos_netlink::route` reads them for the Network Manager and every
//! other reader.
//!
//! What reads is objects whose every byte came from the input; a message of
//! the answer that cannot be read refuses the datagram whole, and the
//! objects read say no more than the input held -- a route's congestion
//! control (`RTAX_CC_ALGO`) a name of one to fifteen bytes or none.

use atomos_netlink::Requests;
use atomos_netlink::route::{LONGEST_CONGESTION_NAME, neighbour, observed};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::link::LinkMessage;

/// One run: read the input as a datagram of the answer to a socket's first
/// request, the one the seeds' messages answer.
fn exercise(data: &[u8]) {
    let mut answer = Requests::default()
        .framed(RouteNetlinkMessage::GetLink(LinkMessage::default()), 0)
        .answer();
    let mut messages = Vec::new();
    if answer.read(data, |message| messages.push(message)).is_err() {
        return;
    }
    // Each message is a netlink header at least.
    assert!(messages.len() * 16 <= data.len());
    let kernel = observed(messages.iter());
    let neighbours = messages
        .iter()
        .filter_map(|message| match message {
            RouteNetlinkMessage::NewNeighbour(message) => neighbour(message),
            _ => None,
        })
        .count();
    let objects = kernel.links.len()
        + kernel.addresses.len()
        + kernel.routes.len()
        + kernel.rules.len()
        + neighbours;
    assert!(objects <= messages.len());
    for address in &kernel.addresses {
        assert!(address.local.length() <= 128);
    }
    // A route's congestion control is a name the kernel could hold, one to
    // fifteen bytes, each of them the input's; a longer one is none.
    for congestion in kernel.routes.iter().filter_map(|route| route.congestion) {
        let name = congestion.bytes();
        assert!((1..=LONGEST_CONGESTION_NAME).contains(&name.len()));
        assert!(data.windows(name.len()).any(|window| window == name));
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
        eprintln!("read_route_netlink: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

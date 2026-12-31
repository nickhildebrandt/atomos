// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NET-845 (attack-r7-1 item 6). Technique: property. Oracle: invariant
//! and round trip.
//!
//! A route lookup, both ways (§7: every parser boundary): the question
//! `atomos_netlink::route::lookup_message` writes for `atomos-testd`'s
//! `routed` claims -- a destination, the link and source a forwarded packet
//! arrives with, a mark, asked for the route that matched
//! (`RTM_F_FIB_MATCH`) -- read back by `netlink-packet-route`'s reader as
//! the kernel reads it, the same question; and the kernel's answer to it,
//! the input's rest, read by `atomos_netlink`'s one reader and
//! `atomos_netlink::route::route` as the claim reads it: a route, a
//! refusal, an acknowledgement, a message of the answer that cannot be read
//! refusing it whole, and each route read saying no more than the input
//! held.
//!
//! The input's first eighteen bytes are the question: the destination's
//! four, a byte that says whether it arrives and whether it is marked, the
//! link's index, the source's four and the mark's four.
//!
//! Its seeds are the kernel's answers to the loopback's address and to a
//! lookup from a link no namespace has, recorded by `atomos-netlink`'s
//! kernel test. The answer comes from the kernel, read as bytes.
//!
//! Checksums: none.

use std::net::{IpAddr, Ipv4Addr};

use atomos_netlink::route::{Lookup, lookup_message, route};
use atomos_netlink::{Answer, NLM_F_ACK, NetlinkMessage, NetlinkPayload, Requests};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteFlags};

/// How many of the input's bytes the question takes.
const QUESTION: usize = 18;

/// The four bytes at `at` of `data`, which holds them.
fn four(data: &[u8], at: usize) -> [u8; 4] {
    let mut bytes = [0u8; 4];
    bytes.copy_from_slice(&data[at..at + 4]);
    bytes
}

/// One run: the question made of the input's first bytes, written and read
/// back; the rest read as the kernel's answer to it.
fn exercise(data: &[u8]) {
    if data.len() < QUESTION {
        return;
    }
    let (question, answered) = data.split_at(QUESTION);
    let lookup = Lookup {
        destination: IpAddr::V4(Ipv4Addr::from(four(question, 0))),
        arriving: (question[4] & 1 == 1).then(|| {
            (
                u32::from_ne_bytes(four(question, 5)),
                IpAddr::V4(Ipv4Addr::from(four(question, 9))),
            )
        }),
        mark: (question[4] & 2 == 2).then(|| u32::from_ne_bytes(four(question, 13))),
    };
    let request = Requests::default().framed(
        RouteNetlinkMessage::GetRoute(lookup_message(&lookup)),
        NLM_F_ACK,
    );
    // The question as the kernel reads it: the same destination, link,
    // source and mark, asked for the route that matched and its table.
    let read = NetlinkMessage::<RouteNetlinkMessage>::deserialize(request.bytes())
        .expect("a question atomos writes reads back");
    let NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetRoute(asked)) = read.payload else {
        panic!("a question of a route: {:?}", read.payload);
    };
    assert!(
        asked
            .header
            .flags
            .contains(RouteFlags::FibMatch | RouteFlags::LookupTable)
    );
    assert_eq!(asked.header.destination_prefix_length, 32);
    let address = |found: &RouteAddress| match found {
        RouteAddress::Inet(address) => Some(IpAddr::V4(*address)),
        _ => None,
    };
    let mut destination = None;
    let mut arriving = (None, None);
    let mut mark = None;
    for attribute in &asked.attributes {
        match attribute {
            RouteAttribute::Destination(found) => destination = address(found),
            RouteAttribute::Iif(index) => arriving.0 = Some(*index),
            RouteAttribute::Source(found) => arriving.1 = address(found),
            RouteAttribute::Mark(found) => mark = Some(*found),
            other => panic!("an attribute no lookup writes: {other:?}"),
        }
    }
    assert_eq!(destination, Some(lookup.destination));
    assert_eq!(
        arriving,
        lookup
            .arriving
            .map_or((None, None), |(link, source)| (Some(link), Some(source)))
    );
    assert_eq!(mark, lookup.mark);
    // The answer.
    let mut answer: Answer = request.answer();
    let mut messages = Vec::new();
    if answer
        .read(answered, |message| messages.push(message))
        .is_err()
    {
        return;
    }
    assert!(messages.len() * 16 <= answered.len());
    for message in &messages {
        if let RouteNetlinkMessage::NewRoute(message) = message
            && let Some(found) = route(message)
        {
            assert!(found.destination.length() <= 128);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

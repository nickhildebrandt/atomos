// SPDX-License-Identifier: Apache-2.0

//! What the server's tests share: its network, its clock at their start,
//! the clients' messages, the replies among its outputs, and the probes it
//! sends run to their end.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_dhcp::message::{Kind, Message};
use atomos_dhcp::option;
use atomos_dhcp::server::kept::Record;
use atomos_dhcp::server::network::{Declared, LEASE, Network, Told};
use atomos_dhcp::server::{ClientKey, Input, Keeping, Now, Output, Reply, Server};
use atomos_hardware_address::HardwareAddress;
use atomos_packet::arp::{Operation, Packet};

use super::{Constant, SERVER};

/// The server's card.
pub(crate) const SERVER_CARD: HardwareAddress =
    HardwareAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);

/// Another client's card than [`super::CARD`].
pub(crate) const OTHER: HardwareAddress = HardwareAddress([0x52, 0x54, 0x00, 0x65, 0x43, 0x21]);

/// A card on the link that holds an address no record of the server's
/// knows of.
pub(crate) const HOLDER: HardwareAddress = HardwareAddress([0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc]);

/// The time a test begins at: the boot clock at a minute, the wall clock
/// 22 seconds into 2026-12-30, UTC.
pub(crate) const BEGIN: Now = Now {
    boot: Duration::from_mins(1),
    wall: Duration::from_secs(1_798_588_822),
};

/// The network of the tests: 192.0.2.100 to .139, forty addresses, of
/// which the last five are the reserve.
pub(crate) fn declared() -> Declared {
    Declared {
        own: SERVER,
        prefix: 24,
        hardware: SERVER_CARD,
        first: Ipv4Addr::new(192, 0, 2, 100),
        last: Ipv4Addr::new(192, 0, 2, 139),
        lease: LEASE,
        told: Told {
            domain: Some("office.example".parse().expect("a name")),
            ..Told::default()
        },
    }
}

/// The network of the tests, checked.
pub(crate) fn network() -> Network {
    Network::new(declared()).expect("the tests' network")
}

/// `now`, `after` later on both clocks.
pub(crate) fn later(now: Now, after: Duration) -> Now {
    Now {
        boot: now.boot + after,
        wall: now.wall + after,
    }
}

/// A server keeping `records`, started at [`BEGIN`].
pub(crate) fn kept(records: Vec<Record>) -> Server {
    Server::start(network(), Keeping::Kept(records), BEGIN).0
}

/// A client's message of `kind` from `card`, its options `options`.
pub(crate) fn asked(kind: Kind, card: HardwareAddress, options: &[(u8, &[u8])]) -> Message {
    let mut message = Message::new(kind, 0x1234_5678, card);
    for (code, value) in options {
        message.options.insert(*code, value.to_vec());
    }
    message
}

/// A request in SELECTING for `address` from this server.
pub(crate) fn selecting(card: HardwareAddress, address: Ipv4Addr) -> Message {
    asked(
        Kind::Request,
        card,
        &[
            (option::REQUESTED_ADDRESS, &address.octets()),
            (option::SERVER_IDENTIFIER, &SERVER.octets()),
        ],
    )
}

/// A request in RENEWING for `address`, which the client holds.
pub(crate) fn renewing(card: HardwareAddress, address: Ipv4Addr) -> Message {
    let mut message = asked(Kind::Request, card, &[]);
    message.client_address = address;
    message
}

/// The replies among `out`, whether kept first or sent alone.
pub(crate) fn replies(out: &[Output]) -> Vec<&Reply> {
    out.iter()
        .filter_map(|output| match output {
            Output::Send(reply)
            | Output::Keep {
                then: Some(reply), ..
            } => Some(reply),
            _ => None,
        })
        .collect()
}

/// The one reply among `out`.
pub(crate) fn reply(out: &[Output]) -> &Reply {
    match replies(out).as_slice() {
        [one] => one,
        other => panic!("one reply, not {}: {out:?}", other.len()),
    }
}

/// That `items` are none, showing them where they are not.
pub(crate) fn nothing<T: std::fmt::Debug>(items: &[T]) {
    assert_eq!(items.len(), 0, "{items:?}");
}

/// The server's step on `message` at `now`, drawing nought.
pub(crate) fn told(server: &mut Server, now: Now, message: Message) -> Vec<Output> {
    server.step(now, Input::Received(message), &mut Constant(0))
}

/// `card`'s answer to the probe `probe`: the address is its own.
pub(crate) fn answer(card: HardwareAddress, probe: &Packet) -> Packet {
    Packet {
        operation: Operation::Reply,
        sender_hardware: card.0,
        sender_address: probe.target_address,
        target_hardware: probe.sender_hardware,
        target_address: probe.sender_address,
    }
}

/// The probes the server sends from `now` until they end, a card in
/// `answering` answering for its address -- each waking as asked; every
/// output of the steps, and when the last ended.
pub(crate) fn served_after_probes(
    server: &mut Server,
    mut now: Now,
    first: Vec<Output>,
    answering: &BTreeMap<Ipv4Addr, HardwareAddress>,
) -> (Vec<Output>, Now) {
    let mut all = first.clone();
    let mut pending = first;
    loop {
        let heard: Vec<Packet> = pending
            .iter()
            .filter_map(|output| match output {
                Output::Arp(packet) => answering
                    .get(&packet.target_address)
                    .map(|card| answer(*card, packet)),
                _ => None,
            })
            .collect();
        pending = Vec::new();
        for packet in heard {
            pending.extend(server.step(now, Input::Heard(packet), &mut Constant(0)));
        }
        if pending.is_empty() {
            let Some(at) = server
                .wake()
                .filter(|at| *at >= now.boot && *at < now.boot + PROBING)
            else {
                return (all, now);
            };
            now = later(now, at.saturating_sub(now.boot));
            pending = server.step(now, Input::Woken, &mut Constant(0));
        }
        all.extend(pending.iter().cloned());
    }
}

/// As long as any probe takes.
pub(crate) const PROBING: Duration = atomos_dhcp::acd::PROBE_LONGEST;

/// How long past [`BEGIN`] the kept leases the tests write last.
pub(crate) const KEPT: Duration = Duration::from_secs(KEPT_SECONDS);

/// The same, in the seconds a record writes.
pub(crate) const KEPT_SECONDS: u64 = 3600;

/// A server that holds a lease of `address` for `card` granted at
/// [`BEGIN`]: kept, so nothing is probed.
pub(crate) fn holding(card: HardwareAddress, address: Ipv4Addr) -> Server {
    kept(vec![lease(
        card,
        address,
        BEGIN.wall.as_secs() + KEPT_SECONDS,
    )])
}

/// The kept lease of `address` to `card` until `expires`.
pub(crate) fn lease(card: HardwareAddress, address: Ipv4Addr, expires: u64) -> Record {
    Record::Lease {
        address,
        client: key(card),
        hardware: card,
        host_name: None,
        expires,
    }
}

/// The key of a client of `card` that sends no identifier.
pub(crate) fn key(card: HardwareAddress) -> ClientKey {
    ClientKey::of(&[&[1][..], &card.0[..]].concat()).expect("a key")
}

/// The address a probe-free server offers `card`'s discovery.
pub(crate) fn offered_to(server: &mut Server, now: Now, card: HardwareAddress) -> Ipv4Addr {
    let out = told(server, now, asked(Kind::Discover, card, &[]));
    let (out, _) = served_after_probes(server, now, out, &BTreeMap::new());
    reply(&out).message.your_address
}

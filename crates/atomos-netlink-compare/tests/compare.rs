// SPDX-License-Identifier: Apache-2.0

//! A scratch comparison, never landed: atomos-netlink's own messages of
//! the route family (after) against the same crate on
//! netlink-packet-route and netlink-packet-core (before), reading the
//! kernel's answers of a namespace of the run's own and the mutations of
//! them, and writing every request both write. Run inside `unshare -rn`.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use atomos_ip_address::{Family, Prefix};
use atomos_netlink as after;
use atomos_netlink::{Payload as _, Readable as _};
use atomos_netlink_before as before;
use atomos_netlink_before::{NetlinkDeserializable as _, NetlinkSerializable as _};
use atomos_syscall::net::netlink::{ROUTE, SocketAddrNetlink};
use atomos_syscall::net::{RecvFlags, Waiting};

/// Where the dump is kept between the tests.
fn kept() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("netcompare-dump.bin")
}

/// `ip` with `arguments`, which must succeed.
fn ip(arguments: &str) {
    let status = std::process::Command::new("ip")
        .args(arguments.split_whitespace())
        .status()
        .expect("ip runs");
    assert!(status.success(), "ip {arguments}");
}

/// `ip` with `arguments`, which may fail (a module the machine lacks).
fn ip_may(arguments: &str) -> bool {
    std::process::Command::new("ip")
        .args(arguments.split_whitespace())
        .status()
        .is_ok_and(|status| status.success())
}

/// Every datagram of the kernel's answer to `request`, a dump.
fn dumped(request: &impl after::Payload) -> Vec<Vec<u8>> {
    let socket = atomos_syscall::net::netlink::socket(ROUTE, Waiting::Returns).expect("a socket");
    atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0)).expect("bound");
    let framed = after::Requests::default().framed(request, after::flags::DUMP);
    atomos_syscall::net::sendto(&socket, framed.bytes(), &SocketAddrNetlink::new(0, 0))
        .expect("sent");
    let mut datagrams = Vec::new();
    let mut buffer = vec![0; 256 * 1024];
    loop {
        let (size, _) =
            atomos_syscall::net::recv(&socket, &mut buffer, RecvFlags::empty()).expect("answer");
        let datagram = buffer[..size].to_vec();
        let ended = after::messages(&datagram).any(|message| {
            message.map_or(true, |message| {
                message.message_type == after::CONTROL_DONE
                    || message.message_type == after::CONTROL_ERROR
            })
        });
        datagrams.push(datagram);
        if ended {
            return datagrams;
        }
    }
}

/// `bridge` with `arguments`, which must succeed.
fn bridge(arguments: &str) {
    let status = std::process::Command::new("bridge")
        .args(arguments.split_whitespace())
        .status()
        .expect("bridge runs");
    assert!(status.success(), "bridge {arguments}");
}

/// The namespace's links, addresses, routes, rules and neighbours, made.
fn networked() -> Vec<String> {
    let mut lacking = Vec::new();
    ip("link set lo up");
    ip("link add d0 type dummy");
    ip("link set d0 up");
    ip("address add 192.0.2.10/24 dev d0");
    ip("address add 192.0.2.11/32 dev d0");
    ip("address add 2001:db8::10/64 dev d0 nodad");
    ip("link add v0 type veth peer name v0p");
    ip("link add br0 type bridge vlan_filtering 1");
    ip("link set v0 master br0");
    ip("link set v0 up");
    ip("link set v0p up");
    ip("link set br0 up");
    bridge("vlan add dev v0 vid 10 pvid untagged");
    bridge("vlan add dev v0 vid 20-23");
    bridge("link set dev v0 learning off isolated on");
    ip("link add link d0 name d0.7 type vlan id 7");
    ip("link set d0.7 up");
    ip("link add mv0 link d0 type macvlan mode bridge");
    ip("link set mv0 mtu 1400");
    for (made, kind) in [
        (
            "link add bo0 type bond mode active-backup miimon 100",
            "bond",
        ),
        ("link add vx0 type vxlan id 42 dstport 4789 dev d0", "vxlan"),
        ("link add wg0 type wireguard", "wireguard"),
        ("tuntap add dev tn0 mode tun", "tun"),
    ] {
        if !ip_may(made) {
            lacking.push(kind.to_owned());
        }
    }
    if !lacking.contains(&"bond".to_owned()) {
        ip("link add d1 type dummy");
        ip("link add d2 type dummy");
        ip("link set d1 master bo0");
        ip("link set d2 master bo0");
        ip("link set bo0 up");
    }
    ip("route add 198.51.100.0/24 via 192.0.2.1 dev d0 metric 600 proto static");
    if !ip_may("route add 203.0.113.0/24 dev d0 table 100 mtu 1300 congctl bbr") {
        lacking.push("bbr".to_owned());
        ip("route add 203.0.113.0/24 dev d0 table 100 mtu 1300 congctl cubic");
    }
    ip("route add blackhole 10.99.0.0/16");
    ip("route add 10.88.0.0/16 via inet6 fe80::2 dev d0");
    ip(
        "route add 10.77.0.0/16 nexthop via 192.0.2.1 dev d0 weight 1 nexthop via 192.0.2.2 dev d0 weight 2",
    );
    ip("-6 route add 2001:db8:1::/64 via 2001:db8::1 dev d0 metric 100");
    ip("-6 route add 2001:db8:2::/64 dev d0 table 100");
    ip("rule add fwmark 0x10/0xff table 100 pref 1000");
    ip("rule add to 10.0.0.0/8 table main suppress_prefixlength 0 pref 1001");
    ip("rule add not from 192.0.2.0/24 table 100 pref 1002 proto static");
    ip("-6 rule add fwmark 0x20 table 100 pref 1003");
    ip("neighbour add 192.0.2.2 lladdr 02:00:00:00:00:02 dev d0 nud permanent");
    ip("neighbour add 2001:db8::2 lladdr 02:00:00:00:00:03 dev d0 nud reachable");
    ip("neighbour add 192.0.2.3 dev d0 nud noarp");
    lacking
}

/// The dumps' requests, by name.
fn requests() -> Vec<(&'static str, after::route::RouteNetlinkMessage)> {
    use after::route::{
        AddressMessage, LinkMessage, NeighbourMessage, RouteMessage, RouteNetlinkMessage,
        RuleMessage,
    };
    vec![
        (
            "links",
            RouteNetlinkMessage::GetLink(LinkMessage::default()),
        ),
        (
            "bridge VLANs",
            after::route::bridge_vlans().expect("written"),
        ),
        (
            "addresses",
            RouteNetlinkMessage::GetAddress(AddressMessage::default()),
        ),
        (
            "routes",
            RouteNetlinkMessage::GetRoute(RouteMessage::default()),
        ),
        (
            "rules",
            RouteNetlinkMessage::GetRule(RuleMessage::default()),
        ),
        (
            "neighbours",
            RouteNetlinkMessage::GetNeighbour(NeighbourMessage::default()),
        ),
    ]
}

/// One message as both read it: whether each read it, and what each made of
/// it, said by its `Debug`.
#[derive(Debug, PartialEq, Eq)]
struct Read {
    after: Result<Vec<String>, ()>,
    before: Result<Vec<String>, ()>,
}

/// `Debug` of `value`, its crate's paths and type names of the two crates
/// told alike.
fn said(value: &impl Debug) -> String {
    // The link's three addresses, which after reads beside before's
    // fields, are left out of the comparison.
    let mut text = format!("{value:?}");
    while let Some(at) = text.find(", address: ") {
        let Some(offset) = text[at..].find("bond_address: ") else {
            break;
        };
        let value = at + offset + "bond_address: ".len();
        let end = if text[value..].starts_with("None") {
            value + 4
        } else {
            value + text[value..].find("])").map_or(0, |close| close + 2)
        };
        text.replace_range(at..end, "");
    }
    text
}

/// What after reads of a message of `message_type` holding `payload`.
fn read_after(message_type: u16, payload: &[u8]) -> Result<Vec<String>, ()> {
    use after::route::RouteNetlinkMessage as M;
    let message = M::read(message_type, payload).map_err(|_| ())?;
    Ok(match &message {
        M::NewLink(link) | M::DeleteLink(link) => vec![
            said(&after::route::link(link)),
            said(&after::route::port_vlans(link).ok()),
        ],
        M::NewAddress(address) | M::DeleteAddress(address) => {
            vec![said(&after::route::address(address))]
        }
        M::NewRoute(route) | M::DeleteRoute(route) => vec![said(&after::route::route(route))],
        M::NewRule(rule) | M::DeleteRule(rule) => vec![said(&after::route::rule(rule))],
        M::NewNeighbour(neighbour) | M::DeleteNeighbour(neighbour) => {
            vec![said(&after::route::neighbour(neighbour))]
        }
        other => vec![format!("another message: {}", other.message_type())],
    })
}

/// What before reads of the same.
fn read_before(message_type: u16, payload: &[u8]) -> Result<Vec<String>, ()> {
    use before::RouteNetlinkMessage as M;
    let mut header = before::NetlinkHeader::default();
    header.message_type = message_type;
    let message = M::deserialize(&header, payload).map_err(|_| ())?;
    // netlink-packet-route spells `NUD_NOARP` `Noarp`, after `NoArp`.
    let said = |value: &dyn Debug| said(&value).replace("state: Noarp", "state: NoArp");
    Ok(match &message {
        M::NewLink(link) | M::DelLink(link) => vec![
            said(&before::route::link(link)),
            said(&before::route::port_vlans(link).ok()),
        ],
        M::NewAddress(address) | M::DelAddress(address) => {
            vec![said(&before::route::address(address))]
        }
        M::NewRoute(route) | M::DelRoute(route) => vec![said(&before::route::route(route))],
        M::NewRule(rule) | M::DelRule(rule) => vec![said(&before::route::rule(rule))],
        M::NewNeighbour(neighbour) | M::DelNeighbour(neighbour) => {
            vec![said(&before::route::neighbour(neighbour))]
        }
        other => vec![format!("another message: {}", other.message_type())],
    })
}

/// Both readings of one message.
fn read(message_type: u16, payload: &[u8]) -> Read {
    Read {
        after: read_after(message_type, payload),
        before: read_before(message_type, payload),
    }
}

/// The tally of one kind of comparison: how many agree, and each way they
/// disagree with its count and first example.
#[derive(Default)]
struct Tally {
    agreed: u64,
    differed: BTreeMap<String, (u64, String)>,
}

impl Tally {
    fn add(&mut self, read: &Read, example: impl FnOnce() -> String) {
        let way = match (&read.after, &read.before) {
            (Ok(after), Ok(before)) if after == before => {
                self.agreed += 1;
                return;
            }
            (Err(()), Err(())) => {
                self.agreed += 1;
                return;
            }
            (Ok(_), Ok(_)) => "both read, differently",
            (Ok(_), Err(())) => "after reads, before refuses",
            (Err(()), Ok(_)) => "after refuses, before reads",
        };
        let entry = self
            .differed
            .entry(way.to_owned())
            .or_insert_with(|| (0, String::new()));
        entry.0 += 1;
        if entry.1.is_empty() {
            entry.1 = format!(
                "{}\n      after:  {:?}\n      before: {:?}",
                example(),
                read.after,
                read.before
            );
        }
    }

    fn say(&self, name: &str) {
        let differed: u64 = self.differed.values().map(|(count, _)| count).sum();
        println!("COMPARE {name}: {} agree, {differed} differ", self.agreed);
        for (way, (count, example)) in &self.differed {
            println!("  {way}: {count}\n    first: {example}");
        }
    }
}

/// Every message of the kept dump: its type, its payload, and the dump it
/// came of.
fn messages(datagrams: &[(String, Vec<u8>)]) -> Vec<(String, u16, Vec<u8>)> {
    let mut messages = Vec::new();
    for (dump, datagram) in datagrams {
        for message in after::messages(datagram) {
            let message = message.expect("framed");
            if message.message_type >= 16 {
                messages.push((dump.clone(), message.message_type, message.payload.to_vec()));
            }
        }
    }
    messages
}

/// The kept dump, as written by [`a_namespace_s_dump_reads_alike`].
fn kept_dump() -> Vec<(String, Vec<u8>)> {
    let bytes = fs::read(kept()).expect("the dump kept: run the namespace test first");
    let mut rest = bytes.as_slice();
    let mut datagrams = Vec::new();
    while !rest.is_empty() {
        let (name_length, tail) = rest.split_first_chunk::<4>().expect("a length");
        let name_length = usize::try_from(u32::from_ne_bytes(*name_length)).expect("small");
        let (name, tail) = tail.split_at(name_length);
        let (length, tail) = tail.split_first_chunk::<4>().expect("a length");
        let length = usize::try_from(u32::from_ne_bytes(*length)).expect("small");
        let (datagram, tail) = tail.split_at(length);
        datagrams.push((
            String::from_utf8(name.to_vec()).expect("a name"),
            datagram.to_vec(),
        ));
        rest = tail;
    }
    datagrams
}

/// The header's length of each kind of message: where its attributes start.
fn header_length(message_type: u16) -> usize {
    match message_type {
        16..=19 => 16,
        20..=23 => 8,
        24..=27 | 32..=35 => 12,
        28..=31 => 12,
        _ => usize::MAX,
    }
}

/// Where each attribute of `payload` starts, after its header.
fn boundaries(message_type: u16, payload: &[u8]) -> Vec<usize> {
    let mut at = header_length(message_type);
    let mut found = Vec::new();
    while at <= payload.len() {
        found.push(at);
        let Some(length) = payload.get(at..at + 2) else {
            break;
        };
        let length = usize::from(u16::from_ne_bytes([length[0], length[1]]));
        if length < 4 {
            break;
        }
        at += length.next_multiple_of(4);
    }
    found
}

/// Verifies nothing of the product: the scratch comparison's first part.
/// The namespace's dumps, as both crates read every message of them; kept
/// for the other parts.
#[test]
fn a_namespace_s_dump_reads_alike() {
    let lacking = networked();
    println!("LACKING {lacking:?}");
    let mut kept_bytes = Vec::new();
    let mut datagrams = Vec::new();
    for (name, request) in requests() {
        for datagram in dumped(&request) {
            kept_bytes.extend(u32::try_from(name.len()).expect("short").to_ne_bytes());
            kept_bytes.extend(name.as_bytes());
            kept_bytes.extend(u32::try_from(datagram.len()).expect("short").to_ne_bytes());
            kept_bytes.extend(&datagram);
            datagrams.push((name.to_owned(), datagram));
        }
    }
    fs::write(kept(), &kept_bytes).expect("kept");
    let mut by_dump: BTreeMap<String, Tally> = BTreeMap::new();
    let mut objects = 0;
    for (dump, message_type, payload) in messages(&datagrams) {
        let read = read(message_type, &payload);
        if let Ok(said) = &read.after {
            objects += said.len();
            if dump == "links" || dump == "routes" {
                println!("OBJECT {dump}: {}", said[0]);
            }
        }
        by_dump
            .entry(dump)
            .or_default()
            .add(&read, || format!("{message_type} {}", hex(&payload)));
    }
    println!("OBJECTS {objects}");
    for (dump, tally) in &by_dump {
        tally.say(&format!("kernel {dump}"));
    }
}

/// Bytes in hexadecimal.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The second part: each message of the dump cut off at every length, an
/// attribute no reader knows put in at each attribute's place, and each
/// byte turned over.
#[test]
fn mutated_messages_read_alike() {
    let datagrams = kept_dump();
    let mut cut = Tally::default();
    let mut unknown = Tally::default();
    let mut turned: BTreeMap<String, Tally> = BTreeMap::new();
    for (_, message_type, payload) in messages(&datagrams) {
        for length in 0..payload.len() {
            cut.add(&read(message_type, &payload[..length]), || {
                format!(
                    "{message_type} cut at {length}: {}",
                    hex(&payload[..length])
                )
            });
        }
        for at in boundaries(message_type, &payload) {
            let mut more = payload[..at].to_vec();
            more.extend(8_u16.to_ne_bytes());
            more.extend(0x3ff0_u16.to_ne_bytes());
            more.extend([1, 2, 3, 4]);
            more.extend(&payload[at..]);
            unknown.add(&read(message_type, &more), || {
                format!("{message_type} unknown at {at}: {}", hex(&more))
            });
        }
        for at in 0..payload.len() {
            let mut flipped = payload.clone();
            flipped[at] ^= 0xff;
            let place = if at < header_length(message_type) {
                "its header"
            } else {
                "its attributes"
            };
            let kind = match message_type {
                16..=19 => "links",
                20..=23 => "addresses",
                24..=27 => "routes",
                28..=31 => "neighbours",
                _ => "rules",
            };
            let read = read(message_type, &flipped);
            turned
                .entry(format!("{kind}, {place}"))
                .or_default()
                .add(&read, || {
                    format!("{message_type} byte {at} turned: {}", hex(&flipped))
                });
        }
    }
    cut.say("cut off");
    unknown.say("an unknown attribute");
    for (place, tally) in &turned {
        tally.say(&format!("a byte turned, of {place}"));
    }
}

/// A small random source, the same every run.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn truth(&mut self) -> bool {
        self.next() & 1 == 1
    }
}

/// The bytes after's message writes.
fn written_after(message: &after::route::RouteNetlinkMessage) -> Vec<u8> {
    let mut bytes = after::Buffer::new();
    message.write(&mut bytes);
    bytes.into_vec()
}

/// The bytes before's message writes.
fn written_before(message: &before::RouteNetlinkMessage) -> Vec<u8> {
    let mut bytes = vec![0; message.buffer_len()];
    message.serialize(&mut bytes);
    bytes
}

/// Two writers' bytes: alike, or each read back by the other's reader.
fn writes(
    tally: &mut Tally,
    name: &str,
    after_message: &after::route::RouteNetlinkMessage,
    before_message: &before::RouteNetlinkMessage,
) {
    let mine = written_after(after_message);
    let theirs = written_before(before_message);
    let message_type = after_message.message_type();
    assert_eq!(message_type, before_message.message_type(), "{name}");
    if mine == theirs {
        tally.agreed += 1;
        return;
    }
    // Not the same bytes: the same meaning, as both readers read both?
    let read_mine = read(message_type, &mine);
    let read_theirs = read(message_type, &theirs);
    let way = if read_mine == read_theirs && read_mine.after == read_mine.before {
        "other bytes, read alike"
    } else {
        "other bytes, read otherwise"
    };
    let entry = tally
        .differed
        .entry(way.to_owned())
        .or_insert_with(|| (0, String::new()));
    entry.0 += 1;
    if entry.1.is_empty() {
        entry.1 = format!(
            "{name}\n      after:  {}\n      before: {}\n      read of after's:  {read_mine:?}\n      read of before's: {read_theirs:?}",
            hex(&mine),
            hex(&theirs)
        );
    }
}

/// A network of `family` drawn: its address masked to its length.
fn prefix(draw: &mut Draw, inet: bool) -> Prefix {
    if inet {
        let length = u8::try_from(draw.below(33)).expect("small");
        let bits = u32::try_from(draw.next() >> 32).expect("small");
        let mask = u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0);
        Prefix::new(IpAddr::V4(Ipv4Addr::from(bits & mask)), length).expect("masked")
    } else {
        let length = u8::try_from(draw.below(129)).expect("small");
        let bits = u128::from(draw.next()) << 64 | u128::from(draw.next());
        let mask = u128::MAX.checked_shl(128 - u32::from(length)).unwrap_or(0);
        Prefix::new(IpAddr::V6(Ipv6Addr::from(bits & mask)), length).expect("masked")
    }
}

/// An address drawn, of either family.
fn address(draw: &mut Draw, inet: bool) -> IpAddr {
    if inet {
        IpAddr::V4(Ipv4Addr::from(
            u32::try_from(draw.next() >> 32).expect("small"),
        ))
    } else {
        IpAddr::V6(Ipv6Addr::from(
            u128::from(draw.next()) << 64 | u128::from(draw.next()),
        ))
    }
}

/// The third part: every request both crates write -- the routes and rules
/// of the plan by property, each other request once -- written alike.
#[test]
fn every_request_writes_alike() {
    let mut routes = Tally::default();
    let mut rules = Tally::default();
    let mut draw = Draw(0x9e37_79b9_7f4a_7c15);
    let congestions = ["", "bbr", "cubic", "reno", "dctcp"];
    for _ in 0..200_000 {
        let inet = draw.truth();
        let destination = prefix(&mut draw, inet);
        let routed = draw.truth();
        let crossed = draw.below(4) == 0;
        let gateway = routed.then(|| address(&mut draw, inet != crossed));
        let link = draw
            .truth()
            .then(|| u32::try_from(draw.below(64)).expect("small"));
        let table = [254, 255, 100, 70_000][usize::try_from(draw.below(4)).expect("small")];
        let metric = [0, 100, 600, u32::MAX][usize::try_from(draw.below(4)).expect("small")];
        let protocol = [2_u8, 3, 4, 16, 186][usize::try_from(draw.below(5)).expect("small")];
        let kind = [1_u8, 6][usize::try_from(draw.below(2)).expect("small")];
        let congestion = congestions[usize::try_from(draw.below(5)).expect("small")];
        let mine = after::route::KernelRoute {
            table,
            destination,
            gateway,
            link,
            metric,
            protocol,
            kind,
            congestion: after::route::Congestion::named(congestion),
        };
        let theirs = before::route::KernelRoute {
            table,
            destination,
            gateway,
            link,
            metric,
            protocol,
            kind,
            congestion: before::route::Congestion::named(congestion),
        };
        let name = format!("{mine:?}");
        let Ok(mine) = after::route::route_message(&mine) else {
            continue;
        };
        writes(
            &mut routes,
            &name,
            &after::route::RouteNetlinkMessage::NewRoute(mine),
            &before::RouteNetlinkMessage::NewRoute(before::route::route_message(&theirs)),
        );
    }
    for _ in 0..200_000 {
        let family = if draw.truth() {
            Family::Ipv4
        } else {
            Family::Ipv6
        };
        let priority = u32::try_from(draw.below(40_000)).expect("small");
        let table = [254, 100, 70_000][usize::try_from(draw.below(3)).expect("small")];
        let mark = draw
            .truth()
            .then(|| u32::try_from(draw.next() >> 32).expect("small"));
        let suppress = draw
            .truth()
            .then(|| u8::try_from(draw.below(129)).expect("small"));
        let protocol = [2_u8, 4, 167][usize::try_from(draw.below(3)).expect("small")];
        let mine = after::route::KernelRule {
            family,
            priority,
            table,
            mark,
            suppress_prefix_length: suppress,
            protocol,
        };
        let theirs = before::route::KernelRule {
            family,
            priority,
            table,
            mark,
            suppress_prefix_length: suppress,
            protocol,
        };
        let name = format!("{mine:?}");
        writes(
            &mut rules,
            &name,
            &after::route::RouteNetlinkMessage::NewRule(
                after::route::rule_message(&mine).expect("written"),
            ),
            &before::RouteNetlinkMessage::NewRule(before::route::rule_message(&theirs)),
        );
    }
    routes.say("routes written");
    rules.say("rules written");
    let mut others = Tally::default();
    writes(
        &mut others,
        "bridge_vlans",
        &after::route::bridge_vlans().expect("written"),
        &before::route::bridge_vlans(),
    );
    for own in [false, true] {
        for (pvid, untagged) in [(false, false), (true, true), (true, false)] {
            writes(
                &mut others,
                "add_vlan",
                &after::route::add_vlan(
                    4,
                    10,
                    after::route::VlanMembership { pvid, untagged },
                    own,
                )
                .expect("written"),
                &before::route::add_vlan(
                    4,
                    10,
                    before::route::VlanMembership { pvid, untagged },
                    own,
                ),
            );
        }
        writes(
            &mut others,
            "remove_vlan",
            &after::route::remove_vlan(4, 4094, own).expect("written"),
            &before::route::remove_vlan(4, 4094, own),
        );
    }
    writes(
        &mut others,
        "add_vxlan",
        &after::route::add_vxlan("vx9", 4242, 4789).expect("written"),
        &before::route::add_vxlan("vx9", 4242, 4789),
    );
    writes(
        &mut others,
        "remove_link",
        &after::route::remove_link("vx9").expect("written"),
        &before::route::remove_link("vx9"),
    );
    for every in [None, Some(false), Some(true)] {
        let mine = after::route::BridgePort {
            learning: every,
            unicast_flood: every,
            multicast_flood: every,
            broadcast_flood: every,
            isolated: every,
            locked: every,
            mab: every,
            neighbour_suppression: every,
            multicast_groups_most: every.map(u32::from),
            fast_leave: every,
        };
        let theirs = before::route::BridgePort {
            learning: every,
            unicast_flood: every,
            multicast_flood: every,
            broadcast_flood: every,
            isolated: every,
            locked: every,
            mab: every,
            neighbour_suppression: every,
            multicast_groups_most: every.map(u32::from),
            fast_leave: every,
        };
        writes(
            &mut others,
            "set_bridge_port",
            &after::route::set_bridge_port(5, &mine).expect("written"),
            &before::route::set_bridge_port(5, &theirs),
        );
    }
    {
        use after::route::InetSetting as A;
        use before::route::InetSetting as B;
        let pairs = [
            (A::ProxyArp, B::ProxyArp),
            (A::AcceptRedirects, B::AcceptRedirects),
            (A::SecureRedirects, B::SecureRedirects),
            (A::SendRedirects, B::SendRedirects),
            (A::RpFilter, B::RpFilter),
            (A::PromoteSecondaries, B::PromoteSecondaries),
            (A::ProxyArpPvlan, B::ProxyArpPvlan),
        ];
        let mine: Vec<(A, u32)> = pairs.iter().zip(0..).map(|((a, _), n)| (*a, n)).collect();
        let theirs: Vec<(B, u32)> = pairs.iter().zip(0..).map(|((_, b), n)| (*b, n)).collect();
        writes(
            &mut others,
            "set_inet",
            &after::route::set_inet(2, &mine).expect("written"),
            &before::route::set_inet(2, &theirs).expect("written"),
        );
    }
    others.say("other requests written");
    // Every object of the namespace's dump, written again by both.
    let mut dumped_routes = Tally::default();
    for (_, message_type, payload) in messages(&kept_dump()) {
        let mut header = before::NetlinkHeader::default();
        header.message_type = message_type;
        let (
            Ok(after::route::RouteNetlinkMessage::NewRoute(mine)),
            Ok(before::RouteNetlinkMessage::NewRoute(theirs)),
        ) = (
            after::route::RouteNetlinkMessage::read(message_type, &payload),
            before::RouteNetlinkMessage::deserialize(&header, &payload),
        )
        else {
            continue;
        };
        let (Some(mine), Some(theirs)) =
            (after::route::route(&mine), before::route::route(&theirs))
        else {
            continue;
        };
        let name = format!("{mine:?}");
        let Ok(mine) = after::route::route_message(&mine) else {
            continue;
        };
        writes(
            &mut dumped_routes,
            &name,
            &after::route::RouteNetlinkMessage::NewRoute(mine),
            &before::RouteNetlinkMessage::NewRoute(before::route::route_message(&theirs)),
        );
    }
    dumped_routes.say("the dump's routes written again");
}

/// How often the timed parts repeat their work: `NETCOMPARE_ROUNDS`, or
/// 2000.
fn rounds() -> usize {
    std::env::var("NETCOMPARE_ROUNDS")
        .ok()
        .and_then(|rounds| rounds.parse().ok())
        .unwrap_or(2000)
}

/// The dump read into what the kernel has by after, [`rounds`] times: what
/// `perf stat` counts of it, less [`nothing`]'s, is the reading.
#[test]
#[ignore = "timed alone"]
fn dump_after() {
    let messages = messages(&kept_dump());
    let mut kept = 0;
    for _ in 0..rounds() {
        let read: Vec<after::route::RouteNetlinkMessage> = messages
            .iter()
            .filter_map(|(_, message_type, payload)| {
                after::route::RouteNetlinkMessage::read(*message_type, payload).ok()
            })
            .collect();
        let observed = after::route::observed(read.iter());
        kept += observed.links.len() + observed.routes.len();
    }
    assert!(kept > 0);
}

/// The same by before.
#[test]
#[ignore = "timed alone"]
fn dump_before() {
    let messages = messages(&kept_dump());
    let mut kept = 0;
    for _ in 0..rounds() {
        let read: Vec<before::RouteNetlinkMessage> = messages
            .iter()
            .filter_map(|(_, message_type, payload)| {
                let mut header = before::NetlinkHeader::default();
                header.message_type = *message_type;
                before::RouteNetlinkMessage::deserialize(&header, payload).ok()
            })
            .collect();
        let observed = before::route::observed(read.iter());
        kept += observed.links.len() + observed.routes.len();
    }
    assert!(kept > 0);
}

/// The plan's requests written by after, [`rounds`] times: every route and
/// rule of the dump written again, framed.
#[test]
#[ignore = "timed alone"]
fn plan_after() {
    let messages = messages(&kept_dump());
    let read: Vec<after::route::RouteNetlinkMessage> = messages
        .iter()
        .filter_map(|(_, message_type, payload)| {
            after::route::RouteNetlinkMessage::read(*message_type, payload).ok()
        })
        .collect();
    let observed = after::route::observed(read.iter());
    let mut written = 0;
    for _ in 0..rounds() {
        let mut requests = after::Requests::default();
        for route in &observed.routes {
            let message = after::route::RouteNetlinkMessage::NewRoute(
                after::route::route_message(route).expect("written"),
            );
            written += requests
                .framed(&message, after::flags::ACKNOWLEDGE)
                .bytes()
                .len();
        }
        for rule in &observed.rules {
            if let after::route::ObservedRule::Marked(rule) = rule {
                let message = after::route::RouteNetlinkMessage::NewRule(
                    after::route::rule_message(rule).expect("written"),
                );
                written += requests
                    .framed(&message, after::flags::ACKNOWLEDGE)
                    .bytes()
                    .len();
            }
        }
    }
    assert!(written > 0);
}

/// The same by before.
#[test]
#[ignore = "timed alone"]
fn plan_before() {
    let messages = messages(&kept_dump());
    let read: Vec<before::RouteNetlinkMessage> = messages
        .iter()
        .filter_map(|(_, message_type, payload)| {
            let mut header = before::NetlinkHeader::default();
            header.message_type = *message_type;
            before::RouteNetlinkMessage::deserialize(&header, payload).ok()
        })
        .collect();
    let observed = before::route::observed(read.iter());
    let mut written = 0;
    for _ in 0..rounds() {
        let mut requests = before::Requests::default();
        for route in &observed.routes {
            let message =
                before::RouteNetlinkMessage::NewRoute(before::route::route_message(route));
            written += requests.framed(message, before::NLM_F_ACK).bytes().len();
        }
        for rule in &observed.rules {
            if let before::route::ObservedRule::Marked(rule) = rule {
                let message =
                    before::RouteNetlinkMessage::NewRule(before::route::rule_message(rule));
                written += requests.framed(message, before::NLM_F_ACK).bytes().len();
            }
        }
    }
    assert!(written > 0);
}

/// The kept dump read and nothing more, [`rounds`] times: what the timed
/// parts are counted less.
#[test]
#[ignore = "timed alone"]
fn nothing() {
    let messages = messages(&kept_dump());
    let mut seen = 0;
    for _ in 0..rounds() {
        seen += std::hint::black_box(&messages).len();
    }
    assert!(seen > 0);
}

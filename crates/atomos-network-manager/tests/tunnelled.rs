// SPDX-License-Identifier: Apache-2.0

//! What the kernel does with a tunnel's table asked before `main` (the
//! ruling attack-r7-1, `TunnelVision`, CVE-2024-3661), shown in a user and
//! network namespace of each test's own, never assumed: routes and rules
//! written by the reconciler's own writer, every question asked through
//! `atomos_netlink::route::lookup_message` as the claims ask it.
//!
//! The machine of each test: an uplink `up0` on a provider's network
//! `192.0.2.0/24`, its lease's default through `192.0.2.1` in `main`; a
//! tunnel `tun0` carrying the other site's `10.2.0.0/24`, in table 3,000
//! asked by a rule at 31,000 -- as `atomos-settings` writes the first
//! tunnel's (`atomos_network_plan::TUNNEL_TABLES` is its crate's) --; and a
//! served network `lan0`, `192.168.10.0/24`, whose clients' packets are
//! forwarded.

mod common;

use std::cell::RefCell;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::OwnedFd;

use atomos_ip_address::{Family, Prefix};
use atomos_netlink::flags::ACKNOWLEDGE;
use atomos_netlink::route::{
    KernelRoute, KernelRule, Lookup, RouteNetlinkMessage, UNICAST, lookup_message,
    route as read_route,
};
use atomos_netlink::wireguard::{
    Allowed, AllowedChange, Interface, KeyChange, PeerConfiguration, PeerSetting, PublicKey,
    Setting,
};
use atomos_netlink::{Heard, Requests};
use atomos_network_manager::kernel::{Action, Kernel, MAIN, PROTOCOL, Subject};
use atomos_network_manager::netlink::Rtnetlink;
use atomos_network_manager::netlink::generic::Generic;
use atomos_syscall::net::filter::{Filter, Instruction};
use atomos_syscall::net::netlink::{ROUTE, SocketAddrNetlink};
use atomos_syscall::net::{self, RecvFlags, SocketAddrLink, SocketType, Waiting, eth};
use proptest::prelude::*;
use proptest::test_runner::TestRunner;
use proptest::{collection, option};

use common::{filled_key, frame_heard, guarded_kernel, ip, namespaced, prefix};

/// The tunnel's table and its rule's priority.
const TABLE: u32 = 3000;
const PRIORITY: u32 = 31_000;

/// The metric NetworkManager gives a `WireGuard` profile's routes: its
/// default for the device type, which develop's peer routes had in `main`.
const PEER_METRIC: u32 = 50;

fn address(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

/// The machine of every test, in this namespace: its three links up, their
/// addresses, the lease's default in `main`, forwarding on; and the kernel
/// as the reconciler writes it.
fn machine() -> Rtnetlink {
    for link in ["up0", "tun0", "lan0"] {
        ip(&["link", "add", link, "type", "dummy"]);
        ip(&["link", "set", link, "up"]);
    }
    ip(&["address", "add", "192.0.2.10/24", "dev", "up0"]);
    ip(&["address", "add", "10.255.0.1/32", "dev", "tun0"]);
    ip(&["address", "add", "192.168.10.1/24", "dev", "lan0"]);
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").expect("forwarding, the namespace's own");
    let mut kernel = guarded_kernel();
    added(
        &mut kernel,
        "0.0.0.0/0",
        Some("192.0.2.1"),
        "up0",
        MAIN,
        100,
    );
    kernel
}

/// The link `name` as a write names it.
fn subject(kernel: &mut Rtnetlink, name: &str) -> Subject {
    let observed = kernel.observe().expect("the kernel read");
    let link = observed.link(name).expect("the link");
    Subject {
        index: link.index,
        name: name.to_owned(),
    }
}

/// A unicast route to `destination` through `via` on `link`, in `table` at
/// `metric`.
fn route(
    kernel: &mut Rtnetlink,
    destination: &str,
    via: Option<&str>,
    link: &str,
    (table, metric): (u32, u32),
) -> (KernelRoute, Subject) {
    let subject = subject(kernel, link);
    (
        KernelRoute {
            table,
            destination: prefix(destination),
            gateway: via.map(address),
            link: Some(subject.index),
            metric,
            protocol: PROTOCOL,
            kind: UNICAST,
            congestion: None,
        },
        subject,
    )
}

fn added(
    kernel: &mut Rtnetlink,
    destination: &str,
    via: Option<&str>,
    link: &str,
    table: u32,
    metric: u32,
) -> KernelRoute {
    let (made, subject) = route(kernel, destination, via, link, (table, metric));
    kernel
        .apply(&Action::AddRoute(made, subject))
        .unwrap_or_else(|error| panic!("{destination} in {table}: {}", atomos_error::said(&error)));
    made
}

/// The rule that asks `table` at `priority`, passing over prefixes of
/// `suppressed` bits or fewer where it says so.
fn kernel_rule(priority: u32, table: u32, suppressed: Option<u8>) -> KernelRule {
    KernelRule {
        family: Family::Ipv4,
        priority,
        table,
        mark: None,
        suppress_prefix_length: suppressed,
        protocol: PROTOCOL,
    }
}

/// The tunnel's table and its rule, as `atomos-settings` writes them.
fn tunnelled(kernel: &mut Rtnetlink) -> (KernelRoute, KernelRule) {
    let carried = added(kernel, "10.2.0.0/24", None, "tun0", TABLE, PEER_METRIC);
    let asked = kernel_rule(PRIORITY, TABLE, None);
    kernel
        .apply(&Action::AddRule(asked))
        .expect("the tunnel's rule");
    (carried, asked)
}

/// The route the kernel's rules and tables find for a packet to
/// `destination`, arriving on `from` with its source where it is
/// forwarded: its table, its prefix and the link it leaves by, or the
/// kernel's refusal.
#[expect(
    clippy::disallowed_methods,
    reason = "its test asks the kernel's route family which route it finds, a netlink request (ci/raw-datagram-senders.tsv)"
)]
fn answered(destination: &str, from: Option<(u32, &str)>) -> Result<(u32, Prefix, u32), i32> {
    let socket = atomos_syscall::net::netlink::socket(ROUTE, Waiting::Returns).expect("a socket");
    atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0)).expect("bound");
    let lookup = Lookup {
        destination: address(destination),
        arriving: from.map(|(link, source)| (link, address(source))),
        mark: None,
    };
    let request = Requests::default().framed(
        &RouteNetlinkMessage::GetRoute(lookup_message(&lookup).expect("written")),
        ACKNOWLEDGE,
    );
    atomos_syscall::net::sendto(&socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
        .expect("asked");
    let mut answer = request.answer();
    let mut buffer = vec![0; 64 * 1024];
    let mut found = None;
    loop {
        let size = atomos_syscall::net::recv(&socket, &mut buffer, RecvFlags::empty())
            .expect("the kernel's answer, queued before this receive")
            .length;
        let heard = answer.read(&buffer[..size], |message: RouteNetlinkMessage| {
            if let RouteNetlinkMessage::NewRoute(message) = message {
                found = found.or_else(|| read_route(&message));
            }
        });
        match heard {
            Ok(Heard::Continues) => {}
            Ok(_) => break,
            Err(refused) => return Err(refused.errno().unwrap_or(0)),
        }
    }
    let found = found.expect("a route");
    Ok((found.table, found.destination, found.link.expect("a link")))
}

/// The index of the link `name`.
fn link_index(kernel: &mut Rtnetlink, name: &str) -> u32 {
    subject(kernel, name).index
}

/// What a DHCP lease on the uplink may name, each through its router: the
/// tunnel's halves, a host route into it, the classful network that holds
/// it (option 33's reading), the same prefix, a narrower one, and
/// `TunnelVision`'s default in two halves.
const HOSTILE: [&str; 8] = [
    "10.2.0.0/25",
    "10.2.0.128/25",
    "10.2.0.5/32",
    "10.0.0.0/8",
    "10.2.0.0/24",
    "10.2.0.64/26",
    "0.0.0.0/1",
    "128.0.0.0/1",
];

/// The addresses asked inside the tunnel's prefix: its first and last host
/// and one between.
const INSIDE: [&str; 3] = ["10.2.0.1", "10.2.0.100", "10.2.0.254"];

/// Addresses outside the tunnel's prefix: beside it, in the classful network
/// that holds it, and on the internet.
const OUTSIDE: [&str; 3] = ["10.2.1.1", "10.3.0.1", "203.0.113.9"];

/// Verifies: REQ-NET-845 (attack-r7-1 K1, K2 and K3) -- rules are asked in order and the
/// first table with a matching route answers; the longest prefix holds in
/// one table alone, so no lease route in `main` however specific answers
/// before the tunnel's table, for a packet sent or forwarded; an address
/// outside the tunnel's prefix passes the tunnel's table and is answered
/// as the lease says. And the breaker: develop's form -- the tunnel's
/// route in `main` at its peer routes' metric, no rule -- loses every
/// address a lease route carves out. Technique: metamorphic (the same
/// questions with each lease route, with the rule and without), the kernel
/// as oracle.
#[test]
fn no_lease_route_in_main_answers_before_a_tunnel_s_table_asked_first() {
    namespaced(
        "no_lease_route_in_main_answers_before_a_tunnel_s_table_asked_first",
        || {
            let mut kernel = machine();
            let (carried, asked) = tunnelled(&mut kernel);
            let tunnel = link_index(&mut kernel, "tun0");
            let uplink = link_index(&mut kernel, "up0");
            let lan = link_index(&mut kernel, "lan0");
            for hostile in HOSTILE {
                let lease = added(&mut kernel, hostile, Some("192.0.2.1"), "up0", MAIN, 100);
                for destination in INSIDE {
                    for from in [None, Some((lan, "192.168.10.50"))] {
                        assert_eq!(
                            answered(destination, from),
                            Ok((TABLE, prefix("10.2.0.0/24"), tunnel)),
                            "{destination} from {from:?} under {hostile}"
                        );
                    }
                }
                // What is the provider's stays the provider's: outside the
                // tunnel's prefix, in a lease route's or not, `main` answers
                // by the uplink.
                for destination in OUTSIDE {
                    let found = answered(destination, None).expect("routed");
                    assert_eq!(
                        (found.0, found.2),
                        (MAIN, uplink),
                        "{destination} under {hostile}"
                    );
                }
                kernel
                    .apply(&Action::DeleteRoute(lease))
                    .expect("taken away");
            }
            // The breaker: develop's form.
            kernel.apply(&Action::DeleteRule(asked)).expect("no rule");
            kernel
                .apply(&Action::DeleteRoute(carried))
                .expect("not in its table");
            added(&mut kernel, "10.2.0.0/24", None, "tun0", MAIN, PEER_METRIC);
            let lease = added(
                &mut kernel,
                "10.2.0.0/25",
                Some("192.0.2.1"),
                "up0",
                MAIN,
                100,
            );
            assert_eq!(
                answered("10.2.0.1", None),
                Ok((MAIN, prefix("10.2.0.0/25"), uplink)),
                "TunnelVision"
            );
            kernel
                .apply(&Action::DeleteRoute(lease))
                .expect("taken away");
            assert_eq!(
                answered("10.2.0.1", None),
                Ok((MAIN, prefix("10.2.0.0/24"), tunnel)),
                "a lease with no routes"
            );
        },
    );
}

/// A prefix a lease's option 121 may name through the uplink's router, of
/// `bits` cut to `length`: none where the namespace's machine would refuse
/// it or the kernel answer it before any table -- the loopback, `0/8`, class
/// D and E -- or where it would take the router's own way to it
/// (`192.0.2.1`) or a client's network apart, narrower than their own
/// `/24`s, which no lease of a provider's own names.
fn leasable(bits: u32, length: u8) -> Option<Prefix> {
    let cut = bits & u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0);
    let [first, ..] = cut.to_be_bytes();
    let own = [0xC000_0200_u32, 0xC0A8_0A00];
    let inside_own = length > 24 && own.contains(&(cut & 0xFFFF_FF00));
    let special = first == 0 || first == 127 || first >= 224;
    (length > 0 && !inside_own && !(special && length >= 3))
        .then(|| prefix(&format!("{}/{length}", Ipv4Addr::from(cut))))
}

/// The classful network that holds `bits` (RFC 791's classes, as option 33
/// names a route), where it is one [`leasable`] takes.
fn classful(bits: u32) -> Option<Prefix> {
    let length = match bits >> 29 {
        0..=3 => 8,
        4 | 5 => 16,
        _ => 24,
    };
    leasable(bits, length)
}

/// A lease's routes as `TunnelVision` aims them, each through the uplink's
/// router: any prefix of any length, the tunnel's own prefix, its halves, a
/// host route into it, the classful network of any address, and the whole
/// address space in two halves; and, where one is drawn, the lease's own
/// address inside the tunnel's prefix with its network's length.
fn hostile_leases() -> impl Strategy<Value = (Vec<Prefix>, Option<(u8, u8)>)> {
    let aimed = prop_oneof![
        Just(prefix("10.2.0.0/24")),
        Just(prefix("10.2.0.0/25")),
        Just(prefix("10.2.0.128/25")),
        any::<u8>().prop_map(|host| prefix(&format!("10.2.0.{host}/32"))),
        Just(prefix("0.0.0.0/1")),
        Just(prefix("128.0.0.0/1")),
        any::<u32>().prop_filter_map("a classful network a lease names", classful),
        (any::<u32>(), 1_u8..=32).prop_filter_map("a prefix a lease names", |(bits, length)| {
            leasable(bits, length)
        }),
    ];
    (
        collection::vec(aimed, 1..10),
        option::of((1_u8..=254, 24_u8..=30)),
    )
}

/// The addresses of the tunnel's prefix a case asks: its first and last
/// host, one between, and the address of each host route aimed into it --
/// but the lease's own address there and its network's first and last,
/// which the kernel's `local` table answers before any rule of a tunnel's.
fn inside_asked(routes: &[Prefix], lease: Option<(u8, u8)>) -> Vec<String> {
    let carried = prefix("10.2.0.0/24");
    let kept_out: Vec<u32> = lease.map_or_else(Vec::new, |(host, length)| {
        let own = u32::from(Ipv4Addr::new(10, 2, 0, host));
        let mask = u32::MAX << (32 - u32::from(length));
        vec![own, own & mask, own | !mask]
    });
    let mut asked: Vec<u32> = vec![0x0A02_0001, 0x0A02_0064, 0x0A02_00FE];
    asked.extend(
        routes
            .iter()
            .filter(|route| carried.covers(**route))
            .filter_map(|route| match route.address() {
                IpAddr::V4(address) => Some(u32::from(address)),
                IpAddr::V6(_) => None,
            }),
    );
    asked.sort_unstable();
    asked.dedup();
    asked
        .into_iter()
        .filter(|address| !kept_out.contains(address))
        .map(|address| Ipv4Addr::from(address).to_string())
        .collect()
}

/// The addresses outside the tunnel's prefix a case asks: [`OUTSIDE`], and
/// the first address of each route aimed outside it.
fn outside_asked(routes: &[Prefix]) -> Vec<String> {
    let carried = prefix("10.2.0.0/24");
    let mut asked: Vec<String> = OUTSIDE.iter().map(ToString::to_string).collect();
    for route in routes {
        let address = route.address();
        if !carried.contains(address) && !asked.contains(&address.to_string()) {
            asked.push(address.to_string());
        }
    }
    asked
}

/// Verifies: REQ-NET-845 (attack-r7-1 K1, K2 and K3) -- for any set of a
/// lease's routes, as option 121, 249 or 33 name them, and a lease address
/// inside the tunnel's prefix or none: every address of the tunnel's prefix
/// answers the tunnel's link, sent and forwarded from a client; and every
/// address outside it answers exactly as it does with the tunnel's rule
/// taken away -- the provider's routes still carry what is theirs. One
/// namespace for every case, each case's routes and address taken away
/// after it. Technique: property, metamorphic (each outside question with
/// the tunnel's rule and without). Oracle: the kernel.
#[test]
fn any_lease_route_set_leaves_the_tunnel_its_prefix_and_the_provider_the_rest() {
    namespaced(
        "any_lease_route_set_leaves_the_tunnel_its_prefix_and_the_provider_the_rest",
        || {
            let kernel = RefCell::new(machine());
            let (_, asked) = tunnelled(&mut kernel.borrow_mut());
            let tunnel = link_index(&mut kernel.borrow_mut(), "tun0");
            let lan = link_index(&mut kernel.borrow_mut(), "lan0");
            // A case asks some thirty questions of a namespace kept between
            // cases: sixty-four cases cover each kind of aimed route many
            // times over within the namespace's ninety seconds.
            let mut runner = TestRunner::new(atomos_testkit::properties::with_cases(64));
            let ran = runner.run(&hostile_leases(), |(routes, lease)| {
                let mut kernel = kernel.borrow_mut();
                let own = lease.map(|(host, length)| format!("10.2.0.{host}/{length}"));
                if let Some(own) = &own {
                    ip(&["address", "add", own, "dev", "up0"]);
                }
                let mut laid = Vec::new();
                for route in &routes {
                    let text = route.to_string();
                    if !laid.iter().any(|(at, _): &(String, _)| *at == text) {
                        let made = added(&mut kernel, &text, Some("192.0.2.1"), "up0", MAIN, 100);
                        laid.push((text, made));
                    }
                }
                // Every answer asked before anything is judged, and the
                // case's routes and address taken away, so that a case that
                // fails leaves the next -- and proptest's smaller ones --
                // the namespace as it found it.
                let mut inside = Vec::new();
                for destination in inside_asked(&routes, lease) {
                    for from in [None, Some((lan, "192.168.10.50"))] {
                        inside.push((destination.clone(), from, answered(&destination, from)));
                    }
                }
                let outside = outside_asked(&routes);
                let with_rule: Vec<_> = outside.iter().map(|to| answered(to, None)).collect();
                kernel.apply(&Action::DeleteRule(asked)).expect("no rule");
                let without_rule: Vec<_> = outside.iter().map(|to| answered(to, None)).collect();
                kernel
                    .apply(&Action::AddRule(asked))
                    .expect("the rule again");
                for (_, made) in laid {
                    kernel
                        .apply(&Action::DeleteRoute(made))
                        .expect("taken away");
                }
                if let Some(own) = &own {
                    ip(&["address", "delete", own, "dev", "up0"]);
                }
                for (destination, from, found) in inside {
                    prop_assert_eq!(
                        found,
                        Ok((TABLE, prefix("10.2.0.0/24"), tunnel)),
                        "{} from {:?}",
                        destination,
                        from
                    );
                }
                prop_assert_eq!(with_rule, without_rule, "{:?}", outside);
                Ok(())
            });
            if let Err(failed) = ran {
                panic!("{}", atomos_error::said(&failed));
            }
        },
    );
}

/// Verifies: REQ-NET-845 (attack-r7-1 K2's last case and K6) -- a lease whose own network
/// lies inside the tunnel's prefix (its address and mask, whose prefix
/// route the kernel makes in `main`) answers nothing of the tunnel's; and
/// the tunnel's own datagrams to its other end, whose address lies outside
/// every prefix it carries, never match its table, while an endpoint that
/// lay inside one would be routed into the tunnel itself (the route alone,
/// here on a dummy link; what a real `WireGuard` tunnel then sends is
/// measured by
/// `an_endpoint_resolved_into_what_its_tunnel_carries_loops_and_leaves_nothing_by_the_uplink`;
/// the configuration keeps a link's fixed other end outside what it
/// carries,
/// `a_link_carries_the_other_site_and_its_other_end_is_reached_outside_it`).
/// Technique: boundary. Oracle: the kernel.
#[test]
fn a_lease_inside_the_tunnel_s_prefix_and_the_tunnel_s_own_datagrams_stay_where_they_belong() {
    namespaced(
        "a_lease_inside_the_tunnel_s_prefix_and_the_tunnel_s_own_datagrams_stay_where_they_belong",
        || {
            let mut kernel = machine();
            tunnelled(&mut kernel);
            let tunnel = link_index(&mut kernel, "tun0");
            let uplink = link_index(&mut kernel, "up0");
            ip(&["address", "add", "10.2.0.50/26", "dev", "up0"]);
            for destination in ["10.2.0.1", "10.2.0.60"] {
                assert_eq!(
                    answered(destination, None),
                    Ok((TABLE, prefix("10.2.0.0/24"), tunnel)),
                    "{destination}"
                );
            }
            // The other end, at its exposed network's fixed address.
            let endpoint = answered("198.51.100.20", None).expect("routed");
            assert_eq!((endpoint.0, endpoint.2), (MAIN, uplink));
            // An endpoint inside what the tunnel carries: into the tunnel.
            assert_eq!(
                answered("10.2.0.200", None).map(|found| found.2),
                Ok(tunnel)
            );
        },
    );
}

/// The public key of the private key `byte` fills: the kernel's own, read
/// back from a `WireGuard` device `name` made for it alone.
fn public_of(generic: &mut Generic, name: &str, byte: u8) -> PublicKey {
    ip(&["link", "add", name, "type", "wireguard"]);
    let private = filled_key(byte);
    generic
        .set_wireguard(&Setting {
            interface: Interface::Name(name),
            private_key: KeyChange::Set(&private),
            port: None,
            mark: None,
            replace_peers: true,
            peers: &[],
        })
        .expect("its key set");
    generic
        .wireguard(Interface::Name(name))
        .expect("read back")
        .public_key
        .expect("a public key beside its private one")
}

/// `tun0`'s one peer, `key`, at `endpoint`, carrying the other site's
/// prefix and kept open every 25 seconds: set while the device is up, the
/// keepalive has the kernel start a handshake at once (`set_peer`, which
/// sends a keepalive, and with no session yet an initiation, queued).
fn peered(generic: &mut Generic, key: PublicKey, endpoint: &str) {
    let carried = [Allowed::new(address("10.2.0.0"), 24).expect("a prefix")];
    generic
        .set_wireguard(&Setting {
            interface: Interface::Name("tun0"),
            private_key: KeyChange::Kept,
            port: None,
            mark: None,
            replace_peers: false,
            peers: &[PeerSetting::Set(PeerConfiguration {
                public_key: key,
                only_if_present: false,
                preshared_key: KeyChange::Kept,
                endpoint: Some(endpoint.parse().expect("an endpoint")),
                keepalive: Some(25),
                allowed: AllowedChange::Replaced(&carried),
            })],
        })
        .expect("the peer set");
}

/// `tun0`'s peer `key` taken away. The kernel's removal waits for the
/// handshakes the device has queued to have been sent or refused
/// (`peer_remove_after_dead` flushes the device's handshake queue), so
/// whatever the peer was to send has been sent by the time it returns.
fn unpeered(generic: &mut Generic, key: PublicKey) {
    generic
        .set_wireguard(&Setting {
            interface: Interface::Name("tun0"),
            private_key: KeyChange::Kept,
            port: None,
            mark: None,
            replace_peers: false,
            peers: &[PeerSetting::Removed(key)],
        })
        .expect("the peer taken away");
}

/// A packet socket of every frame the link `index` sends and receives,
/// from its network header on, as the kernel hands it a tap: a frame sent
/// by the uplink is heard before it leaves.
fn capture(index: u32) -> OwnedFd {
    let everything = Filter::new(&[Instruction::accept()]).expect("a filter");
    net::packet_socket(
        SocketType::DGRAM,
        &SocketAddrLink::new(eth::ALL, index, [0; 6]),
        &everything,
        Waiting::Returns,
    )
    .expect("a packet socket")
}

/// Where an IPv4 UDP datagram is sent, of `frame` from its network header
/// on: its destination and port; none for any other frame.
fn udp_to(frame: &[u8]) -> Option<(IpAddr, u16)> {
    let (&first, &protocol) = (frame.first()?, frame.get(9)?);
    if first >> 4 != 4 || protocol != UDP {
        return None;
    }
    let header = usize::from(first & 0x0f) * 4;
    let destination = <[u8; 4]>::try_from(frame.get(16..20)?).ok()?;
    let port = <[u8; 2]>::try_from(frame.get(header + 2..header + 4)?).ok()?;
    Some((
        IpAddr::from(Ipv4Addr::from(destination)),
        u16::from_be_bytes(port),
    ))
}

/// IP's protocol number of UDP.
const UDP: u8 = 17;

/// Every IPv4 UDP datagram `capture` heard, in the order the link sent
/// them, up to and with the first to `port`.
fn datagrams_until(capture: &OwnedFd, port: u16) -> Vec<(IpAddr, u16)> {
    let mut heard = Vec::new();
    loop {
        if let Some(sent) = udp_to(&frame_heard(capture)) {
            heard.push(sent);
            if sent.1 == port {
                return heard;
            }
        }
    }
}

/// Verifies: REQ-NET-845 (attack-r7-1 K6) -- a link's other end named by a
/// domain is resolved at run time, and no configuration keeps what it
/// resolves to outside what the tunnel carries. Where it lands inside, the
/// tunnel's own handshake to it is routed into the tunnel itself, as the
/// tunnel's table asks first: `WireGuard` refuses to send a datagram into
/// its own device, and nothing leaves by the uplink. Shown with a real
/// `WireGuard` device as `tun0`, its handshake started by its peer's
/// keepalive, and the uplink's frames heard as it sends them: the peer at
/// `10.2.0.200:51820`, inside the carried `10.2.0.0/24`, its handshake made
/// and the peer taken away -- which waits for it -- and then, the tunnel's
/// rule taken away as a breaker, the peer again at `10.2.0.200:51821`, its
/// handshake by `main`'s default through the uplink: the first datagram the
/// uplink sends to the endpoint's address is the second, to 51821, and none
/// went to 51820 before it. Technique: scenario with a breaker. Oracle: the
/// kernel's own frames.
#[test]
fn an_endpoint_resolved_into_what_its_tunnel_carries_loops_and_leaves_nothing_by_the_uplink() {
    namespaced(
        "an_endpoint_resolved_into_what_its_tunnel_carries_loops_and_leaves_nothing_by_the_uplink",
        || {
            let mut kernel = machine();
            ip(&["link", "delete", "tun0"]);
            ip(&["link", "add", "tun0", "type", "wireguard"]);
            ip(&["address", "add", "10.255.0.1/32", "dev", "tun0"]);
            ip(&["link", "set", "tun0", "up"]);
            let (_, asked) = tunnelled(&mut kernel);
            let tunnel = link_index(&mut kernel, "tun0");
            let uplink = link_index(&mut kernel, "up0");
            let mut generic = Generic::new().expect("generic netlink");
            let other = public_of(&mut generic, "far0", 9);
            let private = filled_key(8);
            generic
                .set_wireguard(&Setting {
                    interface: Interface::Name("tun0"),
                    private_key: KeyChange::Set(&private),
                    port: Some(51_820),
                    mark: None,
                    replace_peers: true,
                    peers: &[],
                })
                .expect("tun0's key");
            let heard = capture(uplink);
            // The endpoint as a domain resolved into the other site's
            // network: the tunnel's table answers for it.
            assert_eq!(
                answered("10.2.0.200", None),
                Ok((TABLE, prefix("10.2.0.0/24"), tunnel)),
            );
            peered(&mut generic, other, "10.2.0.200:51820");
            unpeered(&mut generic, other);
            // The breaker: no rule, and the endpoint is `main`'s, by the
            // uplink.
            kernel.apply(&Action::DeleteRule(asked)).expect("no rule");
            assert_eq!(
                answered("10.2.0.200", None).map(|found| found.2),
                Ok(uplink),
            );
            peered(&mut generic, other, "10.2.0.200:51821");
            let sent = datagrams_until(&heard, 51_821);
            assert_eq!(
                sent.iter()
                    .filter(|(to, _)| *to == address("10.2.0.200"))
                    .collect::<Vec<_>>(),
                [&(address("10.2.0.200"), 51_821)],
                "what the uplink sent to the endpoint's address: {sent:?}"
            );
        },
    );
}

/// Verifies: REQ-NET-845 (attack-r7-1 K4) -- `suppress_prefixlength 0` on `main` ahead
/// of the tunnel's rule, wg-quick's form for a full tunnel, passes over a
/// default alone: every narrower lease route answers before the tunnel's
/// table, so it is no guard of a split tunnel's prefixes; no tunnel of the
/// project carries a default (`atomos_config::schema::Config::carried`).
/// Technique: counterexample. Oracle: the kernel.
#[test]
fn a_suppressed_main_ahead_of_a_tunnel_lets_every_narrower_lease_route_through() {
    namespaced(
        "a_suppressed_main_ahead_of_a_tunnel_lets_every_narrower_lease_route_through",
        || {
            let mut kernel = machine();
            tunnelled(&mut kernel);
            let uplink = link_index(&mut kernel, "up0");
            let tunnel = link_index(&mut kernel, "tun0");
            kernel
                .apply(&Action::AddRule(kernel_rule(30_000, MAIN, Some(0))))
                .expect("wg-quick's rule");
            added(
                &mut kernel,
                "10.2.0.0/25",
                Some("192.0.2.1"),
                "up0",
                MAIN,
                100,
            );
            assert_eq!(
                answered("10.2.0.1", None),
                Ok((MAIN, prefix("10.2.0.0/25"), uplink))
            );
            // Its default alone is passed over.
            assert_eq!(
                answered("10.2.0.200", None).map(|found| found.2),
                Ok(tunnel)
            );
        },
    );
}

/// Verifies: REQ-NET-845 (attack-r7-1 K5) -- within one table the longest prefix
/// answers, and of two routes of one prefix the lower metric. Technique:
/// boundary. Oracle: the kernel.
#[test]
fn within_one_table_the_longest_prefix_then_the_lowest_metric_answers() {
    namespaced(
        "within_one_table_the_longest_prefix_then_the_lowest_metric_answers",
        || {
            let mut kernel = machine();
            tunnelled(&mut kernel);
            let lan = link_index(&mut kernel, "lan0");
            let uplink = link_index(&mut kernel, "up0");
            added(&mut kernel, "10.2.0.0/24", None, "lan0", TABLE, 10);
            assert_eq!(
                answered("10.2.0.1", None),
                Ok((TABLE, prefix("10.2.0.0/24"), lan)),
                "the lower metric"
            );
            added(
                &mut kernel,
                "10.2.0.0/25",
                Some("192.0.2.1"),
                "up0",
                TABLE,
                500,
            );
            assert_eq!(
                answered("10.2.0.1", None),
                Ok((TABLE, prefix("10.2.0.0/25"), uplink)),
                "the longer prefix, whatever its metric"
            );
        },
    );
}

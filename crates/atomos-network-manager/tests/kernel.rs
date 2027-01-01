// SPDX-License-Identifier: Apache-2.0

//! The netlink layer and the reconciler against the kernel the tests run
//! on: in a user and network namespace of each test's own, where it is
//! root and every link is the namespace's, the gateway's plan is made from
//! cards alone (pairs of virtual wire, as a container has them) and read
//! back by `ip -json`, the oracle; a second pass and a reconciler started
//! anew write nothing; what another made is left; the refusals the tests'
//! own kernel (tests/common) answers with are the kernel's; the kernel's
//! announcements are heard, an overrun among them; and a card plugged in
//! after the service is ready is made as the plan says, on udev's event of
//! it alone.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use atomos_ip_address::Family;
use atomos_journal::notify::Told;
use atomos_json::Value;
use atomos_netlink::route::{
    Congestion, KernelKind, KernelLink, KernelRoute, Observed, OperationalState,
    RouteNetlinkMessage, UNICAST,
};
use atomos_network_manager::control::Fact;
use atomos_network_manager::enumeration::{Controller, Enumeration};
use atomos_network_manager::hosting::Engines;
use atomos_network_manager::intended::{Facts, Intended, Lease, intended};
use atomos_network_manager::kernel::{Action, Addressed, Kernel, MAIN, Made, PROTOCOL, Subject};
use atomos_network_manager::model::{
    CauseKind, Delta, Kind as ObjectKind, LinkState, Model, Object,
};
use atomos_network_manager::netlink::{Error, GROUPS, Rtnetlink, Socket, Waited, radios};
use atomos_network_manager::profile::layer::{Layer, Retained, RetainedCheckpoint, RetainedJoin};
use atomos_network_manager::profile::store::Profiles;
use atomos_network_manager::profile::{Kind, Owner, Profile, Wlan};
use atomos_network_manager::program::{
    Announcements, NET, Places, Surroundings, Waiting, run, serve,
};
use atomos_network_manager::reconciler::Reconciler;
use atomos_network_manager::resolver;
use atomos_network_manager::server::{Asked, Asking};
use atomos_network_manager::snapshot::Kept;
use atomos_network_manager::transaction::{Layers, Transactions};
use atomos_network_manager::wifi::card::{self, Card as _};
use atomos_network_manager::wifi::security::Proven;
use atomos_network_plan::BondMode;
use atomos_testkit::timeout::Timeout;

use common::persons::wired_dock;
use common::{
    CARDS, EVERYTHING, Enumerated, Fake, Hosting, KERNEL, Keeping, gateway, guarded_kernel, ip,
    kept_memfd, leased, lineage, name, namespaced, policy_table, prefix, server, shown, table,
};

/// The gateway's intended state with its lease, on a machine in a
/// container: its cards are the ends of virtual wire pairs, as the tests'
/// namespaces have them.
fn contained() -> Intended {
    intended(
        &gateway(),
        &Layer::default(),
        &Facts {
            contained: true,
            ..leased()
        },
    )
}

/// Each link `ip` says, by name.
fn links() -> BTreeMap<String, Value> {
    shown(&["link", "show"])
        .into_iter()
        .map(|link| (link["ifname"].as_str().expect("a name").to_owned(), link))
        .collect()
}

/// Whether `link`'s flags hold `flag`.
fn flagged(link: &Value, flag: &str) -> bool {
    link["flags"]
        .as_array()
        .expect("flags")
        .iter()
        .any(|found| found == flag)
}

/// Every card of the gateway's, as [`cabled_with`] makes them.
fn cabled() {
    cabled_with(&CARDS);
}

/// The gateway's `cards`, each one end of a pair of virtual wire whose
/// other end is up, and a link of another's with an address and a route
/// of its own.
fn cabled_with(cards: &[&str]) {
    // The kernel's own default, which systemd's sysctl file changes on the
    // host the namespace inherits from: a primary address taken away takes
    // its subnet's secondaries with it.
    for scope in ["all", "default"] {
        std::fs::write(
            format!("/proc/sys/net/ipv4/conf/{scope}/promote_secondaries"),
            "0",
        )
        .expect("the namespace's sysctl");
    }
    ip(&["link", "set", "lo", "up"]);
    for card in cards {
        let peer = format!("{card}_peer");
        ip(&["link", "add", card, "type", "veth", "peer", "name", &peer]);
        ip(&["link", "set", &peer, "up"]);
    }
    // A card the firmware left up: it goes down before the bond takes it.
    ip(&["link", "set", "lan_a", "up"]);
    ip(&["link", "add", "docker0", "type", "dummy"]);
    ip(&["link", "set", "docker0", "up"]);
    ip(&["address", "add", "172.17.0.1/16", "dev", "docker0"]);
    ip(&[
        "route",
        "add",
        "172.18.0.0/16",
        "dev",
        "docker0",
        "proto",
        "static",
    ]);
    // The wire whose both ends are up has its carrier at once, but its
    // state is written by the kernel's link watch after, in its own time:
    // what a test reads of the links after this is read once both ends
    // transmit, as the kernel announces it.
    for end in ["lan_a", "lan_a_peer"] {
        atomos_testkit::card::transmitting(end).expect("the wire's end transmits");
    }
}

/// The gateway's links, as `ip` reads them: each of its kind, on and in
/// the link it is to be, and up but for the tunnel.
fn links_as_planned(found: &BTreeMap<String, Value>) {
    let lan = &found["lan"]["linkinfo"];
    assert_eq!(lan["info_kind"], "bond");
    assert_eq!(lan["info_data"]["mode"], "802.3ad");
    assert_eq!(lan["info_data"]["miimon"], 100);
    assert_eq!(lan["info_data"]["ad_lacp_rate"], "fast");
    for (member, master) in [("lan_a", "lan"), ("lan_b", "lan"), ("lab_port", "lab")] {
        assert_eq!(found[member]["master"], master, "{member}");
        assert!(flagged(&found[member], "UP"), "{member}");
    }
    let iot = &found["iot"];
    assert_eq!(iot["link"], "lan");
    assert_eq!(iot["linkinfo"]["info_data"]["id"], 20);
    assert_eq!(iot["linkinfo"]["info_data"]["flags"][0], "REORDER_HDR");
    assert_eq!(found["probe"]["link"], "uplink");
    assert_eq!(found["probe"]["linkinfo"]["info_data"]["mode"], "private");
    assert_eq!(found["lab"]["linkinfo"]["info_data"]["vlan_filtering"], 1);
    assert_eq!(found["loop"]["linkinfo"]["info_kind"], "dummy");
    assert_eq!(found["vpn"]["linkinfo"]["info_kind"], "wireguard");
    assert!(
        !flagged(&found["vpn"], "UP"),
        "the tunnel waits for its writer"
    );
    for name in ["lan", "iot", "uplink", "probe", "lab", "loop"] {
        assert!(flagged(&found[name], "UP"), "{name}");
    }
}

/// Every address of the plan, marked as atomos's.
fn addresses_as_planned() {
    let mut addresses = Vec::new();
    for link in shown(&["address", "show"]) {
        for address in link["addr_info"].as_array().expect("addresses") {
            if address["protocol"] == "0xa7" {
                addresses.push(format!(
                    "{} {}/{}",
                    link["ifname"].as_str().expect("a name"),
                    address["local"].as_str().expect("an address"),
                    address["prefixlen"]
                ));
            }
        }
    }
    addresses.sort();
    assert_eq!(
        addresses,
        [
            "iot 192.168.20.1/24",
            "lab 2001:db8:5::1/64",
            "lan 192.168.10.1/24",
            "loop 10.255.0.1/32",
            "uplink 203.0.113.10/24",
            "vpn 10.9.0.1/24",
        ]
    );
}

/// The routes and the rule of the plan, marked as atomos's.
fn routes_and_rule_as_planned() {
    let routes = shown(&["-4", "route", "show", "table", "all", "proto", "167"]);
    assert_eq!(routes.len(), 2, "{routes:?}");
    let route = |destination: &str| {
        routes
            .iter()
            .find(|route| route["dst"] == destination)
            .unwrap_or_else(|| panic!("no route to {destination}: {routes:?}"))
    };
    assert_eq!(route("198.51.100.0/24")["gateway"], "192.168.10.254");
    assert_eq!(route("198.51.100.0/24")["dev"], "lan");
    assert_eq!(route("198.51.100.0/24")["metric"], 10);
    assert_eq!(route("198.51.100.0/24")["table"], "main");
    assert_eq!(route("default")["gateway"], "203.0.113.1");
    assert_eq!(route("default")["dev"], "uplink");
    assert_eq!(route("default")["table"], "1001");
    assert_eq!(route("default")["metric"], 100);
    let routes = shown(&["-6", "route", "show", "table", "all", "proto", "167"]);
    assert_eq!(routes.len(), 1, "{routes:?}");
    assert_eq!(routes[0]["dst"], "2001:db8:9::/48");
    assert_eq!(routes[0]["metric"], 1024);
    let rule = shown(&["rule", "show"])
        .into_iter()
        .find(|rule| rule["priority"] == 1001)
        .expect("the rule");
    assert_eq!(rule["table"], "1001");
    assert_eq!(rule["suppress_prefixlen"], 0);
    assert_eq!(rule["protocol"], "167");
}

#[test]
fn a_card_is_given_an_address_down_and_up_again_and_left_down_where_it_was() {
    namespaced(
        "a_card_is_given_an_address_down_and_up_again_and_left_down_where_it_was",
        || {
            ip(&[
                "link", "add", "wl0", "type", "veth", "peer", "name", "wl0_peer",
            ]);
            ip(&["link", "set", "wl0", "up"]);
            let mut card = card::Netlink::new("wl0").expect("a socket");
            let hardware = card.hardware().expect("the card's addresses");
            let link = links().remove("wl0").expect("the card");
            assert_eq!(
                u64::from(hardware.index),
                link["ifindex"].as_u64().expect("an index")
            );
            // As `ip` says it: six bytes in hexadecimal, a colon between.
            let said: Vec<u8> = link["address"]
                .as_str()
                .expect("an address")
                .split(':')
                .map(|byte| u8::from_str_radix(byte, 16).expect("a byte"))
                .collect();
            assert_eq!(hardware.address.map(Vec::from), Some(said));
            // A pair of virtual wire has no maker's address.
            assert_eq!(hardware.permanent, None);
            assert!(hardware.up);
            let wanted = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
            card.readdress(&hardware, wanted).expect("the address set");
            let link = links().remove("wl0").expect("the card");
            assert_eq!(link["address"], "02:11:22:33:44:55");
            assert!(flagged(&link, "UP"), "{link}");
            assert_eq!(card.hardware().expect("again").address, Some(wanted));
            // An address no card takes -- a group address --: refused, and
            // the card brought up again all the same.
            let refused = card
                .readdress(&hardware, [0x01, 0, 0x5e, 0, 0, 1])
                .unwrap_err();
            assert!(matches!(refused, card::Error::Netlink(_)), "{refused:?}");
            let link = links().remove("wl0").expect("the card");
            assert_eq!(link["address"], "02:11:22:33:44:55");
            assert!(flagged(&link, "UP"), "{link}");
            // No such card, and a link of no index: the kernel's answers.
            let absent = card::Netlink::new("wl9")
                .expect("a socket")
                .hardware()
                .unwrap_err();
            assert_eq!(absent.to_string(), "there is no link named wl9");
            let gone = card::Hardware {
                index: 9999,
                ..hardware
            };
            let refused = card.readdress(&gone, wanted).unwrap_err();
            assert!(matches!(refused, card::Error::Netlink(_)), "{refused:?}");
            // A card that is down -- its radio switched off -- is given its
            // address and left down.
            ip(&["link", "set", "wl0", "down"]);
            let down = card.hardware().expect("the card's addresses");
            assert!(!down.up);
            let random = [0x06, 0x66, 0x77, 0x88, 0x99, 0xaa];
            card.readdress(&down, random).expect("the address set");
            let link = links().remove("wl0").expect("the card");
            assert_eq!(link["address"], "06:66:77:88:99:aa");
            assert!(!flagged(&link, "UP"), "{link}");
            let refused = card
                .readdress(
                    &card::Hardware {
                        index: 9999,
                        ..down
                    },
                    random,
                )
                .unwrap_err();
            assert!(matches!(refused, card::Error::Netlink(_)), "{refused:?}");
        },
    );
}

/// Verifies: REQ-NETLINK-6. Technique: scenario. Oracle: reference.
#[test]
fn the_gateway_s_plan_is_made_as_ip_reads_it() {
    namespaced("the_gateway_s_plan_is_made_as_ip_reads_it", || {
        cabled();
        let mut kernel = guarded_kernel();
        let wanted = contained();
        let mut reconciler = Reconciler::new();
        let pass = reconciler.pass(&mut kernel, &wanted).expect("a pass");
        assert!(pass.converged, "{pass:?}");
        let found = links();
        links_as_planned(&found);
        addresses_as_planned();
        routes_and_rule_as_planned();
        // What another made is as it was.
        assert!(flagged(&found["docker0"], "UP"));
        assert!(ip(&["route", "show", "proto", "static"]).contains("172.18.0.0/16 dev docker0"));
        assert!(ip(&["address", "show", "dev", "docker0"]).contains("172.17.0.1/16"));
        // Read again, the kernel is as intended: nothing to write, and a
        // reconciler started anew makes nothing again.
        let indices: BTreeMap<String, Value> = found
            .iter()
            .map(|(name, link)| (name.clone(), link["ifindex"].clone()))
            .collect();
        let again = reconciler.pass(&mut kernel, &wanted).expect("a pass");
        assert!(again.converged);
        assert_eq!(again.applied, Vec::new());
        let anew = Reconciler::new()
            .pass(&mut kernel, &wanted)
            .expect("a pass");
        assert!(anew.converged);
        assert_eq!(anew.applied, Vec::new());
        let after: BTreeMap<String, Value> = links()
            .iter()
            .map(|(name, link)| (name.clone(), link["ifindex"].clone()))
            .collect();
        assert_eq!(after, indices);
    });
}

/// The value of the IPv4 setting `name` of `link`, as the kernel's own
/// files say it -- another reader than the reconciler's.
fn sysctl(link: &str, name: &str) -> String {
    std::fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{link}/{name}"))
        .expect("the link's sysctl")
        .trim_end()
        .to_owned()
}

/// Verifies: REQ-NET-666 (research atomos-network-manager, section 4.5:
/// each link's sysctls and offloads written in T3, read back, held; the
/// owner's decision D-20261223-0659-5). Technique: state-transition.
/// Oracle: reference (the kernel's own files for the sysctls).
/// Each card's IPv4 settings and offloads are written before it is up and
/// read back as written; a reconciler started anew writes none of them; a
/// setting another changes after it was held is a departure, said and
/// never written back.
#[test]
fn each_link_s_settings_and_offloads_are_written_before_it_is_up_and_held() {
    namespaced(
        "each_link_s_settings_and_offloads_are_written_before_it_is_up_and_held",
        || {
            cabled();
            // The kernel's defaults where the hardening module's sysctl
            // file says otherwise on a machine: each one the plan says of
            // a link is written on it all the same.
            for scope in ["all", "default"] {
                for (setting, value) in [("send_redirects", "1"), ("accept_redirects", "1")] {
                    std::fs::write(format!("/proc/sys/net/ipv4/conf/{scope}/{setting}"), value)
                        .expect("the namespace's sysctl");
                }
            }
            let mut kernel = guarded_kernel();
            let uplink = links()["uplink"]["ifindex"]
                .as_u64()
                .and_then(|index| u32::try_from(index).ok())
                .expect("the uplink's index");
            let observed = kernel.observe().expect("the kernel");
            let before = kernel.devices(&observed).expect("the devices").features[&uplink].clone();
            let wanted = contained();
            let mut reconciler = Reconciler::new();
            let pass = reconciler.pass(&mut kernel, &wanted).expect("a pass");
            assert!(pass.converged, "{pass:?}");
            let at = |words: &str| {
                pass.applied
                    .iter()
                    .position(|action| action.to_string() == words)
                    .unwrap_or_else(|| panic!("never asked: {words}"))
            };
            let up = at("setting uplink up");
            for (setting, value) in [
                ("promote_secondaries", "1"),
                ("ignore_routes_with_linkdown", "1"),
                ("send_redirects", "0"),
                ("accept_redirects", "0"),
            ] {
                assert!(
                    at(&format!(
                        "setting the IPv4 setting {setting} of uplink to {value}"
                    )) < up
                );
                assert_eq!(sysctl("uplink", setting), value, "{setting}");
            }
            for setting in [
                "proxy_arp",
                "proxy_arp_pvlan",
                "secure_redirects",
                "rp_filter",
            ] {
                assert_eq!(sysctl("uplink", setting), "0", "{setting}");
            }
            assert_eq!(sysctl("lan", "ignore_routes_with_linkdown"), "0");
            // The offloads, read back by the reconciler's own reader: each
            // one a veth can change, off -- turned off before the card is
            // up where the card came with it on (a veth parses the VLAN
            // tag).
            let observed = kernel.observe().expect("the kernel");
            let devices = kernel.devices(&observed).expect("the devices");
            let features = &devices.features[&uplink];
            assert_eq!(before.active.named("rx-vlan-hw-parse"), Some(true));
            for offload in ["rx-gro-list", "rx-udp-gro-forwarding", "rx-vlan-hw-parse"] {
                if features.changeable.named(offload) == Some(true) {
                    assert_eq!(features.active.named(offload), Some(false), "{offload}");
                }
                if before.active.named(offload) == Some(true) {
                    assert!(
                        at(&format!("turning the offload {offload} of uplink off")) < up,
                        "{offload}"
                    );
                }
            }
            // Started anew: nothing to write.
            let anew = Reconciler::new()
                .pass(&mut kernel, &wanted)
                .expect("a pass");
            assert!(anew.converged, "{anew:?}");
            assert_eq!(anew.applied, Vec::new());
            // `sysctl net.ipv4.conf.uplink.send_redirects=1`.
            std::fs::write("/proc/sys/net/ipv4/conf/uplink/send_redirects", "1")
                .expect("the uplink's sysctl");
            for _ in 0..2 {
                let pass = reconciler.pass(&mut kernel, &wanted).expect("a pass");
                assert!(pass.converged, "{pass:?}");
                assert_eq!(pass.applied, Vec::new());
                let departed: Vec<String> = pass
                    .departures
                    .iter()
                    .flat_map(|departure| &departure.departed)
                    .map(ToString::to_string)
                    .collect();
                assert_eq!(
                    departed,
                    ["the IPv4 setting send_redirects of uplink is to be 0, and is 1"]
                );
            }
            assert_eq!(sysctl("uplink", "send_redirects"), "1");
        },
    );
}

#[test]
fn a_change_by_hand_is_said_never_written_back_and_a_start_writes_the_plan_again() {
    namespaced(
        "a_change_by_hand_is_said_never_written_back_and_a_start_writes_the_plan_again",
        || {
            cabled();
            let mut kernel = guarded_kernel();
            let wanted = contained();
            let mut reconciler = Reconciler::new();
            let pass = reconciler.pass(&mut kernel, &wanted).expect("a pass");
            assert!(pass.converged, "{pass:?}");
            // The announcements, heard as the service hears them: each pass
            // is told the links announced down since the last.
            let mut announcements = Socket::announcements(GROUPS).expect("the announcements");
            let mut heard = |reconciler: &mut Reconciler| {
                announcements.announced().expect("the announcements read");
                reconciler.heard(announcements.downs());
            };
            heard(&mut reconciler);
            // Another, by another socket: an address taken away, the bridge
            // set down -- its route and its IPv6 address go with it --, the
            // rule taken away.
            ip(&["address", "del", "10.255.0.1/32", "dev", "loop"]);
            ip(&["link", "set", "lab", "down"]);
            ip(&["rule", "del", "priority", "1001"]);
            for _ in 0..3 {
                heard(&mut reconciler);
                let pass = reconciler.pass(&mut kernel, &wanted).expect("a pass");
                assert!(pass.converged, "{pass:?}");
                assert_eq!(pass.applied, Vec::new());
                let roots: BTreeSet<String> = pass
                    .departures
                    .iter()
                    .map(|departure| departure.root.0.to_string())
                    .collect();
                assert_eq!(
                    roots,
                    BTreeSet::from([
                        "the address 10.255.0.1/32 on loop".to_owned(),
                        "the link lab".to_owned(),
                        "the IPv4 rule of priority 1001".to_owned(),
                    ])
                );
            }
            // Left as it is: the bridge down, the kernel's own rules alone.
            assert_eq!(links()["lab"]["operstate"], "DOWN");
            let priorities: Vec<u64> = shown(&["rule", "show"])
                .iter()
                .filter_map(|rule| rule["priority"].as_u64())
                .collect();
            assert_eq!(priorities, [0, 32766, 32767]);
            // The bridge set up again by hand: what the kernel took with its
            // down is written again, as on a link made anew, and its
            // departure ends; the others stay.
            ip(&["link", "set", "lab", "up"]);
            heard(&mut reconciler);
            let pass = reconciler.pass(&mut kernel, &wanted).expect("a pass");
            assert!(pass.converged, "{pass:?}");
            let applied: BTreeSet<String> = pass.applied.iter().map(ToString::to_string).collect();
            assert_eq!(
                applied,
                BTreeSet::from([
                    "adding the address 2001:db8:5::1/64 to lab".to_owned(),
                    "adding the route to 2001:db8:9::/48 in table 254 by lab".to_owned(),
                ])
            );
            let ended: Vec<String> = pass
                .ended
                .iter()
                .map(|ended| ended.departure.root.0.to_string())
                .collect();
            assert_eq!(ended, ["the link lab"]);
            assert_eq!(pass.departures.len(), 2);
            // The service started again: the plan whole, as `ip` reads it.
            let mut restarted = Reconciler::new();
            let pass = restarted.pass(&mut kernel, &wanted).expect("a pass");
            assert!(pass.converged, "{pass:?}");
            assert_eq!(pass.departures, Vec::new());
            links_as_planned(&links());
            addresses_as_planned();
            routes_and_rule_as_planned();
            // The lease renewed at another address: the old one taken away
            // first, the kernel takes the way out's route with the uplink's
            // last IPv4 address (`fib_disable_ip`), and the pass writes it
            // again -- its own write's doing, no departure.
            let mut facts = Facts {
                contained: true,
                ..leased()
            };
            for lease in facts.leases.values_mut() {
                lease.local = prefix("203.0.113.11/24");
            }
            let pass = restarted
                .pass(
                    &mut kernel,
                    &intended(&gateway(), &Layer::default(), &facts),
                )
                .expect("a pass");
            assert!(pass.converged, "{pass:?}");
            assert_eq!(pass.departures, Vec::new());
            let routes = shown(&["route", "show", "table", "1001"]);
            assert_eq!(routes.len(), 1, "{routes:?}");
            assert_eq!(routes[0]["gateway"], "203.0.113.1");
            assert_eq!(routes[0]["dev"], "uplink");
        },
    );
}

/// Verifies: the coordinator's ruling of 2026-12-24 on departuresaid (a
/// link's down keyed on the announcements heard). Technique: scenario.
/// Oracle: reference.
#[test]
fn a_link_set_down_and_up_again_before_a_pass_looks_is_heard_and_what_its_down_took_written() {
    namespaced(
        "a_link_set_down_and_up_again_before_a_pass_looks_is_heard_and_what_its_down_took_written",
        || {
            cabled();
            let mut kernel = guarded_kernel();
            let wanted = contained();
            let mut reconciler = Reconciler::new();
            let pass = reconciler.pass(&mut kernel, &wanted).expect("a pass");
            assert!(pass.converged, "{pass:?}");
            let mut announcements = Socket::announcements(GROUPS).expect("the announcements");
            announcements.announced().expect("the announcements read");
            assert_eq!(announcements.downs(), BTreeSet::new());
            // The bridge set down and up again before any pass looks: no
            // pass finds it down, the kernel took its route and its IPv6
            // address all the same, and announced the down.
            ip(&["link", "set", "lab", "down"]);
            ip(&["link", "set", "lab", "up"]);
            announcements.announced().expect("the announcements read");
            let lab = links()["lab"]["ifindex"].as_u64().expect("an index");
            let downs = announcements.downs();
            assert_eq!(
                downs,
                BTreeSet::from([u32::try_from(lab).expect("an index")])
            );
            reconciler.heard(downs);
            let pass = reconciler.pass(&mut kernel, &wanted).expect("a pass");
            assert!(pass.converged, "{pass:?}");
            assert_eq!(pass.departures, Vec::new());
            let applied: BTreeSet<String> = pass.applied.iter().map(ToString::to_string).collect();
            assert_eq!(
                applied,
                BTreeSet::from([
                    "adding the address 2001:db8:5::1/64 to lab".to_owned(),
                    "adding the route to 2001:db8:9::/48 in table 254 by lab".to_owned(),
                ])
            );
            addresses_as_planned();
            routes_and_rule_as_planned();
        },
    );
}

/// The addresses `ip` says `link` has, each by its flags.
fn addressed(link: &str) -> Vec<Value> {
    shown(&["address", "show", "dev", link])[0]["addr_info"]
        .as_array()
        .expect("addresses")
        .clone()
}

/// Verifies: REQ-NETLINK-6. Technique: scenario. Oracle: reference.
#[test]
fn what_the_kernel_holds_follows_the_plan_and_the_facts() {
    namespaced(
        "what_the_kernel_holds_follows_the_plan_and_the_facts",
        || {
            cabled();
            let mut kernel = guarded_kernel();
            let mut reconciler = Reconciler::new();
            assert!(
                reconciler
                    .pass(&mut kernel, &contained())
                    .expect("a pass")
                    .converged
            );
            // The plan's IPv6 address without duplicate address detection:
            // never tentative, never failed.
            let lab = addressed("lab");
            let own = lab
                .iter()
                .find(|address| address["local"] == "2001:db8:5::1")
                .expect("the lab's address");
            assert_eq!(own["nodad"], true, "{own}");
            assert!(own.get("tentative").is_none(), "{own}");
            assert_eq!(
                std::fs::read_to_string("/proc/sys/net/ipv4/conf/lan/promote_secondaries")
                    .expect("the LAN's sysctl"),
                "1\n"
            );
            // A changed router: the route replaced in one write.
            let mut facts = Facts {
                contained: true,
                ..leased()
            };
            for lease in facts.leases.values_mut() {
                lease.router = Some("203.0.113.2".parse().expect("an address"));
            }
            let pass = reconciler
                .pass(
                    &mut kernel,
                    &intended(&gateway(), &Layer::default(), &facts),
                )
                .expect("a pass");
            assert!(pass.converged, "{pass:?}");
            assert!(
                matches!(pass.applied.as_slice(), [Action::ReplaceRoute(..)]),
                "{pass:?}"
            );
            let routes = shown(&["route", "show", "table", "1001"]);
            assert_eq!(routes.len(), 1, "{routes:?}");
            assert_eq!(routes[0]["gateway"], "203.0.113.2");
            // A blackhole of atomos's own goes by its type.
            ip(&[
                "route",
                "add",
                "blackhole",
                "192.0.2.0/24",
                "table",
                "1003",
                "proto",
                "167",
            ]);
            let pass = reconciler
                .pass(
                    &mut kernel,
                    &intended(&gateway(), &Layer::default(), &facts),
                )
                .expect("a pass");
            assert!(pass.converged, "{pass:?}");
            assert_eq!(
                shown(&["route", "show", "table", "1003"]),
                Vec::<Value>::new()
            );
            // The LAN's address taken out of the plan: another's secondary
            // address of its subnet stays.
            ip(&["address", "add", "192.168.10.2/24", "dev", "lan"]);
            let mut plan = (*gateway()).clone();
            plan.addresses
                .retain(|address| address.link.word() != "lan");
            let plan = plan.ordered().expect("an order");
            let pass = reconciler
                .pass(&mut kernel, &intended(&plan, &Layer::default(), &facts))
                .expect("a pass");
            assert!(pass.converged, "{pass:?}");
            let lan: Vec<Value> = addressed("lan")
                .into_iter()
                .filter(|address| address["family"] == "inet")
                .map(|address| address["local"].clone())
                .collect();
            assert_eq!(lan, ["192.168.10.2"]);
        },
    );
}

/// A write of the reconciler's, refused with `errno`.
fn refused(kernel: &mut Rtnetlink, action: &Action, errno: i32) {
    match kernel.apply(action) {
        Err(Error::Refused { what, source, .. }) => {
            // The refusal says the write without the addresses it names.
            assert_eq!(what, format!("{action:#}"));
            assert_eq!(source.raw_os_error(), Some(errno), "{action}");
        }
        other => panic!("{action}: {other:?}"),
    }
}

/// A rule added and taken away, and refused twice: once there, once gone.
fn rules_refused(kernel: &mut Rtnetlink) {
    let rule = atomos_netlink::route::KernelRule {
        family: Family::Ipv6,
        priority: 1500,
        table: 1500,
        mark: Some(0x10),
        suppress_prefix_length: None,
        protocol: PROTOCOL,
    };
    kernel.apply(&Action::AddRule(rule)).expect("a rule");
    let rules = kernel.observe().expect("the kernel read").rules;
    assert!(
        rules.contains(&atomos_netlink::route::ObservedRule::Marked(rule)),
        "{rules:?}"
    );
    refused(kernel, &Action::AddRule(rule), 17);
    kernel.apply(&Action::DeleteRule(rule)).expect("taken away");
    refused(kernel, &Action::DeleteRule(rule), 2);
}

/// A card of the namespace's -- one end of a pair of virtual wire --, the
/// kernel, and the card as a write names it.
fn carded() -> (Rtnetlink, Subject) {
    ip(&[
        "link",
        "add",
        "card",
        "type",
        "veth",
        "peer",
        "name",
        "card_peer",
    ]);
    let mut kernel = guarded_kernel();
    let observed = kernel.observe().expect("the kernel read");
    let card = observed.link("card").expect("the card");
    assert_eq!(card.kind, KernelKind::Veth);
    let subject = Subject {
        index: card.index,
        name: "card".to_owned(),
    };
    (kernel, subject)
}

/// Verifies: REQ-NETLINK-3. Technique: partition. Oracle: observation.
#[test]
fn the_kernel_refuses_links_as_the_tests_own_kernel_does() {
    namespaced(
        "the_kernel_refuses_links_as_the_tests_own_kernel_does",
        || {
            let (mut kernel, subject) = carded();
            // A name taken: EEXIST.
            refused(
                &mut kernel,
                &Action::Create {
                    name: "card".to_owned(),
                    made: Made::Dummy,
                },
                17,
            );
            // A route by a link that is down: ENETDOWN.
            let route = KernelRoute {
                table: MAIN,
                destination: prefix("198.51.100.0/24"),
                gateway: None,
                link: Some(subject.index),
                metric: 0,
                protocol: PROTOCOL,
                kind: UNICAST,
                congestion: None,
            };
            refused(&mut kernel, &Action::AddRoute(route, subject.clone()), 100);
            // A card up, into a bond: EPERM.
            kernel
                .apply(&Action::Create {
                    name: "bond0".to_owned(),
                    made: Made::Bond {
                        mode: BondMode::ActiveBackup,
                    },
                })
                .expect("a bond");
            kernel
                .apply(&Action::SetUp {
                    link: subject.clone(),
                    up: true,
                })
                .expect("up");
            let observed = kernel.observe().expect("the kernel read");
            let bond = observed.link("bond0").expect("the bond");
            assert_eq!(
                bond.kind,
                KernelKind::Bond {
                    mode: Some(BondMode::ActiveBackup)
                }
            );
            assert!(!bond.up, "made down");
            refused(
                &mut kernel,
                &Action::Enslave {
                    link: subject.clone(),
                    master: Some(Subject {
                        index: bond.index,
                        name: "bond0".to_owned(),
                    }),
                },
                1,
            );
        },
    );
}

/// Verifies: REQ-NETLINK-3. Technique: partition. Oracle: observation.
#[test]
fn the_kernel_refuses_addresses_routes_and_rules_as_the_tests_own_kernel_does() {
    namespaced(
        "the_kernel_refuses_addresses_routes_and_rules_as_the_tests_own_kernel_does",
        || {
            let (mut kernel, subject) = carded();
            let route = KernelRoute {
                table: MAIN,
                destination: prefix("2001:db8:7::/48"),
                gateway: None,
                link: Some(subject.index),
                metric: 0,
                protocol: PROTOCOL,
                kind: UNICAST,
                congestion: None,
            };
            kernel
                .apply(&Action::SetUp {
                    link: subject.clone(),
                    up: true,
                })
                .expect("up");
            // An IPv4 address brings its network's route, the kernel's, and
            // takes it when it goes.
            let local = prefix("192.0.2.1/24");
            kernel
                .apply(&Action::AddAddress {
                    link: subject.clone(),
                    local,
                })
                .expect("an address");
            refused(
                &mut kernel,
                &Action::AddAddress {
                    link: subject.clone(),
                    local,
                },
                17,
            );
            let kernel_s = |kernel: &mut Rtnetlink| {
                kernel
                    .observe()
                    .expect("the kernel read")
                    .routes
                    .into_iter()
                    .any(|route| {
                        route.protocol == KERNEL
                            && route.destination == prefix("192.0.2.0/24")
                            && route.table == MAIN
                            && route.metric == 0
                    })
            };
            assert!(kernel_s(&mut kernel));
            kernel
                .apply(&Action::DeleteAddress {
                    link: subject.clone(),
                    local,
                })
                .expect("taken away");
            assert!(!kernel_s(&mut kernel));
            refused(
                &mut kernel,
                &Action::DeleteAddress {
                    link: subject.clone(),
                    local,
                },
                99,
            );
            // An IPv6 address is held on a link once, whatever its length.
            let local = prefix("2001:db8:5::1/64");
            kernel
                .apply(&Action::AddAddress {
                    link: subject.clone(),
                    local,
                })
                .expect("an address");
            refused(
                &mut kernel,
                &Action::AddAddress {
                    link: subject.clone(),
                    local: prefix("2001:db8:5::1/56"),
                },
                17,
            );
            // An IPv6 route asked with no metric has 1024.
            kernel
                .apply(&Action::AddRoute(route, subject.clone()))
                .expect("a route");
            let observed = kernel.observe().expect("the kernel read");
            let held = observed
                .routes
                .iter()
                .find(|found| found.destination == route.destination)
                .expect("the route");
            assert_eq!(held.metric, 1024);
            assert_eq!(held.protocol, PROTOCOL);
            refused(&mut kernel, &Action::AddRoute(route, subject.clone()), 17);
            kernel
                .apply(&Action::DeleteRoute(*held))
                .expect("taken away");
            refused(&mut kernel, &Action::DeleteRoute(*held), 3);
            rules_refused(&mut kernel);
        },
    );
}

/// The congestion control `ip` shows on each route of `table`, by its
/// destination: `ip -json` nests it in the route's `metrics` as
/// `congestion` (iproute2 6.15; its text form says `congctl`).
fn congestion_shown(family: &str, table: &str) -> BTreeMap<String, Option<String>> {
    shown(&[family, "route", "show", "table", table])
        .into_iter()
        .map(|route| {
            let congctl = route["metrics"]
                .as_array()
                .into_iter()
                .flatten()
                .find_map(|metric| metric["congestion"].as_str())
                .map(str::to_owned);
            (
                route["dst"].as_str().expect("a destination").to_owned(),
                congctl,
            )
        })
        .collect()
}

/// IPv4 holds a delete's metrics against the route's: a delete of `route`
/// naming another algorithm finds none (`ESRCH`), one naming the route's
/// own takes it away; `route` is put back after.
fn deleted_by_its_own_congestion_control(
    kernel: &mut Rtnetlink,
    route: KernelRoute,
    subject: &Subject,
) {
    let reno = KernelRoute {
        congestion: Congestion::named("reno"),
        ..route
    };
    refused(kernel, &Action::DeleteRoute(reno), 3);
    kernel
        .apply(&Action::DeleteRoute(route))
        .expect("taken away by its own congestion control");
    assert_eq!(congestion_shown("-4", "1001"), BTreeMap::new());
    kernel
        .apply(&Action::AddRoute(route, subject.clone()))
        .expect("the route again");
}

/// Verifies: REQ-NET-811, REQ-NETLINK-6. Technique: scenario, partition.
/// Oracle: observation (`ip -json`'s `congctl`, and the kernel read back):
/// the congestion control a route names reaches the kernel by its name and
/// is read back as written, of both families; an IPv4 delete naming another
/// algorithm than the route's finds none (`ESRCH`), as IPv6's compares
/// none; an IPv4 route replaced takes the replacement's whole -- none where
/// it names none --; and a name the
/// kernel has no algorithm of is refused (`EINVAL`), as BBR is where its
/// module is not loaded and the writer may not load it -- a user
/// namespace's root may not, so CUBIC, which every kernel atomos runs has
/// built in, stands for it here, and BBR is measured in a kernel guest
/// (measurement 0397).
#[test]
fn a_route_s_congestion_control_is_written_read_back_replaced_whole_and_an_unknown_one_refused() {
    namespaced(
        "a_route_s_congestion_control_is_written_read_back_replaced_whole_and_an_unknown_one_refused",
        || {
            let (mut kernel, subject) = carded();
            kernel
                .apply(&Action::SetUp {
                    link: subject.clone(),
                    up: true,
                })
                .expect("up");
            kernel
                .apply(&Action::AddAddress {
                    link: subject.clone(),
                    local: prefix("192.0.2.1/24"),
                })
                .expect("an address");
            let cubic = Congestion::named("cubic");
            let default = KernelRoute {
                table: 1001,
                destination: prefix("0.0.0.0/0"),
                gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254))),
                link: Some(subject.index),
                metric: 100,
                protocol: PROTOCOL,
                kind: UNICAST,
                congestion: cubic,
            };
            let subnet = KernelRoute {
                table: 1001,
                destination: prefix("2001:db8:7::/48"),
                gateway: None,
                link: Some(subject.index),
                metric: 1024,
                congestion: cubic,
                ..default
            };
            for route in [default, subnet] {
                kernel
                    .apply(&Action::AddRoute(route, subject.clone()))
                    .expect("a route naming its congestion control");
            }
            let held = kernel.observe().expect("the kernel read").routes;
            assert!(held.contains(&default), "{held:?}");
            assert!(held.contains(&subnet), "{held:?}");
            assert_eq!(
                congestion_shown("-4", "1001"),
                BTreeMap::from([("default".to_owned(), Some("cubic".to_owned()))])
            );
            assert_eq!(
                congestion_shown("-6", "1001"),
                BTreeMap::from([("2001:db8:7::/48".to_owned(), Some("cubic".to_owned()))])
            );
            deleted_by_its_own_congestion_control(&mut kernel, default, &subject);
            // Replaced by one that names none: the kernel's default again.
            let plain = KernelRoute {
                congestion: None,
                ..default
            };
            kernel
                .apply(&Action::ReplaceRoute(plain, subject.clone()))
                .expect("replaced");
            let held = kernel.observe().expect("the kernel read").routes;
            assert!(
                held.contains(&plain) && !held.contains(&default),
                "{held:?}"
            );
            assert_eq!(
                congestion_shown("-4", "1001"),
                BTreeMap::from([("default".to_owned(), None)])
            );
            // An algorithm of no such name: refused whole, nothing held.
            let unknown = KernelRoute {
                destination: prefix("198.51.100.0/24"),
                congestion: Congestion::named("atomos-none"),
                ..plain
            };
            refused(&mut kernel, &Action::AddRoute(unknown, subject.clone()), 22);
            assert!(
                !kernel
                    .observe()
                    .expect("the kernel read")
                    .routes
                    .iter()
                    .any(|route| route.destination == unknown.destination)
            );
            // Taken away as it is held, its congestion control and all.
            for route in [plain, subnet] {
                kernel
                    .apply(&Action::DeleteRoute(route))
                    .expect("taken away");
            }
            assert_eq!(congestion_shown("-4", "1001"), BTreeMap::new());
        },
    );
}

#[test]
fn announcements_are_heard_and_an_overrun_is_one() {
    namespaced("announcements_are_heard_and_an_overrun_is_one", || {
        let mut heard = Socket::announcements(GROUPS).expect("a socket that hears");
        assert_eq!(
            heard.wait(&[], Some(Duration::ZERO)).expect("waited"),
            Waited::default()
        );
        ip(&["link", "add", "d0", "type", "dummy"]);
        assert_eq!(
            heard
                .wait(&[], Some(Timeout::Answer.duration()))
                .expect("waited"),
            Waited {
                announced: true,
                ready: true
            }
        );
        assert_eq!(
            heard.wait(&[], Some(Duration::ZERO)).expect("waited"),
            Waited::default(),
            "all read"
        );
        // More announcements than the socket holds: the overrun is heard
        // as one, and a look finds every address all the same.
        let batch = (0..4000).fold(String::new(), |mut batch, host| {
            let _ = writeln!(
                batch,
                "address add 10.{}.{}.1/32 dev d0",
                host / 256,
                host % 256
            );
            batch
        });
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("batch");
        std::fs::write(&path, batch).expect("the batch");
        ip(&["-batch", path.to_str().expect("a path")]);
        assert!(
            heard
                .wait(&[], Some(Timeout::Answer.duration()))
                .expect("an overrun is heard")
                .announced
        );
        assert_eq!(
            heard.wait(&[], Some(Duration::ZERO)).expect("waited"),
            Waited::default()
        );
        let observed = guarded_kernel().observe().expect("the kernel read");
        // The loopback is down, and holds no address.
        assert_eq!(observed.addresses.len(), 4000);
    });
}

/// Verifies: M21.35, REQ-NETLINK-6. Technique: state-transition. Oracle: observation.
#[test]
fn a_veth_whose_peer_goes_down_loses_its_carrier_in_the_model_and_regains_it() {
    namespaced(
        "a_veth_whose_peer_goes_down_loses_its_carrier_in_the_model_and_regains_it",
        || {
            cabled();
            let mut kernel = guarded_kernel();
            let mut transactions = Transactions::new(gateway(), true, Layers::default());
            let mut model = Model {
                lineage: lineage(7),
                ..Model::default()
            };
            let mut advance = |model: &mut Model, look| {
                transactions
                    .advance(&mut kernel, model, None, (Instant::now(), 0), Some(look))
                    .expect("an advance")
                    .deltas
            };
            let uplink = (ObjectKind::Link, "uplink".to_owned());
            // What the model says of the uplink in the last change of
            // `deltas` that carries it: its carrier, whether it is up, its
            // state and its index -- what the kernel says of the link's
            // addresses and of the other links settles in its own time, and
            // the model's unit tests hold the delta's whole object.
            let said = |object: Option<&Object>| match object {
                Some(Object::Link(link)) => Some((link.carrier, link.up, link.state, link.index)),
                _ => None,
            };
            let changed = |deltas: &[Delta]| {
                said(
                    deltas
                        .iter()
                        .flat_map(|delta| &delta.changes)
                        .rfind(|change| change.key == uplink)
                        .and_then(|change| change.object.as_ref()),
                )
            };
            // `ip`'s reading of the kernel: the uplink's index, and whether
            // it has a carrier (`LOWER_UP`).
            let index = || {
                links()["uplink"]["ifindex"]
                    .as_u64()
                    .and_then(|index| u32::try_from(index).ok())
            };
            let carried = || flagged(&links()["uplink"], "LOWER_UP");
            // The plan made: the card up, the other end of its wire too.
            assert_ne!(
                advance(&mut model, CauseKind::Start),
                Vec::new(),
                "the plan made"
            );
            assert!(carried());
            let made = index();
            assert_eq!(
                said(model.entries.get(&uplink).map(|entry| &entry.object)),
                Some((Some(true), true, LinkState::Held, made))
            );
            // Its other end taken down: the carrier is gone, and the model's
            // next generation says so, the link up and held as before, its
            // index the same.
            ip(&["link", "set", "uplink_peer", "down"]);
            assert!(!carried());
            assert_eq!(
                changed(&advance(&mut model, CauseKind::Kernel)),
                Some((Some(false), true, LinkState::Held, made))
            );
            // And back up: the carrier with it.
            ip(&["link", "set", "uplink_peer", "up"]);
            assert!(carried());
            assert_eq!(
                changed(&advance(&mut model, CauseKind::Kernel)),
                Some((Some(true), true, LinkState::Held, made))
            );
            assert_eq!(index(), made);
        },
    );
}

#[test]
fn a_service_out_of_descriptors_cannot_reach_the_kernel() {
    namespaced(
        "a_service_out_of_descriptors_cannot_reach_the_kernel",
        || {
            // Every descriptor the process may have, held: no socket is left.
            let mut held = Vec::new();
            while let Ok(file) = std::fs::File::open("/dev/null") {
                held.push(file);
            }
            let mut journal = Vec::new();
            let nowhere = std::path::Path::new("/nowhere");
            let served = serve(
                Places {
                    plan: nowhere,
                    container: nowhere,
                    socket: nowhere,
                    accounts: nowhere,
                    devices: nowhere,
                    profiles: None,
                    engines: nowhere,
                    keyring: nowhere,
                    rfkill: nowhere,
                    root: nowhere,
                    sys: nowhere,
                },
                (
                    &mut Told::watched(Duration::from_millis(20)),
                    &mut Keeping::default(),
                ),
                Vec::new(),
                &mut journal,
                Some(1),
            );
            drop(held);
            assert_eq!(served, 1);
            assert_eq!(
                String::from_utf8(journal).expect("words"),
                "<3>[network-manager-kernel-unreachable] the kernel cannot be reached: the netlink socket \
                 failed: Too many open files (os error 24)\n"
            );
        },
    );
}

/// The places of a service whose plan is the gateway's, on a machine in a
/// container, in `directory`.
fn placed(directory: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let path = directory.join("network-plan.json");
    std::fs::write(&path, gateway().json()).expect("the plan");
    let container = directory.join("container");
    std::fs::write(&container, "containerd\n").expect("systemd's word");
    (path, container)
}

/// The service started once in the test's namespace, with the gateway's
/// plan, two rounds at most: what it ended with, and what it said.
fn served_once() -> (u8, String) {
    let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
    let no_agents = common::no_agents(directory.path());
    let (plan, container) = placed(directory.path());
    let mut journal = Vec::new();
    let served = serve(
        Places {
            plan: &plan,
            container: &container,
            socket: &directory.path().join("socket"),
            accounts: no_agents.socket(),
            devices: &directory.path().join("devices"),
            profiles: None,
            engines: &directory.path().join("engines"),
            keyring: &directory.path().join("keyring"),
            rfkill: &directory.path().join("rfkill"),
            root: directory.path(),
            sys: &directory.path().join("sys"),
        },
        (
            &mut Told::watched(Duration::from_millis(20)),
            &mut Keeping::default(),
        ),
        Vec::new(),
        &mut journal,
        Some(2),
    );
    (served, String::from_utf8(journal).expect("words"))
}

/// Verifies: REQ-NETLINK-28. Technique: decision-table, state-transition. Oracle: specification.
/// Breaker of O3 (research §4.13), each condition of the gate apart: no
/// table of its family and name -- one of the name in IPv4's family alone,
/// one of IPv4 and IPv6 of another name --, then the policy table there but
/// dormant. Each time the service writes nothing -- no link made, none
/// brought up, the card the firmware left up and every other as they were
/// --, says so at `crit` and fails, so that a version on trial falls back.
#[test]
fn a_service_without_the_firewall_s_policy_table_brings_no_link_up() {
    namespaced(
        "a_service_without_the_firewall_s_policy_table_brings_no_link_up",
        || {
            cabled();
            table(2, "atomos", false);
            table(1, "atomos-other", false);
            let before = links();
            let unchanged = || {
                let after = links();
                assert_eq!(
                    after.keys().collect::<Vec<_>>(),
                    before.keys().collect::<Vec<_>>(),
                    "no link made"
                );
                for (name, link) in &after {
                    assert_eq!(flagged(link, "UP"), flagged(&before[name], "UP"), "{name}");
                }
            };
            assert_eq!(
                served_once(),
                (
                    1,
                    "<2>[network-manager-unprotected] the firewall's table inet atomos is not loaded: \
                     no link is brought up\n"
                        .to_owned()
                )
            );
            unchanged();
            table(1, "atomos", true);
            assert_eq!(
                served_once(),
                (
                    1,
                    "<2>[network-manager-unprotected] the firewall's table inet atomos is dormant: no \
                     link is brought up\n"
                        .to_owned()
                )
            );
            unchanged();
        },
    );
}

/// Verifies: REQ-NETLINK-28, REQ-NETLINK-25. Technique: partition. Oracle: specification.
/// A service that cannot read the firewall's tables -- its thread without
/// `CAP_NET_ADMIN` over its network namespace, of the test's own, where
/// the policy table is loaded -- does not take them for loaded: it says
/// why at `crit` and fails before its first write.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test service without CAP_NET_ADMIN: atomos_syscall::thread::set_capabilities, the one way a thread's three capability sets are set (ci/owners.tsv, D-20261231-0912)"
)]
fn a_service_that_cannot_read_the_firewall_s_tables_brings_no_link_up() {
    namespaced(
        "a_service_that_cannot_read_the_firewall_s_tables_brings_no_link_up",
        || {
            cabled();
            policy_table();
            let before = links();
            let mut sets = atomos_syscall::thread::capabilities().expect("the capabilities");
            sets.effective
                .remove(atomos_syscall::thread::CapabilitySet::NET_ADMIN);
            atomos_syscall::thread::set_capabilities(sets).expect("dropped");
            assert_eq!(
                served_once(),
                (
                    1,
                    "<2>[network-manager-unprotected] the firewall's table inet atomos cannot be read, \
                     and no link is brought up: the kernel refused the firewall's tables: \
                     Operation not permitted (os error 1)\n"
                        .to_owned()
                )
            );
            assert_eq!(links(), before);
        },
    );
}

#[test]
fn the_service_makes_the_plan_and_says_it_is_ready() {
    namespaced("the_service_makes_the_plan_and_says_it_is_ready", || {
        cabled();
        policy_table();
        // Shallow (§5d rule 31): the service binds its socket by its path.
        let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
        let no_agents = common::no_agents(directory.path());
        let path = directory.path().join("network-plan.json");
        std::fs::write(&path, gateway().json()).expect("the plan");
        // The machine runs in a container, as systemd says it.
        let container = directory.path().join("container");
        std::fs::write(&container, "containerd\n").expect("systemd's word");
        let places = Places {
            plan: &path,
            container: &container,
            socket: &directory.path().join("socket"),
            accounts: no_agents.socket(),
            devices: &directory.path().join("devices"),
            profiles: None,
            engines: &directory.path().join("engines"),
            keyring: &directory.path().join("keyring"),
            rfkill: &directory.path().join("rfkill"),
            root: directory.path(),
            sys: &directory.path().join("sys"),
        };
        let mut told = Told::watched(Duration::from_millis(20));
        let mut journal = Vec::new();
        assert_eq!(
            serve(
                places,
                (&mut told, &mut Keeping::default()),
                Vec::new(),
                &mut journal,
                Some(2)
            ),
            0
        );
        let journal = String::from_utf8(journal).expect("words");
        assert_eq!(
            told.states()[0],
            "READY=1\nSTATUS=the kernel holds the network plan"
        );
        let line = |words: &str| {
            journal
                .find(&format!("<6>[network-manager-written] {words}\n"))
                .unwrap_or_else(|| panic!("{words} not said: {journal}"))
        };
        // The card the firmware left up goes down first: its bond is not
        // there yet, and it waits for it down.
        assert_eq!(
            journal.lines().find(|said| said.starts_with("<6>")),
            Some("<6>[network-manager-written] setting lan_a down"),
            "{journal}"
        );
        assert!(line("making the bond lan") < line("making lan_a a member of lan"));
        // A learnt network with no engine yet holds no lease: the uplink is
        // up, and has no address.
        assert!(!ip(&["address", "show", "dev", "uplink"]).contains("203.0.113.10"));
        // Facts given, the lease's address comes.
        let pass = Reconciler::new()
            .pass(&mut guarded_kernel(), &contained())
            .expect("a pass");
        assert!(pass.converged);
        assert!(ip(&["address", "show", "dev", "uplink"]).contains("203.0.113.10"));
    });
}

/// What the service waits on, in a test: the kernel's announcements, and
/// before the first wait a card plugged in -- one end of a pair of virtual
/// wire made -- and announced as udev announces one it has handled, from
/// root, on its group.
struct Plugging {
    announcements: Announcements,
    card: Option<&'static str>,
}

impl Waiting for Plugging {
    fn wait(
        &mut self,
        watched: &[atomos_syscall::event::PollFd<'_>],
        longest: Option<Duration>,
    ) -> Result<Waited, Error> {
        if let Some(card) = self.card.take() {
            let peer = format!("{card}_peer");
            ip(&["link", "add", card, "type", "veth", "peer", "name", &peer]);
            ip(&["link", "set", &peer, "up"]);
            udev_announces(card);
        }
        self.announcements.wait(watched, longest)
    }

    fn notes(&mut self) -> Vec<String> {
        self.announcements.notes()
    }

    fn downs(&mut self) -> BTreeSet<u32> {
        self.announcements.downs()
    }

    fn now(&self) -> Instant {
        self.announcements.now()
    }

    fn wall(&self) -> u64 {
        self.announcements.wall()
    }
}

/// udev's event of the network card `card` added, sent as udev sends it:
/// libudev's header and the event's fields, to udev's group, by root.
fn udev_announces(card: &str) {
    let devpath = format!("DEVPATH=/devices/virtual/net/{card}");
    let interface = format!("INTERFACE={card}");
    udev_sends(&atomos_testkit::udev::event(
        NET,
        &[
            b"ACTION=add",
            devpath.as_bytes(),
            b"SUBSYSTEM=net",
            interface.as_bytes(),
            b"SEQNUM=4096",
        ],
    ));
}

/// `event` sent to udev's group as udev sends one, by root.
#[expect(
    clippy::disallowed_methods,
    reason = "its test plays udev's monitor, a kernel uevent sent to the manager's filtered socket (ci/raw-datagram-senders.tsv)"
)]
fn udev_sends(event: &[u8]) {
    use atomos_syscall::net::netlink::{self, KOBJECT_UEVENT, SocketAddrNetlink, udev};
    let sender = netlink::socket(KOBJECT_UEVENT, atomos_syscall::net::Waiting::Blocks)
        .expect("a uevent socket");
    // The namespace's root holds CAP_NET_ADMIN over its network, which a
    // send to the group asks.
    atomos_syscall::net::sendto(
        &sender,
        event,
        &SocketAddrNetlink::new(0, 1 << (udev::UDEV_GROUP - 1)),
    )
    .expect("sent to udev's group");
}

#[test]
fn a_message_of_udev_s_that_cannot_be_read_is_warned_of_once_and_looked_again_for() {
    namespaced(
        "a_message_of_udev_s_that_cannot_be_read_is_warned_of_once_and_looked_again_for",
        || {
            // No group of route netlink's: udev's message alone wakes the
            // wait.
            let mut announcements = Announcements::open(0).expect("the announcements");
            // A key given twice, which udev never sends and libudev reads
            // as the last.
            let repeated = atomos_testkit::udev::event(
                NET,
                &[
                    b"ACTION=add",
                    b"DEVPATH=/devices/virtual/net/x",
                    b"SUBSYSTEM=net",
                    b"SEQNUM=1",
                    b"SEQNUM=2",
                ],
            );
            let mut notes = Vec::new();
            for _ in 0..2 {
                udev_sends(&repeated);
                let looked = announcements
                    .wait(&[], Some(Timeout::Answer.duration()))
                    .expect("waited");
                assert!(looked.announced, "a message that may have been a card's");
                notes.push(announcements.notes());
            }
            assert_eq!(
                notes,
                [
                    vec![
                        "a message of udev's of the cards cannot be read, so the links are read \
                         again: field 4 of an event gives a key again"
                            .to_owned()
                    ],
                    Vec::new(),
                ]
            );
        },
    );
}

#[test]
fn a_card_plugged_in_after_the_service_is_ready_is_made_on_udev_s_event() {
    namespaced(
        "a_card_plugged_in_after_the_service_is_ready_is_made_on_udev_s_event",
        || {
            cabled_with(&CARDS[..3]);
            // Shallow (§5d rule 31): the service binds its socket by its path.
            let directory =
                atomos_testkit::shallow::directory("network-manager").expect("a directory");
            let (mut server, _) = server(directory.path(), EVERYTHING);
            // No group of route netlink's: what wakes the service is udev's
            // event of the card, and nothing the kernel announces.
            let mut waiting = Plugging {
                announcements: Announcements::open(0).expect("the announcements"),
                card: Some("lab_port"),
            };
            let mut told = Told::default();
            let mut journal = Vec::new();
            let code = run(
                &mut Transactions::new(gateway(), true, Layers::default()),
                &mut Model {
                    lineage: lineage(1),
                    ..Model::default()
                },
                &mut Surroundings {
                    kernel: &mut guarded_kernel(),
                    waiting: &mut waiting,
                    supervisor: &mut told,
                    server: &mut server,
                    keeper: &mut Keeping::default(),
                    profiles: None,
                    engines: &mut Engines::new(Box::new(Hosting::default()), [], []),
                    // The card's controller on its bus, its driver's link
                    // not made yet: a card coming.
                    hardware: &mut Enumerated {
                        enumeration: Enumeration {
                            controllers: vec![Controller {
                                slot: "0000:00:09.0".to_owned(),
                                linked: false,
                                driver: None,
                            }],
                        },
                        asked: 0,
                    },
                    // No resolver on this machine: its socket is not there.
                    resolver: &mut resolver::Unbound {
                        socket: directory.path().join("unbound-control"),
                    },
                },
                &mut journal,
                Some(2),
            );
            assert_eq!(code, 0);
            let journal = String::from_utf8(journal).expect("words");
            // Ready without the card, which is said once; whole once udev
            // announced it, and the card where the plan puts it.
            assert_eq!(
                told.states(),
                [
                    "READY=1\nSTATUS=the kernel holds the network plan but for 1 things not \
                     there",
                    "STATUS=the kernel holds the network plan",
                ]
            );
            assert_eq!(
                journal.matches("the card lab_port is not there").count(),
                1,
                "{journal}"
            );
            assert!(
                journal.contains("<5>[network-manager-card-came] the card lab_port came\n"),
                "{journal}"
            );
            let found = links();
            assert_eq!(found["lab_port"]["master"], "lab");
            assert!(flagged(&found["lab_port"], "UP"));
        },
    );
}

#[test]
fn a_write_in_the_journal_s_words_names_no_address_and_gives_each_to_its_field() {
    let uplink = Subject {
        index: 2,
        name: "uplink".to_owned(),
    };
    let router = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    let route = KernelRoute {
        table: 1001,
        destination: prefix("0.0.0.0/0"),
        gateway: Some(router),
        link: Some(uplink.index),
        metric: 0,
        protocol: PROTOCOL,
        kind: UNICAST,
        congestion: None,
    };
    let host = KernelRoute {
        destination: prefix("203.0.113.1/32"),
        gateway: None,
        ..route
    };
    let local = prefix("203.0.113.10/24");
    let writes = [
        (
            Action::AddAddress {
                link: uplink.clone(),
                local,
            },
            "adding an address to uplink",
            (Some(local), None, None),
        ),
        (
            Action::DeleteAddress {
                link: uplink.clone(),
                local,
            },
            "taking an address away from uplink",
            (Some(local), None, None),
        ),
        (
            Action::AddRoute(host, uplink.clone()),
            "adding a route in table 1001 by uplink",
            (None, Some(host.destination), None),
        ),
        (
            Action::ReplaceRoute(route, uplink.clone()),
            "replacing a route in table 1001 by uplink",
            (None, Some(route.destination), Some(router)),
        ),
        (
            Action::DeleteRoute(route),
            "taking away a route in table 1001",
            (None, Some(route.destination), Some(router)),
        ),
    ];
    for (action, said, (local, destination, gateway)) in writes {
        assert_eq!(format!("{action:#}"), said);
        assert_ne!(action.to_string(), said);
        assert_eq!(
            action.addressed(),
            Addressed {
                local,
                destination,
                gateway
            }
        );
    }
    let up = Action::SetUp {
        link: uplink,
        up: true,
    };
    assert_eq!(format!("{up:#}"), up.to_string());
    assert_eq!(up.addressed(), Addressed::default());
}

/// A model as a service keeps it: the uplink's lease taken.
fn kept_with_a_lease() -> Model {
    let mut transactions = Transactions::new(gateway(), true, Layers::default());
    transactions
        .admit(Asked {
            caller: 1,
            who: "tester".to_owned(),
            uid: 1000,
            asking: Asking::Facts(vec![Fact::Lease {
                network: name("uplink"),
                lease: Lease {
                    local: prefix("203.0.113.10/24"),
                    router: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
                    routes: Vec::new(),
                },
            }]),
            oneway: true,
        })
        .expect("admitted");
    let mut model = Model {
        lineage: lineage(7),
        ..Model::default()
    };
    transactions
        .advance(
            &mut Fake::with_cards(&CARDS),
            &mut model,
            None,
            (Instant::now(), 0),
            None,
        )
        .expect("an advance");
    model
}

/// `rounds` of the service at `places`, handed `handed` at its start: what
/// it said, and where it kept its model.
fn served_at(
    places: Places<'_>,
    told: &mut Told,
    handed: Vec<(String, OwnedFd)>,
    rounds: u64,
) -> (String, Keeping) {
    let mut journal = Vec::new();
    let mut keeping = Keeping::default();
    assert_eq!(
        serve(
            places,
            (told, &mut keeping),
            handed,
            &mut journal,
            Some(rounds)
        ),
        0
    );
    (String::from_utf8(journal).expect("words"), keeping)
}

#[test]
fn a_restarted_service_takes_up_the_model_it_kept_and_its_lease() {
    namespaced(
        "a_restarted_service_takes_up_the_model_it_kept_and_its_lease",
        || {
            cabled();
            policy_table();
            // Shallow (§5d rule 31): the service binds its socket by its path.
            let directory =
                atomos_testkit::shallow::directory("network-manager").expect("a directory");
            let no_agents = common::no_agents(directory.path());
            let path = directory.path().join("network-plan.json");
            std::fs::write(&path, gateway().json()).expect("the plan");
            let container = directory.path().join("container");
            std::fs::write(&container, "containerd\n").expect("systemd's word");
            let places = Places {
                plan: &path,
                container: &container,
                socket: &directory.path().join("socket"),
                accounts: no_agents.socket(),
                devices: &directory.path().join("devices"),
                profiles: None,
                engines: &directory.path().join("engines"),
                keyring: &directory.path().join("keyring"),
                rfkill: &directory.path().join("rfkill"),
                root: directory.path(),
                sys: &directory.path().join("sys"),
            };
            let model = kept_with_a_lease();
            let generation = model.generation;
            // One that does not read: not taken up, and the service starts
            // afresh.
            let mut told = Told::watched(Duration::from_millis(20));
            let handed = vec![("model-b".to_owned(), kept_memfd(b"{"))];
            let (journal, keeping) = served_at(places, &mut told, handed, 1);
            // A new lineage begins.
            assert_eq!((keeping.took, keeping.drawn), (None, 1));
            assert!(
                journal.starts_with(
                    "<4>[network-manager-model-refused] the model kept across the restart is not taken \
                     up: it is no JSON of a kept model's form, from line 1, column 1\n"
                ),
                "{journal}"
            );
            assert!(!ip(&["address", "show", "dev", "uplink"]).contains("203.0.113.10"));
            // One that reads: taken up, and its lease on the uplink at once.
            let handed = vec![(
                "model-a".to_owned(),
                kept_memfd(&Kept::of(&model, &Retained::default()).json()),
            )];
            let (journal, keeping) = served_at(places, &mut told, handed, 2);
            assert!(
                journal.starts_with(&format!(
                    "<6>[network-manager-model-taken-up] the model kept across the restart is taken up \
                     at generation {generation} of lineage {}\n",
                    lineage(7)
                )),
                "{journal}"
            );
            assert!(ip(&["address", "show", "dev", "uplink"]).contains("203.0.113.10"));
            // What it wrote of the lease is said without the lease's address
            // and its router -- where the machine is -- each in a field of
            // its own (coretech-r148's finding 1).
            assert!(
                journal.contains("[network-manager-written] adding an address to uplink\n")
                    && !journal.contains("203.0.113."),
                "{journal}"
            );
            // Its lineage goes on, no new one drawn, and the next model is
            // kept under the other name.
            assert_eq!(keeping.took.as_deref(), Some("model-a"));
            assert_eq!(keeping.drawn, 0);
            // Beside one refused, which may have been newer: taken up under a
            // new lineage, a break for whoever saw more.
            let handed = vec![
                (
                    "model-a".to_owned(),
                    kept_memfd(&Kept::of(&model, &Retained::default()).json()),
                ),
                ("model-b".to_owned(), kept_memfd(b"{")),
            ];
            let (journal, keeping) = served_at(places, &mut told, handed, 1);
            assert!(
                journal.contains(&format!(
                    "<4>[network-manager-model-refused] another model kept across the restart was \
                     refused, so the one taken up goes on under the new lineage {}\n",
                    lineage(1)
                )),
                "{journal}"
            );
            assert_eq!(keeping.drawn, 1);
        },
    );
}

/// Every file of `directory`, by name: what it holds.
fn files(directory: &std::path::Path) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(directory)
        .expect("the directory")
        .map(|entry| {
            let entry = entry.expect("an entry");
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).expect("a file"),
            )
        })
        .collect()
}

#[test]
fn a_radio_is_told_by_its_device_type_and_nothing_else() {
    // Partition of the devices route netlink says no kind of: one whose
    // uevent says `DEVTYPE=wlan` (cfg80211's type), one whose uevent says
    // none, one whose uevent is not there (gone between the dump and the
    // reading); and a link of a kind of its own whose uevent says `wlan`.
    // The oracle is the kernel's uevent format, `KEY=value` lines.
    let devices = tempfile::tempdir().expect("a directory");
    let uevent = |name: &str, text: &str| {
        std::fs::create_dir(devices.path().join(name)).expect("the device");
        std::fs::write(devices.path().join(name).join("uevent"), text).expect("its uevent");
    };
    uevent("wlp2s0", "DEVTYPE=wlan\nINTERFACE=wlp2s0\nIFINDEX=3\n");
    uevent("enx0", "INTERFACE=enx0\nIFINDEX=4\n");
    uevent("dummy0", "DEVTYPE=wlan\nINTERFACE=dummy0\n");
    uevent("wlan_ish", "DEVTYPE=wlan0\nINTERFACE=wlan_ish\n");
    let link = |index: u32, name: &str, kind: KernelKind| KernelLink {
        index,
        name: name.to_owned(),
        hardware: None,
        kind,
        master: None,
        parent: None,
        up: false,
        carrier: false,
        state: OperationalState::Down,
        multicast: true,
        medium: atomos_netlink::route::Medium::Shared,
        inet: None,
        port: None,
        address: None,
        permanent_address: None,
        bond_address: None,
    };
    let observed = Observed {
        links: vec![
            link(3, "wlp2s0", KernelKind::Device),
            link(4, "enx0", KernelKind::Device),
            link(5, "gone0", KernelKind::Device),
            link(6, "dummy0", KernelKind::Dummy),
            link(7, "wlan_ish", KernelKind::Device),
        ],
        ..Observed::default()
    };
    let kinds: Vec<(String, KernelKind)> = radios(observed, devices.path())
        .links
        .into_iter()
        .map(|link| (link.name, link.kind))
        .collect();
    assert_eq!(
        kinds,
        [
            ("wlp2s0".to_owned(), KernelKind::Wireless),
            ("enx0".to_owned(), KernelKind::Device),
            ("gone0".to_owned(), KernelKind::Device),
            ("dummy0".to_owned(), KernelKind::Dummy),
            ("wlan_ish".to_owned(), KernelKind::Device),
        ]
    );
}

#[test]
fn a_restarted_service_keeps_what_a_profile_learnt_and_writes_nothing() {
    // Requirement: what a profile learnt outlives a restart, and a restart
    // changes nothing (research section 4.12) -- in the kernel and in the
    // profiles' directory. State transition: started, restarted from what
    // the first kept; the oracle is the directory's bytes and the kernel's
    // writes, said in the journal at `info`.
    namespaced(
        "a_restarted_service_keeps_what_a_profile_learnt_and_writes_nothing",
        || {
            cabled();
            policy_table();
            // Shallow (§5d rule 31): the service binds its socket by its path.
            let directory =
                atomos_testkit::shallow::directory("network-manager").expect("a directory");
            let no_agents = common::no_agents(directory.path());
            let path = directory.path().join("network-plan.json");
            std::fs::write(&path, gateway().json()).expect("the plan");
            let container = directory.path().join("container");
            std::fs::write(&container, "containerd\n").expect("systemd's word");
            let profiles = directory.path().join("profiles");
            std::fs::create_dir(&profiles).expect("the profiles' directory");
            let learnt = Profile {
                name: "Home".to_owned(),
                owner: Owner::User(1000),
                autoconnect: true,
                kind: Kind::Wlan(Wlan {
                    ssid: "686f6d65".to_owned(),
                    hidden: false,
                    proven: Proven::Sae,
                    frequencies: vec![5180, 2412],
                    passphrase: None,
                }),
            };
            let store = Profiles::new(&profiles);
            store.save(&learnt).expect("kept");
            // A file that is no profile's, and a profile of a card the plan
            // has declared since it was kept (T0): each said, and passed
            // over.
            std::fs::write(profiles.join("1000-00.json"), b"{").expect("a broken file");
            store.save(&wired_dock("uplink")).expect("kept");
            let places = Places {
                plan: &path,
                container: &container,
                socket: &directory.path().join("socket"),
                accounts: no_agents.socket(),
                devices: &directory.path().join("devices"),
                profiles: Some(&profiles),
                engines: &directory.path().join("engines"),
                keyring: &directory.path().join("keyring"),
                rfkill: &directory.path().join("rfkill"),
                root: directory.path(),
                sys: &directory.path().join("sys"),
            };
            let before = files(&profiles);
            let mut told = Told::watched(Duration::from_millis(20));
            let (journal, keeping) = served_at(places, &mut told, Vec::new(), 2);
            assert!(
                journal.contains(
                    "<4>[network-manager-profile-refused] a profile's file of uid 1000 is not taken: the \
                     profile is not one: it is no JSON of a profile's form, from line 1, column 1"
                ),
                "{journal}"
            );
            assert!(
                journal.contains(
                    "<4>[network-manager-profile-refused] a profile of uid 1000 is not taken: the plan \
                     declares the link uplink: what is on it is the plan's\n"
                ),
                "{journal}"
            );
            assert_eq!(files(&profiles), before, "a start writes no profile");
            // The restart, from what the first start kept.
            let kept = keeping.kept.last().expect("the first start kept its model");
            let handed = vec![("model-a".to_owned(), kept_memfd(kept))];
            let (journal, _) = served_at(places, &mut told, handed, 2);
            let written: Vec<&str> = journal
                .lines()
                .filter(|line| line.starts_with("<6>") && !line.contains("is taken up at"))
                .collect();
            assert!(written.is_empty(), "the restart wrote {written:?}");
            assert_eq!(files(&profiles), before, "a restart writes no profile");
            let read: Vec<Profile> = store
                .list()
                .expect("listed")
                .into_iter()
                .filter_map(|file| file.profile.ok())
                .filter(|profile| profile.key() == learnt.key())
                .collect();
            assert_eq!(read, std::slice::from_ref(&learnt));
            let Kind::Wlan(wlan) = &read[0].kind else {
                unreachable!("home is a wireless network");
            };
            let station = wlan.station(None);
            assert_eq!(station.frequencies, [5180, 2412], "scanned first");
            assert_eq!(station.proven, Proven::Sae, "SAE alone");
        },
    );
}

#[test]
fn a_restart_rolls_back_the_checkpoint_it_finds_open_and_says_so() {
    // RFC 6241 section 8.4: a restart within a confirmation's time
    // restores what was confirmed. The model handed in retains a checkpoint
    // open over a join; the restarted service joins what it rolls back to,
    // and says the rollback once.
    namespaced(
        "a_restart_rolls_back_the_checkpoint_it_finds_open_and_says_so",
        || {
            cabled();
            policy_table();
            let directory =
                atomos_testkit::shallow::directory("network-manager").expect("a directory");
            let no_agents = common::no_agents(directory.path());
            let path = directory.path().join("network-plan.json");
            std::fs::write(&path, gateway().json()).expect("the plan");
            let container = directory.path().join("container");
            std::fs::write(&container, "containerd\n").expect("systemd's word");
            // A profiles' directory that is not there: said, and no
            // profile taken -- the rollback stands all the same.
            let profiles = directory.path().join("profiles");
            let places = Places {
                plan: &path,
                container: &container,
                socket: &directory.path().join("socket"),
                accounts: no_agents.socket(),
                devices: &directory.path().join("devices"),
                profiles: Some(&profiles),
                engines: &directory.path().join("engines"),
                keyring: &directory.path().join("keyring"),
                rfkill: &directory.path().join("rfkill"),
                root: directory.path(),
                sys: &directory.path().join("sys"),
            };
            let model = kept_with_a_lease();
            let retained = Retained {
                joined: Vec::new(),
                checkpoint: Some(RetainedCheckpoint {
                    number: 3,
                    joined: vec![RetainedJoin {
                        link: name("enx9"),
                        profile: Profile {
                            name: "Gone".to_owned(),
                            owner: Owner::Everyone,
                            autoconnect: true,
                            kind: Kind::Wired(atomos_network_manager::profile::Wired {
                                card: name("enx9"),
                            }),
                        }
                        .key(),
                    }],
                }),
                checkpoints: 3,
            };
            let handed = vec![(
                "model-a".to_owned(),
                kept_memfd(&Kept::of(&model, &retained).json()),
            )];
            let mut told = Told::watched(Duration::from_millis(20));
            let (journal, keeping) = served_at(places, &mut told, handed, 1);
            assert!(
                journal.contains(
                    "<5>[network-manager-checkpoint-rolled-back] the checkpoint 3 was open as the service \
                     stopped, and is rolled back: the links are joined as before it, the \
                     profiles are as their directory keeps them\n"
                ),
                "{journal}"
            );
            assert!(
                journal.contains(&format!(
                    "<3>[network-manager-profiles-unread] the persons' profiles cannot be read, and none \
                     is taken: the profiles' directory failed at the file {}: No such file or \
                     directory (os error 2)\n",
                    profiles.display()
                )),
                "{journal}"
            );
            assert_eq!(keeping.took.as_deref(), Some("model-a"));
        },
    );
}

/// What the kernel's own lookup (`RTM_GETROUTE`, as `ip route get` asks
/// it) answers for an address ([`looked_up`]).
enum Lookup {
    /// One of the machine's own addresses or broadcasts, which its table
    /// of them answers before any network's.
    Own,
    /// Out of the link named, by a route that forwards, through no router.
    Direct(String),
    /// Through a router, or nowhere: a type that does not forward, or no
    /// route.
    Elsewhere,
}

/// Where the kernel's own lookup sends `address`, out of `link` where one
/// is named.
fn looked_up(address: &str, link: Option<&str>) -> Lookup {
    let mut arguments = vec!["-json", "route", "get", address];
    if let Some(link) = link {
        arguments.extend(["oif", link]);
    }
    let out = atomos_testkit::run::command("ip")
        .args(&arguments)
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()
        .expect("ip is installed");
    if !out.status.success() {
        // No route: unreachable.
        return Lookup::Elsewhere;
    }
    let said: Vec<Value> =
        atomos_json::from_str(&String::from_utf8_lossy(&out.stdout)).expect("ip's JSON");
    let answer = &said[0];
    match (
        answer["type"].as_str(),
        answer["gateway"].as_str(),
        answer["dev"].as_str(),
    ) {
        (Some("local" | "broadcast" | "anycast" | "multicast"), _, _) => Lookup::Own,
        (None, None, Some(dev)) => Lookup::Direct(dev.to_owned()),
        _ => Lookup::Elsewhere,
    }
}

/// The links of the on-link trial, which the trial makes: a dummy (a
/// card's stand-in), one end of a pair of virtual wire, a bridge, and the
/// tunnels: a VXLAN link, a VPN program's `tun` link and a `WireGuard` link.
const TRIAL: [&str; 6] = ["d0", "v0", "br0", "vx0", "tn0", "wg0"];

/// The networks of the on-link trial on [`TRIAL`]'s links, routed through
/// no router, through one, into a tunnel inside a LAN, and through a
/// next-hop object of the kernel's.
fn networked() {
    ip(&["link", "set", "lo", "up"]);
    ip(&["link", "add", "d0", "type", "dummy"]);
    ip(&["link", "add", "v0", "type", "veth", "peer", "name", "v0p"]);
    ip(&["link", "add", "br0", "type", "bridge"]);
    ip(&[
        "link", "add", "vx0", "type", "vxlan", "id", "42", "dstport", "4789", "dev", "d0",
    ]);
    // A VPN program's link (`tun`), not one of the kernel's own IP
    // tunnels: loading `ip_gre` or `sit` gives every network namespace made
    // after it a link of the module's own, on the whole machine.
    ip(&["tuntap", "add", "dev", "tn0", "mode", "tun"]);
    ip(&["link", "add", "wg0", "type", "wireguard"]);
    for link in TRIAL.iter().chain(&["v0p"]) {
        ip(&["link", "set", link, "up"]);
    }
    for (address, link) in [
        ("192.0.2.1/24", "d0"),
        ("2001:db8:1::1/64", "d0"),
        ("198.51.100.1/24", "v0"),
        ("2001:db8:2::1/64", "v0"),
        ("10.1.0.1/16", "br0"),
        ("100.64.0.1/10", "vx0"),
        ("10.9.0.1/24", "tn0"),
        ("10.8.0.1/24", "wg0"),
    ] {
        ip(&["address", "add", address, "dev", link]);
    }
    ip(&["route", "add", "10.1.50.0/24", "dev", "tn0"]);
    ip(&["route", "add", "203.0.113.0/24", "via", "192.0.2.254"]);
    ip(&["route", "add", "198.51.100.128/25", "via", "192.0.2.254"]);
    ip(&[
        "route",
        "add",
        "2001:db8:1:0:8000::/65",
        "via",
        "2001:db8:1::fe",
    ]);
    ip(&["nexthop", "add", "id", "7", "dev", "v0"]);
    ip(&["route", "add", "172.16.0.0/24", "nhid", "7"]);
}

/// What the kernel has once `ready` holds of it, waiting for its
/// announcements in between, [`Timeout::Answer`] at most: a link's carrier
/// and what IPv6 makes of it come by the kernel's link watch, after the
/// command that brought the link up has ended.
fn until_kernel(kernel: &mut Rtnetlink, ready: impl Fn(&Observed) -> bool) -> Observed {
    let mut waker = Socket::announcements(GROUPS).expect("a socket that hears");
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        let observed = kernel.observe().expect("the kernel read");
        if ready(&observed) {
            return observed;
        }
        let left = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or_else(|| panic!("the kernel never came to it: {observed:?}"));
        waker.wait(&[], Some(left)).expect("waited");
    }
}

/// Whether each link of `observed` named in `links` has its IPv6
/// link-local network.
fn link_local_on(observed: &Observed, links: &[&str]) -> bool {
    links.iter().all(|name| {
        observed.link(name).is_some_and(|link| {
            observed.routes.iter().any(|route| {
                route.link == Some(link.index)
                    && route.destination == "fe80::/64".parse().expect("a prefix")
            })
        })
    })
}

/// Every address the on-link trial asks the kernel of: each route's first
/// and last address and those just outside it, of the main table.
fn probes(observed: &Observed) -> BTreeSet<IpAddr> {
    observed
        .routes
        .iter()
        .filter(|route| route.table == MAIN && route.destination.length() > 0)
        .flat_map(|route| {
            let family = route.destination.family();
            let first = atomos_ip_address::number(route.destination.network().address());
            let last = atomos_ip_address::number(route.destination.last());
            [
                first.checked_sub(1),
                Some(first),
                Some(last),
                last.checked_add(1).filter(|&next| next <= family.last()),
            ]
            .into_iter()
            .flatten()
            .map(move |at| family.address(at))
        })
        .collect()
}

/// Verifies: REQ-NETLINK-33. Technique: differential. Oracle: the kernel's own lookup (`RTM_GETROUTE`).
/// On the kernel the tests run on, with a card, a wire's end, a bridge, a
/// VXLAN link, a VPN program's `tun` link and a `WireGuard` link, a VPN's network inside
/// a LAN, networks through a router and one through a next-hop object
/// (read by the link its dump writes beside it): an address is on-link
/// by itself exactly where the kernel's lookup sends it, through no
/// router, out of a link that is no tunnel, and a link-local one exactly
/// where the lookup out of its link does so.
#[test]
fn the_on_link_networks_are_where_the_kernel_s_own_lookup_sends_directly() {
    namespaced(
        "the_on_link_networks_are_where_the_kernel_s_own_lookup_sends_directly",
        || {
            networked();
            let observed = until_kernel(&mut guarded_kernel(), |observed| {
                link_local_on(observed, &["d0", "v0", "vx0"])
            });
            let said = atomos_netlink::on_link::prefixes(&observed, &[]);
            let index = |name: &str| observed.link(name).expect("a link of the trial").index;
            let tunnels = ["vx0", "tn0", "wg0"];
            let mut asked = 0;
            for address in probes(&observed) {
                let text = address.to_string();
                let local = atomos_ip_address::IPV6_LINK_LOCAL.contains(address);
                if !local {
                    let direct = match looked_up(&text, None) {
                        Lookup::Own => continue,
                        Lookup::Direct(link) => !tunnels.contains(&link.as_str()),
                        Lookup::Elsewhere => false,
                    };
                    assert_eq!(
                        said.networks.iter().any(|prefix| prefix.contains(address)),
                        direct,
                        "{address}: {said:?}"
                    );
                    asked += 1;
                    continue;
                }
                for link in TRIAL {
                    let direct = match looked_up(&text, Some(link)) {
                        Lookup::Own => continue,
                        Lookup::Direct(out) => out == link && !tunnels.contains(&link),
                        Lookup::Elsewhere => false,
                    };
                    assert_eq!(
                        said.zoned.iter().any(
                            |zoned| zoned.link == index(link) && zoned.prefix.contains(address)
                        ),
                        direct,
                        "{address} out of {link}: {said:?}"
                    );
                    asked += 1;
                }
            }
            assert!(asked > 40, "{asked} lookups");
            assert!(
                said.networks
                    .contains(&"172.16.0.0/24".parse().expect("a prefix")),
                "the next-hop object's network: {said:?}"
            );
        },
    );
}

/// What of `observed` the follower trial compares: its on-link networks
/// and the main table's routes, in order.
fn on_link_and_main_routes(observed: &Observed) -> (atomos_netlink::on_link::OnLink, Vec<String>) {
    let mut routes: Vec<String> = observed
        .routes
        .iter()
        .filter(|route| route.table == MAIN)
        .map(|route| format!("{route:?}"))
        .collect();
    routes.sort();
    (atomos_netlink::on_link::prefixes(observed, &[]), routes)
}

/// Verifies: REQ-NETLINK-34, REQ-NETLINK-33. Technique: differential. Oracle: the kernel's own dump.
/// Followed by its announcements from a dump at the start, what the
/// kernel has keeps the on-link networks and the main table a dump reads
/// after each change: links, addresses and routes made, a link brought
/// down -- whose IPv4 routes the kernel flushes without a word -- and up
/// again, a route taken away and one put in another's place, and a link
/// taken away.
#[test]
fn what_the_announcements_say_is_what_a_dump_reads() {
    namespaced("what_the_announcements_say_is_what_a_dump_reads", || {
        let mut heard = Socket::announcements(GROUPS).expect("a socket that hears");
        let mut waker = Socket::announcements(GROUPS).expect("a socket that hears");
        let mut kernel = guarded_kernel();
        let mut followed = kernel.observe().expect("the kernel read");
        // After each change, what was heard is followed and compared with
        // a dump, again at each later announcement -- the link watch's
        // come after the command has ended --, until they agree.
        let mut step = |what: &str, change: &dyn Fn()| {
            change();
            let deadline = Instant::now() + Timeout::Answer.duration();
            loop {
                let overrun = heard
                    .heard(|message: RouteNetlinkMessage| followed.follow(&message))
                    .expect("heard");
                assert_eq!(overrun, atomos_netlink::Overrun::None, "{what}");
                let dumped = kernel.observe().expect("the kernel read");
                let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                    assert_eq!(
                        on_link_and_main_routes(&followed),
                        on_link_and_main_routes(&dumped),
                        "{what}"
                    );
                    return;
                };
                if on_link_and_main_routes(&followed) == on_link_and_main_routes(&dumped) {
                    return;
                }
                waker.wait(&[], Some(left)).expect("waited");
            }
        };
        step("made", &networked);
        step("brought down", &|| {
            ip(&["link", "set", "v0", "down"]);
        });
        step("brought up", &|| {
            ip(&["link", "set", "v0", "up"]);
        });
        step("taken away", &|| {
            ip(&["route", "del", "203.0.113.0/24"]);
        });
        step("replaced", &|| {
            ip(&["route", "replace", "192.0.2.0/24", "via", "198.51.100.254"]);
        });
        step("a link taken away", &|| {
            ip(&["link", "del", "br0"]);
        });
    });
}

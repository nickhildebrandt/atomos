// SPDX-License-Identifier: Apache-2.0

//! The netlink families beside route netlink against the kernel the tests
//! run on (decision 0360): in a user and network namespace of each test's
//! own, where it is root and every link is the namespace's, ethtool's
//! features of a virtual card read, set, read back and announced, its
//! channels read; a bridge's port's flags and VLANs written and read back,
//! held to `ip -json` and `bridge -json`, and a group above 32 heard; the
//! firewall's tables read; and announcements read, an overrun said. The
//! tests marked as oracles hold the readings to ethtool's and nft's own.

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_json::Value;
use atomos_netlink::Overrun;
use atomos_netlink::ethtool::{self, Channel, Count, Device, Duplex, Ethtool};
use atomos_netlink::nftables::TableFamily;
use atomos_netlink::route::{self, BridgePort, RouteNetlinkMessage, VlanMembership};
use atomos_network_manager::kernel::Kernel;
use atomos_network_manager::netlink::Socket;
use atomos_network_manager::netlink::generic::Generic;
use atomos_network_manager::netlink::netfilter::{Netfilter, POLICY};

use common::{guarded_kernel, ip, namespaced, policy_table, ran, shown};

/// The index `ip` shows of the link named `name`.
fn index_shown(name: &str) -> u32 {
    let shown = shown(&["link", "show", "dev", name]);
    u32::try_from(shown[0]["ifindex"].as_u64().expect("an index")).expect("an index")
}

/// `name`'s features, as ethtool's family answers for them.
fn features(generic: &mut Generic, name: &str) -> ethtool::Features {
    let answered = generic
        .ask::<Ethtool>(
            &ethtool::features_of(Device::Name(name)).expect("written"),
            "the card's features",
        )
        .expect("the features");
    let [Ethtool::Features(features)] = answered.as_slice() else {
        panic!("one answer: {answered:?}");
    };
    features.clone()
}

/// Sets `feature` of `name` on or off, acknowledged.
fn set(generic: &mut Generic, name: &str, feature: &str, on: bool) {
    let wanted = BTreeMap::from([(feature.to_owned(), on)]);
    let answered = generic
        .ask::<Ethtool>(
            &ethtool::set_features(Device::Name(name), &wanted).expect("written"),
            "the card's features",
        )
        .expect("set");
    assert_eq!(answered, [], "the acknowledgement alone");
}

/// The feature this test sets: checksums of every protocol computed by
/// the card (`NETIF_F_HW_CSUM`), which a virtual wire's card has and lets
/// change.
const CHECKSUMS: &str = "tx-checksum-ip-generic";

/// Verifies: REQ-NETLINK-23, REQ-NETLINK-21. Technique: state-transition. Oracle: specification.
/// A virtual wire's card: its checksum offload on and changeable, set off
/// and read back off -- wanted and active -- and announced to ethtool's
/// group in the compact form, then on again.
#[test]
fn a_card_s_features_are_set_read_back_and_announced() {
    namespaced("a_card_s_features_are_set_read_back_and_announced", || {
        ip(&[
            "link",
            "add",
            "v0",
            "numtxqueues",
            "4",
            "numrxqueues",
            "2",
            "type",
            "veth",
            "peer",
            "name",
            "v0p",
        ]);
        let mut generic = Generic::new().expect("generic netlink");
        let mut monitor = generic
            .listen("ethtool", ethtool::MONITOR)
            .expect("ethtool's group");
        let before = features(&mut generic, "v0");
        assert_eq!(before.card.index, index_shown("v0"));
        assert_eq!(before.card.name, "v0");
        assert_eq!(before.active.named(CHECKSUMS), Some(true));
        assert_eq!(before.changeable.named(CHECKSUMS), Some(true));
        // The bit's index, which the announcements' compact form says
        // the bit by alone.
        let bit = before
            .active
            .bits
            .iter()
            .find(|(_, bit)| bit.name.as_deref() == Some(CHECKSUMS))
            .map(|(index, _)| *index)
            .expect("the bit");
        // The kernel announces a change before it acknowledges it, so
        // the announcement is there once the request is answered.
        let announced = |monitor: &mut Socket| {
            let mut said = Vec::new();
            let overrun = monitor
                .heard(|message: atomos_netlink::generic::Generic<Ethtool>| {
                    said.push(message.message);
                })
                .expect("heard");
            assert_eq!(overrun, Overrun::None);
            let Some(Ethtool::Features(notified)) = said.pop() else {
                panic!("the features announced: {said:?}");
            };
            assert_eq!(notified.card.index, before.card.index);
            assert!(
                notified.active.bits.values().all(|bit| bit.name.is_none()),
                "the compact form names no bit"
            );
            notified.active.bits.contains_key(&bit)
        };
        set(&mut generic, "v0", CHECKSUMS, false);
        let after = features(&mut generic, "v0");
        assert_eq!(after.active.named(CHECKSUMS), Some(false));
        assert_eq!(after.wanted.named(CHECKSUMS), Some(false));
        assert!(!announced(&mut monitor), "announced off");
        set(&mut generic, "v0", CHECKSUMS, true);
        assert!(announced(&mut monitor), "announced on");
        assert_eq!(
            features(&mut generic, "v0").active.named(CHECKSUMS),
            Some(true)
        );
    });
}

/// Verifies: REQ-NETLINK-23, REQ-NETLINK-21. Technique: partition. Oracle: specification.
/// A virtual wire's card made with two receiving queues and four sending:
/// its channels as it was made with them, and its link modes.
#[test]
fn a_card_s_channels_and_link_modes_are_read() {
    namespaced("a_card_s_channels_and_link_modes_are_read", || {
        ip(&[
            "link",
            "add",
            "v0",
            "numtxqueues",
            "4",
            "numrxqueues",
            "2",
            "type",
            "veth",
            "peer",
            "name",
            "v0p",
        ]);
        let mut generic = Generic::new().expect("generic netlink");
        let answered = generic
            .ask::<Ethtool>(
                &ethtool::channels_of(Device::Name("v0")).expect("written"),
                "the card's channels",
            )
            .expect("the channels");
        let [Ethtool::Channels(channels)] = answered.as_slice() else {
            panic!("one answer: {answered:?}");
        };
        assert_eq!(
            channels.counts,
            BTreeMap::from([
                (
                    Channel::Receive,
                    Count {
                        most: Some(2),
                        set: Some(2)
                    }
                ),
                (
                    Channel::Send,
                    Count {
                        most: Some(4),
                        set: Some(4)
                    }
                ),
            ])
        );
        // A virtual wire says the link modes `veth_get_link_ksettings`
        // fixes: 10 Gbit/s, both ways at once, not negotiated.
        let answered = generic
            .ask::<Ethtool>(
                &ethtool::link_modes_of(Device::Name("v0")).expect("written"),
                "the card's link modes",
            )
            .expect("the link modes");
        let [Ethtool::LinkModes(modes)] = answered.as_slice() else {
            panic!("one answer: {answered:?}");
        };
        assert_eq!(
            (
                modes.card.index,
                modes.speed,
                modes.duplex,
                modes.autonegotiation
            ),
            (
                index_shown("v0"),
                Some(10_000),
                Some(Duplex::Full),
                Some(false)
            )
        );
    });
}

/// Verifies: REQ-NETLINK-21, REQ-NETLINK-22. Technique: partition. Oracle: specification.
/// A family resolved once is asked by its number again; one asked by a
/// number it no longer has is asked again by the controller's; a group
/// the family has not is refused with `ENOENT`, as is a family not
/// registered.
#[test]
fn a_family_is_asked_by_the_controller_s_number_and_a_group_it_has_not_is_refused() {
    let mut generic = Generic::new().expect("generic netlink");
    let ethtool = generic.resolved("ethtool").expect("ethtool");
    assert_eq!(generic.resolved("ethtool").expect("ethtool"), ethtool);
    let refused = generic
        .group("ethtool", "atomos")
        .expect_err("no such group");
    assert_eq!(
        atomos_error::said(&refused),
        "the generic family ethtool has no group atomos"
    );
    let refused = generic.resolved("atomos-none").expect_err("no such family");
    assert_eq!(
        atomos_error::said(&refused),
        "the kernel refused the generic family atomos-none: No such file or directory (os \
         error 2)"
    );
    assert!(generic.listen("atomos-none", "config").is_err());
    let answered = generic
        .ask::<Ethtool>(
            &ethtool::features_of(Device::Name("lo")).expect("written"),
            "the loopback's features",
        )
        .expect("answered");
    assert_eq!(answered.len(), 1);
}

/// The VLANs of the link of `index`, as the bridge family's dump says them.
fn vlans(socket: &mut Socket, index: u32) -> BTreeMap<u16, VlanMembership> {
    let dumped: Vec<RouteNetlinkMessage> = socket
        .dumped(
            &route::bridge_vlans().expect("written"),
            "the bridges' VLANs",
        )
        .expect("the VLANs");
    dumped
        .iter()
        .find_map(|message| match message {
            RouteNetlinkMessage::NewLink(link) => route::port_vlans(link)
                .expect("the kernel's ranges, each closed")
                .filter(|port| port.index == index),
            _ => None,
        })
        .map_or_else(BTreeMap::new, |port| port.vlans)
}

/// What `bridge -json vlan show dev <name>` says of a link's VLANs, each by
/// id, ranges said as each of their VLANs.
fn bridge_says(name: &str) -> BTreeMap<u16, VlanMembership> {
    let said: Vec<Value> =
        atomos_json::from_str(&ran("bridge", &["-json", "vlan", "show", "dev", name]))
            .expect("bridge's JSON");
    let mut vlans = BTreeMap::new();
    for entry in said
        .iter()
        .flat_map(|link| link["vlans"].as_array().cloned().unwrap_or_default())
    {
        let first = u16::try_from(entry["vlan"].as_u64().expect("a VLAN")).expect("an id");
        let last = entry["vlanEnd"]
            .as_u64()
            .map_or(first, |last| u16::try_from(last).expect("an id"));
        let flags: Vec<&str> = entry["flags"].as_array().map_or_else(Vec::new, |flags| {
            flags.iter().filter_map(Value::as_str).collect()
        });
        let membership = VlanMembership {
            pvid: flags.contains(&"PVID"),
            untagged: flags.contains(&"Egress Untagged"),
        };
        vlans.extend((first..=last).map(|vid| (vid, membership)));
    }
    vlans
}

/// Verifies: REQ-NETLINK-26, REQ-SYSCALL-104. Technique: scenario. Oracle: observation.
/// A port of a VLAN-filtering bridge: its flags set and read back as `ip
/// -json` reads them; its VLANs added one by one, in a range and as its
/// own, the default one taken away, each read back as `bridge -json` reads
/// them; the bridge's own VLAN; and each change heard by a socket that is
/// a member of the bridges' VLAN group, 33 (`RTNLGRP_BRVLAN`).
#[test]
fn a_bridge_port_s_flags_and_vlans_are_written_and_read_back() {
    namespaced(
        "a_bridge_port_s_flags_and_vlans_are_written_and_read_back",
        || {
            ip(&[
                "link",
                "add",
                "br0",
                "type",
                "bridge",
                "vlan_filtering",
                "1",
            ]);
            ip(&["link", "add", "p0", "type", "veth", "peer", "name", "p0p"]);
            ip(&["link", "set", "p0", "master", "br0"]);
            let (bridge, port) = (index_shown("br0"), index_shown("p0"));
            let mut socket = Socket::requests().expect("route netlink");
            let flags = BridgePort {
                learning: Some(true),
                unicast_flood: Some(false),
                isolated: Some(true),
                locked: Some(true),
                mab: Some(true),
                neighbour_suppression: Some(true),
                fast_leave: Some(true),
                multicast_groups_most: Some(16),
                ..BridgePort::default()
            };
            let asked = route::set_bridge_port(port, &flags).expect("written");
            socket.request(&asked, 0, "the port's flags").expect("set");
            let observed = guarded_kernel().observe().expect("read");
            let read = observed
                .link("p0")
                .and_then(|link| link.port)
                .expect("a port");
            assert_eq!(
                BridgePort {
                    multicast_flood: None,
                    broadcast_flood: None,
                    ..read
                },
                flags
            );
            assert_eq!(
                (read.multicast_flood, read.broadcast_flood),
                (Some(true), Some(true))
            );
            assert_eq!(observed.link("br0").and_then(|link| link.port), None);
            let data = &shown(&["link", "show", "dev", "p0"])[0]["linkinfo"]["info_slave_data"];
            for (key, value) in [
                ("learning", true),
                ("flood", false),
                ("isolated", true),
                ("locked", true),
                ("mab", true),
                ("neigh_suppress", true),
                ("fastleave", true),
                ("mcast_flood", true),
            ] {
                assert_eq!(data[key].as_bool(), Some(value), "{key}: {data}");
            }
            // The most multicast groups `ip` of Debian 13 does not say; the
            // reader's reading of it above is the kernel's answer.
            let mut heard = Socket::member(atomos_syscall::net::netlink::ROUTE, 33)
                .expect("a member of the bridges' VLAN group");
            assert!(!heard.announced().expect("read"), "nothing yet");
            let pvid = VlanMembership {
                pvid: true,
                untagged: true,
            };
            let tagged = VlanMembership::default();
            for message in [
                route::add_vlan(port, 10, pvid, false),
                route::add_vlan(port, 20, tagged, false),
                route::add_vlan(port, 30, tagged, false),
                route::add_vlan(port, 31, tagged, false),
                route::add_vlan(port, 32, tagged, false),
                route::remove_vlan(port, 1, false),
                route::add_vlan(bridge, 40, tagged, true),
            ] {
                let message = message.expect("written");
                socket.request(&message, 0, "a VLAN").expect("written");
            }
            let expected = BTreeMap::from([
                (10, pvid),
                (20, tagged),
                (30, tagged),
                (31, tagged),
                (32, tagged),
            ]);
            assert_eq!(vlans(&mut socket, port), expected);
            assert_eq!(bridge_says("p0"), expected);
            assert!(vlans(&mut socket, bridge).contains_key(&40));
            assert!(bridge_says("br0").contains_key(&40));
            assert!(
                heard.announced().expect("read"),
                "the VLANs' changes heard on group 33"
            );
        },
    );
}

/// Verifies: REQ-NETLINK-25, REQ-NETLINK-28. Technique: state-transition. Oracle: specification.
/// The firewall's tables: none in a new namespace; the policy table, once
/// loaded, read with its family, name and flags -- neither owned nor
/// persistent, as the batch made it -- and found as the policy.
#[test]
fn the_firewall_s_tables_are_read_and_the_policy_table_found() {
    namespaced(
        "the_firewall_s_tables_are_read_and_the_policy_table_found",
        || {
            let mut netfilter = Netfilter::new().expect("nf_tables");
            assert_eq!(netfilter.tables().expect("the tables"), []);
            assert_eq!(netfilter.table(POLICY).expect("read"), None);
            policy_table();
            let tables = netfilter.tables().expect("the tables");
            let [table] = tables.as_slice() else {
                panic!("one table: {tables:?}");
            };
            assert_eq!(
                (table.family, table.name.as_str()),
                (TableFamily::Inet, "atomos")
            );
            assert_eq!(
                (
                    table.dormant,
                    table.owned,
                    table.persist,
                    table.owner,
                    table.chains
                ),
                (false, false, false, None, 0)
            );
            assert_eq!(netfilter.table(POLICY).expect("read").as_ref(), Some(table));
            assert_eq!(POLICY.to_string(), "table inet atomos");
        },
    );
}

/// Verifies: REQ-NETLINK-2, REQ-SYSCALL-104. Technique: boundary. Oracle: specification.
/// Announcements of links read as the route family's messages, in order;
/// more than a socket holds said as an overrun.
#[test]
fn announcements_are_read_and_an_overrun_said() {
    namespaced("announcements_are_read_and_an_overrun_said", || {
        let mut links =
            Socket::member(atomos_syscall::net::netlink::ROUTE, 1).expect("RTNLGRP_LINK");
        let mut addresses =
            Socket::member(atomos_syscall::net::netlink::ROUTE, 5).expect("RTNLGRP_IPV4_IFADDR");
        // `ip` returns once the kernel acknowledged, which it does after it
        // announced: the announcements are there.
        ip(&["link", "add", "d0", "type", "dummy"]);
        let mut made = Vec::new();
        let overrun = links
            .heard(|message: RouteNetlinkMessage| {
                if let RouteNetlinkMessage::NewLink(link) = message {
                    made.extend(route::link(&link).map(|link| link.name));
                }
            })
            .expect("heard");
        assert_eq!(overrun, Overrun::None);
        assert!(made.iter().any(|name| name == "d0"), "{made:?}");
        // More announcements than the socket holds: it holds twice the
        // receive buffer it asked, 4 MiB, or the machine's most
        // (`net.core.rmem_max`), and each announcement of an address costs
        // it more than 512 bytes (its message and the socket buffer's own).
        let most: usize = std::fs::read_to_string("/proc/sys/net/core/rmem_max")
            .expect("the most a socket holds")
            .trim()
            .parse()
            .expect("a number");
        let count = 2 * most.min(4 << 20) / 512 + 100;
        let batch = (0..count).fold(String::new(), |mut batch, host| {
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
        let mut read = 0;
        let overrun = addresses
            .heard(|_: RouteNetlinkMessage| read += 1)
            .expect("heard");
        assert_eq!(overrun, Overrun::Lost, "{read} read of {count}");
    });
}

/// The lines of `ethtool -k <name>`: each feature by its name, on or off,
/// and whether it is fixed.
fn ethtool_says(name: &str) -> BTreeMap<String, (bool, bool)> {
    ran("/usr/sbin/ethtool", &["-k", name])
        .lines()
        .skip(1)
        .filter_map(|line| {
            let (feature, state) = line.trim().split_once(": ")?;
            Some((
                feature.to_owned(),
                (state.starts_with("on"), state.ends_with("[fixed]")),
            ))
        })
        .collect()
}

/// Verifies: REQ-NETLINK-23. Technique: scenario. Oracle: reference.
/// Each feature of a virtual wire's card the kernel names, held to what
/// ethtool's own `-k` says of it: on or off, and fixed where the driver
/// lets it not be changed or it never changes.
#[test]
#[ignore = "an oracle: needs /usr/sbin/ethtool ip unshare, and the mechanism stage runs it"]
fn a_card_s_features_are_what_ethtool_says() {
    namespaced("a_card_s_features_are_what_ethtool_says", || {
        ip(&["link", "add", "v0", "type", "veth", "peer", "name", "v0p"]);
        let mut generic = Generic::new().expect("generic netlink");
        let read = features(&mut generic, "v0");
        let said = ethtool_says("v0");
        let mut compared = 0;
        for set in [&read.active, &read.wanted, &read.changeable, &read.fixed] {
            for name in set.bits.values().filter_map(|bit| bit.name.as_deref()) {
                let Some((on, fixed)) = said.get(name) else {
                    continue;
                };
                assert_eq!(read.active.named(name), Some(*on), "{name}");
                let changeable = read.changeable.named(name) == Some(true)
                    && read.fixed.named(name) != Some(true);
                assert_eq!(!changeable, *fixed, "{name}");
                compared += 1;
            }
        }
        assert!(compared > 10, "{compared} compared");
    });
}

/// Verifies: REQ-NETLINK-25. Technique: scenario. Oracle: reference.
/// The tables nft lists, of every family, are the tables read.
#[test]
#[ignore = "an oracle: needs /usr/sbin/nft ip unshare, and the mechanism stage runs it"]
fn the_firewall_s_tables_are_what_nft_lists() {
    namespaced("the_firewall_s_tables_are_what_nft_lists", || {
        ran(
            "/usr/sbin/nft",
            &["add table inet atomos; add table ip6 filter { flags dormant; }; add table bridge b"],
        );
        let listed: Value =
            atomos_json::from_str(&ran("/usr/sbin/nft", &["-j", "list", "tables"])).expect("JSON");
        let mut said: Vec<(String, String)> = listed["nftables"]
            .as_array()
            .expect("a list")
            .iter()
            .filter_map(|entry| {
                let table = entry.get("table")?;
                Some((
                    table["family"].as_str()?.to_owned(),
                    table["name"].as_str()?.to_owned(),
                ))
            })
            .collect();
        let mut read: Vec<(String, String)> = Netfilter::new()
            .expect("nf_tables")
            .tables()
            .expect("the tables")
            .iter()
            .map(|table| (table.family.word().to_owned(), table.name.clone()))
            .collect();
        said.sort();
        read.sort();
        assert_eq!(read, said);
        assert_eq!(read.len(), 3);
    });
}

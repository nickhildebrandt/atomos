// SPDX-License-Identifier: Apache-2.0

//! The reflector's table (decision 0284): what the build writes with
//! `Table::json` reads back as itself, and `table::read` refuses each way a
//! table may fail to hold together, by the rules the module documents --
//! the search port, a network's name, prefix and uniqueness, a pair's
//! networks, uniqueness and reach -- each by a minimal case beside its
//! nearest accepted one. The ports' spelling is the configuration's
//! (`tcp/631`). `Pair::allows` and `reaches`, `Network::holds` and
//! `is_client_address` are held to IPv4's arithmetic of a prefix: the
//! network's own address and its broadcast are no client's (RFC 1122
//! section 3.2.1.3, RFC 950), nor is the router's.
//!
//! Each test names its technique and its oracle in its first comment.

mod common;

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use atomos_interface_name::InterfaceName;
use atomos_json::{Value, json};
use atomos_reflect::table::{self, Error, Network, Pair, Port, Ports, Reach, Table, Transport};
use proptest::collection::{btree_set, vec};
use proptest::prelude::*;

use common::{
    CAMERA, GUEST, GUEST_ROUTER, IOT, IOT_ROUTER, LAN, LAN_ROUTER, LAPTOP, NAS, PRINTER,
    SEARCH_PORT, listed, network, port, route, routed, served, unpaired,
};

/// `table` written by its writer and read again.
fn reread(table: &Table) -> Result<Table, Error> {
    table::read(table.json().as_bytes())
}

/// The table's JSON, the ports of the first pair's first reach replaced by
/// `ports`, read.
fn with_ports(ports: Value) -> Result<Table, Error> {
    let mut written: Value = atomos_json::from_str(&routed().json()).expect("the writer's JSON");
    written["pairs"][0]["reach"][0]["ports"] = ports;
    table::read(written.to_string().as_bytes())
}

/// The error a table is refused with, said whole where the test fails.
fn refused(table: &Table) -> Error {
    match reread(table) {
        Ok(read) => panic!("a table read that is to be refused: {read:?}"),
        Err(error) => error,
    }
}

#[test]
fn a_table_written_by_its_writer_reads_back_as_itself() {
    // Technique: partition (a valid table of every kind of reach: a route
    // on listed ports, a server on every port, a server on one port).
    // Oracle: the module's contract, one format between the writer and
    // `read` -- what `json` writes, `read` reads as the same table.
    let table = routed();
    let read = reread(&table).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(read, table);
    assert!(table.json().ends_with("}\n"), "a file's last line ends");
    assert_eq!(reread(&unpaired()).ok(), Some(unpaired()), "no pair at all");
}

#[test]
fn a_table_of_no_json_or_of_unknown_fields_is_malformed() {
    // Technique: partition (no JSON; JSON of another shape; a known shape
    // with one field more at each level). Oracle: the format's
    // `deny_unknown_fields` -- one format, nothing a reader passes over.
    for input in [
        &b""[..],
        b"{",
        b"[]",
        b"not json",
        b"{\"search_port\": 61900}",
    ] {
        assert!(
            matches!(table::read(input), Err(Error::Malformed(_))),
            "{:?}",
            String::from_utf8_lossy(input)
        );
    }
    let written: Value = atomos_json::from_str(&routed().json()).expect("the writer's JSON");
    for place in [
        &["extra"][..],
        &["networks", "0", "extra"],
        &["pairs", "0", "extra"],
        &["pairs", "0", "reach", "0", "extra"],
    ] {
        let mut changed = written.clone();
        let (last, path) = place.split_last().expect("a place");
        let mut at = &mut changed;
        for step in path {
            at = match step.parse::<usize>() {
                Ok(index) => &mut at[index],
                Err(_) => &mut at[*step],
            };
        }
        at[*last] = json!(1);
        assert!(
            matches!(
                table::read(changed.to_string().as_bytes()),
                Err(Error::Malformed(_))
            ),
            "{place:?}"
        );
    }
}

#[test]
fn search_ports_of_ssdp_mdns_and_zero_are_refused() {
    // Technique: boundary (0 and the ports either side of 1900 and 5353,
    // and the highest). Oracle: the documented rule -- a search port is
    // neither 0 nor SSDP's nor mDNS's own.
    for refused_port in [0, 1_900, 5_353] {
        let table = Table {
            search_port: refused_port,
            ..routed()
        };
        assert!(
            matches!(refused(&table), Error::SearchPort(port) if port == refused_port),
            "{refused_port}"
        );
    }
    for accepted in [1, 1_899, 1_901, 5_352, 5_354, SEARCH_PORT, u16::MAX] {
        let table = Table {
            search_port: accepted,
            ..routed()
        };
        assert_eq!(reread(&table).ok(), Some(table), "{accepted}");
    }
}

#[test]
fn network_names_no_interface_can_have_are_refused() {
    // Technique: boundary and partition (empty; the two dot names and three
    // dots beside them; a slash, a colon, a percent sign, a space, a tab, a
    // control byte, a non-ASCII letter; a word the kernel reserves; a
    // number; 15 bytes and 16), each written into the writer's JSON, which
    // no table can hold. Oracle: the one reader of a network card's name
    // (atomos-interface-name), whose refusal the table's error carries.
    let long_enough = "a".repeat(InterfaceName::LONGEST);
    let too_long = "a".repeat(InterfaceName::LONGEST + 1);
    for name in [
        "",
        ".",
        "..",
        "a/b",
        "eth0:1",
        "eth%d",
        "a b",
        "a\tb",
        "a\u{7f}",
        "\u{e9}th0",
        "all",
        "1234",
        too_long.as_str(),
    ] {
        let mut written: Value =
            atomos_json::from_str(&unpaired().json()).expect("the writer's JSON");
        written["networks"][0]["name"] = json!(name);
        let expected = InterfaceName::read(name.as_bytes()).expect_err("no interface's name");
        assert!(
            matches!(
                table::read(written.to_string().as_bytes()),
                Err(Error::Name { name: said, refused: why }) if said == name && why == expected
            ),
            "{name:?}"
        );
    }
    for name in ["...", "e", "eth0.10", "br-lan_2", long_enough.as_str()] {
        let mut table = unpaired();
        table.networks[0].name = InterfaceName::read(name.as_bytes())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(reread(&table).ok(), Some(table), "{name:?}");
    }
}

#[test]
fn a_network_declared_twice_is_refused() {
    // Technique: partition (a name given twice, with another address).
    // Oracle: the documented rule -- the networks, each once.
    let mut table = unpaired();
    table
        .networks
        .push(network(LAN, Ipv4Addr::new(10, 1, 1, 1), 16));
    assert!(matches!(refused(&table), Error::Twice(name) if name == LAN));
}

#[test]
fn a_router_pair_s_addresses_are_read_and_none_is_a_client() {
    // Technique: partition of a network's router addresses (none, which
    // the file leaves out; two other hosts on the link; one off the link,
    // the network's own address, its broadcast, the machine's own, one
    // given twice) and a round trip. Oracle: the documented rules -- a
    // router pair's virtual address and the partner's are other hosts on
    // the link, each once (decision 0128), never a client's, and a packet
    // from one is a reflector's own.
    let unrouted = unpaired();
    assert!(!unrouted.json().contains("routers"), "{}", unrouted.json());
    let (virtual_address, partner) = (Ipv4Addr::new(192, 168, 1, 2), Ipv4Addr::new(192, 168, 1, 3));
    let mut paired = unpaired();
    paired.networks[0].routers = vec![virtual_address, partner];
    assert!(paired.json().contains("\"routers\""), "{}", paired.json());
    assert_eq!(reread(&paired).ok(), Some(paired.clone()));
    let lan = &paired.networks[0];
    for router in [virtual_address, partner] {
        assert!(lan.holds(router));
        assert!(!lan.is_client_address(router), "{router}");
        assert!(paired.is_own(router), "{router}");
    }
    assert!(lan.is_client_address(LAPTOP));
    assert!(!paired.is_own(LAPTOP));
    for refused_router in [
        IOT_ROUTER,
        Ipv4Addr::new(192, 168, 1, 0),
        Ipv4Addr::new(192, 168, 1, 255),
        LAN_ROUTER,
        partner,
    ] {
        let mut table = paired.clone();
        table.networks[0].routers.push(refused_router);
        assert!(
            matches!(refused(&table), Error::Router(name, said) if name == LAN && said == refused_router),
            "{refused_router}"
        );
    }
}

#[test]
fn prefixes_outside_eight_to_thirty_are_refused() {
    // Technique: boundary (0, 7 and 8, 30 and 31, 32). Oracle: the
    // documented rule -- a network the machine provides has a prefix of 8
    // to 30, room for a client beside the router.
    for prefix in [0, 7, 31, 32] {
        let mut table = unpaired();
        table.networks[1].prefix = prefix;
        assert!(
            matches!(refused(&table), Error::Prefix(name, said) if name == IOT && said == prefix),
            "{prefix}"
        );
    }
    for prefix in [8, 30] {
        let mut table = unpaired();
        table.networks[1].prefix = prefix;
        assert_eq!(reread(&table).ok(), Some(table), "{prefix}");
    }
}

#[test]
fn a_pair_of_an_undeclared_network_is_refused() {
    // Technique: partition (the announcer undeclared; the listener).
    // Oracle: the documented rule -- a pair names declared networks.
    let mut table = unpaired();
    table.pairs.push(route("wan", LAN, Ports::Every));
    assert!(matches!(refused(&table), Error::Undeclared(name) if name == "wan"));
    let mut table = unpaired();
    table.pairs.push(route(IOT, "wan", Ports::Every));
    assert!(matches!(refused(&table), Error::Undeclared(name) if name == "wan"));
}

#[test]
fn a_pair_given_twice_is_refused_and_its_reverse_is_not_twice() {
    // Technique: partition (the same announcer and listener twice, of
    // another reach; the reverse pair). Oracle: the documented rule --
    // each pair once, and a pair is one way, so its reverse is another.
    let mut table = routed();
    table.pairs.push(route(IOT, LAN, Ports::Every));
    assert!(matches!(refused(&table), Error::PairTwice(from, to) if from == IOT && to == LAN));
    let mut table = routed();
    table.pairs.push(route(LAN, IOT, Ports::Every));
    assert_eq!(reread(&table).ok(), Some(table));
}

#[test]
fn a_pair_that_reaches_nothing_is_refused() {
    // Technique: boundary (no reach at all, beside one). Oracle: the
    // documented rule -- a pair reaches something.
    let mut table = routed();
    table.pairs[0].reach.clear();
    assert!(matches!(refused(&table), Error::Empty(from, to) if from == IOT && to == LAN));
}

#[test]
fn hosts_that_are_no_clients_address_are_refused() {
    // Technique: partition and boundary (the network's own address, its
    // broadcast, the router's own, an address off the link, and the first
    // and last client addresses beside them). Oracle: IPv4's arithmetic
    // of a /24 -- host part all zeros or all ones is no host's (RFC 1122
    // section 3.2.1.3) -- and the documented rule that the router is no
    // client.
    for host in [
        Ipv4Addr::new(192, 168, 2, 0),
        Ipv4Addr::new(192, 168, 2, 255),
        IOT_ROUTER,
        LAN_ROUTER,
        Ipv4Addr::new(10, 0, 0, 5),
    ] {
        let mut table = unpaired();
        table.pairs.push(served(IOT, LAN, host, Ports::Every));
        assert!(
            matches!(refused(&table), Error::Host(from, to, said)
                if from == IOT && to == LAN && said == host),
            "{host}"
        );
    }
    for host in [
        Ipv4Addr::new(192, 168, 2, 2),
        Ipv4Addr::new(192, 168, 2, 254),
    ] {
        let mut table = unpaired();
        table.pairs.push(served(IOT, LAN, host, Ports::Every));
        assert_eq!(reread(&table).ok(), Some(table), "{host}");
    }
}

#[test]
fn a_same_network_pair_reaching_the_whole_network_is_refused() {
    // Technique: partition (a pair within one network: of no host, and of a
    // host). Oracle: the documented rule -- within a network a pair
    // reaches its servers alone; where clients reach each other nothing is
    // reflected.
    let mut table = unpaired();
    table.pairs.push(route(LAN, LAN, listed(&["tcp/445"])));
    assert!(matches!(refused(&table), Error::Whole(name) if name == LAN));
    let mut table = unpaired();
    table
        .pairs
        .push(served(LAN, LAN, NAS, listed(&["tcp/445"])));
    assert_eq!(reread(&table).ok(), Some(table));
}

#[test]
fn ports_are_every_or_a_list_of_the_configurations_spelling() {
    // Technique: partition and boundary of the spelling: "every"; a list of
    // one, of both transports, of the lowest and highest numbers; any other
    // word, an empty list, 0, a leading zero, a sign, past 65535, another
    // transport, no slash, a port twice, a list of no text, a number.
    // Oracle: the format the module documents -- "every", or at least one
    // port written `tcp/<1-65535>` or `udp/<1-65535>`, digits alone, each
    // once.
    assert!(
        matches!(with_ports(json!("every")), Ok(table) if table.pairs[0].reach[0].ports == Ports::Every)
    );
    for (written, ports) in [
        (json!(["tcp/631"]), vec![(Transport::Tcp, 631)]),
        (
            json!(["udp/1", "tcp/65535"]),
            vec![(Transport::Tcp, 65_535), (Transport::Udp, 1)],
        ),
    ] {
        let expected = Ports::Listed(
            ports
                .into_iter()
                .map(|(transport, number)| Port { transport, number })
                .collect(),
        );
        let read = with_ports(written.clone())
            .unwrap_or_else(|error| panic!("{written}: {}", atomos_error::said(&error)));
        assert_eq!(read.pairs[0].reach[0].ports, expected, "{written}");
    }
    for written in [
        json!("all"),
        json!("Every"),
        json!([]),
        json!(["tcp/0"]),
        json!(["tcp/0631"]),
        json!(["tcp/+631"]),
        json!(["tcp/65536"]),
        json!(["tcp/"]),
        json!(["tcp/6a"]),
        json!(["sctp/1"]),
        json!(["TCP/631"]),
        json!(["tcp631"]),
        json!(["tcp/631", "tcp/631"]),
        json!([631]),
        json!(631),
    ] {
        assert!(
            matches!(with_ports(written.clone()), Err(Error::Malformed(_))),
            "{written}"
        );
    }
}

#[test]
fn a_port_reads_and_writes_as_the_configuration_writes_it() {
    // Technique: partition (each transport, the bounds of the number) and
    // the round trip of text and value. Oracle: the configuration's
    // spelling `tcp/631`, which `Display` writes and `FromStr` reads.
    for (text, transport, number) in [
        ("tcp/1", Transport::Tcp, 1),
        ("udp/5353", Transport::Udp, 5_353),
        ("tcp/65535", Transport::Tcp, u16::MAX),
    ] {
        let read: Port = text.parse().expect("a port");
        assert_eq!(read, Port { transport, number });
        assert_eq!(read.to_string(), text);
    }
    assert_eq!(Transport::Tcp.word(), "tcp");
    assert_eq!(Transport::Udp.word(), "udp");
    let why = "tcp/00".parse::<Port>().expect_err("a leading zero");
    assert!(
        why.contains("tcp/<1-65535>"),
        "the refusal says the form: {why}"
    );
}

#[test]
fn every_refusal_names_what_it_refuses() {
    // Technique: partition (each variant of `Error`). Oracle: §6, an error
    // names its subject -- the port, the network, the pair, the address.
    let malformed = table::read(b"{").expect_err("no table");
    assert!(
        atomos_error::said(&malformed).contains("no JSON of a table's form"),
        "{}",
        atomos_error::said(&malformed)
    );
    for (error, names) in [
        (Error::SearchPort(1_900), &["1900"][..]),
        (
            Error::Name {
                name: "a/b".to_owned(),
                refused: atomos_interface_name::Error::Byte {
                    byte: b'/',
                    offset: 1,
                },
            },
            &["\"a/b\"", "offset 1"],
        ),
        (Error::Twice(LAN.to_owned()), &[LAN]),
        (Error::Prefix(IOT.to_owned(), 31), &[IOT, "31"]),
        (Error::Undeclared("wan".to_owned()), &["wan"]),
        (
            Error::PairTwice(IOT.to_owned(), LAN.to_owned()),
            &[IOT, LAN],
        ),
        (Error::Empty(IOT.to_owned(), LAN.to_owned()), &[IOT, LAN]),
        (
            Error::Host(IOT.to_owned(), LAN.to_owned(), IOT_ROUTER),
            &[IOT, LAN, "192.168.2.1"],
        ),
        (Error::Whole(LAN.to_owned()), &[LAN]),
        (
            Error::Router(LAN.to_owned(), LAN_ROUTER),
            &[LAN, "192.168.1.1"],
        ),
    ] {
        let said = atomos_error::said(&error);
        for name in names {
            assert!(said.contains(name), "{said:?} names {name:?}");
        }
    }
}

#[test]
fn holds_and_client_addresses_follow_the_prefix() {
    // Technique: partition and boundary over a /24 (the network's address,
    // the router's, the first and last clients, the broadcast, the next
    // network) and the bounds of the prefix (/8, /30, and /0 and /32,
    // which no table reads but the arithmetic defines). Oracle: IPv4's
    // prefix arithmetic (RFC 950; RFC 1122 section 3.2.1.3 for the
    // all-zeros and all-ones host parts) and the documented rule that the
    // router is no client.
    let lan = network(LAN, LAN_ROUTER, 24);
    for (address, holds, client) in [
        (Ipv4Addr::new(192, 168, 1, 0), true, false),
        (LAN_ROUTER, true, false),
        (Ipv4Addr::new(192, 168, 1, 2), true, true),
        (Ipv4Addr::new(192, 168, 1, 254), true, true),
        (Ipv4Addr::new(192, 168, 1, 255), true, false),
        (Ipv4Addr::new(192, 168, 2, 2), false, false),
        (Ipv4Addr::new(192, 168, 0, 255), false, false),
    ] {
        assert_eq!(lan.holds(address), holds, "{address} on the link");
        assert_eq!(
            lan.is_client_address(address),
            client,
            "{address} a client's"
        );
    }
    let wide = network("wide", Ipv4Addr::new(10, 0, 0, 1), 8);
    assert!(wide.is_client_address(Ipv4Addr::new(10, 255, 255, 254)));
    assert!(!wide.is_client_address(Ipv4Addr::new(10, 255, 255, 255)));
    assert!(!wide.holds(Ipv4Addr::new(11, 0, 0, 1)));
    let narrow = network("narrow", Ipv4Addr::new(10, 0, 0, 1), 30);
    let clients: Vec<u8> = (0..=4)
        .filter(|last| narrow.is_client_address(Ipv4Addr::new(10, 0, 0, *last)))
        .collect();
    assert_eq!(clients, [2], "a /30 has two hosts, one the router's");
    let everything = network("everything", Ipv4Addr::new(10, 0, 0, 1), 0);
    assert!(
        everything.holds(Ipv4Addr::new(203, 0, 113, 9)),
        "a /0 holds every address"
    );
    assert!(everything.is_client_address(Ipv4Addr::new(203, 0, 113, 9)));
    let alone = network("alone", Ipv4Addr::new(10, 0, 0, 1), 32);
    assert!(
        alone.holds(Ipv4Addr::new(10, 0, 0, 1)),
        "a /32 holds its address"
    );
    assert!(!alone.holds(Ipv4Addr::new(10, 0, 0, 2)));
    assert!(
        !alone.is_client_address(Ipv4Addr::new(10, 0, 0, 1)),
        "and has no client"
    );
}

#[test]
fn a_route_pair_allows_its_listed_ports_at_any_client_as_any_device_says_it() {
    // Technique: partition (the listed ports and an unlisted one, of each
    // transport; client and non-client addresses; the address's own device
    // and another speaking for it). Oracle: the documented meaning of a
    // reach without a host -- any address of the announcer's on its ports,
    // whoever on the network says it -- held to the client addresses.
    let table = routed();
    let iot = table.network(IOT).expect("declared");
    let pair = &table.pairs[0];
    for address in [PRINTER, CAMERA] {
        for sender in [address, PRINTER, CAMERA] {
            assert!(
                pair.allows(iot, sender, address, port("tcp/631")),
                "{address}"
            );
            assert!(
                pair.allows(iot, sender, address, port("tcp/80")),
                "{address}"
            );
            assert!(
                !pair.allows(iot, sender, address, port("udp/631")),
                "{address}"
            );
            assert!(
                !pair.allows(iot, sender, address, port("tcp/8080")),
                "{address}"
            );
            assert!(pair.reaches(iot, sender, address), "{address}");
        }
    }
    for address in [IOT_ROUTER, Ipv4Addr::new(192, 168, 2, 255), LAPTOP] {
        assert!(
            !pair.allows(iot, PRINTER, address, port("tcp/631")),
            "{address}"
        );
        assert!(!pair.reaches(iot, PRINTER, address), "{address}");
    }
}

#[test]
fn a_server_pair_allows_its_host_alone_as_the_host_itself_says_it() {
    // Technique: partition (the host and another client; every port and a
    // listed one; two reaches of one pair). Oracle: the documented
    // meaning of a reach with a host -- that address alone, on its ports;
    // a pair allows what any one of its reaches allows.
    let table = routed();
    let lan = table.network(LAN).expect("declared");
    let iot = table.network(IOT).expect("declared");
    let nas = &table.pairs[1];
    assert!(nas.allows(lan, NAS, NAS, port("udp/9")));
    assert!(nas.allows(lan, NAS, NAS, port("tcp/65535")));
    assert!(!nas.allows(lan, LAPTOP, LAPTOP, port("tcp/445")));
    assert!(nas.reaches(lan, NAS, NAS));
    assert!(!nas.reaches(lan, LAPTOP, LAPTOP));
    let mut camera = table.pairs[2].clone();
    assert!(camera.allows(iot, CAMERA, CAMERA, port("tcp/8080")));
    assert!(!camera.allows(iot, CAMERA, CAMERA, port("tcp/80")));
    assert!(!camera.allows(iot, PRINTER, PRINTER, port("tcp/8080")));
    camera.reach.push(Reach {
        host: Some(PRINTER),
        ports: listed(&["tcp/631"]),
    });
    assert!(
        camera.allows(iot, PRINTER, PRINTER, port("tcp/631")),
        "the second reach"
    );
    assert!(
        !camera.allows(iot, PRINTER, PRINTER, port("tcp/8080")),
        "not the first's port"
    );
    assert!(camera.reaches(iot, PRINTER, PRINTER));
}

#[test]
fn a_host_s_reach_admits_nothing_another_device_says_of_it() {
    // Technique: error guessing -- another client of the network speaking
    // for the host: announcing its address and ports, as a device that
    // wants the host's clients is free to. Oracle: decision 0284 (review
    // finding 2) -- a reach of one host admits only what the host says of
    // itself; the route's reach, which names no host, admits any device.
    let table = routed();
    let lan = table.network(LAN).expect("declared");
    let nas = &table.pairs[1];
    assert!(!nas.allows(lan, LAPTOP, NAS, port("udp/9")), "spoken for");
    assert!(!nas.reaches(lan, LAPTOP, NAS), "spoken for");
    assert!(nas.allows(lan, NAS, NAS, port("udp/9")), "said by itself");
}

#[test]
fn the_hosts_of_a_pair_are_each_named_once_in_order() {
    // Technique: partition of a pair's reaches -- none naming a host, one,
    // a host named by two reaches, hosts out of order. Oracle: `hosts`'
    // contract: where the questions asked within a network go by unicast,
    // each once.
    let table = routed();
    assert_eq!(table.pairs[0].hosts(), Vec::<Ipv4Addr>::new(), "a route's");
    assert_eq!(table.pairs[1].hosts(), [NAS]);
    let mut camera = table.pairs[2].clone();
    camera.reach.push(Reach {
        host: Some(PRINTER),
        ports: listed(&["tcp/631"]),
    });
    camera.reach.push(Reach {
        host: Some(CAMERA),
        ports: listed(&["tcp/80"]),
    });
    let mut expected = vec![CAMERA, PRINTER];
    expected.sort_unstable();
    assert_eq!(camera.hosts(), expected);
}

#[test]
fn a_table_finds_its_networks_pairs_and_own_addresses() {
    // Technique: partition (a network declared and not; a network that
    // announces, that listens, that does neither; the router's addresses
    // on each network and a client's). Oracle: the table's documented
    // meaning -- a pair's announcer has it among its listeners, its
    // listener among its announcers, and every network's address is the
    // machine's own.
    let table = routed();
    assert_eq!(
        table.network(IOT).map(|found| found.address),
        Some(IOT_ROUTER)
    );
    assert!(table.network("wan").is_none());
    let listeners = |name: &str| -> Vec<String> {
        table
            .listeners_of(name)
            .map(|pair| pair.listener.clone())
            .collect()
    };
    let announcers = |name: &str| -> Vec<String> {
        table
            .announcers_of(name)
            .map(|pair| pair.announcer.clone())
            .collect()
    };
    assert_eq!(listeners(IOT), [LAN, GUEST]);
    assert_eq!(listeners(LAN), [LAN]);
    assert!(listeners(GUEST).is_empty(), "nothing goes from the guests");
    assert_eq!(announcers(LAN), [IOT, LAN]);
    assert_eq!(announcers(GUEST), [IOT]);
    assert!(announcers(IOT).is_empty(), "nothing goes into the devices");
    for own in [LAN_ROUTER, IOT_ROUTER, GUEST_ROUTER] {
        assert!(table.is_own(own), "{own}");
    }
    assert!(!table.is_own(PRINTER));
}

/// A table that holds together: three networks of generated names and
/// prefixes, each its own 10.x/8 block's first address; any of the nine
/// pairs between them, each of one to three reaches, a host drawn among the
/// announcer's client addresses -- always one within a network -- and
/// every port or a set of them.
fn a_coherent_table() -> impl Strategy<Value = Table> {
    let name = "[a-z][a-z0-9._-]{0,13}";
    let ports = prop_oneof![
        Just(Ports::Every),
        btree_set(
            (
                prop_oneof![Just(Transport::Tcp), Just(Transport::Udp)],
                1..=u16::MAX
            )
                .prop_map(|(transport, number)| Port { transport, number }),
            1..4
        )
        .prop_map(Ports::Listed),
    ];
    let reach = (any::<bool>(), any::<u32>(), ports);
    (
        1..=u16::MAX,
        [name, name, name],
        [8_u8..=30, 8_u8..=30, 8_u8..=30],
        vec(any::<bool>(), 9),
        vec(vec(reach, 1..=3), 9),
    )
        .prop_filter("a search port the reflector takes", |(port, ..)| {
            !matches!(port, 1_900 | 5_353)
        })
        .prop_map(|(search_port, names, prefixes, chosen, reaches)| {
            let networks: Vec<Network> = (0_u8..3)
                .map(|index| {
                    let slot = usize::from(index);
                    // An index after the generated name keeps the three apart.
                    network(
                        &format!("{}{index}", names[slot]),
                        Ipv4Addr::new(10 + index, 0, 0, 1),
                        prefixes[slot],
                    )
                })
                .collect();
            let mut pairs = Vec::new();
            for (slot, reaches) in reaches.into_iter().enumerate() {
                if !chosen[slot] {
                    continue;
                }
                let (from, to) = (&networks[slot / 3], &networks[slot % 3]);
                let reach = reaches
                    .into_iter()
                    .map(|(hosted, drawn, ports)| {
                        // The client addresses are the host parts 2 to
                        // all-ones less one: 1 is the router's.
                        let host_bits = u32::MAX >> from.prefix;
                        let host =
                            (u32::from(from.address) & !host_bits) | (2 + drawn % (host_bits - 2));
                        Reach {
                            host: (hosted || from.name == to.name).then_some(Ipv4Addr::from(host)),
                            ports,
                        }
                    })
                    .collect();
                pairs.push(Pair {
                    announcer: from.name.to_string(),
                    listener: to.name.to_string(),
                    reach,
                });
            }
            Table {
                search_port,
                networks,
                pairs,
            }
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn generated_reflector_tables_read_back_as_written(table in a_coherent_table()) {
        // Technique: property (generated coherent tables). Oracle: the
        // round trip -- what the writer writes, `read` reads as the same
        // table, and writing it again writes the same text.
        let text = table.json();
        match table::read(text.as_bytes()) {
            Ok(read) => {
                prop_assert_eq!(read.json(), text);
                prop_assert_eq!(read, table);
            }
            Err(error) => prop_assert!(false, "{}", atomos_error::said(&error)),
        }
    }

    #[test]
    fn reflector_table_reading_refuses_or_rereads_any_bytes(input in vec(any::<u8>(), 0..512)) {
        // Technique: property (any bytes). Oracle: §5d rule 17 -- a reader
        // reads or refuses, never panics -- and the round trip of what it
        // reads.
        if let Ok(read) = table::read(&input) {
            prop_assert_eq!(table::read(read.json().as_bytes()).ok(), Some(read));
        }
    }
}

#[test]
fn listed_ports_hold_their_members_alone() {
    // Technique: partition (a member, a number of the other transport, a
    // number not listed; every port). Oracle: the documented meaning of
    // `Ports` -- every TCP and UDP port, or the listed ones.
    let ports = listed(&["tcp/631", "udp/5353"]);
    assert!(ports.hold(port("tcp/631")));
    assert!(ports.hold(port("udp/5353")));
    assert!(!ports.hold(port("udp/631")));
    assert!(!ports.hold(port("tcp/632")));
    assert!(Ports::Every.hold(port("udp/1")));
    assert_eq!(
        listed(&["udp/1", "tcp/2"]),
        Ports::Listed(BTreeSet::from([port("tcp/2"), port("udp/1")])),
        "a set, whatever the order written"
    );
}

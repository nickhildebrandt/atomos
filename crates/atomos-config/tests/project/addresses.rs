// SPDX-License-Identifier: Apache-2.0

//! A single machine's address, derived from its name in the range outside
//! the run its provider hands out.

use atomos_config::error::Error;

use super::{KIOSK, ROUTER, SERVER, TUNNEL_END, TUNNELLED, assembled, office, on_lan, refused};
use crate::common::projects::named;

/// A single machine on `lan` that writes no address there.
const NAMED: &str = "networks:\n  - network: lan\n    role: consumer\n";

/// A project whose router `gw` provides `lan` -- 192.168.10.0/24, handing
/// out .100 to .200 -- beside `lab`, which nobody in it provides, and the
/// single machines `machines` after it, each with its file: entered from
/// line 20 on, two lines each.
fn on_a_provided_lan(
    machines: &[(&str, &str)],
) -> Result<Vec<atomos_config::schema::Config>, Error> {
    let source = "\
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: uplink
    internet: exposed
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    dhcp: 192.168.10.100-192.168.10.200
  - name: lab
    range: 10.0.0.0/24
    vlan: 30
    internet: none
machines:
  - name: gw
    instances: one
"
    .to_owned()
        + &single_machines(machines.iter().map(|(name, _)| *name));
    let files: Vec<&str> = std::iter::once(ROUTER)
        .chain(machines.iter().map(|(_, file)| *file))
        .collect();
    assembled(&source, &files)
}

/// A project's entries of the single machines `names`, two lines each.
fn single_machines<'a>(names: impl Iterator<Item = &'a str>) -> String {
    names
        .flat_map(|name| ["  - name: ", name, "\n    instances: one\n"])
        .collect()
}

/// Its address on `lan`, as assembled.
fn on_lan_at(machine: &atomos_config::schema::Config) -> String {
    machine
        .networks
        .iter()
        .find(|network| network.name.value == "lan")
        .map(|network| network.address.value.to_string())
        .expect("on lan")
}

/// The decision of `machine` about its address from its name.
fn address_decided(machine: &atomos_config::schema::Config) -> atomos_config::decisions::Decision {
    atomos_config::decisions::derive(machine)
        .into_iter()
        .find(|decision| decision.about == "address")
        .expect("its address decided")
}

#[test]
fn a_single_machine_s_address_is_derived_from_its_name_in_the_range_outside_the_run() {
    let machines = on_a_provided_lan(&[
        ("files", &on_lan("192.168.10.5")),
        ("desk", NAMED),
        ("lamp", NAMED),
    ])
    .expect("the office assembles");
    // The first eight bytes of each name's SHA-256 among the range's 153
    // hosts outside the run: above it, and below it.
    assert_eq!(on_lan_at(named(&machines, "desk")), "192.168.10.252/24");
    assert_eq!(on_lan_at(named(&machines, "lamp")), "192.168.10.77/24");
    for name in ["desk", "lamp"] {
        let address = on_lan_at(named(&machines, name));
        let host: u8 = address
            .trim_start_matches("192.168.10.")
            .trim_end_matches("/24")
            .parse()
            .expect("a host of lan");
        assert!(!(100..=200).contains(&host), "{address} is handed out");
        assert!(![0, 1, 5, 255].contains(&host), "{address} is held");
    }
    // Said of the machine's entry in the project file, whose name it is.
    let desk = named(&machines, "desk");
    assert!(desk.from_the_project.iter().any(|owned| {
        owned.field == "networks.address" && owned.written == "machines.name" && owned.at.line == 22
    }));
    // A machine that writes its address derives none.
    assert!(
        named(&machines, "files")
            .networks
            .iter()
            .all(|network| network.from_the_name.is_none())
    );
    // The build says it.
    let decided = address_decided(desk);
    assert_eq!(decided.decided, "192.168.10.252 on lan, from its name");
    assert_eq!(
        decided.because,
        "desk writes no address on lan, which gw provides: one is derived from its name, among \
         the range's hosts outside the run handed out, and its provider's resolver answers the \
         name with it"
    );
}

#[test]
fn a_derived_address_stays_when_an_unrelated_machine_is_added_or_the_order_changes() {
    let alone =
        on_a_provided_lan(&[("desk", NAMED), ("printer", NAMED)]).expect("the office assembles");
    let again =
        on_a_provided_lan(&[("desk", NAMED), ("printer", NAMED)]).expect("the office assembles");
    // Another machine on lan at an address of its own, another whose name
    // leads elsewhere, one on another network, and the entries in another
    // order.
    let among_more = on_a_provided_lan(&[
        ("nas", NAMED),
        ("printer", NAMED),
        ("files", &on_lan("192.168.10.5")),
        (
            "probe",
            "networks:\n  - network: lab\n    role: consumer\n    address: 10.0.0.9\n",
        ),
        ("desk", NAMED),
    ])
    .expect("the office assembles");
    for name in ["desk", "printer"] {
        let address = on_lan_at(named(&alone, name));
        assert_eq!(on_lan_at(named(&again, name)), address, "{name}");
        assert_eq!(on_lan_at(named(&among_more, name)), address, "{name}");
    }
    assert_eq!(on_lan_at(named(&alone, "printer")), "192.168.10.238/24");
    assert_eq!(on_lan_at(named(&among_more, "nas")), "192.168.10.8/24");
}

#[test]
fn two_names_that_lead_to_one_host_take_the_next_and_the_build_says_which() {
    // `kiosk` and `log` both lead to 192.168.10.216: `kiosk` sorts first and
    // holds it, whichever file is entered first.
    for machines in [
        [("log", NAMED), ("kiosk", NAMED)],
        [("kiosk", NAMED), ("log", NAMED)],
    ] {
        let machines = on_a_provided_lan(&machines).expect("the office assembles");
        assert_eq!(on_lan_at(named(&machines, "kiosk")), "192.168.10.216/24");
        assert_eq!(on_lan_at(named(&machines, "log")), "192.168.10.217/24");
        assert!(
            !address_decided(named(&machines, "kiosk"))
                .because
                .contains("leads to")
        );
        let moved = address_decided(named(&machines, "log"));
        assert_eq!(moved.decided, "192.168.10.217 on lan, from its name");
        assert!(
            moved.because.ends_with(
                "; its name leads to 192.168.10.216, the address derived from the name kiosk, \
                 which sorts first, and it takes the next free host"
            ),
            "{}",
            moved.because
        );
    }
    // A host another machine writes is passed the same way, and said.
    let machines = on_a_provided_lan(&[
        ("files", &on_lan("192.168.10.216")),
        ("kiosk", NAMED),
        ("log", NAMED),
    ])
    .expect("the office assembles");
    assert_eq!(on_lan_at(named(&machines, "kiosk")), "192.168.10.217/24");
    assert_eq!(on_lan_at(named(&machines, "log")), "192.168.10.218/24");
    let moved = address_decided(named(&machines, "kiosk"));
    assert!(
        moved.because.contains(
            "its name leads to 192.168.10.216, the address the machine files writes, and it \
             takes the next free host"
        ),
        "{}",
        moved.because
    );
}

#[test]
fn a_range_with_no_host_left_for_a_name_is_refused() {
    let source = |names: &[&str]| {
        "\
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: uplink
    internet: exposed
  - name: lan
    range: 10.0.0.0/30
    vlan: 10
machines:
  - name: gw
    instances: one
"
        .to_owned()
            + &single_machines(names.iter().copied())
    };
    // A /30 has two hosts: the provider's, the first, and one more.
    let one = assembled(&source(&["alpha"]), &[ROUTER, NAMED]).expect("one host is left");
    assert_eq!(on_lan_at(&one[1]), "10.0.0.2/30");
    let refused = refused(assembled(
        &source(&["beta", "alpha"]),
        &[ROUTER, NAMED, NAMED],
    ));
    assert_eq!(refused.path, "atomos.project.yaml");
    assert_eq!(
        (refused.field.as_str(), refused.location.line),
        ("networks.range", 10)
    );
    // The names in their order: `alpha` holds the host, `beta` finds none.
    assert_eq!(
        refused.problem,
        "no host of \"lan\" left for beta's address"
    );
    assert!(refused.remedy.contains("a wider range"), "{refused}");
}

#[test]
fn a_class_on_a_provided_network_is_still_handed_its_address_by_dhcp() {
    let machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", KIOSK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    // The same file: the single machine's address derived, the class's
    // handed out.
    assert_eq!(on_lan_at(&machines[2]), "192.168.10.252/24");
    assert_eq!(on_lan_at(&machines[3]), "dhcp");
    assert!(
        machines[3]
            .networks
            .iter()
            .all(|network| network.from_the_name.is_none())
    );
    // Its address is decided as handed out, never from its name (D8).
    let decided: Vec<String> = atomos_config::decisions::derive(&machines[3])
        .into_iter()
        .filter(|decision| decision.about == "address")
        .map(|decision| decision.decided)
        .collect();
    assert_eq!(decided, ["asked of lan's DHCP server"]);
}

#[test]
fn a_machine_s_own_address_is_its_host_alone_and_none_where_dhcp_hands_it_out() {
    // Verifies: REQ-SEC-236
    // Class: C.
    // Technique: equivalence partitioning, an address the machine holds and
    // one handed out (oracle: the assembled address above, 192.168.10.252/24
    // and dhcp; RFC 4632's prefix length is the part after the slash).
    let machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", KIOSK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    let own = |machine: &atomos_config::schema::Config| {
        machine
            .networks
            .iter()
            .find(|network| network.name.value == "lan")
            .and_then(atomos_config::schema::networks::Network::own_address)
    };
    assert_eq!(own(&machines[2]).as_deref(), Some("192.168.10.252"));
    assert_eq!(own(&machines[3]), None);
}

#[test]
fn an_absent_address_on_a_network_nobody_provides_is_taken_by_dhcp() {
    // Nothing derives one there, and DHCP is what a machine on somebody
    // else's network does: the default, which nobody writes.
    let machines = on_a_provided_lan(&[("probe", "networks:\n  - network: lab\n")])
        .expect("the office assembles");
    let lab = named(&machines, "probe")
        .networks
        .iter()
        .find(|network| network.name.value == "lab")
        .expect("probe is on lab");
    assert_eq!(
        lab.address.value,
        atomos_config::schema::networks::Addressing::Dhcp
    );
    assert!(!lab.written_address());
}

#[test]
fn the_provider_answers_a_derived_address_by_the_machine_s_name() {
    let machines = on_a_provided_lan(&[("files", &on_lan("192.168.10.5")), ("desk", NAMED)])
        .expect("the office assembles");
    let gw = named(&machines, "gw");
    let lan = gw
        .networks
        .iter()
        .find(|network| network.name.value == "lan")
        .expect("gw runs lan");
    let told: Vec<(&str, Option<&str>)> = lan
        .neighbours
        .iter()
        .map(|neighbour| (neighbour.name.as_str(), neighbour.address()))
        .collect();
    assert_eq!(
        told,
        [
            ("files", Some("192.168.10.5")),
            ("desk", Some("192.168.10.252"))
        ]
    );
    // Its resolver answers the name, and the claim is that it does.
    let names = atomos_config::decisions::derive(gw)
        .into_iter()
        .find(|decision| decision.about == "names")
        .expect("the names decided");
    assert_eq!(
        names.decided,
        "on lan: files as 192.168.10.5; desk as 192.168.10.252"
    );
    assert!(
        atomos_config::expectations::derive(gw)
            .iter()
            .any(|claim| claim.id == "networks:answers/lan/desk")
    );
    // And the machine is told whose resolver that is.
    let desk = named(&machines, "desk");
    assert_eq!(
        desk.networks[0]
            .named_by
            .as_ref()
            .and_then(|by| by.resolver.as_deref()),
        Some("192.168.10.1")
    );
}

#[test]
fn a_name_passes_a_tunnel_s_peer_s_address_and_leaves_an_unreadable_one_to_its_check() {
    // `files` leads to 10.99.0.14 on `vpn`, a /24 with no run handed out.
    let files = "networks:\n  - network: vpn\n    role: consumer\n";
    let at_the_peer = TUNNELLED.replace("address: 10.99.0.2", "address: 10.99.0.14");
    let machines = assembled(&at_the_peer, &[TUNNEL_END, files]).expect("the office assembles");
    assert_eq!(
        machines[1].networks[0].address.value.to_string(),
        "10.99.0.15/24"
    );
    let moved = address_decided(&machines[1]);
    assert!(
        moved.because.ends_with(
            "; its name leads to 10.99.0.14, the WireGuard peer sensor-hall's address, and it \
             takes the next free host"
        ),
        "{}",
        moved.because
    );
    // A peer's address that is none holds no host: the name is not moved
    // by it, and the peer's own check refuses it at its line.
    let unreadable = TUNNELLED.replace("address: 10.99.0.2", "address: 10.99.0.x");
    let Err(error) = assembled(&unreadable, &[TUNNEL_END, files]) else {
        panic!("a peer's address that is none");
    };
    let said = error.to_string();
    assert!(said.contains("atomos.project.yaml"), "{said}");
    assert!(said.contains("networks.wireguard.peers.address"), "{said}");
}

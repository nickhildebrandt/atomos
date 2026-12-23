// SPDX-License-Identifier: Apache-2.0

//! `WireGuard` against the networks, the ways out and the wires beside it.

use atomos_config::openings::received_on;
use atomos_config::schema::networks::Interface;
use indoc::indoc;

use super::accepts_on;
use crate::common::projects::on;
use crate::common::refusals::expect_contradiction_on;

/// A project with an office network whose clients the laptop joins, and a
/// network of the VPN's own for the phone (Q-132).
const PROJECT: &str = indoc! {"
    domain: home.arpa
    networks:
      - name: uplink
        internet: exposed
      - name: office
        range: 192.168.10.0/24
        vlan: 10
        dhcp: 192.168.10.100-192.168.10.200
        wireguard:
          peers:
            - name: branch-office
              address: 192.168.10.201
              key: generate
      - name: vpn
        range: 10.99.0.0/24
        wireguard:
          port: 51821
          peers:
            - name: sensor-hall
              address: 10.99.0.2
              key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
"};

/// The gateway that runs both, and the tunnels to them.
const GATEWAY: &str = indoc! {"
    networks:
      - network: uplink
      - network: office
        role: provider
      - network: vpn
        role: provider
    dns:
      upstream: [9.9.9.9, 149.112.112.112]
    users:
      - name: nick
        service: false
"};

/// The gateway, its vault opened by a passphrase.
const VAULTED: &str = indoc! {"
    networks:
      - network: uplink
      - network: office
        role: provider
      - network: vpn
        role: provider
    dns:
      upstream: [9.9.9.9, 149.112.112.112]
    users:
      - name: nick
        service: false
    vault:
      unlock: passphrase
"};

/// The branch office's key, written.
const WRITTEN: &str = "key: +/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=";

fn project_replacing(old: &str, new: &str) -> String {
    assert_eq!(PROJECT.matches(old).count(), 1, "{old}");
    PROJECT.replace(old, new)
}

#[test]
fn a_generated_peer_needs_a_file_that_says_where_it_reaches_the_machine() {
    // Q-158: the device's file names the machine by the instance's domain,
    // else by the public network's fixed address -- and with neither, the
    // file would lead nowhere, which is refused at the peer's key. A domain
    // set aside for inside, `home.arpa`, is no way in from the internet.
    let nowhere = expect_contradiction_on(PROJECT, VAULTED);
    assert_eq!(nowhere.path, "atomos.project.yaml");
    assert_eq!(nowhere.primary.field, "networks.wireguard.peers.key");
    assert_eq!(nowhere.primary.location.line, 13);
    assert!(
        nowhere.problem.contains("\"branch-office\" on \"office\""),
        "{nowhere:?}"
    );
    assert_eq!(nowhere.related[0].field, "domain");
    for option in [
        "`domain` a public one",
        "`dyndns`",
        "fixed address",
        "public key",
    ] {
        assert!(
            nowhere.remedy.contains(option),
            "{option}: {}",
            nowhere.remedy
        );
    }
    // A public domain, or a fixed address on the public network: built.
    accepts_on(
        &project_replacing("domain: home.arpa\n", "domain: office.example.com\n"),
        VAULTED,
    );
    accepts_on(
        PROJECT,
        &VAULTED.replace(
            "  - network: uplink\n",
            "  - network: uplink\n    address: 203.0.113.7/24\n    gateway: 203.0.113.1\n",
        ),
    );
    // And no domain at all is refused before, at the network it serves
    // (Q-278).
    let unnamed = expect_contradiction_on(&project_replacing("domain: home.arpa\n", ""), VAULTED);
    assert_eq!(unnamed.primary.field, "networks.role");
    // Its peers' keys written, both are built without a way in: the network
    // with a wire the branch office joins, and the sensor's network of its
    // own -- its server key in the vault, which says how it opens.
    let written = project_replacing("key: generate", WRITTEN);
    accepts_on(&written, VAULTED);
    // Without saying how the vault its server key is in opens: refused at
    // the tunnel that needs it (Q-405).
    let unsaid = expect_contradiction_on(&written, GATEWAY);
    assert!(
        unsaid.problem.contains("nothing says how the vault opens"),
        "{unsaid:?}"
    );
    assert_eq!(unsaid.primary.field, "networks.name");
}

#[test]
fn a_whole_tunnel_needs_the_machine_as_its_way_out() {
    // Q-197: a device that sends everything through the tunnel is routed to
    // the public network by a route for its network, or it would reach
    // nothing.
    let whole = project_replacing("key: generate", WRITTEN).replace(
        "key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
        "key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n          tunnel: full\n",
    );
    let nowhere = expect_contradiction_on(&whole, VAULTED);
    assert_eq!(nowhere.primary.field, "networks.wireguard.peers.tunnel");
    assert!(
        nowhere.problem.contains("from \"vpn\" to uplink"),
        "{}",
        nowhere.problem
    );
    // With no public network, the access itself is refused first: nothing
    // is reached from outside.
    let private = expect_contradiction_on(
        &whole.replace("internet: exposed", "internet: none"),
        VAULTED,
    );
    assert_eq!(private.primary.field, "networks.name");
    assert!(
        private
            .problem
            .contains("the internet reaches into no network"),
        "{}",
        private.problem
    );
    let routed = |route: &str| format!("{VAULTED}firewall:\n{route}");
    accepts_on(
        &whole,
        &routed("  routes:\n    - from: vpn\n      to: uplink\n"),
    );
    // Said as anything else, refused, naming the two it may be.
    let sideways = on(&whole.replace("tunnel: full", "tunnel: sideways"), VAULTED)
        .expect_err("refused")
        .to_string();
    assert!(sideways.contains("split, full"), "{sideways}");
}

#[test]
fn the_tunnel_beside_a_wire_is_the_one_its_access_makes() {
    // One access, to a network with a wire: its tunnel is beside that
    // network and no other.
    let project = project_replacing("key: generate", WRITTEN);
    let project = &project[..project.find("  - name: vpn\n").expect("the vpn")];
    let config = accepts_on(
        project,
        &VAULTED.replace("  - network: vpn\n    role: provider\n", ""),
    );
    let beside = |name: &str| {
        let network = config
            .networks
            .iter()
            .find(|network| network.name.value == name)
            .expect("declared");
        config.beside(network)
    };
    assert_eq!(beside("office"), Some("office-wg".to_owned()));
    assert_eq!(beside("uplink"), None);
    // The interfaces each network is on (roadmap M9.61): the wire's and,
    // beside it, the access's tunnel, whose peers are the network's clients
    // and carry no hardware address; a network without an access is on its
    // wire alone.
    let interface = |name: &str, wired: bool| Interface {
        name: name.to_owned(),
        wired,
    };
    assert_eq!(
        config.interfaces("office"),
        [interface("office", true), interface("office-wg", false)]
    );
    assert_eq!(config.interfaces("uplink"), [interface("uplink", true)]);
}

/// Requirement: REQ-UPDATE-223 -- the receiver listens on each interface
/// of each network `updates.reachable_from` names, the wire's and the
/// tunnel beside it where a `WireGuard` access joins the network, each
/// once. Technique: equivalence partitioning -- a network with an access,
/// named once and named twice (which coherence does not refuse). Oracle:
/// the requirement's text and Q-132 (an access's peers are the network's
/// clients, on the tunnel beside its wire).
#[test]
fn a_receiver_on_a_network_with_an_access_listens_on_its_wire_and_its_tunnel_once() {
    let project = project_replacing("key: generate", WRITTEN);
    let project = crate::common::administrators::admitted(
        &project[..project.find("  - name: vpn\n").expect("the vpn")],
    );
    let gateway = |named: &str| {
        format!(
            "{}updates:\n  reachable_from: [{named}]\n",
            VAULTED.replace("  - network: vpn\n    role: provider\n", "")
        )
    };
    for named in ["office", "office, office"] {
        let config = accepts_on(&project, &gateway(named));
        assert!(config.receives_pushes(), "{named}");
        assert_eq!(received_on(&config), ["office", "office-wg"], "{named}");
    }
}

/// Requirement: REQ-UPDATE-223 -- the receiver listens on each interface
/// of the networks `updates.reachable_from` names whenever it is there, and
/// its claim holds where one is not; that a named interface is missing on
/// a machine that should have it is told by the claim that it is up --
/// `networks:up/<network>` of the wire, `wireguard:up/<network>` of the
/// tunnel beside it -- so that a receiver that never listens cannot pass as
/// one whose interfaces are not there. Technique: one case of each kind of
/// interface the receiver is bound to, the wire's and the tunnel's, each
/// held to its claim of being up. Oracle: the requirement's text and the
/// derivation's own names of those claims.
#[test]
fn every_interface_the_receiver_is_bound_to_is_claimed_up() {
    let project = project_replacing("key: generate", WRITTEN);
    let project = crate::common::administrators::admitted(
        &project[..project.find("  - name: vpn\n").expect("the vpn")],
    );
    let config = accepts_on(
        &project,
        &format!(
            "{}updates:\n  reachable_from: [office]\n",
            VAULTED.replace("  - network: vpn\n    role: provider\n", "")
        ),
    );
    let claimed: Vec<String> = atomos_config::expectations::derive(&config)
        .into_iter()
        .map(|claim| claim.id)
        .collect();
    let mut bound = Vec::new();
    for network in config.pushed_from() {
        for interface in config.interfaces(network) {
            let up = if interface.wired {
                format!("networks:up/{network}")
            } else {
                format!("wireguard:up/{network}")
            };
            assert!(
                claimed.contains(&up),
                "{interface:?}: no {up} in {claimed:?}"
            );
            bound.push(interface.name);
        }
    }
    assert_eq!(bound, received_on(&config));
    assert_eq!(bound, ["office", "office-wg"]);
}

/// Requirement: REQ-UPDATE-223 -- as above, for a network dialled over
/// PPPoE: the receiver's interface there is the session's device, which
/// bears the network's name, and that it is missing is told by
/// `networks:pppoe_session/<network>` -- a PPPoE network has no
/// `networks:up` of its own. Technique: the one case of the kind. Oracle:
/// the derivation's names of the claims, and the session claim's own
/// device, its link held as a PPPoE session (`link-held`).
#[test]
fn a_receiver_on_a_pppoe_network_is_told_up_by_its_session() {
    let project = project_replacing("key: generate", WRITTEN);
    let project = crate::common::administrators::admitted(
        &project[..project.find("  - name: vpn\n").expect("the vpn")],
    );
    let dialled = VAULTED
        .replace("  - network: vpn\n    role: provider\n", "")
        .replace(
            "  - network: uplink\n",
            "  - network: uplink\n    pppoe:\n      username: ISP-user\n      password: \
             vault:pppoe-isp\n",
        );
    let config = accepts_on(
        &project,
        &format!("{dialled}updates:\n  reachable_from: [uplink]\n"),
    );
    assert_eq!(received_on(&config), ["uplink"]);
    let claims = atomos_config::expectations::derive(&config);
    let session = claims
        .iter()
        .find(|claim| claim.id == "networks:pppoe_session/uplink")
        .expect("the session claimed up");
    assert!(
        matches!(
            &session.check,
            atomos_test_world::claim::Check::LinkHeld {
                interface,
                layer: atomos_test_world::claim::LinkLayer::Session,
                ..
            } if interface == "uplink"
        ),
        "{:?}",
        session.check
    );
    assert!(
        claims.iter().all(|claim| claim.id != "networks:up/uplink"),
        "a PPPoE network has no networks:up of its own"
    );
}

#[test]
fn two_tunnels_beside_wires_are_two_interfaces() {
    // Fifteen characters for an interface's name: the tunnel beside a
    // network is its first twelve and -wg, and two networks alike that far
    // would be one interface.
    let named = |source: &str, first: &str, second: &str| {
        source
            .replace("name: office", &format!("name: {first}"))
            .replace("network: office", &format!("network: {first}"))
            .replace("name: vpn", &format!("name: {second}"))
            .replace("network: vpn", &format!("network: {second}"))
    };
    let alike = |first: &str, second: &str| {
        named(
            &project_replacing("key: generate", WRITTEN).replace(
                "range: 10.99.0.0/24\n",
                "range: 10.99.0.0/24\n    vlan: 11\n",
            ),
            first,
            second,
        )
    };
    let machine = |first: &str, second: &str| named(VAULTED, first, second);
    let one = expect_contradiction_on(
        &alike("headquarters1", "headquarters2"),
        &machine("headquarters1", "headquarters2"),
    );
    assert!(
        one.problem
            .contains("would both be the interface headquarters-wg"),
        "{one:?}"
    );
    assert_eq!(one.related.len(), 1, "both accesses named");
    accepts_on(
        &alike("headquarters", "branch-office"),
        &machine("headquarters", "branch-office"),
    );

    // A wire no access joins has no tunnel beside it, alike or not.
    accepts_on(
        &format!(
            "{}  - name: headquarters2\n    range: 192.168.12.0/24\n    vlan: 12\n",
            alike("headquarters1", "vpn")
        ),
        &machine("headquarters1", "vpn").replace(
            "dns:\n",
            "  - network: headquarters2\n    role: provider\ndns:\n",
        ),
    );
    // Nor has a network of the VPN's own: its interface is the tunnel, by
    // the network's whole name.
    accepts_on(
        &alike("headquarters1", "headquarters2")
            .replace("    vlan: 10\n", "")
            .replace("    vlan: 11\n", "")
            .replace("    dhcp: 192.168.10.100-192.168.10.200\n", ""),
        &machine("headquarters1", "headquarters2"),
    );
}

#[test]
fn a_tunnel_is_ended_by_its_network_s_provider() {
    // The peers become the network's clients, and only its provider hands
    // anything out or decides anything: a tunnel on a network this machine
    // only joins, and no machine of the project runs, ends nowhere.
    let theirs = expect_contradiction_on(
        &project_replacing(
            "    internet: exposed\n",
            "    internet: exposed\n    wireguard:\n      peers:\n        - name: laptop\n          \
             address: 192.0.2.7\n          key: generate\n",
        ),
        VAULTED,
    );
    assert_eq!(theirs.path, "atomos.project.yaml");
    assert!(
        theirs
            .problem
            .contains("\"uplink\" has a tunnel that no machine ends"),
        "{theirs:?}"
    );
    assert_eq!(theirs.primary.field, "networks.wireguard");
    assert_eq!(theirs.related[0].field, "networks.name");
}

#[test]
fn a_network_of_the_vpn_s_own_has_no_pool_and_no_socket() {
    let pooled = expect_contradiction_on(
        &project_replacing(
            "    range: 10.99.0.0/24\n",
            "    range: 10.99.0.0/24\n    dhcp: 10.99.0.100-10.99.0.200\n",
        ),
        GATEWAY,
    );
    assert!(
        pooled
            .problem
            .contains("a pool on a network no wire carries"),
        "{pooled:?}"
    );
    let wired = expect_contradiction_on(
        PROJECT,
        &GATEWAY.replace(
            "  - network: vpn\n    role: provider\n",
            "  - network: vpn\n    role: provider\n    socket: pci-0000:00:12.0\n    \
             tagged: false\n",
        ),
    );
    assert!(wired.problem.contains("a socket"), "{wired:?}");
    assert_eq!(
        (
            wired.related[0].file.as_deref(),
            wired.related[0].field.as_str()
        ),
        (Some("atomos.project.yaml"), "networks.name")
    );
}

#[test]
fn a_peer_sits_on_its_network_at_an_address_of_its_own() {
    for (address, said) in [
        ("192.168.11.5", "is not on"),
        ("192.168.10.1", "this machine's own address"),
        ("192.168.10.255", "broadcast address"),
        ("192.168.10.150", "in the pool"),
    ] {
        let refused = expect_contradiction_on(
            &project_replacing(
                "address: 192.168.10.201\n",
                &format!("address: {address}\n"),
            ),
            GATEWAY,
        );
        assert!(refused.problem.contains(said), "{address}: {refused:?}");
        assert_eq!(refused.primary.field, "networks.wireguard.peers.address");
    }
    let twice = expect_contradiction_on(
        &project_replacing(
            "          key: generate\n",
            "          key: generate\n        - name: camera-gate\n          \
             address: 192.168.10.201\n          key: generate\n",
        ),
        GATEWAY,
    );
    assert!(twice.problem.contains("two peers' address"), "{twice:?}");
}

/// Verifies: REQ-RESOURCE-22 (one access a port, as the overlap model
/// judges two ports declared alone). Technique: scenario. Oracle:
/// specification (an access binds its UDP port on every address).
#[test]
fn an_access_is_reached_over_the_exposed_network_on_a_port_of_its_own() {
    let shut_in = expect_contradiction_on(
        &project_replacing("internet: exposed", "internet: none"),
        GATEWAY,
    );
    assert!(
        shut_in
            .problem
            .contains("the internet reaches into no network"),
        "{shut_in:?}"
    );
    let shared = expect_contradiction_on(
        &project_replacing("    port: 51821\n", "    port: 51820\n"),
        GATEWAY,
    );
    assert!(
        shared.problem.contains(" both claim listen:inet:") && shared.problem.contains("udp/51820"),
        "{shared:?}"
    );
    assert_eq!(shared.related.len(), 1, "both accesses named");
}

/// Verifies: REQ-RESOURCE-50. Technique: scenario, an access moved onto
/// the port the machine's resolver answers on for the networks it serves.
/// Oracle: specification (decision 0276 point 6 and CD-F1 (a): two live,
/// exclusive claims on one socket are a contradiction, an error, whoever
/// holds the second -- here atomos's resolver).
#[test]
fn an_access_on_a_port_one_of_atomos_s_programs_answers_on_is_refused() {
    let taken = expect_contradiction_on(
        &project_replacing("    port: 51821\n", "    port: 53\n"),
        GATEWAY,
    );
    assert!(
        taken
            .problem
            .starts_with("the WireGuard access of vpn and "),
        "{taken:?}"
    );
    assert!(taken.problem.contains(" both claim listen:"), "{taken:?}");
    assert!(taken.problem.contains("udp/53"), "{taken:?}");
    assert!(taken.primary.field.ends_with("wireguard.port"), "{taken:?}");
}

/// Verifies: REQ-RESOURCE-50. Technique: scenario, a service of the
/// person's on the port an access answers on. Oracle: specification
/// (decision 0276 point 6: two live, exclusive claims on one socket are a
/// contradiction; REQ-RESOURCE-22: each binds its port on every address of
/// both families) -- refused at the service, the access's line named.
#[test]
fn a_service_on_the_port_an_access_answers_on_is_refused() {
    // The branch office's key written out, so that its device's file needs
    // no way in named.
    let taken = expect_contradiction_on(
        &project_replacing(
            "key: generate",
            "key: AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        ),
        &format!(
            "{GATEWAY}services:\n  - name: beacon\n    command: [/usr/bin/beacon]\n    \
             speaks: [udp/51821]\n    reachable_from: [office]\n"
        ),
    );
    assert!(
        taken.problem.contains("the service beacon")
            && taken.problem.contains("the WireGuard access of "),
        "{taken:?}"
    );
    assert!(taken.problem.contains("udp/51821"), "{taken:?}");
    assert_eq!(taken.related.len(), 1, "{taken:?}");
    // The access is the project's network: its name's line there.
    assert_eq!(
        (
            taken.related[0].file.as_deref(),
            taken.related[0].field.as_str()
        ),
        (Some("atomos.project.yaml"), "networks.name"),
        "{taken:?}"
    );
    assert!(
        taken.related[0]
            .note
            .contains("the WireGuard access into vpn"),
        "{taken:?}"
    );
}

/// Verifies: REQ-RESOURCE-49. Technique: scenario, an access beside two
/// services of the person's that contradict each other on a port of their
/// own. Oracle: specification (decision 0276 point 6: one finding per
/// root cause, said where its holders are) -- the access is passed, and
/// the second service is refused naming the first.
#[test]
fn an_access_beside_two_services_on_one_port_leaves_the_services_refused() {
    let taken = expect_contradiction_on(
        &project_replacing(
            "key: generate",
            "key: AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        ),
        &format!(
            "{GATEWAY}services:\n  - name: first\n    command: [/usr/bin/first]\n    \
             speaks: [tcp/7000]\n    reachable_from: [office]\n  - name: second\n    \
             command: [/usr/bin/second]\n    speaks: [tcp/7000]\n    reachable_from: [office]\n"
        ),
    );
    assert!(
        taken.problem.starts_with(
            "the service first and the service second both claim listen:inet:host:tcp/7000:[::]"
        ),
        "{taken:?}"
    );
    assert_eq!(taken.primary.note, "second answers on tcp/7000 in it");
}

/// Verifies: REQ-NET-846 (attack-r7-1 item 1) -- each access's tunnel and what it
/// carries, the one list its routes and the firewall's refusal elsewhere
/// are written from: a network of the VPN's own its network's prefix,
/// which holds its peers' addresses; a tunnel beside a wire each peer's
/// address alone, the wire's prefix being the wire's. Technique: partition
/// (beside a wire, a network of its own). Oracle: specification.
#[test]
fn each_access_s_tunnel_carries_its_network_or_its_peers_alone() {
    use atomos_config::schema::networks::Carried;

    let gateway = accepts_on(&project_replacing("key: generate", WRITTEN), VAULTED);
    let prefix = |written: &str| written.parse().expect("a prefix");
    assert_eq!(
        gateway.carried(),
        [
            Carried {
                interface: "office-wg".to_owned(),
                prefixes: vec![prefix("192.168.10.201/32")],
                beside: Vec::new(),
            },
            Carried {
                interface: "vpn".to_owned(),
                prefixes: vec![prefix("10.99.0.0/24")],
                beside: Vec::new(),
            },
        ]
    );
    assert_eq!(gateway.tunnels(), ["office-wg", "vpn"]);
    assert_eq!(
        Carried::of(&gateway.carried(), "vpn"),
        [prefix("10.99.0.0/24")]
    );
    assert!(
        Carried::of(&gateway.carried(), "office").is_empty(),
        "a wire is no tunnel"
    );
}

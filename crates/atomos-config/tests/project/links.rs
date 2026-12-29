// SPDX-License-Identifier: Apache-2.0

//! A link between sites, each end carrying its half and claiming its
//! tunnel.

use std::num::NonZeroU16;

use atomos_config::error::Error;
use atomos_test_world::claim::Argv;

use super::{
    BERLIN_DESK, LINKED, assembled, origin, project_file, router, said_as_a_default, two_sites_and,
    two_sites_project,
};

/// A project of two sites, each a router running its site's network, with
/// `links` at its end; `berlin` and `hamburg` the routers' files.
fn two_sites(
    links: &str,
    berlin: &str,
    hamburg: &str,
) -> Result<Vec<atomos_config::schema::Config>, Error> {
    two_sites_and("", links, berlin, hamburg)
}

#[test]
fn each_end_of_a_link_carries_its_half_and_the_other_end_is_its_peer() {
    use atomos_config::project::{LinkEnd, LinkPeer};

    let machines = two_sites(
        LINKED,
        &router("lan-ber", "uplink-ber", "dhcp"),
        &router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        ),
    )
    .expect("the sites assemble");
    // Berlin is reached nowhere: it dials Hamburg's fixed address and keeps
    // the way open; Hamburg answers what Berlin sends.
    assert_eq!(
        machines[0].links,
        [LinkEnd {
            name: "ber-ham".to_owned(),
            entered: atomos_config::error::Location {
                line: 31,
                column: 11
            },
            entry: "wireguard_ber-ham_gw-berlin".to_owned(),
            address: "192.168.10.1/32".to_owned(),
            port: atomos_port::Port::udp(51_820).number,
            port_at: None,
            sends: vec!["lan-ber".to_owned()],
            keepalive: true,
            peer: LinkPeer {
                name: "gw-hamburg".to_owned(),
                // Where `between` names it: the project file's line 32.
                named: atomos_config::error::Location {
                    line: 32,
                    column: 26
                },
                address: "192.168.20.1".to_owned(),
                endpoint: Some("198.51.100.20:51820".to_owned()),
                carries: vec!["192.168.20.0/24".to_owned()],
                key: None,
            },
        }]
    );
    let hamburg = &machines[1].links[0];
    assert_eq!(
        (
            hamburg.entry.as_str(),
            hamburg.address.as_str(),
            hamburg.keepalive,
            hamburg.peer.endpoint.as_deref(),
            hamburg.peer.carries.as_slice()
        ),
        (
            "wireguard_ber-ham_gw-hamburg",
            "192.168.20.1/32",
            false,
            None,
            ["192.168.10.0/24".to_owned()].as_slice()
        )
    );
    assert!(machines[2].links.is_empty(), "the desk is no end");
}

/// Q-274 as the oracle, the partition of a machine assembled without the
/// other end of its link -- some of the project's machines, not all: it
/// carries its end as the project alone says it, its key's vault entry and
/// its peer by name, and nothing only the other end's file says -- no
/// address on the tunnel, no networks it carries, nowhere it is reached.
#[test]
fn an_end_assembled_without_the_other_carries_what_the_project_says_of_it() {
    use atomos_config::project::{LinkEnd, LinkPeer};

    let berlin = router("lan-ber", "uplink-ber", "dhcp");
    let machines = atomos_config::recommended::assembled(
        atomos_config::project::FILE,
        &two_sites_project("", LINKED),
        &[("gw-berlin", "gw-berlin.atomos.yaml", berlin.as_str())],
    )
    .expect("Berlin assembles alone");
    assert_eq!(
        machines[0].links,
        [LinkEnd {
            name: "ber-ham".to_owned(),
            entered: atomos_config::error::Location {
                line: 31,
                column: 11
            },
            entry: "wireguard_ber-ham_gw-berlin".to_owned(),
            address: String::new(),
            port: atomos_port::Port::udp(51_820).number,
            port_at: None,
            sends: Vec::new(),
            keepalive: false,
            peer: LinkPeer {
                name: "gw-hamburg".to_owned(),
                named: atomos_config::error::Location {
                    line: 32,
                    column: 26
                },
                address: String::new(),
                endpoint: None,
                carries: Vec::new(),
                key: None,
            },
        }]
    );
}

/// Q-274 as the oracle, the partition of a machine at the end of two links
/// -- Berlin's router joined to Hamburg's and to Munich's: it carries a half
/// of each, in the project's order, each with its own peer and port, and
/// each other end the half of its own link alone.
#[test]
fn an_end_of_two_links_carries_a_half_of_each() {
    let project = "\
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
  - name: hamburg
    timezone: Europe/Berlin
  - name: munich
    timezone: Europe/Berlin
networks:
  - name: uplink-ber
    internet: exposed
  - name: uplink-ham
    internet: exposed
  - name: uplink-muc
    internet: exposed
  - name: lan-ber
    range: 192.168.10.0/24
    vlan: 10
  - name: lan-ham
    range: 192.168.20.0/24
    vlan: 20
  - name: lan-muc
    range: 192.168.30.0/24
    vlan: 30
machines:
  - name: gw-berlin
    site: berlin
    instances: one
  - name: gw-hamburg
    site: hamburg
    instances: one
  - name: gw-munich
    site: munich
    instances: one
links:
  - name: ber-ham
    between: [gw-berlin, gw-hamburg]
  - name: ber-muc
    between: [gw-berlin, gw-munich]
    port: 51821
";
    let berlin = router(
        "lan-ber",
        "uplink-ber",
        "198.51.100.10/24\n    gateway: 198.51.100.1",
    );
    let hamburg = router("lan-ham", "uplink-ham", "dhcp");
    let munich = router("lan-muc", "uplink-muc", "dhcp");
    let machines = assembled(
        project,
        &[berlin.as_str(), hamburg.as_str(), munich.as_str()],
    )
    .expect("the sites assemble");
    let halves = |machine: &atomos_config::schema::Config| -> Vec<(String, String, u16, String)> {
        machine
            .links
            .iter()
            .map(|end| {
                (
                    end.name.clone(),
                    end.peer.name.clone(),
                    end.port.get(),
                    end.peer.address.clone(),
                )
            })
            .collect()
    };
    let half = |link: &str, peer: &str, port: u16, address: &str| {
        (link.to_owned(), peer.to_owned(), port, address.to_owned())
    };
    assert_eq!(
        halves(&machines[0]),
        [
            half("ber-ham", "gw-hamburg", 51_820, "192.168.20.1"),
            half("ber-muc", "gw-munich", 51_821, "192.168.30.1"),
        ]
    );
    assert_eq!(
        halves(&machines[1]),
        [half("ber-ham", "gw-berlin", 51_820, "192.168.10.1")]
    );
    assert_eq!(
        halves(&machines[2]),
        [half("ber-muc", "gw-berlin", 51_821, "192.168.10.1")]
    );
}

#[test]
fn an_end_with_no_fixed_address_is_dialled_at_the_domain_its_dyndns_keeps() {
    // Hamburg's provider hands it its address, and `dyndns` keeps the
    // instance's public domain pointing at it: Berlin dials that name.
    let machines = two_sites(
        LINKED,
        &router("lan-ber", "uplink-ber", "dhcp"),
        &format!(
            "{}dyndns:\n  rfc2136: ns1.example.net\n  key_name: office-update.example.net\n  \
             key: vault:tsig\n",
            router("lan-ham", "uplink-ham", "dhcp")
        ),
    )
    .expect("the sites assemble");
    assert_eq!(
        machines[0].links[0].peer.endpoint.as_deref(),
        Some("office.example.com:51820")
    );
    // Hamburg dials nobody: Berlin keeps no name of its own pointing at it.
    assert_eq!(machines[1].links[0].peer.endpoint, None);
}

#[test]
fn each_end_of_a_link_claims_its_tunnel_and_that_it_carries_the_other_site() {
    use atomos_test_world::claim::Check;

    let machines = two_sites(
        LINKED,
        &router("lan-ber", "uplink-ber", "dhcp"),
        &router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        ),
    )
    .expect("the sites assemble");
    let claims = atomos_config::expectations::derive(&machines[0]);
    let ids: Vec<&str> = claims
        .iter()
        .filter(|claim| claim.id.starts_with("links:"))
        .map(|claim| claim.id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "links:listens/ber-ham",
            "links:keyed/ber-ham",
            "links:peer/ber-ham",
            "links:routed/ber-ham",
            "links:carries/ber-ham",
        ]
    );
    // Its reverse path is the firewall's to filter loosely, and to claim.
    assert!(
        claims
            .iter()
            .any(|claim| claim.id == "firewall:reverse_path/ber-ham")
    );
    let carries = claims
        .iter()
        .find(|claim| claim.id == "links:carries/ber-ham")
        .expect("the claim");
    // From this end's address there to the other end's, said of the link's
    // line in the project file.
    assert_eq!(
        carries.check,
        Check::CommandSucceeds {
            argv: Argv::from([
                "ping",
                "-c",
                "1",
                "-W",
                "3",
                "-I",
                "192.168.10.1",
                "192.168.20.1"
            ])
        }
    );
    assert_eq!(
        (
            carries.origin.file(),
            carries.origin.field(),
            carries.origin.line()
        ),
        ("atomos.project.yaml: ".to_owned(), "links.name", Some(31))
    );
    // And the key the end's vault is to hold, of the same line.
    assert!(
        claims
            .iter()
            .any(|claim| claim.id == "vault:holds/wireguard_ber-ham_gw-berlin"),
        "{:?}",
        claims.iter().map(|claim| &claim.id).collect::<Vec<_>>()
    );
    // The tunnel is moved for a moment to a port nothing else of the
    // machine's answers on: past an access's -- `lan-ber`'s devices' tunnel
    // at 51821 -- the next free one.
    let accessed = two_sites_and(
        "    wireguard:\n      port: 51821\n      peers:\n        - name: phone\n          \
         address: 192.168.10.50\n          key: generate\n",
        LINKED,
        &router("lan-ber", "uplink-ber", "dhcp"),
        &router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        ),
    )
    .expect("the sites assemble");
    let claims = atomos_config::expectations::derive(&accessed[0]);
    let listens = claims
        .iter()
        .find(|claim| claim.id == "links:listens/ber-ham")
        .expect("the claim");
    assert_eq!(
        listens.check,
        atomos_test_world::claim::Check::WireguardListens {
            device: "ber-ham".to_owned(),
            port: NonZeroU16::new(51820).expect("a port"),
            another: NonZeroU16::new(51822).expect("a port"),
        }
    );
    assert_eq!(
        listens.breaker,
        atomos_config::expectations::Breaker::OfItsKind
    );
}

#[test]
fn a_link_s_port_and_its_other_end_are_claimed_of_their_own_lines() {
    let sites = |links: &str| {
        two_sites(
            links,
            &router("lan-ber", "uplink-ber", "dhcp"),
            &router(
                "lan-ham",
                "uplink-ham",
                "198.51.100.20/24\n    gateway: 198.51.100.1",
            ),
        )
        .expect("the sites assemble")
    };
    let claims = atomos_config::expectations::derive(&sites(LINKED)[0]);
    // The other end let in and routed to, of where `between` names it; the
    // port, of the link's `port` -- written nowhere, so WireGuard's own.
    for id in ["links:peer/ber-ham", "links:routed/ber-ham"] {
        assert_eq!(
            origin(&claims, id),
            project_file("links.between", Some(32)),
            "{id}"
        );
    }
    assert_eq!(
        origin(&claims, "links:listens/ber-ham"),
        said_as_a_default("links.port")
    );
    // Written, the port is said of its line, on both ends.
    let ported = sites(&format!("{LINKED}    port: 51900\n"));
    for machine in &ported[..2] {
        assert_eq!(
            origin(
                &atomos_config::expectations::derive(machine),
                "links:listens/ber-ham"
            ),
            project_file("links.port", Some(33)),
            "{}",
            machine.name.value
        );
    }
}

#[test]
fn a_link_is_refused_at_its_line_where_it_cannot_be_one() {
    let (berlin, hamburg) = (
        router("lan-ber", "uplink-ber", "dhcp"),
        router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        ),
    );
    let refused = |links: &str, berlin: &str, hamburg: &str| {
        let said = two_sites(links, berlin, hamburg)
            .expect_err("refused")
            .to_string();
        assert!(said.contains("atomos.project.yaml"), "{said}");
        said
    };
    for (links, said) in [
        (
            "links:\n  - name: ber-ham\n    between: [gw-berlin]\n",
            "a link that is not between two",
        ),
        (
            "links:\n  - name: ber-ham\n    between: [gw-berlin, gw-munich]\n",
            "a machine the project does not have",
        ),
        (
            "links:\n  - name: ber-ham\n    between: [gw-berlin, desk]\n",
            "a class at the end of a link",
        ),
        (
            "links:\n  - name: ber-ham\n    between: [gw-berlin, gw-berlin]\n",
            "a machine linked to itself",
        ),
        (
            "links:\n  - name: ber-ham\n    between: [gw-berlin, gw-hamburg]\n  - name: \
             ham-ber\n    between: [gw-hamburg, gw-berlin]\n",
            "the same two machines linked twice",
        ),
        (
            "links:\n  - name: lan-ber\n    between: [gw-berlin, gw-hamburg]\n",
            "the same network or link name twice",
        ),
        (
            "links:\n  - name: ber-ham\n    between: [gw-berlin, gw-hamburg]\n    port: 0\n",
            "no port",
        ),
    ] {
        let refusal = refused(links, &berlin, &hamburg);
        assert!(refusal.contains(said), "{links}: {refusal}");
    }
    // Neither end reached; an end on no public network, or running none.
    let unreached = refused(LINKED, &berlin, &router("lan-ham", "uplink-ham", "dhcp"));
    assert!(
        unreached.contains("a link neither end of which is reached"),
        "{unreached}"
    );
    let inside = refused(
        LINKED,
        &berlin,
        "networks:\n  - network: lan-ham\n    role: provider\nvault:\n  unlock: passphrase\n",
    );
    assert!(
        inside.contains("an end of a link on no network the internet reaches into"),
        "{inside}"
    );
    // Hamburg's network then somebody else's, which the project says the
    // internet is not on.
    let running_none = assembled(
        &two_sites_project("", LINKED).replacen(
            "    vlan: 20\n",
            "    vlan: 20\n    internet: none\n",
            1,
        ),
        &[
            &berlin,
            "networks:\n  - network: uplink-ham\n    role: consumer\n    address: \
             198.51.100.20/24\n    gateway: 198.51.100.1\nvault:\n  unlock: passphrase\n",
            BERLIN_DESK,
        ],
    )
    .expect_err("refused")
    .to_string();
    assert!(
        running_none.contains("an end of a link that runs no network"),
        "{running_none}"
    );
}

#[test]
fn a_link_named_as_a_pod_s_interface_is_refused_at_its_name() {
    // Requirement (decision 0309, amended 2026-12-24): every interface whose
    // name begins `veth` is a pod's to a cluster member's firewall, so a
    // link's tunnel -- an interface of that name on both ends -- never is.
    let Err(Error::Invalid(invalid)) = two_sites(
        &LINKED.replace("ber-ham", "veth-ber"),
        &router("lan-ber", "uplink-ber", "dhcp"),
        &router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        ),
    ) else {
        panic!("a link named as a pod's interface");
    };
    assert_eq!(invalid.field, "links.name", "{invalid}");
    assert!(
        invalid.problem.contains("as a pod's interface's name does"),
        "{invalid}"
    );
}

#[test]
fn a_link_s_end_whose_vault_does_not_say_how_it_opens_is_refused_at_the_link() {
    // Its key is a secret of its vault's, and how the vault opens has no
    // default: an end that writes nothing of it is refused at the link's
    // line, which puts the key there.
    let berlin = router("lan-ber", "uplink-ber", "dhcp");
    let Err(Error::Contradiction(unopened)) = two_sites(
        LINKED,
        &berlin,
        &router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        )
        .replace("vault:\n  unlock: passphrase\n", ""),
    ) else {
        panic!("a link's end whose vault does not say how it opens");
    };
    assert_eq!(
        (
            unopened.path.as_str(),
            unopened.primary.field.as_str(),
            unopened.primary.location.line
        ),
        ("atomos.project.yaml", "links.name", 31),
        "{unopened}"
    );
    assert_eq!(
        unopened.problem,
        "something here is kept in the vault, and nothing says how the vault opens"
    );
    assert!(
        unopened
            .primary
            .note
            .contains("vault:wireguard_ber-ham_gw-hamburg"),
        "{unopened}"
    );
}

#[test]
fn a_link_is_refused_on_a_port_an_access_of_its_end_answers_on() {
    let (berlin, hamburg) = (
        router("lan-ber", "uplink-ber", "dhcp"),
        router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        ),
    );
    // One port answers one tunnel: not the link's and an access's of its
    // end at once.
    let shared = two_sites_and(
        "    wireguard:\n      peers:\n        - name: phone\n          address: \
         192.168.10.201\n          key: generate\n",
        LINKED,
        &berlin,
        &hamburg,
    )
    .expect_err("refused")
    .to_string();
    assert!(
        shared.contains("a link on a port an access of its end answers on")
            && shared.contains("51820, which gw-berlin answers the access to lan-ber on"),
        "{shared}"
    );
}

/// Verifies: REQ-FIREWALL-54. Technique: partition. Oracle: specification.
#[test]
fn a_network_s_ceilings_hold_what_its_clients_send_across_a_link() {
    // lan-ber keeps its clients apart and no route leaves it: what they
    // start crosses the link alone, and the ceilings hold that (roadmap
    // M5.64). Without the link they would hold nothing, and are refused.
    let ceilings = "    connections: { concurrent: 64 }\n";
    let (berlin, hamburg) = (
        router("lan-ber", "uplink-ber", "dhcp"),
        router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        ),
    );
    let machines = two_sites_and(ceilings, LINKED, &berlin, &hamburg).expect("the sites assemble");
    let lan = machines[0]
        .networks
        .iter()
        .find(|network| network.name.value == "lan-ber")
        .expect("Berlin runs it");
    assert_eq!(
        lan.connections
            .as_ref()
            .and_then(|connections| connections.value.concurrent.as_ref())
            .map(|n| n.value),
        Some(64)
    );
    let Err(Error::Contradiction(refused)) = two_sites_and(ceilings, "", &berlin, &hamburg) else {
        panic!("ceilings that hold nothing are refused");
    };
    assert_eq!(refused.primary.field, "networks.connections");
}

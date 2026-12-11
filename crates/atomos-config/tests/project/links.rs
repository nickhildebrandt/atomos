// SPDX-License-Identifier: Apache-2.0

//! A link between sites, each end carrying its half and claiming its
//! tunnel.

use atomos_config::error::Error;

use super::{LINKED, origin, project_file, router, two_sites_and};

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
                line: 30,
                column: 11
            },
            entry: "wireguard_ber-ham_gw-berlin".to_owned(),
            address: "192.168.10.1/32".to_owned(),
            port: 51_820,
            port_at: None,
            sends: vec!["lan-ber".to_owned()],
            keepalive: true,
            peer: LinkPeer {
                name: "gw-hamburg".to_owned(),
                // Where `between` names it: the project file's line 31.
                named: atomos_config::error::Location {
                    line: 31,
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
    use atomos_config::expectations::Check;

    let mut machines = two_sites(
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
            "links:loose/ber-ham",
            "links:carries/ber-ham",
        ]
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
            argv: [
                "ping",
                "-c",
                "1",
                "-W",
                "3",
                "-I",
                "192.168.10.1",
                "192.168.20.1"
            ]
            .map(str::to_owned)
            .to_vec()
        }
    );
    assert_eq!(
        (
            carries.origin.file(),
            carries.origin.field.as_str(),
            carries.origin.line
        ),
        ("atomos.project.yaml: ".to_owned(), "links.name", Some(30))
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
    // machine's answers on: past an access's, the next free one.
    machines[0].wireguard =
        serde_saphyr::from_str("- network: lan-ber\n  port: 51821\n  peers: []\n").expect("one");
    let claims = atomos_config::expectations::derive(&machines[0]);
    let listens = claims
        .iter()
        .find(|claim| claim.id == "links:listens/ber-ham")
        .expect("the claim");
    let atomos_config::expectations::Breaker::Commands { breaks, .. } = &listens.breaker else {
        panic!("{listens:?}");
    };
    assert_eq!(breaks, "wg set 'ber-ham' listen-port 51822");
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
            project_file("links.between", Some(31)),
            "{id}"
        );
    }
    assert_eq!(
        origin(&claims, "links:listens/ber-ham"),
        project_file("links.port", None)
    );
    // Written, the port is said of its line, on both ends.
    let ported = sites(&format!("{LINKED}    port: 51900\n"));
    for machine in &ported[..2] {
        assert_eq!(
            origin(
                &atomos_config::expectations::derive(machine),
                "links:listens/ber-ham"
            ),
            project_file("links.port", Some(32)),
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
    let running_none = refused(
        LINKED,
        &berlin,
        "networks:\n  - network: uplink-ham\n    role: consumer\n    address: \
         198.51.100.20/24\n    gateway: 198.51.100.1\nvault:\n  unlock: passphrase\n",
    );
    assert!(
        running_none.contains("an end of a link that runs no network"),
        "{running_none}"
    );
    // Its key is a secret of its vault's, which a machine with none has
    // nowhere to keep.
    let unvaulted = refused(
        LINKED,
        &berlin,
        &router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        )
        .replace("vault:\n  unlock: passphrase\n", ""),
    );
    assert!(
        unvaulted.contains("wireguard_ber-ham_gw-hamburg") && unvaulted.contains("vault"),
        "{unvaulted}"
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

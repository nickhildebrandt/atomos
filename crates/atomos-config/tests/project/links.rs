// SPDX-License-Identifier: Apache-2.0

//! A link between sites, each end carrying its half and claiming its
//! tunnel.

use atomos_config::error::Error;

use super::{
    BERLIN_DESK, LINKED, assembled, origin, project_file, router, two_sites_and, two_sites_project,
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
    use atomos_config::project::{Carried, LinkEnd, LinkPeer};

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
    // Berlin is reached nowhere: it dials Hamburg's static address and keeps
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
            // The port `ber-ham` leads to: the first eight bytes of its
            // SHA-256 modulo 3536, past 62000 (Q-125's numbering).
            port: 64_505,
            port_at: None,
            sends: vec!["lan-ber".to_owned()],
            // Its `networks`, the project file's line 33.
            named: atomos_config::error::Location {
                line: 33,
                column: 15
            },
            keepalive: true,
            peer: LinkPeer {
                name: "gw-hamburg".to_owned(),
                // Where `between` names it: the project file's line 32.
                named: atomos_config::error::Location {
                    line: 32,
                    column: 26
                },
                address: "192.168.20.1".to_owned(),
                endpoint: Some("198.51.100.20:64505".to_owned()),
                reached: atomos_uri::Authority::read("198.51.100.20:64505").ok(),
                carries: vec![Carried {
                    network: "lan-ham".to_owned(),
                    range: "192.168.20.0/24".to_owned()
                }],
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
            hamburg.peer.ranges()
        ),
        (
            "wireguard_ber-ham_gw-hamburg",
            "192.168.20.1/32",
            false,
            None,
            vec!["192.168.10.0/24".to_owned()]
        )
    );
    assert!(machines[2].links.is_empty(), "the desk is no end");
}

/// Verifies: REQ-NET-846 (attack-r7-1 item 1 and K6) -- each end's link carries the
/// other site's networks, the one list its routes and the firewall's
/// refusal are written from, and the other end's fixed address it dials
/// lies outside every one of them: the far end's networks overlap none of
/// its own (coherence's `networks_do_not_overlap`), and the address is its
/// exposed network's, which it provides to nobody -- so the tunnel's own
/// datagrams never match the tunnel's table. Technique: partition (a
/// dialling end, an answering end). Oracle: specification.
#[test]
fn a_link_carries_the_other_site_and_its_other_end_is_reached_outside_it() {
    use atomos_config::schema::networks::Carried;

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
    let prefix = |written: &str| written.parse().expect("a prefix");
    assert_eq!(
        machines[0].carried(),
        [Carried {
            interface: "ber-ham".to_owned(),
            prefixes: vec![prefix("192.168.20.0/24")],
            beside: Vec::new(),
        }]
    );
    assert_eq!(machines[0].tunnels(), ["ber-ham"]);
    assert_eq!(
        machines[1].carried(),
        [Carried {
            interface: "ber-ham".to_owned(),
            prefixes: vec![prefix("192.168.10.0/24")],
            beside: Vec::new(),
        }]
    );
    assert!(machines[2].carried().is_empty(), "the desk carries nothing");
    for machine in &machines {
        for link in &machine.links {
            let Some(host) = link
                .peer
                .endpoint
                .as_deref()
                .and_then(|endpoint| endpoint.rsplit_once(':'))
                .and_then(|(host, _)| host.parse::<std::net::IpAddr>().ok())
            else {
                continue;
            };
            assert!(
                machine
                    .carried()
                    .iter()
                    .flat_map(|tunnel| &tunnel.prefixes)
                    .all(|carried| !carried.contains(host)),
                "{host} in {:?}",
                machine.carried()
            );
        }
    }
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
        Some("office.example.com:64505")
    );
    // Hamburg dials nobody: Berlin keeps no name of its own pointing at it.
    assert_eq!(machines[1].links[0].peer.endpoint, None);
}

/// Verifies: REQ-NET-847 -- what a link carries, sent by the end's way out
/// by force, is claimed refused there: one datagram to the other end's
/// address from a socket bound to the way out. Technique: scenario (the
/// two sites of the links' fixture). Oracle: specification (the claim's
/// kind, `sent-refused`).
#[test]
fn what_a_link_carries_is_claimed_refused_on_the_end_s_way_out() {
    use atomos_config::expectations::Check;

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
    let sealed = claims
        .iter()
        .find(|claim| claim.id == "links:sealed/ber-ham")
        .expect("the claim");
    assert_eq!(
        sealed.check,
        Check::SentRefused {
            link: "uplink-ber".to_owned(),
            destination: std::net::Ipv4Addr::new(192, 168, 20, 1),
        }
    );
}

/// Verifies: REQ-NET-847 -- an end whose way out dials (`PPPoE`) is asked
/// on the port its dial runs over, there whether the dial is up or not,
/// never on the dial, which a shut vault keeps down. Technique: scenario
/// (the links' fixture, Berlin dialling its provider). Oracle: the
/// coordinator's ruling on row 2f6a17b6f7 of the open reds.
#[test]
fn what_a_link_carries_is_claimed_refused_on_the_port_an_end_s_dial_runs_over() {
    use atomos_config::expectations::Check;

    let machines = two_sites(
        LINKED,
        "networks:\n  - network: lan-ber\n    role: provider\n  - network: uplink-ber\n    role: \
         consumer\n    socket: \"52:54:00:00:1f:0a\"\n    tagged: false\n    pppoe:\n      \
         username: isp\n      password: vault:isp\ndns:\n  upstream: [9.9.9.9, \
         149.112.112.112]\nvault:\n  unlock: passphrase\n",
        &router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        ),
    )
    .expect("the sites assemble");
    let claims = atomos_config::expectations::derive(&machines[0]);
    let sealed = claims
        .iter()
        .find(|claim| claim.id == "links:sealed/ber-ham")
        .expect("the claim");
    assert_eq!(
        sealed.check,
        Check::SentRefused {
            link: "uplink-ber_port".to_owned(),
            destination: std::net::Ipv4Addr::new(192, 168, 20, 1),
        }
    );
}

/// Verifies: REQ-NET-845, REQ-NET-846 -- a link's prefixes are claimed
/// answered by its own table, whatever metric its writer gives them, and
/// broken by develop's form: the link's rule taken away and its prefixes
/// in `main` at NetworkManager's metric; and its other end claimed let in
/// from exactly the networks it provides, broken by a peer let in from
/// more through the profile. Technique: scenario (the two sites of the
/// links' fixture). Oracle: specification (the table and the rule the
/// network plan's one function gives the first tunnel, 3000 and 31000;
/// the claims' kinds).
#[test]
fn a_link_s_table_and_its_other_end_s_prefixes_are_claimed_and_broken_as_develop_wrote_them() {
    use atomos_config::expectations::{Breaker, Check};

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
    assert_eq!(machines[0].tunnel_routing("ber-ham"), Some((3000, 31_000)));
    assert_eq!(machines[0].tunnel_routing("uplink-ber"), None);
    let claims = atomos_config::expectations::derive(&machines[0]);
    let claim = |id: &str| {
        claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id} is claimed"))
    };
    let tabled = claim("links:tabled/ber-ham");
    let Check::Routed { asked } = &tabled.check else {
        panic!("{:?}", tabled.check);
    };
    assert_ne!(asked.len(), 0, "{tabled:?}");
    for lookup in asked {
        assert_eq!(
            (lookup.leaves.as_str(), lookup.found, &lookup.arriving),
            ("ber-ham", Some((3000, None)), &None),
            "{lookup:?}"
        );
    }
    assert_eq!(
        tabled.breaker,
        Breaker::Commands {
            breaks:
                "ip rule del priority 31000 && ip route add 192.168.20.0/24 dev ber-ham metric 50"
                    .to_owned(),
            mends: "ip route del 192.168.20.0/24 dev ber-ham metric 50 && ip rule add priority \
                    31000 table 3000 proto static"
                .to_owned(),
            outcome: atomos_test_world::answer::Outcome::Otherwise,
        }
    );
    let allowed = claim("links:allowed/ber-ham");
    assert!(
        matches!(
            &allowed.check,
            Check::WireguardPeer { device, exactly: true, allowed, .. }
                if device == "ber-ham" && allowed == &["192.168.20.0/24".to_owned()]
        ),
        "{:?}",
        allowed.check
    );
    let Breaker::Commands { breaks, mends, .. } = &allowed.breaker else {
        panic!("{:?}", allowed.breaker);
    };
    let file = "/etc/NetworkManager/system-connections/ber-ham.nmconnection";
    assert!(
        breaks.contains(&format!(";{};", atomos_config::expectations::LINK_BEYOND))
            && breaks.contains(file)
            && breaks.ends_with("nmcli connection up ber-ham"),
        "{breaks}"
    );
    assert!(
        mends.contains(file) && mends.ends_with("nmcli connection up ber-ham"),
        "{mends}"
    );
}

#[test]
fn each_end_of_a_link_claims_its_tunnel_and_that_it_carries_the_other_site() {
    use atomos_config::expectations::{Argv, Check};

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
            "links:sealed/ber-ham",
            "links:tabled/ber-ham",
            "links:allowed/ber-ham",
            "links:crosses/ber-ham/lan-ber/lan-ham",
            "links:crosses/ber-ham/lan-ham/lan-ber",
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
            argv: Argv::new([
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
}

#[test]
fn a_link_s_tunnel_is_moved_for_a_moment_to_a_port_past_an_access_s() {
    // The tunnel is moved for a moment to a port nothing else of the
    // machine's answers on: past an access's -- `lan-ber`'s devices' tunnel
    // at 64506 -- the next free one.
    let accessed = two_sites_and(
        "    vpn:\n      port: 64506\n      peers:\n        - name: phone\n          \
         address: 192.168.10.50\n          key: AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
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
        atomos_config::expectations::Check::WireguardListens {
            device: "ber-ham".to_owned(),
            port: 64_505,
            another: 64_507,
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
    // port, written nowhere, of the link's name, which leads to it.
    for id in ["links:peer/ber-ham", "links:routed/ber-ham"] {
        assert_eq!(
            origin(&claims, id),
            project_file("links.between", Some(32)),
            "{id}"
        );
    }
    assert_eq!(
        origin(&claims, "links:listens/ber-ham"),
        project_file("links.name", Some(31))
    );
    // Written, the port is said of its line, on both ends.
    let ported = sites(&format!("{LINKED}    port: 51900\n"));
    for machine in &ported[..2] {
        assert_eq!(
            origin(
                &atomos_config::expectations::derive(machine),
                "links:listens/ber-ham"
            ),
            project_file("links.port", Some(34)),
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
            "links:\n  - name: ber-ham\n    between: [gw-berlin]\n    networks: [lan-ber]\n",
            "a link that is not between two",
        ),
        (
            "links:\n  - name: ber-ham\n    between: [gw-berlin, gw-munich]\n    networks: [lan-ber]\n",
            "a machine the project does not have",
        ),
        (
            "links:\n  - name: ber-ham\n    between: [gw-berlin, desk]\n    networks: [lan-ber]\n",
            "a class at the end of a link",
        ),
        (
            "links:\n  - name: ber-ham\n    between: [gw-berlin, gw-berlin]\n    networks: [lan-ber]\n",
            "a machine linked to itself",
        ),
        (
            "links:\n  - name: ber-ham\n    between: [gw-berlin, gw-hamburg]\n    networks: \
             [lan-ber, lan-ham]\n  - name: ham-ber\n    between: [gw-hamburg, gw-berlin]\n    \
             networks: [lan-ber, lan-ham]\n",
            "the same two machines linked twice",
        ),
        (
            "links:\n  - name: lan-ber\n    between: [gw-berlin, gw-hamburg]\n    networks: [lan-ber, lan-ham]\n",
            "the same network or link name twice",
        ),
        (
            "links:\n  - name: ber-ham\n    between: [gw-berlin, gw-hamburg]\n    port: 0\n    networks: [lan-ber, lan-ham]\n",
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
fn a_link_named_as_the_kernel_keeps_a_word_is_refused_at_its_name() {
    // Requirement (M3.388): a link's tunnel is an interface of its name on
    // both ends, and the kernel keeps `default` for a new interface's
    // settings, which the grammar of names lets through.
    let Err(Error::Invalid(invalid)) = two_sites(
        &LINKED.replace("ber-ham", "default"),
        &router("lan-ber", "uplink-ber", "dhcp"),
        &router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        ),
    ) else {
        panic!("a link named as the kernel keeps a word");
    };
    assert_eq!(invalid.field, "links.name", "{invalid}");
    assert!(
        invalid.problem.contains("`default` is no interface's name"),
        "{invalid}"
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
    // end at once -- the link's line named beside the access's, both in the
    // project file, and both ways out offered: its name's line where its
    // name leads to the port, its `port:` where it writes one.
    for (number, link, field) in [
        (64_505, LINKED.to_owned(), "links.name"),
        (51_830, format!("{LINKED}    port: 51830\n"), "links.port"),
    ] {
        let port = format!("      port: {number}\n");
        let Err(Error::Contradiction(shared)) = two_sites_and(
            &format!(
                "    vpn:\n{port}      peers:\n        - name: phone\n          address: \
                 192.168.10.201\n          key: AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"
            ),
            &link,
            &berlin,
            &hamburg,
        ) else {
            panic!("a link on an access's port is not refused");
        };
        assert!(
            shared
                .problem
                .starts_with("the WireGuard access of lan-ber and WireGuard link ber-ham")
                && shared
                    .problem
                    .contains(&format!(" both claim listen:inet:host:udp/{number}:[::]")),
            "{shared}"
        );
        assert_eq!(
            shared
                .related
                .iter()
                .map(|anchor| anchor.field.as_str())
                .collect::<Vec<_>>(),
            [field],
            "{shared}"
        );
        assert!(
            shared.related[0]
                .note
                .contains("the link ber-ham answers on udp/")
        );
        assert!(
            shared.remedy.contains("give the access a port of its own")
                && shared
                    .remedy
                    .contains("write `port:` on the link ber-ham in the project file"),
            "{shared}"
        );
    }
}

/// A project whose Berlin router is the hub of a link to each spoke of
/// `spokes` -- the link's name and its `port:` line, or none -- each spoke
/// a site of its own with its router at a static address, and `on_lan_ber`
/// at the end of Berlin's network; and the machines' files in the
/// project's order, Berlin's first and the desks' last.
fn hub_of(on_lan_ber: &str, spokes: &[(&str, &str)]) -> (String, Vec<String>) {
    use std::fmt::Write as _;

    let (mut sites, mut networks, mut machines) = (String::new(), String::new(), String::new());
    let mut links = String::from("links:\n");
    let mut files = vec![router("lan-ber", "uplink-ber", "dhcp")];
    for (index, (link, port)) in spokes.iter().enumerate() {
        let (site, octet) = (format!("s{index}"), 30 + index);
        let _ = write!(sites, "  - name: {site}\n    timezone: Europe/Berlin\n");
        let _ = write!(
            networks,
            "  - name: uplink-{site}\n    internet: exposed\n  - name: lan-{site}\n    range: \
             192.168.{octet}.0/24\n    vlan: {octet}\n"
        );
        let _ = write!(
            machines,
            "  - name: gw-{site}\n    site: {site}\n    instances: one\n"
        );
        let _ = write!(
            links,
            "  - name: {link}\n    between: [gw-berlin, gw-{site}]\n{port}    networks: [lan-ber, \
             lan-{site}]\n"
        );
        files.push(router(
            &format!("lan-{site}"),
            &format!("uplink-{site}"),
            &format!("198.51.100.{octet}/24\n    gateway: 198.51.100.1"),
        ));
    }
    files.push(BERLIN_DESK.to_owned());
    let project = format!(
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\n{sites}networks:\n  - name: uplink-ber\n    internet: exposed\n  - name: \
         lan-ber\n    range: 192.168.10.0/24\n    vlan: 10\n    dhcp: \
         192.168.10.100-192.168.10.199\n{on_lan_ber}{networks}machines:\n  - name: gw-berlin\n    site: \
         berlin\n    instances: one\n{machines}  - name: desk\n    site: berlin\n    instances: \
         many\n{links}"
    );
    (project, files)
}

/// The hub of [`hub_of`] and its spokes, assembled, with nothing more on
/// Berlin's network.
fn hub_assembled(spokes: &[(&str, &str)]) -> Result<Vec<atomos_config::schema::Config>, Error> {
    hub_with("", spokes)
}

/// The hub of [`hub_of`] and its spokes, `on_lan_ber` at the end of
/// Berlin's network, assembled.
fn hub_with(
    on_lan_ber: &str,
    spokes: &[(&str, &str)],
) -> Result<Vec<atomos_config::schema::Config>, Error> {
    let (project, files) = hub_of(on_lan_ber, spokes);
    let files: Vec<&str> = files.iter().map(String::as_str).collect();
    assembled(&project, &files)
}

/// The five links of a hub, each with the port its name leads to: the
/// first eight bytes of the name's SHA-256 taken modulo 3536, past 62000,
/// worked out apart from atomos (Q-125's numbering).
const HUB_LINKS: [(&str, u16); 5] = [
    ("ber-ham", 64_505),
    ("ber-muc", 65_432),
    ("ber-vie", 64_096),
    ("ber-zrh", 63_148),
    ("ber-cph", 64_387),
];

/// Each link of the hub, by its name, and the port it answers on there.
fn hub_ports(machines: &[atomos_config::schema::Config]) -> Vec<(String, u16)> {
    machines[0]
        .links
        .iter()
        .map(|link| (link.name.clone(), link.port))
        .collect()
}

/// Verifies: REQ-NET-844. Technique: scenario over one, two and five
/// links of one hub. Oracle: specification (Q-125's numbering, applied to
/// a link's port by the coordinator's ruling of 2026-12-29 on block
/// tunnelports; the values worked out apart, [`HUB_LINKS`]) -- a hub with
/// any number of links assembles as written, each link on the port its
/// name leads to, the same at both of its ends, none on `WireGuard`'s own.
#[test]
fn a_hub_answers_each_of_its_links_on_the_port_its_name_leads_to() {
    for count in [1, 2, 5] {
        let spokes: Vec<(&str, &str)> = HUB_LINKS[..count]
            .iter()
            .map(|(link, _)| (*link, ""))
            .collect();
        let machines = hub_assembled(&spokes).unwrap_or_else(|error| {
            panic!("a hub of {count} links: {}", atomos_error::said(&error))
        });
        let expected: Vec<(String, u16)> = HUB_LINKS[..count]
            .iter()
            .map(|(link, port)| ((*link).to_owned(), *port))
            .collect();
        assert_eq!(hub_ports(&machines), expected, "{count} links");
        for (index, (link, port)) in HUB_LINKS[..count].iter().enumerate() {
            let spoke = &machines[index + 1];
            assert_eq!(
                (spoke.links[0].name.as_str(), spoke.links[0].port),
                (*link, *port),
                "the spoke's end of {link}"
            );
            // The hub dials each spoke at its static address, on that port.
            assert_eq!(
                machines[0].links[index].peer.endpoint,
                Some(format!("198.51.100.{}:{port}", 30 + index)),
                "{link}"
            );
            assert!(
                atomos_config::project::LINK_PORTS.contains(port) && *port != 51_820,
                "{link}"
            );
        }
    }
}

/// Verifies: REQ-NET-844. Technique: metamorphic -- a link removed from
/// a hub of five, and another added first. Oracle: invariant (Q-125,
/// amended 2026-12-24: a number led to by its own name alone, so that no
/// other declared, removed or reordered moves it; the ports worked out
/// apart, [`HUB_LINKS`], and `ber-osl`'s, 63958) -- every link keeps its
/// port at both of its ends.
#[test]
fn a_link_added_or_removed_moves_no_other_link_s_port() {
    let all: Vec<(&str, &str)> = HUB_LINKS.iter().map(|(link, _)| (*link, "")).collect();
    let mut fewer = all.clone();
    fewer.remove(1);
    let mut more = all.clone();
    more.insert(0, ("ber-osl", ""));
    let led = |link: &str| {
        HUB_LINKS
            .iter()
            .chain(&[("ber-osl", 63_958)])
            .find(|(name, _)| *name == link)
            .map(|(_, port)| *port)
    };
    for (changed, said) in [
        (all.clone(), "five"),
        (fewer, "one removed"),
        (more, "one added first"),
    ] {
        let machines = hub_assembled(&changed).expect("the hub assembles");
        // Every end of every link, the hub's and the spokes'.
        let ends: Vec<(String, u16)> = machines
            .iter()
            .flat_map(|machine| machine.links.iter())
            .map(|link| (link.name.clone(), link.port))
            .collect();
        assert_eq!(ends.len(), 2 * changed.len(), "{said}: {ends:?}");
        for (link, port) in &ends {
            assert_eq!(Some(*port), led(link), "{link}, {said}");
        }
    }
}

/// Verifies: REQ-NET-844. Technique: scenario, two links of one hub
/// whose names lead to one port (`ber-ham` and `ber-m2264`, both to
/// 64505). Oracle: specification (Q-125, amended 2026-12-24, as the
/// coordinator's ruling of 2026-12-29 applies it to links: two that would
/// share one are refused, naming both and a free one to write on the one
/// that is new; never one of them moved) -- and with the port named
/// written, the hub assembles.
#[test]
fn two_links_of_one_machine_led_to_one_port_are_refused_with_a_free_one_named() {
    let Err(Error::Contradiction(clash)) = hub_assembled(&[("ber-ham", ""), ("ber-m2264", "")])
    else {
        panic!("two links led to one port are not refused");
    };
    assert_eq!(
        clash.problem, "the links ber-ham and ber-m2264 of gw-berlin both answer on udp/64505",
        "{clash}"
    );
    assert_eq!(clash.path, "atomos.project.yaml", "{clash}");
    assert_eq!(
        (clash.primary.field.as_str(), clash.primary.location.line),
        ("links.name", 44),
        "{clash}"
    );
    assert_eq!(
        clash
            .related
            .iter()
            .map(|anchor| (anchor.field.as_str(), anchor.location.line))
            .collect::<Vec<_>>(),
        [("links.name", 41)],
        "{clash}"
    );
    assert!(
        clash
            .primary
            .note
            .contains("ber-m2264's name leads to udp/64505"),
        "{clash}"
    );
    assert!(
        clash
            .remedy
            .contains("write `port:` on the one of the two that is new")
            && clash
                .remedy
                .contains("udp/64506 is free at the ends of both"),
        "{clash}"
    );
    // The port proposed is free of the project's accesses too: with one on
    // Berlin's network at 64506, the next.
    let Err(Error::Contradiction(beside)) = hub_with(
        "    vpn:\n      port: 64506\n      peers:\n        - name: phone\n          \
         address: 192.168.10.201\n          key: AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
        &[("ber-ham", ""), ("ber-m2264", "")],
    ) else {
        panic!("two links led to one port beside an access are not refused");
    };
    assert!(
        beside
            .remedy
            .contains("udp/64507 is free at the ends of both"),
        "{beside}"
    );
    // The way out taken: the new link's port written, the other's kept.
    let machines = hub_assembled(&[("ber-ham", ""), ("ber-m2264", "    port: 64506\n")])
        .expect("the way out assembles");
    assert_eq!(
        hub_ports(&machines),
        [
            ("ber-ham".to_owned(), 64_505),
            ("ber-m2264".to_owned(), 64_506)
        ]
    );
}

/// Verifies: REQ-NET-844. Technique: partition -- both ports written
/// alike, and one written on the port the other's name leads to. Oracle:
/// specification (the brief of block tunnelports, item 3: the person's
/// `port:` wins; two written alike are the person's conflict, refused with
/// both places and the way out) -- each refused at the written lines, a
/// free port named; never said to be atomos's defect.
#[test]
fn a_link_s_written_port_is_the_person_s_to_part_from_another_link_s() {
    let Err(Error::Contradiction(written)) = hub_assembled(&[
        ("ber-ham", "    port: 51830\n"),
        ("ber-muc", "    port: 51830\n"),
    ]) else {
        panic!("two links written to one port are not refused");
    };
    assert_eq!(
        written.problem, "the links ber-ham and ber-muc of gw-berlin both answer on udp/51830",
        "{written}"
    );
    assert_eq!(
        [&written.primary]
            .into_iter()
            .chain(&written.related)
            .map(|anchor| (anchor.field.as_str(), anchor.location.line))
            .collect::<Vec<_>>(),
        [("links.port", 47), ("links.port", 43)],
        "{written}"
    );
    assert!(
        written
            .remedy
            .contains("write another `port:` on one of them, or leave it out")
            && written
                .remedy
                .contains("udp/62000 is free at the ends of both")
            && !written.remedy.contains("atomos is to mend"),
        "{written}"
    );
    // Written on the port the other's name leads to, the new one or the
    // first: the one that writes it is asked for another number, never the
    // one its name leads to, whose other end and router in front know it.
    for (spokes, written, led, free) in [
        (
            [("ber-ham", ""), ("ber-muc", "    port: 64505\n")],
            "ber-muc",
            "ber-ham",
            64_506,
        ),
        (
            [("ber-ham", "    port: 65432\n"), ("ber-muc", "")],
            "ber-ham",
            "ber-muc",
            65_433,
        ),
    ] {
        let Err(Error::Contradiction(clash)) = hub_assembled(&spokes) else {
            panic!("a link written to another's port is not refused");
        };
        let fields = |link: &str| {
            if link == written {
                "links.port"
            } else {
                "links.name"
            }
        };
        assert_eq!(
            (
                clash.primary.field.as_str(),
                clash.related[0].field.as_str()
            ),
            (fields(spokes[1].0), fields(spokes[0].0)),
            "{clash}"
        );
        assert!(
            clash.remedy.contains(&format!(
                "the link {led}'s name leads to udp/{}",
                if led == "ber-ham" { 64_505 } else { 65_432 }
            )) && clash.remedy.contains(&format!(
                "write another `port:` on the link {written}, which writes this one"
            )) && clash
                .remedy
                .contains(&format!("udp/{free} is free at the ends of both"))
                && !clash.remedy.contains("the one of the two that is new"),
            "{clash}"
        );
    }
}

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

/// Berlin's administrators' network, beside its desks': a network of
/// Berlin's router the link does not name (lines 23 to 25 of the project
/// file, which move the link's own lines three down: its name to 34, its
/// `networks` to 36).
const MGMT_BER: &str = "  - name: mgmt-ber\n    range: 192.168.11.0/28\n    vlan: 11\n";

/// Berlin's router running its desks' network and its administrators',
/// [`MGMT_BER`], and dialling out by an address its provider hands it.
fn berlin_and_its_administrators() -> String {
    "networks:\n  - network: lan-ber\n    role: provider\n  - network: mgmt-ber\n    role: \
     provider\n  - network: uplink-ber\n    role: consumer\n    address: dhcp\ndns:\n  upstream: \
     [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n"
        .to_owned()
}

/// Hamburg's router, at the fixed address Berlin dials.
fn hamburg_reached() -> String {
    router(
        "lan-ham",
        "uplink-ham",
        "198.51.100.20/24\n    gateway: 198.51.100.1",
    )
}

/// The two sites with Berlin's administrators' network, the link as
/// `links` writes it.
fn administered(links: &str) -> Result<Vec<atomos_config::schema::Config>, Error> {
    two_sites_and(
        MGMT_BER,
        links,
        &berlin_and_its_administrators(),
        &hamburg_reached(),
    )
}

/// Verifies: REQ-NET-852. Technique: partition -- a network of an end
/// named and one not, and both named in another order. Oracle:
/// specification (the coordinator's ruling of 2026-12-30 on realuse-r12-1:
/// nothing crosses that is not named) -- each end, derived from the one
/// entry, sends from the networks named of it alone and lets the other end
/// send from those named of that end alone, its address there the first of
/// them in its own file's order, whatever the list's order.
#[test]
fn a_link_carries_the_networks_it_names_and_no_other_network_of_either_end() {
    use atomos_config::project::Carried;

    let machines = administered(LINKED).expect("the sites assemble");
    let (berlin, hamburg) = (&machines[0].links[0], &machines[1].links[0]);
    assert_eq!(berlin.sends, ["lan-ber"]);
    assert_eq!(hamburg.sends, ["lan-ham"]);
    // Hamburg lets Berlin send from its desks' network, never from its
    // administrators'; Berlin, Hamburg from its one.
    assert_eq!(
        hamburg.peer.carries,
        [Carried {
            network: "lan-ber".to_owned(),
            range: "192.168.10.0/24".to_owned()
        }]
    );
    assert_eq!(berlin.peer.ranges(), ["192.168.20.0/24"]);
    assert_eq!(
        (berlin.address.as_str(), hamburg.peer.address.as_str()),
        ("192.168.10.1/32", "192.168.10.1")
    );
    // Both of Berlin's named, the administrators' first in the list: in the
    // order of Berlin's own file, its address on its desks' network still.
    let both = administered(&LINKED.replace("[lan-ber, lan-ham]", "[mgmt-ber, lan-ham, lan-ber]"))
        .expect("the sites assemble");
    assert_eq!(both[0].links[0].sends, ["lan-ber", "mgmt-ber"]);
    assert_eq!(both[0].links[0].address, "192.168.10.1/32");
    assert_eq!(
        both[1].links[0].peer.ranges(),
        ["192.168.10.0/24", "192.168.11.0/28"]
    );
    // What the other end is let in from, as the tunnel's claim asks the
    // kernel: the networks named, and nothing else.
    let peer = atomos_config::expectations::derive(&machines[1])
        .into_iter()
        .find(|claim| claim.id == "links:peer/ber-ham")
        .expect("the claim");
    assert_eq!(
        peer.check,
        atomos_config::expectations::Check::WireguardPeer {
            device: "ber-ham".to_owned(),
            key: Some(String::new()),
            exactly: false,
            allowed: vec!["192.168.10.0/24".to_owned()],
        }
    );
}

/// Verifies: REQ-NET-852. Technique: partition -- no `networks`, a network
/// neither end runs, none of an end's, one named twice. Oracle:
/// specification (the coordinator's ruling of 2026-12-30: `validate`
/// refuses a link without the list and says which networks could be named;
/// no default, no translation, decision 0082) -- each refused at its line
/// in the project file, naming what each end runs.
#[test]
fn a_link_that_does_not_name_what_crosses_it_is_refused_naming_what_each_end_runs() {
    let refused = |links: &str| {
        let Err(Error::Invalid(invalid)) = administered(links) else {
            panic!("not refused: {links}");
        };
        invalid
    };
    let runs = "gw-berlin runs lan-ber and mgmt-ber, gw-hamburg runs lan-ham";
    let named = |list: &str| LINKED.replace("[lan-ber, lan-ham]", list);
    for (links, problem, (line, column), found) in [
        (
            named("[]"),
            "an end of a link none of whose networks crosses",
            (36, 15),
            "none of gw-berlin's",
        ),
        (
            named("[lan-ber, lan-muc]"),
            "a network neither end of the link runs",
            (36, 25),
            "\"lan-muc\"",
        ),
        (
            named("[lan-ber, mgmt-ber]"),
            "an end of a link none of whose networks crosses",
            (36, 15),
            "none of gw-hamburg's",
        ),
        (
            named("[lan-ham]"),
            "an end of a link none of whose networks crosses",
            (36, 15),
            "none of gw-berlin's",
        ),
    ] {
        let invalid = refused(&links);
        assert_eq!(
            (
                invalid.path.as_str(),
                invalid.field.as_str(),
                invalid.problem.as_str(),
                (invalid.location.line, invalid.location.column),
                invalid.found.as_str(),
            ),
            (
                "atomos.project.yaml",
                "links.networks",
                problem,
                (line, column),
                found
            ),
            "{invalid}"
        );
        assert_eq!(
            invalid.remedy,
            format!("name what crosses, of what each end runs: {runs}"),
            "{invalid}"
        );
    }
    // Left out, the link is refused as its file is read, at the link: the
    // field is required, and nothing crosses by default.
    let unnamed = LINKED.replace("    networks: [lan-ber, lan-ham]\n", "");
    let Err(Error::Parse {
        location, message, ..
    }) = administered(&unnamed)
    else {
        panic!("not refused as read");
    };
    assert_eq!(
        (location.map(|at| at.line), message.as_str()),
        (Some(34), "missing field `networks`")
    );
    let twice = refused(&named("[lan-ber, lan-ham, lan-ber]"));
    assert_eq!(
        (
            twice.field.as_str(),
            twice.problem.as_str(),
            twice.location.line
        ),
        ("links.networks", "the same network twice", 36),
        "{twice}"
    );
}

/// Verifies: REQ-NET-852. Technique: scenario, an end with a network the
/// link names and one it does not. Oracle: specification (the ruling of
/// 2026-12-30: a named network still works, the branch's addresses reach
/// no network not named; CONTRIBUTING §7 "Negative expectations are
/// derived as systematically as positive ones") -- each named pair claimed
/// crossing each way, broken by that way's forwarding rule taken out; each
/// network not named claimed apart from the other end's, each way (its
/// breakers: the next test); all of the link's `networks` line.
#[test]
fn what_crosses_a_link_is_claimed_each_way_and_what_it_does_not_name_apart() {
    use atomos_config::expectations::{Breaker, Check};

    let machines = administered(LINKED).expect("the sites assemble");
    let claims = atomos_config::expectations::derive(&machines[0]);
    let across: Vec<(&str, &Check)> = claims
        .iter()
        .filter(|claim| {
            claim.id.starts_with("links:crosses/") || claim.id.starts_with("links:apart/")
        })
        .map(|claim| (claim.id.as_str(), &claim.check))
        .collect();
    let routes = |from: &str, to: &str| Check::RoutesFrom {
        from: from.to_owned(),
        to: to.to_owned(),
    };
    let apart = |from: &str, to: &str| Check::DoesNotRouteFrom {
        from: from.to_owned(),
        to: to.to_owned(),
        port: None,
    };
    assert_eq!(
        across,
        [
            (
                "links:crosses/ber-ham/lan-ber/lan-ham",
                &routes("lan-ber", "lan-ham")
            ),
            (
                "links:crosses/ber-ham/lan-ham/lan-ber",
                &routes("lan-ham", "lan-ber")
            ),
            (
                "links:apart/ber-ham/lan-ham/mgmt-ber",
                &apart("lan-ham", "mgmt-ber")
            ),
            (
                "links:apart/ber-ham/mgmt-ber/lan-ham",
                &apart("mgmt-ber", "lan-ham")
            ),
        ]
    );
    let claim = |id: &str| {
        claims
            .iter()
            .find(|claim| claim.id == id)
            .expect("the claim")
    };
    for (id, rule) in [
        (
            "links:crosses/ber-ham/lan-ber/lan-ham",
            "iifname \"lan-ber\" oifname \"ber-ham\" ip daddr 192.168.20.0/24 accept",
        ),
        (
            "links:crosses/ber-ham/lan-ham/lan-ber",
            "iifname \"ber-ham\" oifname \"lan-ber\" ip saddr 192.168.20.0/24 accept",
        ),
    ] {
        let Breaker::Commands { breaks, .. } = &claim(id).breaker else {
            panic!("{id}: {:?}", claim(id).breaker);
        };
        assert!(
            breaks.contains(&format!("grep -F -- '{rule}'"))
                && breaks.contains("nft delete rule inet atomos forward handle"),
            "{id}: {breaks}"
        );
    }
    for (id, _) in &across {
        assert_eq!(
            origin(&claims, id),
            project_file("links.networks", Some(36)),
            "{id}"
        );
    }
    // Hamburg runs nothing the link leaves out: its claims cross alone.
    let hamburg: Vec<String> = atomos_config::expectations::derive(&machines[1])
        .into_iter()
        .filter(|claim| {
            claim.id.starts_with("links:crosses/") || claim.id.starts_with("links:apart/")
        })
        .map(|claim| claim.id)
        .collect();
    assert_eq!(
        hamburg,
        [
            "links:crosses/ber-ham/lan-ham/lan-ber",
            "links:crosses/ber-ham/lan-ber/lan-ham"
        ]
    );
}

/// Verifies: REQ-NET-852. Technique: scenario, the network an end keeps
/// from the link, each way. Oracle: specification (the ruling of 2026-12-30:
/// "an address of the branch's DHCP pool does not reach `admin`", each
/// broken by its rule widened) -- from the administrators' into the other
/// site's network, broken by this end letting them into the tunnel,
/// translated onto its own address there, which the other end admits; the
/// other way, held by the other end alone, which no breaker of this end's
/// undoes.
#[test]
fn a_network_kept_from_a_link_is_broken_where_its_own_end_lets_it_in() {
    use atomos_config::expectations::{Breaker, Why};

    let machines = administered(LINKED).expect("the sites assemble");
    let claims = atomos_config::expectations::derive(&machines[0]);
    let administrators = |id: &str| {
        claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id}"))
    };
    // From Hamburg's network into Berlin's administrators' no breaker of
    // Berlin's undoes: Hamburg routes nothing of theirs into the tunnel.
    assert!(matches!(
        administrators("links:apart/ber-ham/lan-ham/mgmt-ber").breaker,
        Breaker::Unbreakable(Why::Elsewhere, _)
    ));
    // From the administrators' into Hamburg's, Berlin's breaker lets them
    // into the tunnel toward it and translates them onto its own address
    // there, which Hamburg admits; the table put back mends it.
    let Breaker::Commands { breaks, mends, .. } =
        &administrators("links:apart/ber-ham/mgmt-ber/lan-ham").breaker
    else {
        panic!(
            "{:?}",
            administrators("links:apart/ber-ham/mgmt-ber/lan-ham").breaker
        );
    };
    for part in [
        "nft list table inet atomos > /run/atomos-broken.nft",
        "nft insert rule inet atomos forward iifname '\"mgmt-ber\"' oifname '\"ber-ham\"' ip \
         daddr 192.168.20.0/24 accept",
        "type nat hook postrouting priority srcnat;",
        "nft add rule inet atomos smuggled oifname '\"ber-ham\"' ip saddr 192.168.11.0/28 \
         masquerade",
    ] {
        assert!(breaks.contains(part), "{part}: {breaks}");
    }
    assert!(mends.contains("cat /run/atomos-broken.nft"), "{mends}");
}

/// Verifies: REQ-NET-852. Technique: scenario. Oracle: specification (the
/// ruling of 2026-12-30: the summary says what crosses, with ports, for
/// each direction, beside the exposure row and in the project's reach
/// table) -- the decision of each link says each way, its ports and that
/// nothing else crosses, of its `networks` line; the exposure row's link
/// says the networks it carries.
#[test]
fn validate_says_of_each_link_what_crosses_it_each_way_and_on_what() {
    let machines = administered(LINKED).expect("the sites assemble");
    let decisions = atomos_config::decisions::derive(&machines[0]);
    let said = |about: &str| {
        decisions
            .iter()
            .find(|decision| decision.about == about)
            .unwrap_or_else(|| panic!("no {about}: {decisions:?}"))
    };
    let across = said("across link");
    assert_eq!(
        across.decided,
        "ber-ham: from lan-ber to gw-hamburg's lan-ham, and from gw-hamburg's lan-ham to \
         lan-ber, on every TCP and UDP port and an echo; nothing else crosses"
    );
    assert!(
        across
            .because
            .starts_with("`links.networks` names them, at line 36:"),
        "{}",
        across.because
    );
    assert_eq!(
        said("exposure").decided,
        "WireGuard link ber-ham to gw-hamburg on udp/64505, across which lan-ber and \
         gw-hamburg's lan-ham reach each other on every TCP and UDP port and an echo, and \
         nothing else"
    );
    // The across row stands beside the exposure row, right after it.
    let at = |about: &str| {
        decisions
            .iter()
            .position(|decision| decision.about == about)
            .expect("the decision")
    };
    assert_eq!(at("across link"), at("exposure") + 1);
}

/// Verifies: REQ-NET-852. Technique: scenario. Oracle: specification (the
/// brief linkroutes, item 5: the prober stands on the other end's networks
/// as a client there) -- each end's world names the other end, which a
/// test boots beside it, and the world as read again holds it.
#[test]
fn each_end_s_world_names_the_other_end_of_its_link() {
    use atomos_config::expectations::wire::{world, world_read};

    let machines = administered(LINKED).expect("the sites assemble");
    for (machine, other) in [(0, "gw-hamburg"), (1, "gw-berlin")] {
        let written = world(&machines[machine]);
        assert!(
            written
                .lines()
                .any(|line| line == format!("linked\t{other}")),
            "{written}"
        );
        assert_eq!(
            world_read(&written).expect("the world reads").linked,
            [other]
        );
    }
    // A machine of no link names nobody.
    assert_eq!(
        world_read(&world(&machines[2]))
            .expect("the world reads")
            .linked,
        Vec::<String>::new()
    );
}

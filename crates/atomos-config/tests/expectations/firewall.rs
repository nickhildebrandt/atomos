// SPDX-License-Identifier: Apache-2.0

//! The firewall: every pair of networks, the routes narrowed to ports and
//! held to rates, and every client's ceilings.

use std::fmt::Write as _;

use atomos_config::expectations::{Breaker, Check, Level};
use atomos_config::schema::firewall::{Port, Protocol};
use atomos_test_world::answer::Outcome;
use indoc::indoc;

use super::common::claims::{claim, claims_on};

#[test]
fn every_ordered_pair_of_networks_is_claimed_one_way_or_the_other() {
    // Three networks make six ordered pairs. One rule permits one of them;
    // the other five are claims that traffic does not pass.
    let blocks = indoc! {"
        domain: home.arpa
        networks:
          - name: private
            vlan: 40
            range: 192.168.10.0/24
          - name: guest
            vlan: 50
            range: 192.168.20.0/24
          - name: external
            internet: exposed
    "};
    let source = indoc! {"
        networks:
          - network: private
            role: provider
          - network: guest
            role: provider
          - network: external
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
        firewall:
          routes:
            - from: private
              to: external
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "};
    let expectations = claims_on(blocks, source);

    let routes: Vec<&str> = expectations
        .iter()
        .filter(|expectation| expectation.id.starts_with("firewall:routes/"))
        .map(|expectation| expectation.id.as_str())
        .collect();
    assert_eq!(routes, vec!["firewall:routes/private->external"]);

    let closed = expectations
        .iter()
        .filter(|expectation| expectation.id.starts_with("firewall:closed/"))
        .count();
    assert_eq!(
        closed, 5,
        "the pairs nobody wrote a rule for are claims too"
    );
}

#[test]
fn a_pair_with_no_rule_is_claimed_from_the_default() {
    let blocks = indoc! {"
        domain: home.arpa
        networks:
          - name: private
            vlan: 60
            range: 192.168.10.0/24
          - name: external
            internet: exposed
    "};
    let source = indoc! {"
        networks:
          - network: private
            role: provider
          - network: external
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "};
    let claim = claims_on(blocks, source)
        .into_iter()
        .find(|expectation| expectation.id == "firewall:closed/external->private")
        .expect("the closed claim");
    assert_eq!(
        claim.origin.line(),
        None,
        "nothing was written; the default decided"
    );
    assert!(matches!(claim.check, Check::DoesNotRouteFrom { .. }));
}

/// Verifies: M3.384. Technique: partition. Oracle: specification.
#[test]
fn the_ip_protocols_that_answer_are_icmp_where_an_echo_is_answered_and_none_elsewhere() {
    // Technique: equivalence partitions of a network -- one the machine
    // serves, which answers an echo, and the way out, which answers
    // nothing. Oracle: the firewall's openings (§12), whose only protocol
    // beside TCP's and UDP's is the echo of a network served (Q-255).
    let blocks = indoc! {"
        domain: home.arpa
        networks:
          - name: private
            vlan: 60
            range: 192.168.10.0/24
          - name: external
            internet: exposed
    "};
    let source = indoc! {"
        networks:
          - network: private
            role: provider
          - network: external
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "};
    let claims = claims_on(blocks, source);
    let protocols: Vec<(&str, &Check, &str)> = claims
        .iter()
        .filter(|claim| claim.id.starts_with("firewall:protocols/"))
        .map(|claim| {
            assert_eq!(claim.level, Level::Four, "{}", claim.id);
            assert_eq!(claim.breaker, Breaker::OfItsKind, "{}", claim.id);
            (claim.id.as_str(), &claim.check, claim.origin.field())
        })
        .collect();
    assert_eq!(
        protocols,
        [
            (
                "firewall:protocols/private",
                &Check::ProtocolsAnswer {
                    network: "private".to_owned(),
                    protocols: vec![1],
                },
                "networks.role"
            ),
            (
                "firewall:protocols/external",
                &Check::ProtocolsAnswer {
                    network: "external".to_owned(),
                    protocols: Vec::new(),
                },
                "networks.internet"
            ),
        ]
    );
}

/// The project blocks of a gateway whose way out is narrowed to one port
/// and held to a rate: [`NARROWED`].
const NARROWED_ON: &str = indoc! {"
    domain: home.arpa
    networks:
      - name: private
        vlan: 80
        range: 192.168.10.0/24
      - name: external
        internet: exposed
"};

/// [`NARROWED_ON`]'s gateway.
const NARROWED: &str = indoc! {"
    networks:
      - network: private
        role: provider
      - network: external
        pppoe:
          username: ISP-user
          password: vault:pppoe-isp
    firewall:
      routes:
        - from: private
          to: external
          ports: [tcp/443]
          rate: 1000/s
    dns:
      upstream: [9.9.9.9, 149.112.112.112]
    vault:
      unlock: passphrase
"};

#[test]
fn a_route_narrowed_to_a_port_is_asked_across_it_by_any_host_of_its_network() {
    // What a narrowed route lets through is a host on the far network,
    // through this machine -- not this machine's own address there -- for
    // any host on the source network: the network is the whole of who may
    // cross, and nothing inside it is told apart.
    let expectations = claims_on(NARROWED_ON, NARROWED);
    let forwarded = expectations
        .iter()
        .find(|expectation| expectation.id == "firewall:port/private->external/tcp/443")
        .expect("the port is claimed");
    assert_eq!(
        forwarded.check,
        Check::ForwardsPort {
            from: "private".to_owned(),
            to: "external".to_owned(),
            port: Port::tcp(443),
        }
    );
    assert_eq!(forwarded.level, Level::Four);
    let routed = expectations
        .iter()
        .find(|expectation| expectation.id == "firewall:routes/private->external")
        .expect("the route");
    assert_eq!(
        routed.check,
        Check::RoutesFrom {
            from: "private".to_owned(),
            to: "external".to_owned(),
        }
    );
}

#[test]
fn a_route_s_rate_is_claimed_each_way_as_the_named_limit_of_its_pair() {
    let expectations = claims_on(NARROWED_ON, NARROWED);
    let needle = |id: &str| match &expectations
        .iter()
        .find(|expectation| expectation.id == id)
        .expect(id)
        .check
    {
        Check::CommandOutputContains { needle, .. } => needle.clone(),
        other => panic!("{id} is {other:?}"),
    };
    // The entry's ceiling is a named limit of its own each way (Q-095,
    // Q-124), as nftables lists one, and the entry's rules go through it.
    for way in ["egress", "ingress"] {
        assert_eq!(
            needle(&format!("firewall:rate/private->external/{way}")),
            "rate over 1000/second"
        );
        assert_eq!(
            needle(&format!("firewall:rate_counts/private->external/{way}")),
            format!("limit name \"route.private.external.{way}\" drop")
        );
    }
}

#[test]
fn every_client_s_ceilings_are_claimed_alike_with_the_table_they_share() {
    // Q-156, Q-196: the table as the kernel holds it, and every client's
    // ceilings in the ruleset, the same for each.
    let expectations = claims_on(NARROWED_ON, NARROWED);
    let find = |id: &str| {
        expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .expect(id)
    };
    let needle = |id: &str| match &find(id).check {
        Check::CommandOutputContains { needle, .. } => needle.clone(),
        other => panic!("{id} is {other:?}"),
    };
    assert_eq!(
        needle("firewall:ceiling/concurrent"),
        "add @atomos_concurrent { ip saddr ct count over 8192 }"
    );
    assert_eq!(
        needle("firewall:ceiling/new"),
        "add @atomos_new { ip saddr limit rate over 256/second burst 1024 packets }"
    );
    // The table's size, as the kernel holds it, on every image.
    let held = find("firewall:connection_table");
    assert_eq!(held.level, Level::Three);
    assert!(
        matches!(&held.breaker, Breaker::Commands { breaks, outcome: Outcome::Otherwise, .. } if breaks.contains("nf_conntrack_max")),
        "{:?}",
        held.breaker
    );
    let ceilings: Vec<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .filter(|id| id.starts_with("firewall:ceiling/"))
        .collect();
    assert_eq!(
        ceilings,
        ["firewall:ceiling/concurrent", "firewall:ceiling/new"]
    );
}

/// The project blocks of [`routing`]'s gateway: `private` it provides,
/// `external` it joins, and `wan` the internet reaches into.
const ROUTING_ON: &str = "domain: home.arpa\nnetworks:\n  - name: private\n    vlan: 80\n    \
                          range: 192.168.10.0/24\n  - name: external\n    internet: none\n  - \
                          name: wan\n    internet: exposed\n";

/// A gateway of [`ROUTING_ON`] whose `private` to `external` has the
/// entries `routes` lists.
fn routing(routes: &str) -> String {
    format!(
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: provider\n  - \
         network: external\n  - network: wan\nfirewall:\n  routes:\n{routes}\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
    )
}

#[test]
fn dhcp_is_only_claimed_where_it_serves() {
    // It is not routed by anybody, so "reachable from another network" is not
    // a state it can be in and a claim about it would be noise. Without a pool
    // there is nothing to serve, and the claim turns round.
    let without = claims_on(
        indoc! {"
            domain: home.arpa
            networks:
              - name: private
                vlan: 110
                range: 192.168.10.0/24
              - name: wan
                internet: exposed
        "},
        indoc! {"
            vault:
              unlock: passphrase
            networks:
              - network: private
                role: provider
              - network: wan
            dns:
              upstream: [9.9.9.9, 149.112.112.112]
        "},
    );
    let ids: Vec<&str> = without
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    assert!(!ids.contains(&"services:dhcp/private"), "{ids:?}");
    let closed = without
        .iter()
        .find(|expectation| expectation.id == "services:dhcp_closed/private")
        .expect("the closed half");
    assert!(matches!(
        closed.check,
        Check::PortNotReachableFrom {
            port: Port {
                protocol: Protocol::Udp,
                number: 67
            },
            ..
        }
    ));

    let expectations = claims_on(
        indoc! {"
            domain: home.arpa
            networks:
              - name: private
                vlan: 110
                range: 192.168.10.0/24
                dhcp: 192.168.10.100-192.168.10.200
              - name: external
                internet: exposed
        "},
        indoc! {"
            networks:
              - network: private
                role: provider
              - network: external
                pppoe:
                  username: ISP-user
                  password: vault:pppoe-isp
            dns:
              upstream: [9.9.9.9, 149.112.112.112]
            vault:
              unlock: passphrase
        "},
    );
    let ids: Vec<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    assert!(ids.contains(&"services:dhcp/private"));
    assert!(!ids.iter().any(|i| i.starts_with("services:dhcp_")));
    let served = expectations
        .iter()
        .find(|expectation| expectation.id == "services:dhcp/private")
        .expect("claimed");
    assert_eq!(served.origin.field(), "networks.dhcp");
}

#[test]
fn a_rate_apart_claims_the_ways_it_holds_where_each_was_written() {
    // Q-124: a way left out is not held, so it is not claimed either; each
    // way that is, from the line it was written on.
    let expectations = claims_on(
        ROUTING_ON,
        &routing("    - from: private\n      to: external\n      download: 10MiB/s\n"),
    );
    let ingress = expectations
        .iter()
        .find(|expectation| expectation.id == "firewall:rate/private->external/ingress")
        .expect("the way held is claimed");
    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id == "firewall:rate/private->external/egress"),
        "and the way left out is not"
    );
    assert_eq!(ingress.origin.field(), "firewall.routes.download");
    assert_eq!(
        ingress.origin.line(),
        Some(12),
        "the line `download:` is on"
    );
    let Check::CommandOutputContains { argv, needle } = &ingress.check else {
        panic!("{:?}", ingress.check);
    };
    assert_eq!(
        argv.last().map(String::as_str),
        Some("route.private.external.ingress")
    );
    assert_eq!(needle, "rate over 10 mbytes/second");

    // And the way out from its own line, where both are given apart.
    let expectations = claims_on(
        ROUTING_ON,
        &routing(
            "    - from: private\n      to: external\n      download: 10MiB/s\n      \
         upload: 1MiB/s\n",
        ),
    );
    let egress = expectations
        .iter()
        .find(|expectation| expectation.id == "firewall:rate/private->external/egress")
        .expect("the way out is claimed");
    assert_eq!(egress.origin.field(), "firewall.routes.upload");
    assert_eq!(egress.origin.line(), Some(13), "the line `upload:` is on");
}

#[test]
fn no_port_is_claimed_open_and_closed_at_the_same_address() {
    // Two networks this machine serves, each with its resolver and clock: the
    // same port on two addresses. A claim that did not say which address it
    // approached would say "53 answers from guests" for the guests' resolver
    // and "53 does not answer from guests" for the private one -- and one of
    // the two would fail whatever the machine did.
    let blocks = indoc! {"
        domain: home.arpa
        networks:
          - name: private
            vlan: 140
            range: 192.168.10.0/24
          - name: guests
            vlan: 150
            range: 192.168.20.0/24
          - name: wan
            internet: exposed
    "};
    let source = indoc! {"
        vault:
          unlock: passphrase
        networks:
          - network: private
            role: provider
          - network: guests
            role: provider
          - network: wan
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "};
    let mut open = std::collections::BTreeSet::new();
    let mut closed = std::collections::BTreeSet::new();
    for expectation in claims_on(blocks, source) {
        match expectation.check {
            Check::PortReachableFrom { network, on, port } => {
                open.insert((network, on, port));
            }
            Check::PortNotReachableFrom { network, on, port } => {
                closed.insert((network, on, port));
            }
            _ => {}
        }
    }
    let both: Vec<_> = open.intersection(&closed).collect();
    assert!(both.is_empty(), "claimed both ways: {both:?}");
    assert!(
        closed.contains(&("guests".to_owned(), "private".to_owned(), Port::udp(53))),
        "and the resolver on the private network is still closed to the guests"
    );
}

#[test]
fn a_network_s_rate_and_ceilings_are_claimed_from_the_project_s_lines() {
    // Roadmap M5.64: the network's named limit each way it holds, and that
    // rules count through it; its own ceilings beside everyone's -- each
    // from the line of the project file it was written on.
    let on = NARROWED_ON.replace(
        "    vlan: 80\n",
        "    vlan: 80\n    download: 20MiB/s\n    connections:\n      concurrent: 512\n      \
         new: 32/s\n",
    );
    let expectations = claims_on(&on, NARROWED);
    let find = |id: &str| {
        expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id} is claimed"))
    };
    let asked = |id: &str| match &find(id).check {
        Check::CommandOutputContains { argv, needle } => (argv.join(" "), needle.clone()),
        other => panic!("{id} is {other:?}"),
    };

    let limit = find("firewall:network_rate/private/ingress");
    assert_eq!(
        (limit.origin.field(), limit.origin.line(), limit.level),
        ("networks.download", Some(5), Level::Two)
    );
    assert_eq!(
        asked("firewall:network_rate/private/ingress"),
        (
            "nft list limit inet atomos network.private.ingress".to_owned(),
            "rate over 20 mbytes/second".to_owned()
        )
    );
    assert_eq!(
        asked("firewall:network_rate_counts/private/ingress").1,
        "limit name \"network.private.ingress\" drop"
    );
    // The way left out is not held, and not claimed.
    assert!(!expectations.iter().any(|expectation| {
        expectation.id.starts_with("firewall:network_rate") && expectation.id.ends_with("/egress")
    }));

    let concurrent = find("firewall:ceiling/private/concurrent");
    assert_eq!(
        (concurrent.origin.field(), concurrent.origin.line()),
        ("networks.connections.concurrent", Some(7))
    );
    assert_eq!(
        asked("firewall:ceiling/private/concurrent").1,
        "add @network.private.concurrent { ip saddr ct count over 512 }"
    );
    let new = find("firewall:ceiling/private/new");
    assert_eq!(
        (new.origin.field(), new.origin.line()),
        ("networks.connections.new", Some(8))
    );
    assert_eq!(
        asked("firewall:ceiling/private/new").1,
        "add @network.private.new { ip saddr limit rate over 32/second burst 128 packets }"
    );
    // Everyone's stay claimed, for everyone else.
    for id in ["firewall:ceiling/concurrent", "firewall:ceiling/new"] {
        find(id);
    }

    // One of the two said: the other is not the network's, and not claimed
    // as its own.
    for (said, claimed, unclaimed) in [
        ("concurrent: 512", "concurrent", "new"),
        ("new: 32/s", "new", "concurrent"),
    ] {
        let on = NARROWED_ON.replace(
            "    vlan: 80\n",
            &format!("    vlan: 80\n    connections:\n      {said}\n"),
        );
        let ids: Vec<String> = claims_on(&on, NARROWED)
            .into_iter()
            .map(|expectation| expectation.id)
            .filter(|id| id.starts_with("firewall:ceiling/private/"))
            .collect();
        assert_eq!(
            ids,
            [format!("firewall:ceiling/private/{claimed}")],
            "{unclaimed}"
        );
    }
}

#[test]
fn the_links_a_machine_provides_are_its_provided_networks_by_its_own_address() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: equivalence partitioning of a machine's networks by role:
    // one it provides, with the address it has there, and one it joins by
    // PPPoE. Oracle: decision 0284 and the coordinator's reading of
    // 2026-12-22 -- the reflector's discovery reaches the links the machine
    // provides alone, never one it is a client of.
    let Check::WiresEncrypted(declared) = super::check_of(
        &claims_on(super::HOME, super::COHERENT),
        atomos_config::expectations::traffic::CLAIM,
    ) else {
        panic!("traffic:encrypted is the wires' claim");
    };
    assert_eq!(
        declared.provides,
        [(std::net::Ipv4Addr::new(192, 168, 10, 1), 24)]
    );
}

/// Verifies: REQ-FIREWALL-217. Technique: partition -- a router that asks
/// its resolvers over TLS, one that asks them in the clear, and one with no
/// way out. Oracle: specification (the wall holds wherever the machine runs
/// its own resolver and has a way out; its claim, where the resolver
/// forwards and so holds a zone of a policy's).
///
/// The router's claim reads only what stands (D-20261224-1421,
/// REQ-FIREWALL-196): the wall's rule in atomos's output chain and its
/// counter, which counts the resolver's own questions alone, before and
/// after Unbound is asked a name beneath each zone it holds and one of the
/// world's -- held where every name was answered and the counter did not
/// grow, red where the rule or its counter is missing; broken by the wall's
/// drop taken out. The command's parts are held here; what the kernel does
/// with the rules, the evaluation's oracle on the output hook, and the
/// command itself the QEMU test of a router cut off.
#[test]
fn a_router_claims_its_resolver_asks_nobody_in_the_clear_but_whom_it_names() {
    use super::{COHERENT, HOME};
    let claims = claims_on(HOME, COHERENT);
    let claim = claims
        .iter()
        .find(|claim| claim.id == "firewall:resolver_walled")
        .expect("claimed");
    assert_eq!(claim.level, Level::Four);
    assert_eq!(claim.origin.field(), "dns.upstream");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("{:?}", claim.check);
    };
    assert_eq!(
        argv[..5],
        ["timeout", "--kill-after=10", "120", "sh", "-c"].map(str::to_owned)
    );
    let command = &argv[5];
    for part in [
        // The wall's counter, read where it stands.
        "counted() { nft list counter inet atomos clear.unbound |",
        // Its rule in the chain, or the claim fails.
        "nft list chain inet atomos output | grep -qF -- 'counter name \"clear.unbound\"' || {",
        // A counter that is not there is no count that did not grow.
        "before=$(counted) && [ -n \"$before\" ]",
        // The zones Unbound lists, by the test daemon over its control
        // socket: no image carries Debian's client (decision 0313).
        "atomos-testd list-auth-zones) && asked=all && for zone in $zones",
        "dig +time=5 +tries=1 \"unheld-by-any-zone.$zone\"",
        "after=$(counted)",
        "[ \"$asked\" = all ] && [ \"$after\" -eq \"$before\" ]",
    ] {
        assert!(command.contains(part), "{part}\nin {command}");
    }
    // Nothing of its own, nothing told the resolver, nothing reloaded,
    // restarted or flushed.
    for taken in [
        "add table",
        "delete table",
        "zz-atomos-broken",
        "systemctl",
        "flush",
    ] {
        assert!(!command.contains(taken), "{taken} in {command}");
    }
    let Breaker::Commands { breaks, mends, .. } = &claim.breaker else {
        panic!("{:?}", claim.breaker);
    };
    assert!(
        breaks.contains(
            "nft -a list chain inet atomos output | grep -F -- 'counter name \"clear.unbound\"'"
        ),
        "{breaks}"
    );
    assert!(mends.contains("/run/atomos-broken.nft"), "{mends}");
    // In the clear, the wall stands and lets the resolvers through: the
    // claim stands too, the same, for what goes to them is no leak the wall
    // counts.
    let plain = claims_on(
        HOME,
        &COHERENT.replace(
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n  tls_name: none\n",
        ),
    );
    let walled = plain
        .iter()
        .find(|claim| claim.id == "firewall:resolver_walled")
        .expect("claimed in the clear too");
    assert_eq!(walled.check, claim.check);
    // No way out: no wall, and no claim of it.
    let inside = claims_on(
        "domain: home.arpa\nnetworks:\n  - name: private\n    vlan: 10\n    range: \
         192.168.10.0/24\n",
        "networks:\n  - network: private\n    role: provider\nvault:\n  unlock: passphrase\n",
    );
    assert!(
        !inside
            .iter()
            .any(|claim| claim.id == "firewall:resolver_walled")
    );
}

/// An office whose `lan` the internet is behind and does not reach into
/// (Q-330), of the single machines `machines`, and `blocks` -- a site's
/// cluster, say -- after its site's zone.
fn office_behind_a_router(blocks: &str, machines: &[&str]) -> String {
    let mut entries = String::new();
    for name in machines {
        let _ = write!(entries, "  - name: {name}\n    instances: one\n");
    }
    format!(
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n{blocks}networks:\n  \
         - name: lan\n    range: 192.168.10.0/24\n    internet: outbound\nmachines:\n{entries}"
    )
}

/// Where a machine is on `lan`: at `address`, the router at `.1` its way
/// out, whose resolver it asks first.
fn lan_at(address: &str) -> String {
    format!(
        "networks:\n  - network: lan\n    address: {address}\n    gateway: 192.168.10.1\ndns:\n  \
         upstream: [192.168.10.1, 9.9.9.9]\n  tls_name: none\n"
    )
}

/// A machine's file: on `lan` at `address`, its vault opened by a
/// passphrase, and a pool `data` with `more` after its datasets.
fn pooled_on_lan(address: &str, more: &str) -> String {
    format!(
        "{}vault:\n  unlock: passphrase\npools:\n  - name: data\n    disks: 1\n    encrypted: \
         true\n    datasets:\n      - name: srv\n        path: /srv\n{more}",
        lan_at(address)
    )
}

/// Every machine of `project`, each read from its file among `files` and
/// assembled, by its name.
fn claims_by_machine(
    project: &str,
    files: &[(&str, &str)],
) -> std::collections::BTreeMap<String, Vec<atomos_config::expectations::Expectation>> {
    atomos_config::recommended::by_name(project, files)
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)))
        .iter()
        .map(|config| {
            (
                config.name.value.to_string(),
                atomos_config::expectations::derive(config),
            )
        })
        .collect()
}

/// Each `firewall:within` and `firewall:within_link` claim of `claims` on
/// `protocol`/`port` of `lan`, by its id, with the needle the ruleset is
/// to hold, in the order of their ids.
fn accepts_claimed(
    claims: &[atomos_config::expectations::Expectation],
    port: &str,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = claims
        .iter()
        .filter(|claim| {
            ["firewall:within/lan/", "firewall:within_link/lan/"]
                .iter()
                .any(|kind| {
                    claim
                        .id
                        .strip_prefix(kind)
                        .is_some_and(|rest| rest == port || rest.starts_with(&format!("{port}/")))
                })
        })
        .map(|claim| {
            let Check::CommandOutputContains { argv, needle } = &claim.check else {
                panic!("{} reads the ruleset: {:?}", claim.id, claim.check);
            };
            assert_eq!(argv, &["nft", "-t", "list", "ruleset"], "{}", claim.id);
            assert_eq!(claim.level, Level::Two, "{}", claim.id);
            assert!(
                matches!(&claim.breaker, Breaker::Commands { breaks, .. }
                    if breaks.ends_with("nft delete table inet atomos")),
                "{}: {:?}",
                claim.id,
                claim.breaker
            );
            (claim.id.clone(), needle.clone())
        })
        .collect();
    out.sort();
    out
}

/// The ids of `claims`, each once: two claims under one id could not be
/// told apart, reported or skipped.
fn each_once(claims: &[atomos_config::expectations::Expectation]) {
    let ids: std::collections::BTreeSet<&str> =
        claims.iter().map(|claim| claim.id.as_str()).collect();
    assert_eq!(ids.len(), claims.len(), "an id claimed twice");
}

/// Verifies: REQ-FIREWALL-39, REQ-BACKUP-122. Technique: partition. Oracle: specification.
///
/// The backup's endpoint on a network the internet is behind (realuse-r26-1):
/// the firewall accepts it from the one peer it is opened for, which lies
/// within the subnet (Q-454, Q-330) -- so each claim of its accept names
/// that peer, in its needle and its id: a pulled machine's its hub's
/// address, the hub's each machine it pulls, a claim each; and the port is
/// claimed unnarrowed from any source once. One machine pulled, then two.
#[test]
fn a_backup_s_endpoint_is_claimed_accepted_from_its_one_peer_on_a_network_the_internet_is_behind() {
    let keeper = pooled_on_lan("192.168.10.6", "    holds: [backups]\n");
    let files = pooled_on_lan("192.168.10.5", "");
    let books = pooled_on_lan("192.168.10.7", "");
    let endpoint = |peer: &str| {
        (
            format!("firewall:within/lan/tcp/2022/{peer}"),
            format!("iifname \"lan\" ip saddr {peer} tcp dport 2022 "),
        )
    };
    let one = claims_by_machine(
        &office_behind_a_router("", &["keeper", "files"]),
        &[("keeper", &keeper), ("files", &files)],
    );
    assert_eq!(
        accepts_claimed(&one["files"], "tcp/2022"),
        [endpoint("192.168.10.6")]
    );
    assert_eq!(
        accepts_claimed(&one["keeper"], "tcp/2022"),
        [endpoint("192.168.10.5")]
    );
    // Each said where the project makes its peer: the site that gives the
    // machine its hub, the hub's pool that holds what it pulls.
    for (name, peer, field) in [
        ("files", "192.168.10.6", "machines.site"),
        ("keeper", "192.168.10.5", "pools.holds"),
    ] {
        let said = claim(&one[name], &endpoint(peer).0);
        assert_eq!(said.origin.field(), field, "{name}");
    }
    let two = claims_by_machine(
        &office_behind_a_router("", &["keeper", "files", "books"]),
        &[("keeper", &keeper), ("files", &files), ("books", &books)],
    );
    assert_eq!(
        accepts_claimed(&two["keeper"], "tcp/2022"),
        [endpoint("192.168.10.5"), endpoint("192.168.10.7")]
    );
    for pulled in ["files", "books"] {
        assert_eq!(
            accepts_claimed(&two[pulled], "tcp/2022"),
            [endpoint("192.168.10.6")]
        );
    }
    for (name, claims) in one.iter().chain(&two) {
        each_once(claims);
        let beyond: Vec<&str> = claims
            .iter()
            .map(|claim| claim.id.as_str())
            .filter(|id| id.starts_with("firewall:not_beyond/lan/tcp/2022"))
            .collect();
        assert_eq!(beyond, ["firewall:not_beyond/lan/tcp/2022"], "{name}");
    }
}

/// Verifies: REQ-FIREWALL-39. Technique: partition. Oracle: specification.
///
/// A member of a site's cluster of three on a network the internet is
/// behind: each of its ports is opened to each other member alone
/// (decision 0148) -- a claim of each port's accept for each of the two,
/// named by its address -- and an opening any client of the network may
/// ask, SSH, is still claimed from the subnet and the link's neighbours.
#[test]
fn a_cluster_member_s_ports_are_claimed_accepted_from_each_other_member_alone() {
    let cluster = "    cluster:\n      machines: [node1, node2, node3]\n";
    let member = |address: &str| {
        format!(
            "target: vm\n{}pools:\n  - name: data\n    capacity: 8GiB\n    disks: 1\n    \
             encrypted: true\nvault:\n  unlock: hypervisor\nusers:\n  - name: person\n    \
             service: false\nssh:\n  reachable_from: [lan]\n  users:\n    - user: person\n      \
             keys:\n        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample person@host\n\
             acknowledge:\n  - warning: pool-without-integrity\n    subject: data\n    because: \
             the hypervisor keeps the disk on redundant storage\n",
            lan_at(address)
        )
    };
    let (one, two, three) = (
        member("192.168.10.11"),
        member("192.168.10.12"),
        member("192.168.10.13"),
    );
    let machines = claims_by_machine(
        &office_behind_a_router(cluster, &["node1", "node2", "node3"]),
        &[("node1", &one), ("node2", &two), ("node3", &three)],
    );
    let node1 = &machines["node1"];
    each_once(node1);
    for port in ["tcp/6443", "tcp/2379", "tcp/2380", "tcp/10250", "udp/51820"] {
        let (protocol, number) = port.split_once('/').expect("a port");
        let from = |peer: &str| {
            (
                format!("firewall:within/lan/{port}/{peer}"),
                format!("iifname \"lan\" ip saddr {peer} {protocol} dport {number} "),
            )
        };
        assert_eq!(
            accepts_claimed(node1, port),
            [from("192.168.10.12"), from("192.168.10.13")]
        );
    }
    let said = claim(node1, "firewall:within/lan/tcp/6443/192.168.10.12");
    assert_eq!(said.origin.field(), "sites.cluster");
    assert_eq!(
        claim(node1, "firewall:within/lan/tcp/22").origin.field(),
        "networks.address"
    );
    assert_eq!(
        accepts_claimed(node1, "tcp/22"),
        [
            (
                "firewall:within/lan/tcp/22".to_owned(),
                "iifname \"lan\" ip saddr 192.168.10.0/24 tcp dport 22 ".to_owned()
            ),
            (
                "firewall:within_link/lan/tcp/22".to_owned(),
                "iifname \"lan\" ip6 saddr fe80::/10 tcp dport 22 ".to_owned()
            ),
        ]
    );
}

// SPDX-License-Identifier: Apache-2.0

//! The firewall: every pair of networks, the routes narrowed to groups,
//! their clients' ceilings and rates.

use std::collections::BTreeSet;

use atomos_config::expectations::{Breaker, Check, Level, Member};
use atomos_config::schema::firewall::{Port, Protocol};
use indoc::indoc;

use super::common::claims::claims_on;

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
        claim.origin.line, None,
        "nothing was written; the default decided"
    );
    assert!(matches!(claim.check, Check::DoesNotRouteFrom { .. }));
}

/// The project blocks of a gateway whose way out is narrowed to its
/// printers, on one port: [`NARROWED`].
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
      client_groups:
        - name: printers
          network: private
          clients:
            - address: 192.168.10.50
              mac: \"aa:bb:cc:dd:ee:ff\"
          rate: 100/min
      routes:
        - from: private
          to: external
          client_groups: [printers]
          ports: [tcp/443]
          rate: 1000/s
    dns:
      upstream: [9.9.9.9, 149.112.112.112]
    vault:
      unlock: passphrase
"};

#[test]
fn a_route_narrowed_to_groups_is_asked_as_one_of_their_clients() {
    let expectations = claims_on(NARROWED_ON, NARROWED);
    // What a narrowed route lets through is a host on the far network, through
    // this machine -- not this machine's own address there -- for a client of
    // the group it is narrowed to, as the first of them; and for a host on the
    // network that is in no group, not.
    let printer = Some(Member {
        ip: "192.168.10.50".to_owned(),
        mac: Some("aa:bb:cc:dd:ee:ff".to_owned()),
    });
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
            member: printer.clone(),
        }
    );
    let shut_out = expectations
        .iter()
        .find(|expectation| expectation.id == "firewall:narrowed_out/private->external/tcp/443")
        .expect("the narrowing is claimed from outside the group");
    assert_eq!(
        shut_out.check,
        Check::DoesNotRouteFrom {
            from: "private".to_owned(),
            to: "external".to_owned(),
            port: Some(Port::tcp(443)),
        }
    );
    assert_eq!(shut_out.level, Level::Four);
    // Every entry for the pair narrowed: the route itself is asked as the
    // printer, because from anybody else it does not cross.
    let routed = expectations
        .iter()
        .find(|expectation| expectation.id == "firewall:routes/private->external")
        .expect("the route");
    assert_eq!(
        routed.check,
        Check::RoutesFrom {
            from: "private".to_owned(),
            to: "external".to_owned(),
            member: printer,
        }
    );
}

#[test]
fn a_narrowed_route_claims_each_of_its_narrowings() {
    let expectations = claims_on(NARROWED_ON, NARROWED);
    // What a narrowed route lets through is a host on the far network, through
    // this machine -- not this machine's own address there.
    let forwarded = expectations
        .iter()
        .find(|expectation| expectation.id == "firewall:port/private->external/tcp/443")
        .expect("the port is claimed");
    assert!(
        matches!(forwarded.check, Check::ForwardsPort { port, .. } if port == Port::tcp(443)),
        "{:?}",
        forwarded.check
    );
    let ids: Vec<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    for expected in [
        "firewall:port/private->external/tcp/443",
        "firewall:only/private->external/printers",
        "firewall:rate/private->external/printers/egress",
        "firewall:rate/private->external/printers/ingress",
        "firewall:rate_counts/private->external/printers/egress",
        "firewall:rate_counts/private->external/printers/ingress",
        "firewall:narrowed/private->external/tcp/443",
        "firewall:group/printers",
        "firewall:reserved/printers/192.168.10.50",
        "firewall:member/printers/192.168.10.50",
        "firewall:member_mac/printers/192.168.10.50",
        "firewall:group_rate/printers/egress",
        "firewall:group_rate_counts/printers/ingress",
    ] {
        assert!(ids.contains(&expected), "missing {expected}");
    }

    // Each one names the rule it is about rather than something every
    // ruleset has: the nftables oracle in the module's tests asks nftables
    // itself whether these are what it lists.
    let needle = |id: &str| match &expectations
        .iter()
        .find(|expectation| expectation.id == id)
        .expect(id)
        .check
    {
        Check::CommandOutputContains { needle, .. }
        | Check::CommandOutputExcludes { needle, .. }
        | Check::FileContains { needle, .. } => needle.clone(),
        other => panic!("{id} is {other:?}"),
    };
    // The entry's ceiling is a named limit of its own each way (Q-095,
    // Q-124), as nftables lists one, and the entry's rules go through it.
    for way in ["egress", "ingress"] {
        assert_eq!(
            needle(&format!("firewall:rate/private->external/printers/{way}")),
            "rate over 1000/second"
        );
        assert_eq!(
            needle(&format!(
                "firewall:rate_counts/private->external/printers/{way}"
            )),
            format!("limit name \"route.private.external.for.printers.{way}\" drop")
        );
    }
    // The group's is the group's, one bucket each way however many routes.
    assert_eq!(
        needle("firewall:group_rate_counts/printers/egress"),
        "limit name \"group.printers.egress\" drop"
    );
    assert_eq!(
        needle("firewall:group_rate/printers/ingress"),
        "rate over 100/minute"
    );
    assert_eq!(
        needle("firewall:only/private->external/printers"),
        "iifname \"private\" oifname \"external\" ether saddr . ip saddr @group.printers.bound "
    );
    assert_eq!(
        needle("firewall:member/printers/192.168.10.50"),
        "elements = { aa:bb:cc:dd:ee:ff . 192.168.10.50 }"
    );
    assert_eq!(
        needle("firewall:reserved/printers/192.168.10.50"),
        "{ \"hw-address\": \"aa:bb:cc:dd:ee:ff\", \"ip-address\": \"192.168.10.50\" }"
    );
}

#[test]
fn every_client_s_ceilings_are_claimed_and_a_group_s_own_beside_them() {
    // Q-156, Q-196: the table as the kernel holds it, everyone's ceilings in
    // the ruleset, and a group's own, each from the line that said it.
    let raised = NARROWED.replace(
        "      rate: 100/min\n",
        "      rate: 100/min\n      connections:\n        concurrent: 20000\n        \
         new: 10/s\n",
    );
    assert_ne!(raised, NARROWED, "the group's rate is where it was");
    let expectations = claims_on(NARROWED_ON, &raised);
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
    assert_eq!(
        needle("firewall:ceiling/printers/concurrent"),
        "add @atomos_concurrent_printers { ip saddr ct count over 20000 }"
    );
    assert_eq!(
        needle("firewall:ceiling/printers/new"),
        "add @atomos_new_printers { ip saddr limit rate over 10/second burst 40 packets }"
    );
    for (id, field) in [
        (
            "firewall:ceiling/printers/concurrent",
            "firewall.client_groups.connections.concurrent",
        ),
        (
            "firewall:ceiling/printers/new",
            "firewall.client_groups.connections.new",
        ),
    ] {
        assert_eq!(find(id).origin.field, field, "{id}");
    }
    // The table's size, as sysctl answers it, on every image.
    for setting in ["nf_conntrack_max", "nf_conntrack_buckets"] {
        let held = find(&format!("firewall:connection_table/{setting}"));
        assert_eq!(held.level, Level::Three);
        assert!(
            matches!(&held.breaker, Breaker::Commands { breaks, .. } if breaks.contains(setting)),
            "{:?}",
            held.breaker
        );
    }
    // A group that says nothing of its own claims nothing of its own.
    let ids: Vec<String> = claims_on(NARROWED_ON, NARROWED)
        .into_iter()
        .map(|expectation| expectation.id)
        .collect();
    assert!(
        !ids.iter()
            .any(|id| id.starts_with("firewall:ceiling/printers")),
        "{ids:?}"
    );
    // And one that raises one ceiling claims that one alone.
    let concurrent = NARROWED.replace(
        "      rate: 100/min\n",
        "      rate: 100/min\n      connections:\n        concurrent: 20000\n",
    );
    let ids: Vec<String> = claims_on(NARROWED_ON, &concurrent)
        .into_iter()
        .map(|expectation| expectation.id)
        .collect();
    assert!(
        ids.iter()
            .any(|id| id == "firewall:ceiling/printers/concurrent"),
        "{ids:?}"
    );
    assert!(
        !ids.iter().any(|id| id == "firewall:ceiling/printers/new"),
        "{ids:?}"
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
         network: external\n  - network: wan\nfirewall:\n  client_groups:\n    - name: printers\n      network: private\n      \
         clients:\n        - address: 192.168.10.50\n    - name: admins\n      network: private\n      \
         clients:\n        - address: 192.168.10.60\n  routes:\n{routes}\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
    )
}

#[test]
fn a_narrowing_is_claimed_port_by_port_of_what_nftables_holds() {
    // Q-095: a pair may be open on some ports and narrowed on others, so the
    // claim is each narrowed port's own -- asked of nftables' answer, rule by
    // rule -- and a narrowed entry with no ports claims every port nothing
    // else on the pair answers for.
    let narrowings = |routes: &str| -> Vec<(String, Check)> {
        claims_on(ROUTING_ON, &routing(routes))
            .into_iter()
            .filter(|expectation| expectation.id.starts_with("firewall:narrowed/"))
            .map(|expectation| (expectation.id, expectation.check))
            .collect()
    };
    let narrowed = |port: Option<Port>, exempt: &[Port], sets: &[&str]| Check::NarrowedTo {
        from: "private".to_owned(),
        to: "external".to_owned(),
        port,
        exempt: exempt.to_vec(),
        sets: sets.iter().map(|set| (*set).to_owned()).collect(),
    };

    assert_eq!(
        narrowings(
            "    - from: private\n      to: external\n      client_groups: [printers]\n      \
             ports: [tcp/443, udp/123]\n"
        ),
        [
            (
                "firewall:narrowed/private->external/tcp/443".to_owned(),
                narrowed(Some(Port::tcp(443)), &[], &["group.printers"])
            ),
            (
                "firewall:narrowed/private->external/udp/123".to_owned(),
                narrowed(Some(Port::udp(123)), &[], &["group.printers"])
            ),
        ]
    );
    assert_eq!(
        narrowings("    - from: private\n      to: external\n      client_groups: [printers]\n"),
        [(
            "firewall:narrowed/private->external/any".to_owned(),
            narrowed(None, &[], &["group.printers"])
        )]
    );

    // The web for everyone, SSH for the administrators, and everything else
    // for the printers: SSH is the administrators' -- and the printers', whose
    // entry grants every port -- and every port but those two is the printers'.
    assert_eq!(
        narrowings(
            "    - from: private\n      to: external\n      ports: [tcp/80]\n    \
             - from: private\n      to: external\n      client_groups: [admins]\n      ports: [tcp/22]\n    \
             - from: private\n      to: external\n      client_groups: [printers]\n"
        ),
        [
            (
                "firewall:narrowed/private->external/tcp/22".to_owned(),
                narrowed(
                    Some(Port::tcp(22)),
                    &[],
                    &["group.admins", "group.printers"]
                )
            ),
            (
                "firewall:narrowed/private->external/any".to_owned(),
                narrowed(None, &[Port::tcp(22), Port::tcp(80)], &["group.printers"])
            ),
        ]
    );
}

#[test]
fn a_narrowing_exempts_only_what_is_open_on_its_own_pair() {
    // Open entries on other pairs -- from the same network to another, to
    // the same network from another -- are theirs, and exempt nothing here.
    let lab = routing(
        "    - from: private\n      to: lab\n      ports: [tcp/8080]\n    - from: lab\n      \
         to: external\n      ports: [tcp/25]\n    - from: private\n      to: external\n      \
         client_groups: [printers]\n",
    )
    .replace(
        "  - network: external\n",
        "  - network: lab\n    role: provider\n  - network: external\n",
    );
    let narrowed: Vec<(String, Check)> = claims_on(
        &ROUTING_ON.replace(
            "  - name: external\n",
            "  - name: lab\n    vlan: 81\n    range: 192.168.11.0/24\n  - name: external\n",
        ),
        &lab,
    )
    .into_iter()
    .filter(|expectation| expectation.id.starts_with("firewall:narrowed/"))
    .map(|expectation| (expectation.id, expectation.check))
    .collect();
    assert_eq!(
        narrowed,
        [(
            "firewall:narrowed/private->external/any".to_owned(),
            Check::NarrowedTo {
                from: "private".to_owned(),
                to: "external".to_owned(),
                port: None,
                exempt: Vec::new(),
                sets: vec!["group.printers".to_owned()],
            }
        )]
    );
}

#[test]
fn a_group_is_claimed_by_the_set_its_clients_are_matched_by() {
    // By address alone where any client is, by hardware and address where
    // every client is bound: the set nftables lists the group as.
    let set = |blocks: &str, source: &str| -> String {
        match claims_on(blocks, source)
            .into_iter()
            .find(|expectation| expectation.id == "firewall:group/printers")
            .expect("the group is claimed")
            .check
        {
            Check::CommandOutputContains { needle, .. } => needle,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(set(NARROWED_ON, NARROWED), "set group.printers.bound {");
    assert_eq!(
        set(
            ROUTING_ON,
            &routing("    - from: private\n      to: external\n      client_groups: [printers]\n")
        ),
        "set group.printers {"
    );
}

#[test]
fn an_address_is_kept_for_a_bound_client_only_where_this_machine_hands_them_out() {
    // A group on a network this machine joins -- somebody else's DHCP --
    // has nobody here to keep an address for it, however many networks this
    // machine does serve.
    let ids = |source: &str| -> Vec<String> {
        claims_on(NARROWED_ON, source)
            .into_iter()
            .map(|expectation| expectation.id)
            .filter(|id| id.starts_with("firewall:reserved/"))
            .collect()
    };
    assert_eq!(ids(NARROWED), ["firewall:reserved/printers/192.168.10.50"]);
    let theirs = NARROWED
        .replace("      network: private\n", "      network: external\n")
        .replace("      rate: 100/min\n", "")
        .replace("      client_groups: [printers]\n", "");
    assert_eq!(ids(&theirs), Vec::<String>::new());
}

#[test]
fn a_pair_with_an_entry_for_each_group_claims_each_entry_once() {
    // Two entries narrowed to two groups, on different ports and with
    // different ceilings: each rate is its entry's, the narrowing and a port
    // both name are the pair's, and no two claims share a name.
    let expectations = claims_on(
        ROUTING_ON,
        &routing(
            "    - from: private\n      to: external\n      client_groups: [printers]\n      \
         ports: [tcp/443]\n      rate: 10/s\n    - from: private\n      to: external\n      \
         client_groups: [admins, printers]\n      ports: [tcp/22, tcp/443]\n      rate: 20/s\n",
        ),
    );
    let ids: Vec<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    let unique: BTreeSet<&str> = ids.iter().copied().collect();
    assert_eq!(unique.len(), ids.len(), "duplicate expectation id: {ids:?}");
    for (id, times) in [
        ("firewall:rate/private->external/printers/egress", 1),
        ("firewall:rate/private->external/admins,printers/ingress", 1),
        ("firewall:narrowed/private->external/tcp/443", 1),
        ("firewall:narrowed/private->external/tcp/22", 1),
        ("firewall:port/private->external/tcp/443", 1),
        ("firewall:port/private->external/tcp/22", 1),
        ("firewall:only/private->external/printers", 1),
        ("firewall:only/private->external/admins", 1),
    ] {
        assert_eq!(ids.iter().filter(|i| **i == id).count(), times, "{id}");
    }

    // An entry open to the whole network is the pair's only one, and its rate
    // is named by the pair alone.
    let expectations = claims_on(
        ROUTING_ON,
        &routing("    - from: private\n      to: external\n      rate: 10/s\n"),
    );
    assert!(
        expectations
            .iter()
            .any(|expectation| expectation.id == "firewall:rate/private->external/egress")
    );
}

#[test]
fn a_group_without_a_rate_or_a_mac_claims_neither() {
    // A claim follows from a declaration, not from the shape of the type.
    let expectations = claims_on(
        indoc! {"
            domain: home.arpa
            networks:
              - name: private
                vlan: 90
                range: 192.168.10.0/24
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
            firewall:
              client_groups:
                - name: printers
                  network: private
                  clients:
                    - address: 192.168.10.50
              routes:
                - from: private
                  to: external
                  client_groups: [printers]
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
    assert!(!ids.contains(&"firewall:group_rate/printers"));
    assert!(!ids.contains(&"firewall:member_mac/printers/192.168.10.50"));
    assert!(!ids.iter().any(|i| i.starts_with("firewall:rate/")));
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
    assert_eq!(served.origin.field, "networks.dhcp");
}

#[test]
fn a_client_may_carry_its_own_limit() {
    // The innermost of the three levels: a group limit caps the group
    // together, this catches one outlier inside it.
    let expectations = claims_on(
        indoc! {"
            domain: home.arpa
            networks:
              - name: private
                vlan: 120
                range: 192.168.10.0/24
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
            firewall:
              client_groups:
                - name: printers
                  network: private
                  rate: 1000/min
                  clients:
                    - address: 192.168.10.50
                      rate: 100/min
              routes:
                - from: private
                  to: external
                  client_groups: [printers]
                  rate: 10000/min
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
    for expected in [
        "firewall:rate/private->external/printers/egress",
        "firewall:group_rate/printers/ingress",
        "firewall:member_rate/printers/192.168.10.50/egress",
        "firewall:member_rate_counts/printers/192.168.10.50/ingress",
    ] {
        assert!(ids.contains(&expected), "missing {expected}");
    }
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
    assert_eq!(ingress.origin.field, "firewall.routes.download");
    assert_eq!(ingress.origin.line, Some(21), "the line `download:` is on");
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
    assert_eq!(egress.origin.field, "firewall.routes.upload");
    assert_eq!(egress.origin.line, Some(22), "the line `upload:` is on");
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
fn a_bound_client_of_a_group_that_is_all_bound_claims_there_is_no_loose_set() {
    // With every client bound, the ruleset has no set that ignores hardware,
    // so that it is absent is the claim -- after the bound set is there.
    let blocks = indoc! {"
        domain: home.arpa
        networks:
          - name: private
            vlan: 20
            range: 192.168.10.0/24
          - name: external
            internet: exposed
    "};
    let source = indoc! {"
        vault:
          unlock: passphrase
        networks:
          - network: private
            role: provider
          - network: external
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        firewall:
          client_groups:
            - name: printers
              network: private
              clients:
                - address: 192.168.10.51
                  mac: \"aa:bb:cc:dd:ee:ff\"
          routes:
            - from: private
              to: external
              client_groups: [printers]
    "};
    let claim = claims_on(blocks, source)
        .into_iter()
        .find(|claim| claim.id == "firewall:member_mac/printers/192.168.10.51")
        .expect("the bound-only claim");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a yes or no: {:?}", claim.check);
    };
    assert_eq!(
        argv.last().map(String::as_str),
        Some(
            "nft list set inet atomos group.printers.bound >/dev/null && ! nft list set inet atomos \
             group.printers >/dev/null 2>&1"
        )
    );

    // Beside a client named by its address alone, the loose set is there, and
    // the bound client's address is the one thing not in it.
    let mixed = source.replace(
        "      clients:\n",
        "      clients:\n        - address: 192.168.10.50\n",
    );
    let claim = claims_on(blocks, &mixed)
        .into_iter()
        .find(|claim| claim.id == "firewall:member_mac/printers/192.168.10.51")
        .expect("the bound-only claim");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a yes or no: {:?}", claim.check);
    };
    assert!(
        argv.last().is_some_and(|script| script.ends_with(
            "! nft get element inet atomos group.printers '{ 192.168.10.51 }' >/dev/null 2>&1"
        )),
        "{argv:?}"
    );
}

/// FNV-1a, 64 bits, as its authors publish it.
fn fnv1a(text: &str) -> u64 {
    let mut hash: u64 = 14_695_981_039_346_656_037;
    for byte in text.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(1_099_511_628_211);
    }
    hash
}

#[test]
fn a_limit_whose_name_nftables_would_refuse_keeps_its_beginning_and_a_digest() {
    use std::fmt::Write as _;
    // Names past 255 characters make nftables refuse the whole ruleset: a
    // route narrowed to a dozen groups of long names is named by the first
    // 238 characters and FNV-1a of the whole, and a client's limit by its
    // group and its address.
    assert_eq!(fnv1a("a"), 0xaf63_dc4c_8601_ec8c, "the published vector");
    let groups: Vec<String> = (10..22)
        .map(|number| format!("a-group-whose-name-is-long-{number}"))
        .collect();
    let mut source = "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: \
                      provider\n  - network: external\n  - network: wan\nfirewall:\n  client_groups:\n"
        .to_owned();
    for (index, group) in groups.iter().enumerate() {
        let _ = write!(
            source,
            "    - name: {group}\n      network: private\n      clients:\n        - address: \
             192.168.10.{}\n",
            index + 10
        );
        if index == 0 {
            source.push_str("          rate: 5/s\n");
        }
    }
    let _ = write!(
        source,
        "  routes:\n    - from: private\n      to: external\n      client_groups: [{}]\n      rate: \
         10/s\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        groups.join(", ")
    );
    let expectations = claims_on(ROUTING_ON, &source);
    let needle = |prefix: &str| -> String {
        let claim = expectations
            .iter()
            .find(|expectation| {
                expectation.id.starts_with(prefix) && expectation.id.ends_with("/egress")
            })
            .unwrap_or_else(|| panic!("{prefix}"));
        match &claim.check {
            Check::CommandOutputContains { needle, .. } => needle.clone(),
            other => panic!("{other:?}"),
        }
    };
    let whole = format!("route.private.external.for.{}.egress", groups.join("."));
    assert!(whole.len() > 255, "{}", whole.len());
    assert_eq!(
        needle("firewall:rate_counts/private->external/"),
        format!(
            "limit name \"{}.{:016x}\" drop",
            &whole[..238],
            fnv1a(&whole)
        )
    );
    assert_eq!(
        needle("firewall:member_rate_counts/"),
        "limit name \"client.a-group-whose-name-is-long-10.192.168.10.10.egress\" drop"
    );
}

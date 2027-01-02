// SPDX-License-Identifier: Apache-2.0

//! What a running router is held to of what leaves the networks it serves:
//! the addresses no router forwards, the DNS bypass closed, the names
//! answered absent, the denylist and the containment signals -- each claim
//! asked where the prober can ask it, with a breaker that takes the rule
//! away.

use atomos_config::expectations::{Argv, Check, Level, NameFrom};
use atomos_config::schema::firewall::Port;
use atomos_test_world::answer::Outcome;
use indoc::indoc;

use super::common::claims::{breaks, claim, claims_on, commands};

/// The project of [`ROUTER`]: `lan` and `lab`, which it serves -- `lan`'s
/// addresses handed out, `lab`'s set by hand -- and `uplink`, its way out.
const PROJECT: &str = indoc! {"
    domain: home.arpa
    networks:
      - name: lan
        vlan: 10
        range: 192.168.10.0/24
        dhcp: 192.168.10.100-192.168.10.200
      - name: lab
        vlan: 30
        range: 192.168.30.0/24
      - name: uplink
        internet: exposed
"};

/// A router of [`PROJECT`]: `lan` routed out, `lab` without a route.
const ROUTER: &str = indoc! {"
    networks:
      - network: lan
        role: provider
      - network: lab
        role: provider
      - network: uplink
        address: 5.1.0.20/24
        gateway: 5.1.0.1
    dns:
      upstream: [9.9.9.9, 149.112.112.112]
    vault:
      unlock: passphrase
    firewall:
      routes:
        - from: lan
          to: uplink
"};

/// Verifies: REQ-FIREWALL-232. Technique: scenario, a router that
/// forwards. Oracle: specification (the forward chain's drop, counted, and
/// a breaker that takes it out).
#[test]
fn what_no_router_forwards_is_claimed_dropped_in_the_forward_chain() {
    let claims = claims_on(PROJECT, ROUTER);
    let unforwarded = claim(&claims, "firewall:unforwarded");
    assert_eq!(unforwarded.level, Level::Two);
    assert_eq!(
        unforwarded.check,
        Check::CommandOutputContains {
            argv: Argv::new(["nft", "list", "chain", "inet", "atomos", "forward"]),
            needle: "ip daddr @unforwarded counter name \"dropped.unforwarded\" drop".to_owned(),
        }
    );
    assert!(
        breaks(unforwarded)
            .contains("nft -a list chain inet atomos forward | grep -F -- '@unforwarded'"),
        "{}",
        breaks(unforwarded)
    );
}

/// Verifies: REQ-FIREWALL-176, REQ-FIREWALL-177. Technique: partition, a
/// network whose names the router serves and whose addresses it hands out,
/// routed out, and one whose clients are set by hand. Oracle:
/// specification (a question to the first resolver asked upstream answered
/// with the router's own address, which only its view holds, asked where
/// the prober stands as a leased client; every client counted; DNS over TLS
/// not crossing).
#[test]
fn a_question_to_another_resolver_is_claimed_answered_by_the_router_s() {
    let claims = claims_on(PROJECT, ROUTER);
    let asked: Vec<&str> = claims
        .iter()
        .map(|claim| claim.id.as_str())
        .filter(|id| id.starts_with("firewall:dns_"))
        .collect();
    assert_eq!(
        asked,
        [
            "firewall:dns_redirected/lan",
            "firewall:dns_counted/lan",
            "firewall:dns_counted/lab",
        ]
    );
    let redirected = claim(&claims, "firewall:dns_redirected/lan");
    assert_eq!(redirected.level, Level::Four);
    match &redirected.check {
        Check::Resolves(NameFrom {
            network,
            on,
            answered,
            at,
            address,
            ..
        }) => {
            assert_eq!((network.as_str(), on.as_str()), ("lan", "lan"));
            assert!(*answered);
            assert_eq!(at.as_deref(), Some("9.9.9.9"));
            assert_eq!(address.as_deref(), Some("192.168.10.1"));
        }
        other => panic!("{other:?}"),
    }
    assert!(breaks(redirected).contains("grep -F -- 'dport 53 redirect'"));
    // Routed out on every port, the question the redirect no longer takes
    // reaches the resolver asked, which answers otherwise.
    assert_eq!(commands(&redirected.breaker).2, Outcome::Otherwise);
    let counted = claim(&claims, "firewall:dns_counted/lan");
    assert!(breaks(counted).contains("grep -F -- '@dns.redirected.lan'"));
    assert_eq!(
        counted.check,
        Check::CommandOutputContains {
            argv: Argv::new(["nft", "list", "chain", "inet", "atomos", "redirection"]),
            needle: "update @dns.redirected.lan { ip saddr counter".to_owned(),
        }
    );
    let encrypted = claim(&claims, "firewall:encrypted_dns/lan->uplink");
    assert_eq!(
        encrypted.check,
        Check::DoesNotRouteFrom {
            from: "lan".to_owned(),
            to: "uplink".to_owned(),
            port: Some(Port::tcp(853)),
        }
    );
    assert!(breaks(encrypted).contains("grep -F -- 'th dport 853 counter'"));
}

/// Verifies: REQ-FIREWALL-176. Technique: partition, a network whose route
/// out carries DNS and one whose route out carries HTTPS alone. Oracle:
/// specification (with the redirect taken out, the question goes to the
/// resolver asked: answered otherwise where a route carries it out, and
/// nowhere, unanswered, where none does -- the gateway's `voice`, which no
/// route takes out, found so on a machine).
#[test]
fn a_question_the_redirect_no_longer_takes_is_met_as_the_routes_carry_it() {
    let routed = claims_on(PROJECT, ROUTER);
    let (_, _, met) = commands(&claim(&routed, "firewall:dns_redirected/lan").breaker);
    assert_eq!(met, Outcome::Otherwise);
    let https_alone = ROUTER.replace(
        "    - from: lan\n      to: uplink\n",
        "    - from: lan\n      to: uplink\n      ports: [tcp/443]\n",
    );
    assert_ne!(https_alone, ROUTER, "the route narrowed");
    let narrowed = claims_on(PROJECT, &https_alone);
    let (_, _, met) = commands(&claim(&narrowed, "firewall:dns_redirected/lan").breaker);
    assert_eq!(met, Outcome::Silent);
}

/// Verifies: REQ-NET-609. Technique: decision table, the canary and each
/// discovery beneath the domain the network's clients search. Oracle:
/// specification (answered without an address; broken by an address
/// answered in the network's view).
#[test]
fn the_canary_and_each_discovery_are_claimed_answered_absent() {
    let claims = claims_on(PROJECT, ROUTER);
    let absent: Vec<&str> = claims
        .iter()
        .filter_map(|claim| claim.id.strip_prefix("networks:absent/lan/"))
        .collect();
    assert_eq!(absent.len(), 3, "{absent:?}");
    assert_eq!(absent[0], "use-application-dns.net");
    assert!(absent[1].starts_with("wpad.") && absent[1].ends_with("home.arpa"));
    assert!(absent[2].starts_with("isatap.") && absent[2].ends_with("home.arpa"));
    let canary = claim(&claims, "networks:absent/lan/use-application-dns.net");
    match &canary.check {
        Check::Resolves(asked) => {
            assert_eq!(asked.name, "use-application-dns.net");
            assert!(!asked.answered);
            assert_eq!(asked.at, None);
        }
        other => panic!("{other:?}"),
    }
    // Told and mended by the test daemon over the resolver's control
    // socket: no image carries Debian's `unbound-control` (decision 0313).
    // Mended to the zone the view was written with, answered absent.
    let (broken, mended, outcome) = commands(&canary.breaker);
    assert_eq!(
        (broken, mended, outcome),
        (
            "/usr/lib/atomos/atomos-testd view-local-zone 'lan' 'use-application-dns.net.' \
             static && /usr/lib/atomos/atomos-testd view-local-data 'lan' \
             'use-application-dns.net.' '192.0.2.66'",
            "/usr/lib/atomos/atomos-testd view-local-zone-remove 'lan' \
             'use-application-dns.net.' && /usr/lib/atomos/atomos-testd view-local-zone 'lan' \
             'use-application-dns.net.' always_nxdomain",
            Outcome::Otherwise
        )
    );
    for claim in claims
        .iter()
        .filter(|claim| claim.id.starts_with("networks:absent/"))
    {
        let (broken, mended, _) = commands(&claim.breaker);
        assert!(
            !broken.contains("unbound-control") && !mended.contains("unbound-control"),
            "{}: {broken} / {mended}",
            claim.id
        );
    }
}

/// Verifies: REQ-NET-609. Technique: partition, a network whose addresses
/// the router hands out and one whose clients are set by hand. Oracle:
/// specification (DHCP sends no option 252 on a network that declares no
/// proxy, asked by a client that requests it; broken by the option added
/// to the network's pool, the edit held to its line).
#[test]
fn a_network_whose_addresses_are_handed_out_is_claimed_told_of_no_proxy() {
    let claims = claims_on(PROJECT, ROUTER);
    let untold: Vec<(&str, &Check)> = claims
        .iter()
        .filter(|claim| claim.id.starts_with("networks:proxy_untold/"))
        .map(|claim| (claim.id.as_str(), &claim.check))
        .collect();
    assert_eq!(
        untold,
        [(
            "networks:proxy_untold/lan",
            &Check::ProxyUntold {
                network: "lan".to_owned()
            }
        )]
    );
    let untold = claim(&claims, "networks:proxy_untold/lan");
    assert_eq!(untold.level, Level::Three);
    assert_eq!(
        breaks(untold),
        "cp -p '/etc/kea/subnets/lan.json' '/run/atomos-broken-kea-lan-proxy.json' && sed -i \
         's/^\\( *\"option-data\": \\[\\)$/\\1 { \"code\": 252, \"space\": \"dhcp4\", \
         \"csv-format\": false, \"data\": \"687474703a2f2f777061642f777061642e646174\" },/' \
         '/etc/kea/subnets/lan.json' && grep -qF '\"code\": 252' '/etc/kea/subnets/lan.json' && \
         systemctl restart 'atomos-kea@lan.service'"
    );
}

/// Verifies: REQ-FIREWALL-73, REQ-FIREWALL-74, REQ-OBSERVE-240. Technique:
/// decision table, a network routed out and one without a route. Oracle:
/// specification (Q-561: the first TCP port of each family of the denylist
/// does not cross; each drop and each egress attempt without a route said
/// and counted for its network).
#[test]
fn the_denylist_and_the_containment_signals_are_claimed_of_their_networks() {
    let claims = claims_on(PROJECT, ROUTER);
    for (id, port) in [
        ("firewall:denied/lan->uplink/tcp/25", 25),
        ("firewall:denied/lan->uplink/tcp/23", 23),
    ] {
        let denied = claim(&claims, id);
        assert_eq!(
            denied.check,
            Check::DoesNotRouteFrom {
                from: "lan".to_owned(),
                to: "uplink".to_owned(),
                port: Some(Port::tcp(port)),
            },
            "{id}"
        );
        assert!(
            breaks(denied).contains("grep -F -- 'counter name \"egress.denied.lan\"'"),
            "{id}"
        );
    }
    for (what, prefix, counter) in [
        (
            "denied/lan->uplink",
            "atomos-egress-denied lan: ",
            "egress.denied.lan",
        ),
        (
            "unrouted/lab",
            "atomos-egress-unrouted lab: ",
            "egress.unrouted.lab",
        ),
    ] {
        // One needle a claim, asked of the ruleset without a shell; each
        // broken by its own rule taken out.
        for (family, needle, taken) in [
            (
                "signalled",
                format!("log prefix \"{prefix}\""),
                format!("log prefix \"{prefix}\""),
            ),
            (
                "counted",
                format!("counter name \"{counter}\" drop"),
                format!("counter name \"{counter}\""),
            ),
        ] {
            let id = format!("firewall:{family}/{what}");
            let said = claim(&claims, &id);
            assert_eq!(said.level, Level::Two, "{id}");
            match &said.check {
                Check::CommandOutputContains {
                    argv,
                    needle: asked,
                } => {
                    assert_eq!(argv[0], "nft", "{id}");
                    assert_eq!(*asked, needle, "{id}");
                }
                other => panic!("{id}: {other:?}"),
            }
            assert!(
                breaks(said).contains(&format!("grep -F -- '{taken}'")),
                "{id}: {}",
                breaks(said)
            );
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What the reflector of multicast DNS and SSDP claims (roadmap M5.68,
//! network-isolation research section 5.3), held to the requirements the
//! claims trace:
//!
//! - **C1**: for each pair between two networks, `reflect:mdns/<S>/<T>`
//!   and `reflect:ssdp/<S>/<T>` announce on the announcer at the first
//!   port the pair reaches -- SSDP at its first TCP port, and only where
//!   it reaches one -- and beside it the next port the pair lacks, where
//!   it lacks one.
//! - **C2**: `reflect:one_way/<S>/<T>` exists exactly where no pair goes
//!   the other way, and announces on `T` what `S` is not to see.
//! - **C3**: within a network that keeps its clients apart,
//!   `reflect:same_network/<N>` has a client announce a machine's opening
//!   at the machine's address, speaking for it, not to be seen (decision
//!   0284, review finding 2), and is shown able to fail by the reflector's
//!   own tests, which no table laid over makes untrue.
//! - **C4**: `reflect:rate/<N>` once for each network announcing into
//!   another.
//! - **C5**: none of them where nothing is reflected.
//! - **C6**: each but `same_network` is broken by the reflector's table
//!   laid over for its unit alone, the allowance taken away -- or, for
//!   `one_way`, the pair the other way added.
//!
//! Each test says its technique and its oracle.

use atomos_config::expectations::{Breaker, Why};
use atomos_port::Port;
use atomos_test_answer::Outcome;
use atomos_test_world::claim::{Announced, Check, Discovery, Level};
use indoc::indoc;

use super::common::claims::{claim, claims_on};

/// A project of two networks a router provides, and the one the internet
/// reaches into.
const PROJECT: &str = indoc! {"
    domain: home.arpa
    networks:
      - name: office
        vlan: 10
        range: 10.0.1.0/24
      - name: printers
        vlan: 20
        range: 10.0.2.0/24
      - name: uplink
        internet: exposed
"};

/// The router of [`PROJECT`], `routes` -- the entries of
/// `firewall.routes` as its file writes them -- last.
fn reflecting_router(routes: &str) -> String {
    let firewall = if routes.is_empty() {
        String::new()
    } else {
        format!("firewall:\n  routes:\n{routes}")
    };
    format!(
        "networks:\n  - network: office\n    role: provider\n  - network: printers\n    role: \
         provider\n  - network: uplink\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  \
         unlock: passphrase\n{firewall}"
    )
}

/// A route of the router's from `from` to `to`, with `ports` where it
/// names any.
fn route_between(from: &str, to: &str, ports: &[&str]) -> String {
    let named = if ports.is_empty() {
        String::new()
    } else {
        format!("      ports: [{}]\n", ports.join(", "))
    };
    format!("    - from: {from}\n      to: {to}\n{named}")
}

/// The reflector's claims of the router with `routes`, in order.
fn reflected(routes: &str) -> Vec<atomos_config::expectations::Expectation> {
    claims_on(PROJECT, &reflecting_router(routes))
        .into_iter()
        .filter(|claim| claim.id.starts_with("reflect:"))
        .collect()
}

/// An announcement at the announcer's own address.
fn own(port: Port) -> Announced {
    Announced { port, host: None }
}

#[test]
fn a_route_narrowed_to_ports_makes_each_claim_of_its_pair_once_in_order() {
    // Technique: equivalence partitioning -- one route between two
    // provided networks, narrowed to a TCP and a UDP port. Oracle: C1, C2
    // and C4 -- the ids exactly, the first port seen and the next one the
    // pair lacks unseen, one way where no route comes back.
    let claims = reflected(&route_between(
        "office",
        "printers",
        &["tcp/631", "udp/5353"],
    ));
    let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "reflect:mdns/printers/office",
            "reflect:one_way/printers/office",
            "reflect:ssdp/printers/office",
            "reflect:rate/printers",
        ]
    );
    assert_eq!(
        claims[0].check,
        Check::Reflected {
            protocol: Discovery::Mdns,
            announcer: "printers".to_owned(),
            listener: "office".to_owned(),
            seen: Some(own(Port::tcp(631))),
            unseen: Some(own(Port::tcp(632))),
        }
    );
    assert_eq!(
        claims[1].check,
        Check::Reflected {
            protocol: Discovery::Mdns,
            announcer: "office".to_owned(),
            listener: "printers".to_owned(),
            seen: None,
            unseen: Some(own(Port::tcp(631))),
        }
    );
    assert_eq!(
        claims[2].check,
        Check::Reflected {
            protocol: Discovery::Ssdp,
            announcer: "printers".to_owned(),
            listener: "office".to_owned(),
            seen: Some(own(Port::tcp(631))),
            unseen: Some(own(Port::tcp(632))),
        }
    );
    assert_eq!(
        claims[3].check,
        Check::ReflectedUnderFlood {
            announcer: "printers".to_owned(),
            listener: "office".to_owned(),
            announced: Announced {
                port: Port::tcp(631),
                host: None,
            },
        }
    );
    // Asked of the running stack, and said of the route's line: the
    // file's thirteenth, where the route is written.
    for claim in &claims {
        assert_eq!(claim.level, Level::Four, "{}", claim.id);
        assert_eq!(claim.origin.field(), "firewall.routes.from", "{}", claim.id);
        assert_eq!(claim.origin.line(), Some(13), "{}", claim.id);
    }
}

#[test]
fn a_network_announcing_into_two_is_claimed_under_flood_once() {
    // Technique: boundary value -- the second pair of one announcer, the
    // printers reached from the office and from the guests. Oracle: C4 --
    // one rate claim for each network announcing into another, however
    // many it announces into.
    let project = indoc! {"
        domain: home.arpa
        networks:
          - name: office
            vlan: 10
            range: 10.0.1.0/24
          - name: printers
            vlan: 20
            range: 10.0.2.0/24
          - name: guests
            vlan: 30
            range: 10.0.3.0/24
          - name: uplink
            internet: exposed
    "};
    let router = format!(
        "networks:\n  - network: office\n    role: provider\n  - network: printers\n    role: \
         provider\n  - network: guests\n    role: provider\n  - network: uplink\ndns:\n  \
         upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\nfirewall:\n  \
         routes:\n{}{}",
        route_between("office", "printers", &["tcp/631"]),
        route_between("guests", "printers", &["tcp/631"])
    );
    let claims = claims_on(project, &router);
    let ids = |prefix: &str| -> Vec<String> {
        let mut ids: Vec<String> = claims
            .iter()
            .filter(|claim| claim.id.starts_with(prefix))
            .map(|claim| claim.id.clone())
            .collect();
        ids.sort();
        ids
    };
    assert_eq!(
        ids("reflect:mdns/printers/"),
        [
            "reflect:mdns/printers/guests",
            "reflect:mdns/printers/office"
        ],
        "two pairs from the printers"
    );
    assert_eq!(ids("reflect:rate/"), ["reflect:rate/printers"]);
}

#[test]
fn nothing_reflected_is_nothing_claimed() {
    // Technique: boundary value -- no route at all, and a route to the
    // network the internet reaches into, which takes no part. Oracle: C5.
    assert_eq!(reflected(""), []);
    assert_eq!(reflected(&route_between("office", "uplink", &[])), []);
}

#[test]
fn a_route_each_way_is_claimed_one_way_in_neither_direction() {
    // Technique: equivalence partitioning -- two routes each other's
    // reverse. Oracle: C2 -- one way is claimed only where nothing comes
    // back; each direction keeps its own mDNS, SSDP and rate claim.
    let claims = reflected(&format!(
        "{}{}",
        route_between("office", "printers", &[]),
        route_between("printers", "office", &[])
    ));
    let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "reflect:mdns/office/printers",
            "reflect:ssdp/office/printers",
            "reflect:mdns/printers/office",
            "reflect:ssdp/printers/office",
            "reflect:rate/office",
            "reflect:rate/printers",
        ]
    );
}

#[test]
fn a_route_to_every_port_announces_at_ipp_s_and_withholds_nothing() {
    // Technique: boundary value -- a route that names no port reaches every
    // one, so no port is lacked. Oracle: C1 -- seen at 631, IPP's, as a
    // printer announces itself; nothing unseen.
    let claims = reflected(&route_between("office", "printers", &[]));
    let mdns = claim(&claims, "reflect:mdns/printers/office");
    assert_eq!(
        mdns.check,
        Check::Reflected {
            protocol: Discovery::Mdns,
            announcer: "printers".to_owned(),
            listener: "office".to_owned(),
            seen: Some(own(Port::tcp(631))),
            unseen: None,
        }
    );
    // Broken by the whole of every port narrowed to one the claim does not
    // announce at.
    let Breaker::Commands {
        breaks, outcome, ..
    } = &mdns.breaker
    else {
        panic!("{:?}", mdns.breaker);
    };
    assert_eq!(*outcome, Outcome::Silent);
    assert!(
        breaks.starts_with(
            "sed 's#\"every\"#[\"tcp/632\"]#g' '/usr/lib/atomos/reflect/table.json' > "
        ),
        "{breaks}"
    );
}

#[test]
fn a_route_of_udp_alone_is_announced_by_mdns_and_never_by_ssdp() {
    // Technique: equivalence partitioning -- a route that reaches no TCP
    // port. Oracle: C1 -- SSDP's `LOCATION` is reached over TCP, so no
    // device on it can be reached through the route, and SSDP is claimed
    // nowhere; multicast DNS announces at the UDP port.
    let claims = reflected(&route_between("office", "printers", &["udp/5060"]));
    assert!(
        claims
            .iter()
            .all(|claim| !claim.id.starts_with("reflect:ssdp/")),
        "{claims:?}"
    );
    assert_eq!(
        claim(&claims, "reflect:mdns/printers/office").check,
        Check::Reflected {
            protocol: Discovery::Mdns,
            announcer: "printers".to_owned(),
            listener: "office".to_owned(),
            seen: Some(own(Port::udp(5060))),
            unseen: Some(own(Port::udp(5061))),
        }
    );
}

#[test]
fn each_claim_is_broken_by_its_reflector_s_table_laid_over_without_what_it_announces() {
    // Technique: decision table over the claims of one pair. Oracle: C6 --
    // the table copied with the seen port replaced by one the pair lacks,
    // or with the pair the other way added, checked to be so, laid over
    // the table by the unit's own drop-in, the unit restarted; mended by
    // the drop-in and the copy taken away, the unit restarted.
    let claims = reflected(&route_between(
        "office",
        "printers",
        &["tcp/631", "tcp/632"],
    ));
    let commands = |id: &str| match &claim(&claims, id).breaker {
        Breaker::Commands {
            breaks,
            mends,
            outcome,
        } => (breaks.clone(), mends.clone(), *outcome),
        other => panic!("{id}: {other:?}"),
    };
    // Its port passed in place of the seen one is the one the claim holds
    // unseen: another answer, what is to be withheld passed.
    let (breaks, mends, outcome) = commands("reflect:mdns/printers/office");
    assert_eq!(outcome, Outcome::Otherwise);
    assert_eq!(
        breaks,
        "sed 's#\"tcp/631\"#\"tcp/633\"#g' '/usr/lib/atomos/reflect/table.json' > \
         '/run/atomos-broken-reflect-mdns.json' && grep -qF '\"tcp/633\"' \
         '/run/atomos-broken-reflect-mdns.json' && chmod 0644 \
         '/run/atomos-broken-reflect-mdns.json' && mkdir -p \
         '/run/systemd/system/atomos-reflect@mdns.service.d' && printf %s '[Service]\n\
         BindReadOnlyPaths=/run/atomos-broken-reflect-mdns.json:/usr/lib/atomos/reflect/table.json\n' \
         > '/run/systemd/system/atomos-reflect@mdns.service.d/atomos-broken.conf' && systemctl \
         daemon-reload && systemctl restart 'atomos-reflect@mdns.service'"
    );
    assert_eq!(
        mends,
        "rm '/run/systemd/system/atomos-reflect@mdns.service.d/atomos-broken.conf' && systemctl \
         daemon-reload && rm -f '/run/atomos-broken-reflect-mdns.json' && systemctl restart \
         'atomos-reflect@mdns.service'"
    );
    let (breaks, _, outcome) = commands("reflect:ssdp/printers/office");
    assert_eq!(outcome, Outcome::Otherwise);
    assert!(
        breaks.contains("'/run/atomos-broken-reflect-ssdp.json'")
            && breaks.ends_with("systemctl restart 'atomos-reflect@ssdp.service'"),
        "{breaks}"
    );
    let (breaks, _, outcome) = commands("reflect:one_way/printers/office");
    assert_eq!(outcome, Outcome::Otherwise);
    assert!(
        breaks.starts_with(
            "sed 's#\"pairs\": \\[#\"pairs\": [{\"announcer\": \"office\", \"listener\": \
             \"printers\", \"reach\": [{\"ports\": \"every\"}]},#' "
        ),
        "{breaks}"
    );
    assert!(
        breaks.contains("grep -qF '\"announcer\": \"office\", \"listener\": \"printers\"'"),
        "{breaks}"
    );
    // Nothing of the flood passed: no answer.
    let (breaks, _, outcome) = commands("reflect:rate/printers");
    assert_eq!(outcome, Outcome::Silent);
    assert!(
        breaks.starts_with("sed 's#\"tcp/631\"#\"tcp/633\"#g' "),
        "{breaks}"
    );
}

#[test]
fn within_an_isolated_network_a_client_speaking_for_a_machine_is_claimed_unseen() {
    // Technique: equivalence partitioning -- a network that keeps its
    // clients apart, a machine of the project on it at a fixed address
    // answering SSH there, and no other network. Oracle: C3 and C4 -- the
    // machine's opening announced by a client unseen, no rate claim where
    // nothing is announced into another network; said of the machine's
    // entry in the project file, and left unbroken for its own tests.
    let project = indoc! {"
        name: home
        domain: home.arpa
        sites:
          - name: berlin
            timezone: Europe/Berlin
        networks:
          - name: office
            vlan: 10
            range: 10.0.1.0/24
        machines:
          - name: gw
            instances: one
          - name: files
            instances: one
    "};
    let router = indoc! {"
        networks:
          - network: office
            role: provider
        vault:
          unlock: passphrase
    "};
    let files = indoc! {"
        networks:
          - network: office
            address: 10.0.1.20
        users:
          - name: lena
            shell: /bin/bash
            service: false
        ssh:
          reachable_from: [office]
          users:
            - user: lena
              keys:
                - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse lena@desk
    "};
    let machines =
        atomos_config::recommended::by_name(project, &[("gw", router), ("files", files)])
            .unwrap_or_else(|error| panic!("assembled:\n{}", atomos_error::said(&error)));
    let claims: Vec<_> = atomos_config::expectations::derive(&machines[0])
        .into_iter()
        .filter(|claim| claim.id.starts_with("reflect:"))
        .collect();
    let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
    assert_eq!(ids, ["reflect:same_network/office"]);
    assert_eq!(
        claims[0].check,
        Check::Reflected {
            protocol: Discovery::Mdns,
            announcer: "office".to_owned(),
            listener: "office".to_owned(),
            seen: None,
            unseen: Some(Announced {
                port: Port::tcp(22),
                host: Some("10.0.1.20".to_owned()),
            }),
        }
    );
    assert!(
        matches!(claims[0].breaker, Breaker::Unbreakable(Why::Elsewhere, _)),
        "{:?}",
        claims[0].breaker
    );
    for claim in &claims {
        assert_eq!(claim.origin.field(), "machines.name", "{}", claim.id);
        assert!(claim.origin.in_project(), "{}", claim.id);
        assert_eq!(claim.origin.line(), Some(13), "{}", claim.id);
    }
}

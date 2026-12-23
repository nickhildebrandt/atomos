// SPDX-License-Identifier: Apache-2.0

//! What the clients of a router's networks send out beyond what a route
//! permits, decided from the configuration ([`atomos_config::egress`]): the
//! networks whose DNS bypass is closed, the names answered absent, the
//! denylist each route to a way out withholds and the exception a route
//! makes, the networks without an internet route and the blocks no router
//! forwards -- each held to the specification's rows, written out here by
//! hand as the oracle.

mod common;

use atomos_config::egress::{
    self, CANARY, DISCOVERED, DNS, ENCRYPTED_DNS, Signal, answered_absent, closed_dns, denied,
    redirected_set, unrouted,
};
use atomos_config::filtering;
use atomos_config::protocols::{DENIED_OUTWARD, registered};
use atomos_config::schema::Config;
use atomos_port::{Port, Protocol};

use common::projects::on;
use common::refusals::expect_contradiction_on;

/// The project: the office's network, the guests', a laboratory's whose
/// names the router leaves out, and the internet's.
const OFFICE: &str = "\
domain: office.example.com
networks:
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
  - name: guests
    range: 192.168.20.0/24
    vlan: 20
  - name: lab
    range: 192.168.30.0/24
    vlan: 30
    without: [dns, ntp]
  - name: wan
    internet: exposed
";

/// A router of [`OFFICE`] that serves lan, guests and lab, with `routes`
/// its routes.
fn office_router(routes: &str) -> Config {
    on(OFFICE, &router_source(routes))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The file of [`office_router`].
fn router_source(routes: &str) -> String {
    format!(
        "\
vault:
  unlock: passphrase
networks:
  - network: lan
    role: provider
  - network: guests
    role: provider
  - network: lab
    role: provider
  - network: wan
    role: consumer
    address: dhcp
dns:
  upstream: [9.9.9.9, 149.112.112.112]
firewall:
  routes:
{routes}"
    )
}

/// The names of `networks`.
fn names(networks: &[&atomos_config::schema::networks::Network]) -> Vec<String> {
    networks
        .iter()
        .map(|network| network.name.value.clone())
        .collect()
}

/// The ports of the denylist as Q-561 names them: SMTP, Telnet, the RPC
/// endpoint mapper, `NetBIOS`, SMB and SNMP with its traps, each over TCP
/// and UDP.
fn denylist() -> Vec<Port> {
    let mut out = Vec::new();
    for protocol in [Protocol::Tcp, Protocol::Udp] {
        for number in [23, 25, 135, 136, 137, 138, 139, 161, 162, 445] {
            out.push(Port::new(protocol, number).expect("no port of the list is 0"));
        }
    }
    out.sort();
    out
}

/// Verifies: REQ-FIREWALL-176, REQ-FIREWALL-177. Technique: partition, a
/// network that serves names, one that leaves them out and one the machine
/// joins. Oracle: specification (the bypass closed where the network's
/// names are the machine's to serve; RFC 1035 4.2 and RFC 7858 name the
/// ports).
#[test]
fn the_dns_bypass_is_closed_where_the_machine_serves_the_names() {
    let config = office_router("    - from: lan\n      to: wan\n");
    assert_eq!(names(&closed_dns(&config)), ["lan", "guests"]);
    assert_eq!((DNS, ENCRYPTED_DNS), (53, 853));
    assert_eq!(redirected_set("lan"), "dns.redirected.lan");
}

/// Verifies: REQ-NET-609. Technique: equivalence classes, no domain, one
/// of three labels, one of two and two that share a parent. Oracle:
/// specification (Mozilla's canary domain; a client devolves its search to
/// every parent of two labels or more, as Windows does).
#[test]
fn the_names_answered_absent_are_the_canary_and_each_discovery_beneath_each_search() {
    assert_eq!(
        answered_absent(&[]),
        ["use-application-dns.net", "wpad", "isatap"]
    );
    assert_eq!(
        answered_absent(&["office.example.com"]),
        [
            "use-application-dns.net",
            "wpad",
            "wpad.office.example.com",
            "wpad.example.com",
            "isatap",
            "isatap.office.example.com",
            "isatap.example.com",
        ]
    );
    assert_eq!(
        answered_absent(&["lan.office.example.com", "office.example.com"]),
        [
            "use-application-dns.net",
            "wpad",
            "wpad.lan.office.example.com",
            "wpad.office.example.com",
            "wpad.example.com",
            "isatap",
            "isatap.lan.office.example.com",
            "isatap.office.example.com",
            "isatap.example.com",
        ]
    );
    assert_eq!(CANARY, "use-application-dns.net");
    assert_eq!(DISCOVERED, ["wpad", "isatap"]);
}

/// Verifies: REQ-FIREWALL-73, REQ-FIREWALL-74. Technique: decision table,
/// a route to a way out of every port, one of named ports -- a port of the
/// denylist among them -- and a route between two networks the machine
/// serves. Oracle: specification (Q-561: the denylist is mail between
/// servers and the legacy protocols of a LAN, 25, 135-139, 445, 23, 161
/// and 162 over TCP and UDP; an exception is a route).
#[test]
fn each_route_of_every_port_to_a_way_out_withholds_the_denylist() {
    assert_eq!(registered(&DENIED_OUTWARD), denylist());
    let config = office_router(
        "    - from: lan\n      to: wan\n\
         \x20   - from: guests\n      to: wan\n      ports: [tcp/25, tcp/443]\n\
         \x20   - from: lan\n      to: guests\n",
    );
    let found = denied(&config);
    let pairs: Vec<(&str, &str)> = found
        .iter()
        .map(|denied| (denied.from, denied.to))
        .collect();
    assert_eq!(pairs, [("lan", "wan")]);
    assert_eq!(found[0].ports, denylist());
    assert_eq!(
        found[0].over(Protocol::Tcp),
        [23, 25, 135, 136, 137, 138, 139, 161, 162, 445]
    );
    assert_eq!(found[0].over(Protocol::Udp), found[0].over(Protocol::Tcp));
}

/// Verifies: REQ-FIREWALL-73, REQ-OBSERVE-240. Technique: decision table,
/// a served network with a route to a way out, one with a route to another
/// served network alone and one with none; and a machine with no way out.
/// Oracle: specification (Q-561: an egress attempt from a network without
/// an internet route is a containment signal).
#[test]
fn a_served_network_no_route_takes_to_a_way_out_is_unrouted() {
    let config =
        office_router("    - from: lan\n      to: wan\n    - from: guests\n      to: lan\n");
    let found = unrouted(&config);
    let networks: Vec<&str> = found
        .iter()
        .map(|unrouted| unrouted.network.name.value.as_str())
        .collect();
    assert_eq!(networks, ["guests", "lab"]);
    for unrouted in &found {
        assert_eq!(names(&unrouted.ways_out), ["wan"]);
    }
    let inward = on(
        OFFICE,
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n  \
         - network: guests\n    role: provider\n  - network: lab\n    role: provider\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(unrouted(&inward).is_empty());
}

/// Verifies: REQ-OBSERVE-240. Technique: equivalence classes, each signal.
/// Oracle: specification (a containment signal is a line of the kernel's
/// log under its network's prefix and a counter of its network).
#[test]
fn each_signal_is_said_and_counted_under_its_network() {
    assert_eq!(Signal::BOTH, [Signal::Denied, Signal::Unrouted]);
    assert_eq!(
        Signal::BOTH.map(|signal| signal.counter("lan")),
        ["egress.denied.lan", "egress.unrouted.lan"]
    );
    assert_eq!(
        Signal::BOTH.map(|signal| signal.said("guests")),
        [
            "atomos-egress-denied guests: ",
            "atomos-egress-unrouted guests: "
        ]
    );
    assert_eq!(egress::Signal::Denied.word(), "denied");
}

/// Verifies: REQ-FIREWALL-176, REQ-FIREWALL-177. Technique: decision table,
/// a route from a network whose names the machine serves naming 53, one
/// naming 853, and the same route from a network whose names are left out.
/// Oracle: specification (the firewall answers every question to 53 itself
/// and lets nothing cross on 853, so a route naming either is refused).
#[test]
fn a_route_naming_a_question_the_machine_answers_is_refused() {
    let routes = |ports: &str| {
        format!(
            "\
vault:
  unlock: passphrase
networks:
  - network: lan
    role: provider
  - network: guests
    role: provider
  - network: lab
    role: provider
  - network: wan
    role: consumer
    address: dhcp
dns:
  upstream: [9.9.9.9, 149.112.112.112]
firewall:
  routes:
    - from: lan
      to: lab
      ports: [{ports}]
    - from: lab
      to: wan
      ports: [udp/53, tcp/853]
"
        )
    };
    for port in ["udp/53", "tcp/853"] {
        let refused = expect_contradiction_on(OFFICE, &routes(&format!("tcp/443, {port}")));
        assert_eq!(
            refused.problem,
            format!(
                "the route from lan names {port}, which this machine answers itself or lets \
                 nothing cross on"
            )
        );
        assert_eq!(refused.primary.field, "firewall.routes.ports");
    }
    on(OFFICE, &routes("tcp/443")).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Verifies: REQ-FIREWALL-237. Technique: partition, a route of every port
/// from a network whose names the machine serves to one where a machine of
/// the project speaks DNS, the same route from a network whose names are
/// left out, one the other way to a network where none does, and one of
/// named ports. Oracle: specification (the coordinator's ruling of
/// 2027-01-01: the refusal stays, and a route of every port is kept and
/// held, naming `without: [dns, ntp]`).
#[test]
fn a_route_of_every_port_to_a_dns_server_of_the_project_is_held_naming_the_way_round() {
    let project = format!(
        "{OFFICE}name: office\nmachines:\n  - name: gw\n    instances: one\n  - name: dc\n    \
         instances: one\n"
    );
    let dc = "networks:\n  - network: guests\n    role: consumer\n    address: 192.168.20.5\n\
              services:\n  - name: own\n    command: [/usr/sbin/own]\n    speaks: [dns]\n    \
              reachable_from: [guests]\n";
    let held = |routes: &str| -> Vec<(Option<String>, String)> {
        let router = router_source(routes);
        let machines =
            atomos_config::recommended::by_name(&project, &[("gw", router.as_str()), ("dc", dc)])
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        atomos_config::caveats::derive(&machines[0])
            .into_iter()
            .filter(|warning| warning.id() == "dns-server-answered-here")
            .map(|warning| (warning.subject, warning.text))
            .collect()
    };
    let found = held(
        "    - from: lan\n      to: guests\n    - from: lab\n      to: guests\n\
         \x20   - from: guests\n      to: lan\n    - from: lan\n      to: wan\n",
    );
    let subjects: Vec<Option<&str>> = found
        .iter()
        .map(|(subject, _)| subject.as_deref())
        .collect();
    assert_eq!(subjects, [Some("lan->guests")]);
    assert!(
        found[0].1.contains("DNS is spoken on guests by dc")
            && found[0]
                .1
                .contains("`without: [dns, ntp]` on the project's network lan"),
        "{}",
        found[0].1
    );
    assert_eq!(
        held("    - from: lan\n      to: guests\n      ports: [tcp/443]\n"),
        Vec::<(Option<String>, String)>::new()
    );
}

/// Verifies: REQ-FIREWALL-232. Technique: equivalence classes, a block
/// IANA marks not forwardable whole, one carved round the blocks inside it
/// marked forwardable, the limited broadcast merged into the block that
/// holds it, and the documentation's left out. Oracle: the IANA IPv4
/// Special-Purpose Address Registry (RFC 6890), its Forwardable column read
/// by hand, less RFC 5737's three blocks.
#[test]
fn what_no_router_forwards_is_the_registry_s_unforwardable_less_the_documentation() {
    assert_eq!(
        filtering::unforwarded(),
        [
            "0.0.0.0/8",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "192.0.0.8",
            "192.0.0.11",
            "192.0.0.12/30",
            "192.0.0.16/28",
            "192.0.0.32/27",
            "192.0.0.64/26",
            "192.0.0.128/25",
            "240.0.0.0/4",
        ]
    );
    assert_eq!(
        (filtering::UNFORWARDED_SET, filtering::UNFORWARDED_COUNTED),
        ("unforwarded", "dropped.unforwarded")
    );
}

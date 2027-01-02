// SPDX-License-Identifier: Apache-2.0

//! What the reflector reflects (roadmap M5.68, Q-492): the pairs of an
//! announcing and a listening network [`atomos_config::reflection`] derives
//! from the firewall's allowances, held to the requirements they trace --
//!
//! - **R1**: a pair exists exactly for each route between two networks this
//!   machine provides on a wire, with no internet behind them; its announcer
//!   is the route's destination, its listener the route's source, and no
//!   pair goes the other way unless a route does.
//! - **R2**: a pair reaches what the route carries, the ports its
//!   families' servers answer on, and every port where the route names
//!   none.
//! - **R3**: within a network whose clients are kept apart, a pair reaches
//!   exactly the openings of the project's machines its clients reach
//!   there, never one narrowed to a single sender.
//! - **R4**: no pair touches a network with the internet behind it, one of
//!   `WireGuard` alone, or one this machine does not provide; and a network
//!   whose clients reach each other has no pair within it.
//! - **R5**: on a member of a router pair, each network that takes part
//!   names the pair's other addresses there -- its virtual one and the
//!   partner's own -- and no pair reaches one of them.
//! - **R6**: every network that takes part is one of the links the
//!   machine's own traffic is judged on (`traffic:encrypted`), at the same
//!   address and prefix, so that every reverse name the reflector passes
//!   on lies within the link's zones the classification holds it to.
//!
//! Each test says its technique and its oracle; the property test at the
//! end holds every generated set of routes to a model of R1 to R4.

mod common;

use std::collections::BTreeSet;
use std::fmt::Write as _;

use atomos_config::protocols::{ApplicationProtocol, CATALOGUE, Family};
use atomos_config::reflection::{self, Pair, Reach, Reflected};
use atomos_config::schema::Config;
use atomos_config::schema::firewall::Protocol;
use proptest::prelude::*;

/// The port SSH answers on.
const SSH: u16 = 22;

/// The project: three networks the router provides on wires -- `a` and `c`
/// keeping their clients apart, as atomos's standard does, `b` letting them
/// reach each other -- one it is a client on, `joined`; one the internet is
/// behind, `outside`; one of `WireGuard` alone, `tunnel`; and the one the
/// internet reaches into, `wan`. `machines` is the project's list of its
/// machines, the router `gw` first.
fn reflecting_project(machines: &[&str]) -> String {
    let listed = machines.iter().fold(String::new(), |mut listed, name| {
        let _ = write!(listed, "  - name: {name}\n    instances: one\n");
        listed
    });
    format!(
        "name: home\ndomain: home.arpa\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n\
         networks:\n  - name: a\n    range: 10.0.1.0/24\n    vlan: 11\n  - name: b\n    \
         range: 10.0.2.0/24\n    vlan: 12\n    isolation: none\n  - name: c\n    range: \
         10.0.4.0/24\n    vlan: 14\n  - name: joined\n    range: 10.0.3.0/24\n    vlan: 13\n    \
         internet: none\n  - name: outside\n    internet: outbound\n    range: 192.168.1.0/24\n    \
         vlan: 15\n  - name: tunnel\n    range: 10.9.0.0/24\n    wireguard:\n      peers:\n        \
         - name: laptop\n          tunnel: split\n          address: 10.9.0.11\n          key: \
         generate\n  - name: wan\n    internet: exposed\n    vlan: 7\nmachines:\n{listed}"
    )
}

/// The router's file, with `routes` -- the entries of `firewall.routes`, as
/// the file writes them -- after everything else it is.
fn router_routing(routes: &str) -> String {
    let firewall = if routes.is_empty() {
        String::new()
    } else {
        format!("firewall:\n  routes:\n{routes}")
    };
    format!(
        "networks:\n  - network: a\n    role: provider\n  - network: b\n    role: provider\n  - \
         network: c\n    role: provider\n  - network: joined\n    address: 10.0.3.5\n  - network: \
         outside\n    address: dhcp\n    priority: 2\n  - network: tunnel\n    role: provider\n  - \
         network: wan\n    address: 203.0.113.2/24\n    gateway: 203.0.113.1\n    priority: 1\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n\
         acknowledge:\n  - warning: clients-not-isolated\n    subject: b\n    because: the lab \
         bench's instruments speak to each other directly\n{firewall}"
    )
}

/// A route from `from` to `to`, carrying `families` where it names any.
fn route_entry(from: &str, to: &str, families: &[&str]) -> String {
    let named = if families.is_empty() {
        String::new()
    } else {
        format!("      carries: [{}]\n", families.join(", "))
    };
    format!("    - from: {from}\n      to: {to}\n{named}")
}

/// The router alone in its project, with `routes`, assembled.
fn routed_config(routes: &str) -> Config {
    common::projects::machine(&reflecting_project(&["gw"]), "gw", &router_routing(routes))
        .unwrap_or_else(|error| panic!("the router assembles:\n{}", atomos_error::said(&error)))
}

/// SSH, answered on `network` to a person's key.
fn ssh_on(network: &str) -> String {
    format!(
        "users:\n  - name: lena\n    shell: /bin/bash\n    service: false\nssh:\n  \
         reachable_from: [{network}]\n  users:\n    - user: lena\n      keys:\n        - \
         ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse lena@desk\n"
    )
}

/// A server's file: on `network` at `address`, answering SSH there.
fn server(network: &str, address: &str) -> String {
    format!(
        "networks:\n  - network: {network}\n    address: {address}\n{}",
        ssh_on(network)
    )
}

/// A machine's file on `a` at `address` with an encrypted pool, `holds`
/// written in it, and `more` after it.
fn pooled(address: &str, holds: &str, more: &str) -> String {
    format!(
        "networks:\n  - network: a\n    address: {address}\nvault:\n  unlock: passphrase\npools:\n  \
         - name: data\n    disks: 1\n    encrypted: true\n    datasets:\n      \
         - name: srv\n        path: /srv\n{holds}{more}"
    )
}

/// The router of a project whose other machines are `others`, by name and
/// file, with `routes`.
fn router_among(others: &[(&str, &str)], routes: &str) -> Config {
    let mut names = vec!["gw"];
    names.extend(others.iter().map(|(name, _)| *name));
    let routing = router_routing(routes);
    let mut files = vec![("gw", routing.as_str())];
    files.extend(others.iter().copied());
    let mut machines = atomos_config::recommended::by_name(&reflecting_project(&names), &files)
        .unwrap_or_else(|error| panic!("the project assembles:\n{}", atomos_error::said(&error)));
    machines.swap_remove(0)
}

/// Each pair by its announcer and its listener.
fn directions(pairs: &[Pair]) -> Vec<(&str, &str)> {
    pairs
        .iter()
        .map(|pair| (pair.announcer.as_str(), pair.listener.as_str()))
        .collect()
}

/// One thing a listener may reach of an announcer: the announcer, the
/// listener, the host -- any where `None` -- and the port -- every one
/// where `None`.
type Allowed = (String, String, Option<String>, Option<(Protocol, u16)>);

/// Everything `pairs` allow, one entry for each host and port.
fn allowed(pairs: &[Pair]) -> BTreeSet<Allowed> {
    let mut out = BTreeSet::new();
    for pair in pairs {
        for Reach { host, ports } in &pair.reach {
            let one = |port| {
                (
                    pair.announcer.clone(),
                    pair.listener.clone(),
                    host.clone(),
                    port,
                )
            };
            match ports {
                None => {
                    out.insert(one(None));
                }
                Some(ports) => out.extend(ports.iter().map(|port| one(Some(*port)))),
            }
        }
    }
    out
}

// --- R1: a pair for each route, one way ---------------------------------

#[test]
fn a_route_between_two_provided_networks_reflects_its_destination_into_its_source_alone() {
    // Technique: equivalence partitioning -- one route between two networks
    // of the class that takes part. Oracle: R1 -- the pair's announcer is
    // the route's destination, its listener the route's source, and nothing
    // goes the other way, as no route does.
    let config = routed_config(&route_entry("a", "c", &[]));
    assert_eq!(directions(&reflection::pairs(&config)), [("c", "a")]);
}

#[test]
fn a_route_each_way_makes_a_pair_each_way() {
    // Technique: equivalence partitioning -- the class of two routes that
    // are each other's reverse. Oracle: R1 -- a pair the other way exists
    // exactly where a route says so.
    let config = routed_config(&format!(
        "{}{}",
        route_entry("a", "c", &[]),
        route_entry("c", "a", &[])
    ));
    assert_eq!(
        directions(&reflection::pairs(&config)),
        [("a", "c"), ("c", "a")]
    );
}

#[test]
fn the_networks_that_take_part_are_those_of_a_pair_with_the_machine_s_address_on_each() {
    // Technique: equivalence partitioning over the networks of one
    // configuration -- paired, provided but unpaired, not provided. Oracle:
    // the documentation of `reflection::networks` -- the networks of some
    // pair, in the order the configuration declares them -- and the
    // project's rule that a provider's address is its range's first host.
    let config = routed_config(&route_entry("c", "a", &["printing"]));
    // Each where the file names it: what its reflection is opened by.
    let entered = |name: &str| {
        atomos_config::schema::at(
            &config
                .networks
                .iter()
                .find(|network| network.name.value == name)
                .expect("declared")
                .name,
        )
    };
    assert_eq!(
        reflection::networks(&config),
        [
            Reflected {
                name: "a".to_owned(),
                address: [10, 0, 1, 1],
                prefix: 24,
                routers: Vec::new(),
                entered: entered("a"),
            },
            Reflected {
                name: "c".to_owned(),
                address: [10, 0, 4, 1],
                prefix: 24,
                routers: Vec::new(),
                entered: entered("c"),
            },
        ]
    );
    // Nothing reflected, nothing taking part: the reflector is not
    // installed.
    let quiet = routed_config("");
    assert_eq!(reflection::pairs(&quiet), []);
    assert_eq!(reflection::networks(&quiet), []);
}

// --- R2: what a pair reaches is what the route carries ------------------

#[test]
fn a_pair_reaches_the_ports_its_route_carries_and_every_port_where_it_names_none() {
    // Verifies: REQ-FIREWALL-235. Technique: decision table -- a route that
    // carries two families, out of the catalogue's order, and one that
    // names none. Oracle: R2 -- the reach is what the route carries, the
    // ports its families' servers answer on (protocols.md: printing's IPP
    // and AppSocket over TCP, the web's HTTP over TCP and HTTP/3 over UDP),
    // and every TCP and UDP port (`None`) where the route names none
    // (Q-255).
    let config = routed_config(&format!(
        "{}{}",
        route_entry("a", "c", &["printing", "web"]),
        route_entry("b", "c", &[])
    ));
    let pairs = reflection::pairs(&config);
    assert_eq!(directions(&pairs), [("c", "a"), ("c", "b")]);
    assert_eq!(
        pairs[0].reach,
        [Reach {
            host: None,
            ports: Some(vec![
                (Protocol::Tcp, 80),
                (Protocol::Tcp, 443),
                (Protocol::Tcp, 631),
                (Protocol::Tcp, 9100),
                (Protocol::Udp, 443),
            ]),
        }]
    );
    assert_eq!(
        pairs[1].reach,
        [Reach {
            host: None,
            ports: None,
        }]
    );
}

// --- R3: within an isolated network, the machines' openings -------------

#[test]
fn within_an_isolated_network_a_pair_reaches_the_machines_openings_and_none_narrowed_to_one_sender()
{
    // Technique: equivalence partitioning over a machine's openings on a
    // network that keeps its clients apart -- one every client reaches
    // (SSH, which `files` opens to `a`) and two narrowed to one sender (the
    // backup's endpoints, each accepted from its peer alone, Q-454).
    // Oracle: R3 -- the same-network pair reaches exactly the first; a
    // line between two machines is no service of the network's.
    let keeper = pooled("10.0.1.2", "    holds: [backups]\n", "");
    let files = pooled("10.0.1.20", "", &ssh_on("a"));
    let config = router_among(&[("keeper", &keeper), ("files", &files)], "");
    // The configuration does narrow the two endpoints: the case is the one
    // the test is about.
    let narrowed = atomos_config::openings::hairpins(&config)
        .into_iter()
        .filter(|hairpin| hairpin.source.is_some())
        .count();
    assert_eq!(narrowed, 2);
    let pairs = reflection::pairs(&config);
    assert_eq!(directions(&pairs), [("a", "a")]);
    assert_eq!(
        pairs[0].reach,
        [Reach {
            host: Some("10.0.1.20".to_owned()),
            ports: Some(vec![(Protocol::Tcp, SSH)]),
        }]
    );
}

#[test]
fn a_machine_s_openings_on_an_isolated_network_join_into_one_reach_of_its_address() {
    // Technique: equivalence partitioning -- one machine opening two ports
    // to the network, SSH and a service of its own. Oracle: R3 and the
    // table's form (decision 0284): a pair reaches each host once, with
    // every port it opens there, in order.
    let files = format!(
        "{}services:\n  - name: echo\n    command: [/usr/bin/socat, \"TCP-LISTEN:7000,fork\", \
         \"EXEC:/usr/bin/cat\"]\n    speaks: [tcp/7000]\n    reachable_from: [a]\n",
        server("a", "10.0.1.20")
    );
    let config = router_among(&[("files", &files)], "");
    let pairs = reflection::pairs(&config);
    assert_eq!(directions(&pairs), [("a", "a")]);
    assert_eq!(
        pairs[0].reach,
        [Reach {
            host: Some("10.0.1.20".to_owned()),
            ports: Some(vec![(Protocol::Tcp, SSH), (Protocol::Tcp, 7000)]),
        }]
    );
}

#[test]
fn a_service_on_the_reflector_s_port_is_refused_naming_the_route_that_makes_it() {
    // Technique: error guessing -- a service of the router's own taking
    // multicast DNS's port on a network the reflector answers on. Oracle:
    // §6 and the coherence of a machine's openings: the refusal names the
    // other side of the conflict, the route the reflector answers for, at
    // its line. A project's assembly refuses it.
    let services = "services:\n  - name: echo\n    command: [/usr/bin/socat, \
                    \"UDP-LISTEN:5353,fork\", \"EXEC:/usr/bin/cat\"]\n    speaks: [udp/5353]\n    \
                    reachable_from: [a]\n";
    let routing = format!("{}{services}", router_routing(&route_entry("a", "c", &[])));
    let Err(atomos_config::error::Error::Contradiction(refused)) =
        common::projects::machine(&reflecting_project(&["gw"]), "gw", &routing)
    else {
        panic!("a service on the reflector's port taken");
    };
    assert!(
        refused.problem.starts_with(
            "the service echo and the reflector's multicast DNS both claim \
             listen:inet:host:udp/5353:[::]"
        ),
        "{}",
        refused.problem
    );
    let related: Vec<(&str, &str)> = refused
        .related
        .iter()
        .map(|related| (related.field.as_str(), related.note.as_str()))
        .collect();
    assert_eq!(
        related,
        [(
            "firewall.routes.from",
            "the reflector passes multicast DNS and SSDP from c into a, and answers on udp/5353"
        )]
    );
}

#[test]
fn an_isolated_network_with_no_machine_of_the_project_on_it_has_no_pair_within_it() {
    // Technique: boundary value -- isolated networks with no opening of any
    // machine's on them. Oracle: R3 -- a pair within a network reaches the
    // machines' openings, and where there are none there is nothing to
    // reach.
    let config = routed_config(&route_entry("a", "c", &[]));
    assert!(
        reflection::pairs(&config)
            .iter()
            .all(|pair| pair.announcer != pair.listener)
    );
}

// --- R4: what never takes part -------------------------------------------

#[test]
fn no_pair_touches_a_network_with_the_internet_behind_it_of_wireguard_alone_or_another_s() {
    // Technique: decision table over the network on either end of a route
    // -- the internet behind it (`outside`), `WireGuard` alone (`tunnel`),
    // provided by another machine (`joined`) -- beside a route between two
    // that take part, which does make its pair. Oracle: R4 -- none of the
    // three is ever a pair's announcer or listener, nor a network that
    // takes part.
    let routes: String = [
        ("a", "joined"),
        ("joined", "a"),
        ("a", "tunnel"),
        ("tunnel", "a"),
        ("outside", "a"),
        ("outside", "tunnel"),
        ("joined", "tunnel"),
        ("b", "c"),
    ]
    .iter()
    .map(|(from, to)| route_entry(from, to, &[]))
    .collect();
    let config = routed_config(&routes);
    assert_eq!(directions(&reflection::pairs(&config)), [("c", "b")]);
    let taking_part: Vec<String> = reflection::networks(&config)
        .into_iter()
        .map(|network| network.name)
        .collect();
    assert_eq!(taking_part, ["b", "c"]);
}

/// Verifies: STD-SEC-59. Technique: decision-table. Oracle: specification.
///
/// R6, over a route between every two of the project's networks -- those
/// that take part, and from one with the internet behind it, to and from
/// one provided by another machine and one of `WireGuard` alone: each
/// network that takes part
/// is among the machine's provided links ([`Config::provided_links`]), the
/// one list the traffic classification's links are drawn from, at the
/// address and prefix the reflector's table says; the tunnel is none.
#[test]
fn every_network_that_takes_part_is_a_link_the_classification_judges() {
    let names = ["a", "b", "c", "joined", "outside", "tunnel"];
    let routes: String = names
        .iter()
        .flat_map(|from| names.iter().map(move |to| (from, to)))
        // A route out names every way out or none (Q-272): none goes to
        // the network the internet is behind.
        .filter(|(from, to)| from != to && **to != "outside")
        .map(|(from, to)| route_entry(from, to, &[]))
        .collect();
    let config = routed_config(&routes);
    let links: Vec<(String, [u8; 4], u8)> = config
        .provided_links()
        .map(|(network, fixed)| {
            let (address, prefix) = fixed.cidr();
            (network.name.value.clone(), address, prefix)
        })
        .collect();
    let taking_part = reflection::networks(&config);
    assert_eq!(taking_part.len(), 3, "{taking_part:?}");
    for network in taking_part {
        assert!(
            links.contains(&(network.name.clone(), network.address, network.prefix)),
            "{network:?} among {links:?}"
        );
    }
    assert!(
        links.iter().all(|(name, ..)| name != "tunnel"),
        "no tunnel is a link of a wire: {links:?}"
    );
}

#[test]
fn a_network_whose_clients_reach_each_other_has_no_pair_within_it() {
    // Technique: equivalence partitioning -- the same server, answering SSH,
    // on a network that keeps its clients apart (`a`) and on one that does
    // not (`b`). Oracle: R4 -- with `isolation: none` the clients hear each
    // other's multicast on the wire, and nothing is reflected within it;
    // R3 -- with the standard, the server's opening is.
    let apart = router_among(&[("files", &server("a", "10.0.1.20"))], "");
    assert_eq!(directions(&reflection::pairs(&apart)), [("a", "a")]);
    let together = router_among(&[("files", &server("b", "10.0.2.20"))], "");
    assert_eq!(reflection::pairs(&together), []);
}

// --- R5: a router pair's other addresses --------------------------------

#[test]
fn on_a_router_pair_each_network_names_the_pair_s_address_and_the_partner_s_and_no_pair_reaches_them()
 {
    // Technique: example-based over the two members of one pair, each
    // read against the other. Oracle: decision 0128 -- the pair has a
    // virtual address on each network it provides and each member an own
    // one, the partner's own being the other member's network address --
    // and R5: those are the routers the reflector never hears as clients.
    let project = "name: home\ndomain: home.arpa\nsites:\n  - name: berlin\n    timezone: \
                   Europe/Berlin\nnetworks:\n  - name: a\n    range: 10.0.1.0/24\n    vlan: \
                   11\n  - name: c\n    range: 10.0.4.0/24\n    vlan: 14\n  - name: wan\n    \
                   internet: exposed\n    vlan: 7\nmachines:\n  - name: gw\n    instances: \
                   pair\n  - name: files\n    instances: one\n";
    let pair = format!(
        "networks:\n  - network: a\n    role: provider\n  - network: c\n    role: provider\n  \
         - network: wan\n    role: consumer\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
         vault:\n  unlock: passphrase\nfirewall:\n  routes:\n{}",
        route_entry("c", "a", &["printing"])
    );
    let files = server("a", "10.0.1.20");
    let members = atomos_config::recommended::by_name(
        project,
        &[("gw-a", &pair), ("gw-b", &pair), ("files", &files)],
    )
    .unwrap_or_else(|error| panic!("the project assembles:\n{}", atomos_error::said(&error)));
    let (a, b) = (&members[0], &members[1]);
    let own_of = |member: &Config, network: &str| -> [u8; 4] {
        reflection::networks(member)
            .into_iter()
            .find(|reflected| reflected.name == network)
            .map(|reflected| reflected.address)
            .expect("takes part")
    };
    for (network, virtual_address) in [("a", [10, 0, 1, 1]), ("c", [10, 0, 4, 1])] {
        for (member, partner) in [(a, b), (b, a)] {
            let reflected = reflection::networks(member)
                .into_iter()
                .find(|reflected| reflected.name == network)
                .expect("takes part");
            assert_eq!(
                reflected.routers,
                [virtual_address, own_of(partner, network)],
                "{network}"
            );
            assert_ne!(reflected.address, virtual_address);
        }
    }
    for member in [a, b] {
        let pairs = reflection::pairs(member);
        assert_eq!(directions(&pairs), [("a", "a"), ("a", "c")]);
        let routers: Vec<String> = reflection::networks(member)
            .into_iter()
            .flat_map(|reflected| reflected.routers)
            .map(|router| std::net::Ipv4Addr::from(router).to_string())
            .collect();
        assert!(
            pairs
                .iter()
                .flat_map(|pair| &pair.reach)
                .filter_map(|reach| reach.host.as_ref())
                .all(|host| !routers.contains(host)),
            "{pairs:?}"
        );
    }
    // A machine of no pair names none.
    assert!(
        reflection::networks(&routed_config(&route_entry("c", "a", &[])))
            .iter()
            .all(|reflected| reflected.routers.is_empty())
    );
}

// --- the property: R1 to R4 over generated routes -----------------------

/// The networks a route may start from in the property: every one but the
/// one the internet reaches into, from which no route is accepted (Q-336).
const SOURCES: [&str; 6] = ["a", "b", "c", "joined", "tunnel", "outside"];

/// The networks a route may lead to besides the ways out.
const INSIDE: [&str; 5] = ["a", "b", "c", "joined", "tunnel"];

/// The networks of the property that take part -- provided, on a wire, no
/// internet behind them: the model's own list, written from R4.
const TAKING_PART: [&str; 3] = ["a", "b", "c"];

/// The families a generated route may carry.
const FAMILIES: [&str; 5] = ["web", "administration", "printing", "calls", "messaging"];

/// What one ordered pair of networks is given: no route, a route naming no
/// family (`Some(None)`), or one carrying these.
type Slot = Option<Option<Vec<&'static str>>>;

/// A slot for each ordered pair of [`SOURCES`] and [`INSIDE`]; which inside
/// networks go out, by a route to each way out (the machine refuses a route
/// to one way out and none to the other); and where the server is: nowhere
/// (0), on `a` (1) or on `b` (2).
fn generated() -> impl Strategy<Value = (Vec<Slot>, Vec<bool>, u8)> {
    let slot = prop_oneof![
        3 => Just(None),
        1 => Just(Some(None)),
        2 => proptest::sample::subsequence(FAMILIES.to_vec(), 1..=3)
            .prop_map(|families| Some(Some(families))),
    ];
    (
        proptest::collection::vec(slot, SOURCES.len() * INSIDE.len()),
        proptest::collection::vec(any::<bool>(), INSIDE.len()),
        0u8..3,
    )
}

/// The ports a family carries, as the model reads them: the ports its
/// protocols' servers answer on, from the catalogue's records.
fn carried_by(written: &str) -> Vec<(Protocol, u16)> {
    let family = Family::named(written).expect("a family");
    CATALOGUE
        .iter()
        .filter(|protocol| protocol.family == family)
        .flat_map(ApplicationProtocol::standard_ports)
        .map(|port| (port.protocol, port.number))
        .collect()
}

proptest! {
    // Each case assembles a project of up to two machines in about a
    // millisecond: 256 cover the slots' kinds, both directions and the
    // server's places many times over.
    #![proptest_config(atomos_testkit::properties::with_cases(256))]

    /// What the pairs allow is exactly what the routes and the server's
    /// openings permit, for any set of routes.
    #[test]
    fn the_pairs_allow_exactly_what_the_routes_and_the_server_s_openings_permit(
        (slots, out, placed) in generated()
    ) {
        // Technique: property-based testing against a model. Oracle: a
        // model written from R1 to R4 alone -- each route between two of
        // the networks that take part allows its source to reach every
        // address of its destination, at its families' ports or at every port; a
        // server on the isolated `a` adds its one opening there at its
        // address, one on `b`, which keeps nobody apart, nothing; and
        // nothing else is allowed. The networks that take part are the
        // pairs', in declared order.
        let mut routes = String::new();
        let mut model: BTreeSet<Allowed> = BTreeSet::new();
        for (index, slot) in slots.iter().enumerate() {
            let (from, to) = (SOURCES[index / INSIDE.len()], INSIDE[index % INSIDE.len()]);
            let Some(families) = slot else { continue };
            if from == to {
                continue;
            }
            let named = families.clone().unwrap_or_default();
            routes.push_str(&route_entry(from, to, &named));
            if TAKING_PART.contains(&from) && TAKING_PART.contains(&to) {
                let entry = |port| (to.to_owned(), from.to_owned(), None, port);
                if named.is_empty() {
                    model.insert(entry(None));
                } else {
                    model.extend(
                        named
                            .iter()
                            .flat_map(|written| carried_by(written))
                            .map(|port| entry(Some(port))),
                    );
                }
            }
        }
        for (inside, goes_out) in INSIDE.iter().zip(&out) {
            if *goes_out {
                routes.push_str(&route_entry(inside, "outside", &[]));
                routes.push_str(&route_entry(inside, "wan", &[]));
            }
        }
        let config = match placed {
            1 => {
                model.insert((
                    "a".to_owned(),
                    "a".to_owned(),
                    Some("10.0.1.20".to_owned()),
                    Some((Protocol::Tcp, SSH)),
                ));
                router_among(&[("files", &server("a", "10.0.1.20"))], &routes)
            }
            2 => router_among(&[("files", &server("b", "10.0.2.20"))], &routes),
            _ => routed_config(&routes),
        };
        let pairs = reflection::pairs(&config);
        prop_assert_eq!(allowed(&pairs), model);
        let named: BTreeSet<&str> = pairs
            .iter()
            .flat_map(|pair| [pair.announcer.as_str(), pair.listener.as_str()])
            .collect();
        let expected: Vec<&str> = TAKING_PART
            .iter()
            .copied()
            .filter(|network| named.contains(network))
            .collect();
        let taking_part: Vec<String> = reflection::networks(&config)
            .into_iter()
            .map(|network| network.name)
            .collect();
        prop_assert_eq!(taking_part, expected);
    }
}

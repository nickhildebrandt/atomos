// SPDX-License-Identifier: Apache-2.0

//! A route that names what it carries, judged against the services of the
//! project's machines on its destination network (decision 0460, its
//! consequences): a route carries the ports its families' servers answer on
//! by their standards, so that a service of a family it names answering
//! elsewhere is refused at the family, never left unreachable with nothing
//! said.
//!
//! Technique: equivalence partitions of a service on the destination
//! network -- a family the route names on its standard port, on a moved
//! port, on a protocol with no port of its own; a family the route does not
//! name; reached from the source network as well, a metamorphic pair with
//! the same service reached from the destination alone -- of the route,
//! with `carries` and without, written for one router or for a pair read
//! from one file, and of the assembly, the route refused alone or beside
//! another check's refusal. The oracle is the record's item 1 (a route
//! carries `protocols::served` of its families and nothing else) and the
//! review's failure scenario it answers; REQ-FIREWALL-254, whose port
//! matters only where the source network reaches the service through the
//! route alone; the check's own rule that a pair's one file is refused
//! once; and every refusal of the project said at once (D-20261225-0413-6)
//! -- never what the code printed before.

use atomos_config::error::Error;

use super::refused;
use crate::common::places::written;

/// An office whose router `gw` provides the staff's network and the
/// servers', and whose machine `db` is on the servers' network.
const PROJECT: &str = "\
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: uplink
    internet: exposed
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    dhcp: 192.168.10.100-192.168.10.200
  - name: servers
    range: 192.168.30.0/24
    vlan: 30
    dhcp: 192.168.30.100-192.168.30.200
machines:
  - name: gw
    instances: one
  - name: db
    instances: one
";

/// The router, its one route from the staff's network to the servers'
/// written after it.
fn routed_to_servers(route: &str) -> String {
    format!(
        "\
networks:
  - network: uplink
    role: consumer
  - network: lan
    role: provider
  - network: servers
    role: provider
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
firewall:
  routes:
    - from: lan
      to: servers
{route}"
    )
}

/// The machine `db` on the servers' network, its one service speaking
/// `spoken` to it.
fn speaking(spoken: &str) -> String {
    format!(
        "\
networks:
  - network: servers
    role: consumer
    address: 192.168.30.5
services:
  - name: records
    command: [/usr/bin/records, --foreground]
    speaks: [{spoken}]
    reachable_from: [servers]
"
    )
}

/// The office, its router's route narrowed by `route` and its server
/// speaking `spoken`.
fn divided(route: &str, spoken: &str) -> Result<Vec<atomos_config::schema::Config>, Error> {
    atomos_config::recommended::by_name(
        PROJECT,
        &[("gw", &routed_to_servers(route)), ("db", &speaking(spoken))],
    )
}

/// The machine `db` on the staff's network, at `address` there, and on the
/// servers', with `services` after: neither a way out, as the router
/// routes neither to the internet.
fn on_both(address: &str, services: &str) -> String {
    format!(
        "\
networks:
  - network: lan
    role: consumer
    address: {address}
  - network: servers
    role: consumer
    address: 192.168.30.5
services:
{services}"
    )
}

/// One service of `db`'s, `name`, speaking `spoken` to `reachable_from`.
fn one_service(name: &str, spoken: &str, reachable_from: &str) -> String {
    format!(
        "  - name: {name}\n    command: [/usr/bin/{name}, --foreground]\n    speaks: \
         [{spoken}]\n    reachable_from: [{reachable_from}]\n"
    )
}

#[test]
fn a_service_of_a_carried_family_on_a_port_the_route_does_not_carry_is_refused_at_the_family() {
    // Verifies: REQ-FIREWALL-254. Technique: partition. Oracle:
    // specification (decision 0460 item 1 and its consequences).
    // The review's failure scenario: PostgreSQL moved to 15432 behind a
    // route carrying `database`, which carries tcp/5432 alone.
    let route = "      carries: [web, database]\n";
    let refusal = refused(divided(route, "postgresql/15432"));
    assert_eq!(refusal.path, "gw.atomos.yaml");
    assert_eq!(refusal.field, "firewall.routes.carries");
    // At the family the service is of, never the route's first.
    assert_eq!(
        refusal.location,
        written(&routed_to_servers(route), "carries: [web, ", "database")
    );
    assert_eq!(
        refusal.found,
        "the route from \"lan\" to \"servers\" carries database, and db's service \"records\" \
         speaks postgresql/15432 on tcp/15432"
    );
    assert!(refusal.remedy.contains("M5.303"), "{}", refusal.remedy);

    // A protocol with no port of its own carries nothing by its family's
    // name: its service answers on a port the route cannot carry.
    let refusal = refused(divided(
        "      carries: [administration]\n",
        "administration/9090",
    ));
    assert_eq!(
        refusal.found,
        "the route from \"lan\" to \"servers\" carries administration, and db's service \
         \"records\" speaks administration/9090 on tcp/9090"
    );

    // Two such services are two refusals, each said at its own family.
    let route = "      carries: [database, administration]\n";
    let Err(Error::Refusals(both)) = divided(route, "postgresql/15432, administration/9090") else {
        panic!("two refusals");
    };
    let families: Vec<atomos_config::error::Location> = both
        .iter()
        .map(|refusal| match refusal {
            Error::Invalid(invalid) => invalid.location,
            other => panic!("a refused field: {other:?}"),
        })
        .collect();
    assert_eq!(
        families,
        [
            written(&routed_to_servers(route), "carries: [", "database"),
            written(
                &routed_to_servers(route),
                "carries: [database, ",
                "administration"
            ),
        ]
    );
}

#[test]
fn a_route_carries_a_service_on_its_standard_port_and_narrows_out_the_families_it_does_not_name() {
    // Verifies: REQ-FIREWALL-254, REQ-FIREWALL-235. Technique: partition.
    // Oracle: specification (decision 0460 item 1 and its consequences).
    // On the standard's port the route carries it.
    divided("      carries: [database]\n", "postgresql").expect("carried");
    // A family the route does not name is the narrowing the route writes,
    // moved or not, and so is software no family describes.
    for spoken in ["http/8080", "administration/9090", "tcp/7777"] {
        divided("      carries: [database]\n", spoken)
            .unwrap_or_else(|error| panic!("{spoken}: {}", atomos_error::said(&error)));
    }
    // A route without `carries` carries every TCP and UDP port, the moved
    // one among them.
    divided("", "postgresql/15432").expect("every port carried");
}

#[test]
fn a_service_the_source_network_reaches_without_the_route_is_no_refusal_of_it() {
    // Verifies: REQ-FIREWALL-254. Technique: metamorphic pair. Oracle:
    // specification (REQ-FIREWALL-254: a port the route does not carry
    // matters only where the route is the way in). `db` is on both
    // networks, its web service moved to 8080 behind a route carrying
    // `web`: reached from the staff's network as well, the staff reach it
    // at db's address there, with no route; reached from the servers'
    // network alone, the route is the way in, and it is refused.
    let route = "      carries: [web]\n";
    let gw = routed_to_servers(route);
    let both = on_both(
        "192.168.10.5",
        &one_service("pages", "http/8080", "lan, servers"),
    );
    atomos_config::recommended::by_name(PROJECT, &[("gw", &gw), ("db", &both)]).unwrap_or_else(
        |error| panic!("reached without the route: {}", atomos_error::said(&error)),
    );
    let behind = on_both(
        "192.168.10.5",
        &one_service("pages", "http/8080", "servers"),
    );
    let refusal = refused(atomos_config::recommended::by_name(
        PROJECT,
        &[("gw", &gw), ("db", &behind)],
    ));
    assert_eq!(
        refusal.found,
        "the route from \"lan\" to \"servers\" carries web, and db's service \"pages\" \
         speaks http/8080 on tcp/8080"
    );
}

#[test]
fn a_router_pair_s_route_is_refused_once_and_beside_every_other_refusal_of_the_assembly() {
    // Verifies: REQ-FIREWALL-254. Technique: partition over who routes --
    // one router, a pair read from one file -- and over what else the
    // assembly refuses. Oracle: the check's own rule (a refusal of a
    // pair's one file said once) and every refusal said at once
    // (D-20261225-0413-6).
    let route = "      carries: [database]\n";
    let gw = routed_to_servers(route);
    let paired = PROJECT.replace(
        "  - name: gw\n    instances: one\n",
        "  - name: gw\n    instances: pair\n",
    );
    let refusal = refused(atomos_config::recommended::by_name(
        &paired,
        &[
            ("gw-a", &gw),
            ("gw-b", &gw),
            ("db", &speaking("postgresql/15432")),
        ],
    ));
    assert_eq!(refusal.path, "gw.atomos.yaml");
    assert_eq!(refusal.location, written(&gw, "carries: [", "database"));

    // A machine that opens to the staff's network, whose clients its
    // provider keeps apart, with no address there, and a route that
    // misses a moved service: both said in one answer.
    let db = on_both(
        "dhcp",
        &(one_service("console", "tcp/7777", "lan")
            + &one_service("records", "postgresql/15432", "servers")),
    );
    let both = match atomos_config::recommended::by_name(PROJECT, &[("gw", &gw), ("db", &db)]) {
        Err(Error::Refusals(both)) => both,
        Err(other) => panic!("both refusals, not: {}", atomos_error::said(&other)),
        Ok(_) => panic!("both refusals, not an assembly"),
    };
    let fields: Vec<(&str, &str)> = both
        .iter()
        .map(|refusal| match refusal {
            Error::Invalid(invalid) => (invalid.path.as_str(), invalid.field.as_str()),
            other => panic!("a refused field: {other:?}"),
        })
        .collect();
    assert_eq!(
        fields,
        [
            ("db.atomos.yaml", "networks.network"),
            ("gw.atomos.yaml", "firewall.routes.carries"),
        ]
    );
}

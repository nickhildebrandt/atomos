// SPDX-License-Identifier: Apache-2.0

//! The project's machine graph held to the derivations it is drawn from
//! (Q-619, roadmap M3.125): each test names its technique and its oracle.

use std::collections::BTreeSet;

use atomos_graph::{Builder, Relation, Strength};
use proptest::prelude::*;

use super::{
    Derivation, Error, Fact, Group, Interruption, Model, Node, Requirement, Whom, of, requires,
};
use crate::project::{FILE, Project, read};
use crate::schema::Config;
use crate::schema::firewall::Protocol;
use crate::schema::networks::Role;

/// A project's shape, as the generator draws it: a router of one site --
/// a single machine or a pair -- running `lan`, a pool there or none,
/// servers on it each with a service `lan` reaches or none, a class of
/// desks where `lan` has a pool, and a second site linked to the first.
#[derive(Debug, Clone)]
struct Shape {
    router: Router,
    pooled: bool,
    desks: bool,
    servers: Vec<bool>,
    linked: bool,
}

/// How a shape's router stands: one machine, or a pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Router {
    One,
    Pair,
}

impl Shape {
    /// One router, `s1` with a service, a class of desks.
    fn office() -> Self {
        Self {
            router: Router::One,
            pooled: true,
            desks: true,
            servers: vec![true],
            linked: false,
        }
    }

    /// The name of server `at`.
    fn server(at: usize) -> String {
        format!("s{}", at + 1)
    }

    /// The project's file.
    fn project(&self) -> String {
        let berlin = if self.linked {
            "    site: berlin\n"
        } else {
            ""
        };
        let entry = |name: &str, instances: &str| {
            format!("  - name: {name}\n    instances: {instances}\n{berlin}")
        };
        let mut parts = vec![
            "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
             Europe/Berlin\n    people: 25\n"
                .to_owned(),
        ];
        if self.linked {
            parts
                .push("  - name: hamburg\n    timezone: Europe/Berlin\n    people: 5\n".to_owned());
        }
        parts.push(
            "networks:\n  - name: uplink\n    internet: exposed\n  - name: lan\n    range: \
             192.168.10.0/24\n    vlan: 10\n    subdomain: lan\n"
                .to_owned(),
        );
        if self.pooled {
            parts.push("    dhcp: 192.168.10.100-192.168.10.200\n".to_owned());
        }
        if self.linked {
            parts.push(
                "  - name: uplink-ham\n    internet: exposed\n  - name: lan-ham\n    range: \
                 192.168.20.0/24\n    vlan: 20\n    subdomain: ham\n    dhcp: \
                 192.168.20.100-192.168.20.200\n"
                    .to_owned(),
            );
        }
        parts.push("machines:\n".to_owned());
        parts.push(entry(
            "gw",
            match self.router {
                Router::One => "one",
                Router::Pair => "pair",
            },
        ));
        parts.extend((0..self.servers.len()).map(|at| entry(&Self::server(at), "one")));
        if self.desks {
            parts.push(entry("desk", "many"));
        }
        if self.linked {
            parts.push(
                "  - name: gw-hamburg\n    site: hamburg\n    instances: one\nlinks:\n  - name: \
                 ber-ham\n    between: [gw, gw-hamburg]\n    networks: [lan, lan-ham]\n"
                    .to_owned(),
            );
        }
        if self.servers.iter().any(|service| *service) || self.linked {
            let plane = if self.servers.is_empty() {
                "gw".to_owned()
            } else {
                Self::server(0)
            };
            parts.push(format!("plane: {plane}\n"));
        }
        parts.concat()
    }

    /// Each machine's file, by its name.
    fn files(&self) -> Vec<(String, String)> {
        let router = format!(
            "networks:\n  - network: lan\n    role: provider\n  - network: uplink\n    role: \
             consumer\n    address: dhcp\n{ROUTED}"
        );
        let mut files = if self.router == Router::Pair {
            vec![
                ("gw-a".to_owned(), router.clone()),
                ("gw-b".to_owned(), router),
            ]
        } else {
            vec![("gw".to_owned(), router)]
        };
        for (at, service) in self.servers.iter().enumerate() {
            let on = format!(
                "networks:\n  - network: lan\n    role: consumer\n    address: 192.168.10.{}\n",
                at + 50
            );
            let served = if *service {
                format!(
                    "services:\n  - name: web{}\n    command: [/usr/sbin/web]\n    speaks: \
                     [http]\n    reachable_from: [lan]\n",
                    at + 1
                )
            } else {
                String::new()
            };
            files.push((Self::server(at), format!("{on}{served}")));
        }
        if self.desks {
            files.push((
                "desk".to_owned(),
                "networks:\n  - network: lan\n    role: consumer\n".to_owned(),
            ));
        }
        if self.linked {
            files.push((
                "gw-hamburg".to_owned(),
                format!(
                    "networks:\n  - network: lan-ham\n    role: provider\n  - network: \
                     uplink-ham\n    role: consumer\n    address: 198.51.100.20/24\n    \
                     gateway: 198.51.100.1\n{ROUTED}"
                ),
            ));
        }
        files
    }

    /// The project read, its machines assembled.
    fn assembled(&self) -> (Project, Vec<Config>) {
        assembled(&self.project(), &self.files())
    }
}

/// What a router's file says beside its networks.
const ROUTED: &str = "dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n";

/// The project `text` read, and its machines assembled from `files`, every
/// choice they leave out written as recommended. Its workloads, database
/// clusters, volumes and key-value stores are refused as not built (roadmap
/// M5.35, M5.9, M19.29, M5.101), and nothing else of it is: the model is
/// drawn of what they ask all the same, below their refusal.
fn assembled(text: &str, files: &[(String, String)]) -> (Project, Vec<Config>) {
    let project = read(FILE, text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let named: Vec<(&str, &str)> = files
        .iter()
        .map(|(name, file)| (name.as_str(), file.as_str()))
        .collect();
    let (machines, unbuilt) = crate::recommended::by_name_beside_unbuilt(text, &named)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for refused in unbuilt {
        assert!(
            ["M5.35", "M5.9", "M19.29", "M5.101"].contains(&refused.row),
            "{}",
            atomos_error::said(&crate::error::Error::from(refused))
        );
    }
    (project, machines)
}

/// The model of `project`, its machines `machines`.
fn drawn(project: &Project, machines: &[Config]) -> Model {
    let machines: Vec<&Config> = machines.iter().collect();
    of(project, &machines).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Every machine of `model`.
fn every(model: &Model) -> BTreeSet<String> {
    model.machines().map(str::to_owned).collect()
}

/// Every machine of `model` but `away`.
fn all_but(model: &Model, away: &str) -> BTreeSet<String> {
    model
        .machines()
        .filter(|machine| *machine != away)
        .map(str::to_owned)
        .collect()
}

/// Whom `machine` interrupts among `present`, without the ways.
fn whom(model: &Model, machine: &str, present: &BTreeSet<String>) -> BTreeSet<Whom> {
    model
        .interrupted_by(machine, present)
        .into_iter()
        .map(|interruption| interruption.whom)
        .collect()
}

/// The machine `name`, as whom an interruption names.
fn machine(name: &str) -> Whom {
    Whom::Machine(name.to_owned())
}

/// The people of the site `name`, as whom an interruption names.
fn site(name: &str) -> Whom {
    Whom::Site(name.to_owned())
}

/// `model` with its graph drawn again, each edge `from -> to` as `change`
/// gives it: as it was, gone, or other edges -- a breaker's model.
fn redrawn(
    model: &Model,
    change: impl Fn(&Node, Relation, &Node) -> Vec<(Node, Relation, Node)>,
) -> Model {
    let graph = model.graph();
    let mut builder = Builder::new();
    for node in graph.nodes() {
        match graph.needed(node) {
            Some(needed) => builder.group(graph[node].clone(), needed),
            None => builder.node(graph[node].clone()),
        };
    }
    for node in graph.nodes() {
        for step in graph.dependencies(node) {
            for (from, relation, to) in change(step.from, step.relation, step.to) {
                builder.node(from.clone()).node(to.clone()).edge(
                    from,
                    relation,
                    to,
                    step.reason.clone(),
                );
            }
        }
    }
    Model {
        graph: builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        ..model.clone()
    }
}

/// The edge as it is.
fn kept(from: &Node, relation: Relation, to: &Node) -> Vec<(Node, Relation, Node)> {
    vec![(from.clone(), relation, to.clone())]
}

/// Every node down when `machine` alone fails in `model`: the plane and
/// the driving computer among them, which no interruption names.
fn down_with(model: &Model, machine: &str) -> BTreeSet<Node> {
    let graph = model.graph();
    graph
        .node(&Node::Machine(machine.to_owned()))
        .map_or_default(|failed| {
            graph
                .structure()
                .down(&[failed])
                .into_iter()
                .map(|node| graph[node].clone())
                .collect()
        })
}

/// Where the reach of the plane and of the driving computer carries a
/// failure: every machine whose failure in `model` takes down other nodes,
/// or interrupts others, than in `model` without that reach -- every edge
/// from either but the plane's own place -- empty where observing changes
/// nothing (the metamorphic relation).
fn observation_carries(model: &Model) -> Vec<String> {
    let unobserved = redrawn(model, |from, relation, to| {
        if matches!(from, Node::Plane | Node::Driver) && relation != Relation::RunsOn {
            Vec::new()
        } else {
            kept(from, relation, to)
        }
    });
    let present = every(model);
    model
        .machines()
        .filter(|machine| {
            down_with(model, machine) != down_with(&unobserved, machine)
                || model.interrupted_by(machine, &present)
                    != unobserved.interrupted_by(machine, &present)
        })
        .map(str::to_owned)
        .collect()
}

/// Where a pair member breaks the pair: each member that interrupts
/// somebody while its partner is present, or whose interruptions with its
/// partner away are not its partner's -- empty where the pair holds.
fn pair_broken(model: &Model, members: [&str; 2]) -> Vec<String> {
    let present = every(model);
    let mut broken = Vec::new();
    for (member, partner) in [(members[0], members[1]), (members[1], members[0])] {
        if !model.interrupted_by(member, &present).is_empty() {
            broken.push(format!("{member} interrupts while {partner} is present"));
        }
        let alone = whom(model, member, &all_but(model, partner));
        let other = whom(model, partner, &all_but(model, member));
        if alone != other {
            broken.push(format!(
                "{member} alone interrupts {alone:?}, {partner} alone {other:?}"
            ));
        }
    }
    broken
}

/// The machines `introduce` and `links` name as consumers of `provider`:
/// every machine on a network it runs (its neighbours, and whom it names),
/// and each end that names it its peer -- atomos-config's own
/// derivations, the property's oracle.
fn consumers_of(project: &Project, machines: &[Config], provider: &str) -> BTreeSet<Whom> {
    let entered = project
        .machines
        .iter()
        .find(|entry| entry.name.value == *provider)
        .map(|entry| crate::schema::at(&entry.name));
    let named = machines.iter().filter(|config| {
        config.networks.iter().any(|network| {
            network
                .named_by
                .as_ref()
                .is_some_and(|by| Some(by.entered) == entered)
        })
    });
    let peers = machines
        .iter()
        .filter(|config| config.links.iter().any(|end| end.peer.name == provider));
    let neighbours: BTreeSet<Whom> = machines
        .iter()
        .filter(|config| config.name.value == *provider)
        .flat_map(|config| &config.networks)
        .flat_map(|network| &network.neighbours)
        .map(|neighbour| machine(&neighbour.name))
        .collect();
    named
        .chain(peers)
        .map(|config| machine(&config.name.value.to_string()))
        .chain(neighbours)
        .collect()
}

/// The sites whose people use what `provider` runs, as the files say it
/// without a route or a link between: the site of each network it provides
/// with a pool, and of each pooled network a service of its own is
/// reachable from -- the network's provider's, or the project's one. The
/// property's people half, read from the assembled machines and the
/// project's entries.
fn people_of(project: &Project, machines: &[Config], provider: &str) -> BTreeSet<Whom> {
    let pooled_at = |network: &str| -> Option<String> {
        let runs = machines.iter().find(|config| {
            config.networks.iter().any(|attached| {
                attached.name.value == network
                    && attached.role.value == Role::Provider
                    && attached.dhcp.is_some()
            })
        })?;
        let runs = runs.name.value.to_string();
        let entry = project
            .machines
            .iter()
            .find(|entry| entry.name.value == *runs)?;
        entry
            .site
            .as_ref()
            .map(|site| site.value.clone())
            .or_else(|| match project.sites.as_slice() {
                [only] => Some(only.name.value.clone()),
                _ => None,
            })
    };
    let Some(config) = machines
        .iter()
        .find(|config| config.name.value == *provider)
    else {
        return BTreeSet::new();
    };
    let its_networks = config
        .networks
        .iter()
        .filter(|attached| attached.role.value == Role::Provider)
        .map(|attached| attached.name.value.clone());
    let reached = config
        .services
        .iter()
        .filter(|service| !service.speaks.is_empty())
        .flat_map(|service| &service.reachable_from)
        .map(|network| network.value.clone());
    its_networks
        .chain(reached)
        .filter_map(|network| pooled_at(&network))
        .map(|name| site(&name))
        .collect()
}

/// Every consumer ([`consumers_of`]) and every site of people
/// ([`people_of`]) a machine of `machines` does not interrupt in `model`,
/// every other present -- a pair member with its partner away, the sole
/// provider -- empty where the model holds.
fn missed(model: &Model, project: &Project, machines: &[Config]) -> Vec<String> {
    let mut missed = Vec::new();
    for config in machines {
        let name = config.name.value.to_string();
        let partner = config.pair.as_ref().map(|pair| pair.partner.clone());
        let present = match &partner {
            Some(partner) => all_but(model, partner),
            None => every(model),
        };
        let interrupted = whom(model, &name, &present);
        let expected = consumers_of(project, machines, &name)
            .into_iter()
            .chain(people_of(project, machines, &name))
            .filter(|whom| {
                partner
                    .as_ref()
                    .is_none_or(|partner| *whom != machine(partner))
            });
        for whom in expected {
            if !interrupted.contains(&whom) {
                missed.push(format!("{name}: {whom} not in {interrupted:?}"));
            }
        }
    }
    missed
}

/// Verifies: REQ-CONFIG-735. Technique: partition. Oracle: specification.
///
/// A router interrupts every consumer of its networks, names and time
/// included, and the people of its site (updateorder §2.1 and §2.8;
/// realuse-r11-3), each with its way read whole; the breaker, the people's
/// need of their network left out, misses its site.
#[test]
fn a_router_interrupts_every_machine_on_its_network_and_the_people_of_its_site() {
    let (project, machines) = Shape::office().assembled();
    let model = drawn(&project, &machines);
    let present = every(&model);
    assert_eq!(
        whom(&model, "gw", &present),
        BTreeSet::from([machine("desk"), machine("s1"), site("berlin")])
    );
    let said: Vec<String> = model
        .interrupted_by("gw", &present)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        said,
        [
            "machine desk: machine desk requires network lan: the network, its address, its \
             names, its clock, the way to the network's other machines (introduce, \
             networks.network); network lan runs on machine gw: gw provides lan (networks, \
             networks.role)",
            "machine s1: machine s1 requires network lan: the network, its names, its clock, the \
             way to the network's other machines (introduce, networks.network); network lan runs \
             on machine gw: gw provides lan (networks, networks.role)",
            "the people of site berlin: the people of lan at berlin requires network lan: their \
             addresses from its pool, their names, their route and their time (networks, \
             networks.dhcp); network lan runs on machine gw: gw provides lan (networks, \
             networks.role)",
        ]
    );
    assert_eq!(whom(&model, "desk", &present), BTreeSet::new());
    assert_eq!(
        whom(&model, "nowhere", &present),
        BTreeSet::new(),
        "a machine the project has not interrupts nobody"
    );
    assert_eq!(missed(&model, &project, &machines), Vec::<String>::new());
    let unpeopled = redrawn(&model, |from, relation, to| match from {
        Node::People { .. } => Vec::new(),
        _ => kept(from, relation, to),
    });
    assert_ne!(
        missed(&unpeopled, &project, &machines),
        Vec::<String>::new(),
        "the breaker: without the people's edges their site is missed"
    );
}

/// Verifies: REQ-CONFIG-735. Technique: partition. Oracle: specification.
///
/// A machine whose service a pooled network reaches interrupts that
/// network's site, though no machine of the project uses it
/// (realuse-r11-3); without the people's use, the breaker, it interrupts
/// nobody; a server nothing reaches interrupts nobody.
#[test]
fn a_server_whose_service_a_pooled_network_reaches_interrupts_that_network_s_site() {
    let (project, machines) = Shape::office().assembled();
    let model = drawn(&project, &machines);
    let present = every(&model);
    assert_eq!(
        whom(&model, "s1", &present),
        BTreeSet::from([site("berlin")])
    );
    let unused = redrawn(&model, |from, relation, to| match (from, to) {
        (Node::People { .. }, Node::Service { .. }) => Vec::new(),
        _ => kept(from, relation, to),
    });
    assert_eq!(
        whom(&unused, "s1", &present),
        BTreeSet::new(),
        "the breaker: without the people's use the server interrupts nobody"
    );
    let (project, machines) = Shape {
        servers: vec![false],
        ..Shape::office()
    }
    .assembled();
    let quiet = drawn(&project, &machines);
    assert_eq!(
        whom(&quiet, "s1", &every(&quiet)),
        BTreeSet::new(),
        "a server nothing reaches interrupts nobody"
    );
}

/// Verifies: REQ-CONFIG-735. Technique: partition. Oracle: specification.
///
/// A pair member interrupts nobody while its partner is present, and a
/// pair short of a member leaves its survivor the sole provider
/// (updateorder §2.1), through the pair's group needing one; the breaker
/// draws the pair's network on each member in series.
#[test]
fn a_pair_member_interrupts_nobody_while_its_partner_is_present() {
    let (project, machines) = Shape {
        router: Router::Pair,
        ..Shape::office()
    }
    .assembled();
    let model = drawn(&project, &machines);
    assert_eq!(pair_broken(&model, ["gw-a", "gw-b"]), Vec::<String>::new());
    let alone = all_but(&model, "gw-b");
    assert_eq!(
        whom(&model, "gw-a", &alone),
        BTreeSet::from([machine("desk"), machine("s1"), site("berlin")]),
        "its partner away, the survivor is the sole provider"
    );
    let way: Vec<Node> = model
        .interrupted_by("gw-a", &alone)
        .into_iter()
        .filter(|interruption| interruption.whom == machine("s1"))
        .flat_map(|interruption| interruption.way)
        .map(|step| step.to)
        .collect();
    assert_eq!(
        way,
        [
            Node::Network("lan".to_owned()),
            Node::Group(Group::Pair("gw".to_owned())),
            Node::Machine("gw-a".to_owned()),
        ]
    );
    let series = redrawn(&model, |from, relation, to| match to {
        Node::Group(Group::Pair(_)) if relation == Relation::RunsOn => vec![
            (from.clone(), relation, Node::Machine("gw-a".to_owned())),
            (from.clone(), relation, Node::Machine("gw-b".to_owned())),
        ],
        _ => kept(from, relation, to),
    });
    assert_ne!(pair_broken(&series, ["gw-a", "gw-b"]), Vec::<String>::new());
}

/// A site's cluster of three, whose members are on `lab` -- which `gw`
/// runs, with a pool for the class `desk` -- or, `routed`, on `servers`,
/// which `gw` routes `lab` to; the workload `shop`, two copies spread,
/// keeping its data in `shop-db` on `holder` where one is named: the
/// project's file and each machine's.
fn lab(holder: Option<&str>, routed: bool) -> (String, Vec<(String, String)>) {
    let image = "registry.example.org/shop@sha256:\
                 4f1c0e5b0d6a2f3e4c5b6a7d8e9f00112233445566778899aabbccddeeff0011";
    let (on, prefix) = if routed {
        ("servers", "10.9.2")
    } else {
        ("lab", "10.9.1")
    };
    let servers = if routed {
        "  - name: servers\n    range: 10.9.2.0/24\n    vlan: 31\n"
    } else {
        ""
    };
    let (database, uses) = match holder {
        Some(holder) => (
            format!(
                "database_clusters:\n  - name: shop-db\n    memory: 1GiB\n    machines: \
                 [{holder}]\n    databases:\n      - name: shop\n"
            ),
            "    database: shop\n    migrations: { command: [/app/migrate] }\n",
        ),
        None => (String::new(), ""),
    };
    let text = format!(
        "name: lab\ndomain: home.arpa\nsites:\n  - name: lab\n    timezone: UTC\n    people: \
         10\n    cluster:\n      machines: [node1, node2, node3]\nnetworks:\n  - name: uplink\n    \
         internet: exposed\n  - name: lab\n    range: 10.9.1.0/24\n    vlan: 30\n    dhcp: \
         10.9.1.100-10.9.1.200\n{servers}machines:\n  - name: gw\n    instances: one\n  - name: \
         node1\n    instances: one\n  - name: node2\n    instances: one\n  - name: node3\n    \
         instances: one\n  - name: desk\n    instances: many\n{database}workloads:\n  - name: \
         shop\n    image: {image}\n    minimum_replicas: 2\n    maximum_replicas: 2\n    memory: \
         64MiB\n{uses}"
    );
    let member = |last: u8| {
        format!(
            "target: vm\nnetworks:\n  - network: {on}\n    address: {prefix}.{last}\npools:\n  - \
             name: data\n    capacity: 8GiB\n    disks: 1\n    encrypted: true\nvault:\n  unlock: \
             hypervisor\nacknowledge:\n  - warning: pool-without-integrity\n    subject: data\n    \
             because: the hypervisor keeps the disk on redundant storage\n"
        )
    };
    let gateway_file = if routed {
        "networks:\n  - network: lab\n    role: provider\n  - network: servers\n    role: \
         provider\n  - network: uplink\n    role: consumer\nfirewall:\n  routes:\n    - from: \
         lab\n      to: servers\n"
    } else {
        "networks:\n  - network: lab\n    role: provider\n  - network: uplink\n    role: \
         consumer\n"
    };
    let files = vec![
        ("gw".to_owned(), format!("{gateway_file}{ROUTED}")),
        ("node1".to_owned(), member(11)),
        ("node2".to_owned(), member(12)),
        ("node3".to_owned(), member(13)),
        (
            "desk".to_owned(),
            "networks:\n  - network: lab\n    role: consumer\n".to_owned(),
        ),
    ];
    (text, files)
}

/// [`lab`], read and assembled.
fn lab_assembled(holder: Option<&str>, routed: bool) -> (Project, Vec<Config>) {
    let (text, files) = lab(holder, routed);
    assembled(&text, &files)
}

/// Verifies: REQ-CONFIG-735. Technique: exhaustive. Oracle: specification.
///
/// A member of a cluster of three that holds no single instance interrupts
/// nobody while the other two are present; one that holds one interrupts
/// that workload's users (updateorder §2.1, D-20261226-1658); a cluster
/// short of a member loses its quorum with the next -- every member as the
/// holder, and none.
#[test]
fn a_member_of_a_cluster_of_three_interrupts_only_the_users_of_a_single_instance_it_holds() {
    for holder in [None, Some("node1"), Some("node2"), Some("node3")] {
        let (project, machines) = lab_assembled(holder, false);
        let model = drawn(&project, &machines);
        let present = every(&model);
        for member in ["node1", "node2", "node3"] {
            let expected = if holder == Some(member) {
                BTreeSet::from([site("lab")])
            } else {
                BTreeSet::new()
            };
            assert_eq!(
                whom(&model, member, &present),
                expected,
                "{member}, {holder:?}"
            );
        }
        // What node2 holds is down while it is away, before node3 fails.
        let expected = if holder == Some("node2") {
            BTreeSet::from([machine("node1")])
        } else {
            BTreeSet::from([machine("node1"), site("lab")])
        };
        assert_eq!(
            whom(&model, "node3", &all_but(&model, "node2")),
            expected,
            "node2 away, node3 takes the quorum and the copies with it ({holder:?})"
        );
    }
}

/// Verifies: REQ-CONFIG-735. Technique: partition. Oracle: specification.
///
/// A volume written on two machines is one copy, at the worst: the
/// workload that mounts it runs once, and where its copies live is roadmap
/// M5.116's (`schema::volumes`), so it goes down with either machine; a
/// database cluster on the same two keeps an instance on each, and goes
/// down with neither alone; a store that does not evict, on one machine,
/// goes down with that one alone.
#[test]
fn a_volume_on_two_machines_goes_down_with_either_and_a_database_cluster_with_neither() {
    let (text, files) = lab(None, false);
    let text = text.replace(
        "workloads:\n",
        "database_clusters:\n  - name: index-db\n    memory: 1GiB\n    machines: [node1, \
         node2]\n    databases:\n      - name: index\nvolumes:\n  - name: uploads\n    \
         machines: [node1, node2]\nkey_value_stores:\n  - name: queue\n    memory: 64MiB\n    \
         evicting: false\n    machines: [node3]\nworkloads:\n",
    );
    let (project, machines) = assembled(&text, &files);
    let model = drawn(&project, &machines);
    let graph = model.graph();
    let at = |node: Node| {
        graph
            .node(&node)
            .unwrap_or_else(|| panic!("{node} is drawn"))
    };
    let volume = at(Node::Resource("volume uploads".to_owned()));
    let database = at(Node::Resource("database cluster index-db".to_owned()));
    for member in ["node1", "node2"] {
        let down = graph
            .structure()
            .down(&[at(Node::Machine(member.to_owned()))]);
        assert!(down.contains(&volume), "the volume goes down with {member}");
        assert!(
            !down.contains(&database),
            "the database cluster stands without {member}"
        );
    }
    let store = at(Node::Resource("key-value store queue".to_owned()));
    for (member, with) in [("node1", false), ("node3", true)] {
        let down = graph
            .structure()
            .down(&[at(Node::Machine(member.to_owned()))]);
        assert_eq!(down.contains(&store), with, "the store and {member}");
    }
}

/// Verifies: REQ-CONFIG-735. Technique: partition. Oracle: specification.
///
/// A class on a network no machine of the project provides -- its devices
/// take their addresses from a router of somebody else's -- has people at
/// the class's site (realuse-r11-3: in a project of one site, that site),
/// who require nothing of the project's machines.
#[test]
fn the_people_of_a_network_nobody_of_the_project_provides_stand_at_its_class_s_site() {
    let shape = Shape::office();
    let files: Vec<(String, String)> = shape
        .files()
        .into_iter()
        .map(|(name, file)| match name.as_str() {
            "desk" => (
                name,
                "networks:\n  - network: uplink\n    role: consumer\n".to_owned(),
            ),
            _ => (name, file),
        })
        .collect();
    let (project, machines) = assembled(&shape.project(), &files);
    let model = drawn(&project, &machines);
    let graph = model.graph();
    let people = graph
        .node(&Node::People {
            network: "uplink".to_owned(),
            site: "berlin".to_owned(),
        })
        .unwrap_or_else(|| panic!("the people of uplink are drawn"));
    assert_eq!(graph.dependencies(people).count(), 0);
    assert_eq!(
        whom(&model, "gw", &every(&model)),
        BTreeSet::from([machine("s1"), site("berlin")]),
        "gw interrupts lan's people, and the desks' none"
    );
}

/// Verifies: REQ-CONFIG-735. Technique: partition. Oracle: specification.
///
/// A single instance on a network no people are on interrupts the people
/// of a network routed to it (realuse-r11-3, as a service's are), the way
/// starting with the route; spread over the cluster, nobody.
#[test]
fn a_single_instance_interrupts_the_people_a_route_brings_to_its_network() {
    let (project, machines) = lab_assembled(Some("node2"), true);
    let model = drawn(&project, &machines);
    let present = every(&model);
    assert_eq!(
        whom(&model, "node2", &present),
        BTreeSet::from([site("lab")])
    );
    let first = model
        .interrupted_by("node2", &present)
        .into_iter()
        .find_map(|interruption| interruption.way.into_iter().next())
        .map(|step| (step.from, step.why.derivation, step.why.field));
    assert_eq!(
        first,
        Some((
            Node::People {
                network: "lab".to_owned(),
                site: "lab".to_owned(),
            },
            Derivation::Routes,
            "firewall.routes",
        ))
    );
    assert_eq!(whom(&model, "node1", &present), BTreeSet::new());
    let (project, machines) = lab_assembled(None, true);
    let spread = drawn(&project, &machines);
    assert_eq!(whom(&spread, "node2", &every(&spread)), BTreeSet::new());
}

/// Verifies: REQ-CONFIG-735. Technique: metamorphic. Oracle: relation.
///
/// The model without its observations takes down and interrupts as the
/// model does (decision 0159: `Observes` is "one no order or availability
/// follows"; REQ-FLEET-119); the breaker draws the plane's reach as a
/// requirement, and the plane goes down with a machine it observes.
#[test]
fn observation_carries_no_failure_and_a_reach_drawn_as_a_need_would() {
    let (project, machines) = Shape::office().assembled();
    let model = drawn(&project, &machines);
    assert_eq!(observation_carries(&model), Vec::<String>::new());
    let needed = redrawn(&model, |from, relation, to| {
        if *from == Node::Plane && relation == Relation::Observes {
            vec![(from.clone(), Relation::Requires(Strength::Hard), to.clone())]
        } else {
            kept(from, relation, to)
        }
    });
    assert!(!down_with(&model, "desk").contains(&Node::Plane));
    assert!(
        down_with(&needed, "desk").contains(&Node::Plane),
        "the breaker: the plane goes down with desk, which it only observes"
    );
    assert_ne!(observation_carries(&needed), Vec::<String>::new());
}

/// Verifies: REQ-CONFIG-735. Technique: partition. Oracle: specification.
///
/// A link end interrupts its peer, and the far site's people who use what
/// the link carries to them (updateorder §2.8): each end's `LinkPeer` and
/// the link's `sends`.
#[test]
fn a_link_end_interrupts_its_peer_and_the_far_site_s_people_using_its_side() {
    let (project, machines) = Shape {
        linked: true,
        ..Shape::office()
    }
    .assembled();
    let model = drawn(&project, &machines);
    let present = every(&model);
    assert_eq!(
        whom(&model, "gw-hamburg", &present),
        BTreeSet::from([machine("gw"), site("hamburg")])
    );
    assert_eq!(
        whom(&model, "s1", &present),
        BTreeSet::from([site("berlin"), site("hamburg")])
    );
    assert_eq!(
        whom(&model, "gw", &present),
        BTreeSet::from([
            machine("desk"),
            machine("gw-hamburg"),
            machine("s1"),
            site("berlin"),
            site("hamburg"),
        ])
    );
}

fn shapes() -> impl Strategy<Value = Shape> {
    (
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        proptest::collection::vec(any::<bool>(), 0..=2),
        any::<bool>(),
    )
        .prop_map(|(pair, pooled, desks, servers, linked)| Shape {
            router: if pair { Router::Pair } else { Router::One },
            pooled,
            desks: desks && pooled,
            servers,
            linked: linked && !pair,
        })
}

proptest! {
    // Each case reads and assembles a project of up to seven machines: a
    // few dozen cover the shapes' few partitions as the tier's count would.
    #![proptest_config(atomos_testkit::properties::with_cases(24))]

    /// Verifies: REQ-CONFIG-735. Technique: property. Oracle: invariant.
    ///
    /// Over generated projects, every consumer `introduce` and `links`
    /// name for a machine, and the site of every pooled network it runs or
    /// serves, is one it interrupts (updateorder P12, realuse-r11-3); a
    /// pair holds, and observation carries nothing (§2.1).
    #[test]
    fn every_consumer_a_machine_is_named_for_is_one_it_interrupts(shape in shapes()) {
        let (project, machines) = shape.assembled();
        let model = drawn(&project, &machines);
        prop_assert_eq!(missed(&model, &project, &machines), Vec::<String>::new());
        if shape.router == Router::Pair {
            prop_assert_eq!(pair_broken(&model, ["gw-a", "gw-b"]), Vec::<String>::new());
        }
        prop_assert_eq!(observation_carries(&model), Vec::<String>::new());
    }
}

/// The requirements of `new` on `old`, as lines.
fn required(old: &[Config], new: &[Config]) -> Vec<String> {
    let old: Vec<&Config> = old.iter().collect();
    let new: Vec<&Config> = new.iter().collect();
    requires(&old, &new)
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// `shape`'s project, `change` made to its project's file and its files.
fn changed(shape: &Shape, change: impl Fn(String) -> String) -> Vec<Config> {
    let files: Vec<(String, String)> = shape
        .files()
        .into_iter()
        .map(|(name, file)| (name, change(file)))
        .collect();
    assembled(&change(shape.project()), &files).1
}

/// The office of one server without its desks, and without its service
/// where `served` is not.
fn small(served: bool) -> Shape {
    Shape {
        desks: false,
        servers: vec![served],
        ..Shape::office()
    }
}

/// A router, `s1` holding a pool and `hub` holding the site's backups,
/// which pulls it; `s1` at `192.168.10.<last>`.
fn backed_up(last: u8) -> Vec<Config> {
    let text = "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    \
                timezone: Europe/Berlin\n    people: 25\nnetworks:\n  - name: uplink\n    \
                internet: exposed\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n    \
                subdomain: lan\nmachines:\n  - name: gw\n    instances: one\n  - name: s1\n    \
                instances: one\n  - name: hub\n    instances: one\nplane: hub\nbackup:\n  every: \
                1d\n  keep: 90d\n";
    let pooled = |address: &str, pool: &str| {
        format!(
            "target: vm\nnetworks:\n  - network: lan\n    address: {address}\n{pool}vault:\n  \
             unlock: hypervisor\n"
        )
    };
    let files = [
        (
            "gw".to_owned(),
            format!(
                "networks:\n  - network: lan\n    role: provider\n  - network: uplink\n    role: \
                 consumer\n    address: dhcp\n{ROUTED}"
            ),
        ),
        (
            "s1".to_owned(),
            pooled(
                &format!("192.168.10.{last}"),
                "pools:\n  - name: data\n    capacity: 8GiB\n    disks: 1\n    encrypted: true\n    \
                 datasets:\n      - name: data\n        path: /srv/data\n",
            ),
        ),
        (
            "hub".to_owned(),
            pooled(
                "192.168.10.60",
                "pools:\n  - name: backups\n    capacity: 16GiB\n    disks: 1\n    holds: \
                 [backups]\n",
            ),
        ),
    ];
    assembled(text, &files).1
}

/// Verifies: REQ-CONFIG-736. Technique: decision-table. Oracle: specification.
///
/// One row for each kind of difference a provider's new version makes for
/// a machine on its network (updateorder §2.1, the version requirement's
/// first source) -- nothing, a network added, an address changed, an
/// opening added, a name changed -- each read whole from the two
/// versions' derived facts.
#[test]
fn a_machine_requires_what_only_its_provider_s_new_version_gives() {
    let old = changed(&small(false), |text| text);
    let rows: Vec<(&str, Vec<String>, Vec<&str>)> = vec![
        ("nothing changed", required(&old, &old), Vec::new()),
        (
            "a network added",
            required(
                &old,
                &changed(&small(false), |text| {
                    text.replace(
                        "  - name: lan\n",
                        "  - name: voice\n    range: 10.20.0.0/24\n    vlan: 20\n  - name: lan\n",
                    )
                    .replace(
                        "  - network: uplink\n",
                        "  - network: voice\n    role: provider\n  - network: uplink\n",
                    )
                    .replace(
                        "    address: 192.168.10.50\n",
                        "    address: 192.168.10.50\n  - network: voice\n    role: consumer\n    \
                         address: 10.20.0.50\n",
                    )
                }),
            ),
            // Its address there is none it names: introduce tells a machine
            // its provider once, on the first network they share.
            vec!["s1 requires the new version of gw: network voice on VLAN 20"],
        ),
        (
            "an address changed",
            required(
                &old,
                &changed(&small(false), |text| {
                    text.replace(
                        "  - network: lan\n    role: provider\n",
                        "  - network: lan\n    role: provider\n    address: 192.168.10.254\n",
                    )
                }),
            ),
            vec!["s1 requires the new version of gw: address 192.168.10.254 on lan"],
        ),
        (
            "an opening added",
            required(
                &changed(&small(true), |text| text),
                &changed(&small(true), |text| {
                    text.replace("speaks: [http]", "speaks: [http, tcp/8123]")
                }),
            ),
            vec!["s1 requires the new version of gw: tcp/8123 of s1 let through on lan"],
        ),
        (
            "a name changed",
            required(
                &old,
                &changed(&small(false), |text| {
                    text.replace("subdomain: lan\n", "subdomain: office\n")
                }),
            ),
            vec![
                "s1 requires the new version of gw: the name gw.office.office.example.com",
                "s1 requires the new version of gw: the name office.office.example.com",
            ],
        ),
    ];
    for (row, got, expected) in rows {
        assert_eq!(got, expected, "{row}");
    }
}

/// Verifies: REQ-CONFIG-736. Technique: decision-table. Oracle: specification.
///
/// One row for each kind of difference between two versions of machines
/// that are no provider's and its consumer (updateorder §2.1) -- a link's
/// peer changed, a machine added, a machine removed, a backup's source
/// moved, a cluster's member moved -- each read whole from the two
/// versions' derived facts.
#[test]
fn a_machine_requires_what_only_a_peer_s_a_source_s_or_a_member_s_new_version_gives() {
    let old = changed(&small(false), |text| text);
    let rows: Vec<(&str, Vec<String>, Vec<&str>)> = vec![
        (
            "a link's peer changed: each end requires the other's, one window for both",
            required(&linked(""), &linked("    port: 62100\n")),
            vec![
                "gw requires the new version of gw-hamburg: gw-hamburg as the peer of ber-ham, at \
                 192.168.20.1, port 62100",
                "gw-hamburg requires the new version of gw: gw as the peer of ber-ham, at \
                 192.168.10.1, port 62100",
            ],
        ),
        (
            "a machine added gives everything anew",
            required(
                &changed(
                    &Shape {
                        servers: Vec::new(),
                        ..small(false)
                    },
                    |text| text,
                ),
                &linked(""),
            ),
            vec![
                "gw requires the new version of gw-hamburg: gw-hamburg as the peer of ber-ham, at \
                 192.168.20.1, port 64505",
                "gw-hamburg requires the new version of gw: gw as the peer of ber-ham, at \
                 192.168.10.1, port 64505",
            ],
        ),
        (
            "a machine removed requires nothing",
            required(
                &old,
                &changed(
                    &Shape {
                        servers: Vec::new(),
                        ..small(false)
                    },
                    |text| text,
                ),
            ),
            Vec::new(),
        ),
        (
            "a backup's source moved: its hub pulls the new address",
            required(&backed_up(50), &backed_up(70)),
            vec!["hub requires the new version of s1: address 192.168.10.70 on lan"],
        ),
        (
            "a cluster's member moved: the others find it at the new address",
            required(&lab_assembled(None, false).1, &{
                let (text, files) = lab(None, false);
                let files: Vec<(String, String)> = files
                    .into_iter()
                    .map(|(name, file)| (name, file.replace("10.9.1.13", "10.9.1.23")))
                    .collect();
                assembled(&text, &files).1
            }),
            vec![
                "node1 requires the new version of node3: address 10.9.1.23 on lab",
                "node2 requires the new version of node3: address 10.9.1.23 on lab",
            ],
        ),
    ];
    for (row, got, expected) in rows {
        assert_eq!(got, expected, "{row}");
    }
}

/// The two sites linked, without servers or desks, the link's file
/// continued with `port`.
fn linked(port: &str) -> Vec<Config> {
    let shape = Shape {
        desks: false,
        servers: Vec::new(),
        linked: true,
        ..Shape::office()
    };
    let text = shape.project().replace(
        "between: [gw, gw-hamburg]\n",
        &format!("between: [gw, gw-hamburg]\n{port}"),
    );
    assembled(&text, &shape.files()).1
}

/// Verifies: REQ-CONFIG-735. Technique: exhaustive. Oracle: specification.
///
/// Every node, group and derivation reads as its words.
#[test]
fn every_node_and_derivation_reads_as_its_words() {
    let nodes = [
        Node::Machine("gw".to_owned()),
        Node::Network("lan".to_owned()),
        Node::Service {
            machine: "files".to_owned(),
            service: "booking".to_owned(),
        },
        Node::Resource("workload wiki".to_owned()),
        Node::Link("ber-ham".to_owned()),
        Node::Group(Group::Pair("gw".to_owned())),
        Node::Group(Group::Quorum("lab".to_owned())),
        Node::Group(Group::Copies("workload wiki".to_owned())),
        Node::People {
            network: "lan".to_owned(),
            site: "berlin".to_owned(),
        },
        Node::Plane,
        Node::Driver,
    ];
    let said: Vec<String> = nodes.iter().map(ToString::to_string).collect();
    assert_eq!(
        said,
        [
            "machine gw",
            "network lan",
            "service booking of files",
            "workload wiki",
            "link ber-ham",
            "pair gw",
            "the cluster of lab",
            "the copies of workload wiki",
            "the people of lan at berlin",
            "the Management Plane",
            "the driving computer",
        ]
    );
    let words: Vec<&str> = [
        Derivation::Provider,
        Derivation::Introduce,
        Derivation::Routes,
        Derivation::Pair,
        Derivation::Cluster,
        Derivation::Links,
        Derivation::Services,
        Derivation::Workloads,
        Derivation::Plane,
        Derivation::Backups,
        Derivation::Driver,
    ]
    .into_iter()
    .map(Derivation::word)
    .collect();
    assert_eq!(
        words,
        [
            "networks",
            "introduce",
            "routes",
            "pair",
            "cluster",
            "links",
            "services",
            "workload",
            "plane",
            "backups",
            "driver"
        ]
    );
}

/// Verifies: REQ-CONFIG-735, REQ-CONFIG-736. Technique: partition. Oracle: specification.
///
/// A fact, a requirement, an interruption of nobody's way, and each
/// refusal read as their words, each refusal with its cause.
#[test]
fn every_fact_interruption_and_refusal_reads_as_its_words() {
    let fact = Fact::Network {
        name: "lab".to_owned(),
        vlan: None,
    };
    assert_eq!(fact.to_string(), "network lab");
    assert_eq!(
        Fact::Name("lan.office.example.com".to_owned()).to_string(),
        "the name lan.office.example.com"
    );
    let opening = Requirement {
        machine: "s1".to_owned(),
        requires: "gw".to_owned(),
        fact: Fact::Opening {
            machine: "s1".to_owned(),
            network: "lan".to_owned(),
            protocol: Protocol::Udp,
            port: 53,
        },
    };
    assert_eq!(
        opening.to_string(),
        "s1 requires the new version of gw: udp/53 of s1 let through on lan"
    );
    let graph = Error::Graph(Box::new(atomos_graph::Error::Unknown {
        from: Node::Plane,
        relation: Relation::RunsOn,
        to: Node::Machine("gone".to_owned()),
        missing: Node::Machine("gone".to_owned()),
    }));
    assert_eq!(
        atomos_error::said(&graph),
        "the graph of the project's machines cannot be made: the edge \"the Management Plane \
         runs on machine gone\" names machine gone, which is no node of the graph"
    );
    let unplaced = read(FILE, "name: [")
        .map_or_else(Error::Workloads, |_| panic!("a project's name is no list"));
    assert!(
        atomos_error::said(&unplaced)
            .starts_with("the project's workloads and entries do not place: "),
        "{}",
        atomos_error::said(&unplaced)
    );
    let interruption = Interruption {
        whom: site("berlin"),
        way: Vec::new(),
    };
    assert_eq!(interruption.to_string(), "the people of site berlin");
}

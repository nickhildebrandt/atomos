// SPDX-License-Identifier: Apache-2.0

//! The project's machine graph (Q-619's one dependency model, roadmap
//! M3.125; [decision 0159]): who depends on which machine of a project,
//! drawn from the derivations the project's assembly makes already -- never
//! written, and never a second graph a reader builds for itself.
//!
//! **Every node and every edge is a fact of the files** (D-20261223-0828:
//! no kind of machine). A machine is its entry; a network is one a machine
//! of the project provides; a service is one a machine's file makes
//! reachable; a workload and an entry it keeps its data in stand where
//! their placement puts them; a link is the project's; a stand-by group is
//! a router pair, a site's cluster, or the machines a set of copies runs
//! on; and the people of a network at a site are the devices its pool or
//! its `WireGuard` access hands addresses to, or a class's. Each edge says
//! its [`Relation`] and [`Why`]: the derivation that drew it and the field
//! it read.
//!
//! **What fails with a machine** is the structure function's answer
//! ([`Model::interrupted_by`], `Graph::structure`): a node is down when
//! something it needs through a failure-carrying relation is, and a group
//! when more of its members are than it spares -- over the members present,
//! so that a pair short of a member leaves its survivor the sole provider.
//! Observation carries nothing: the plane and the driving computer observe
//! every machine, and the plane works on through a brief absence
//! (REQ-FLEET-119), so no machine's restart interrupts them, and theirs
//! interrupts nobody by their reach. A restart moves nothing
//! (D-20261226-1658): a single instance's holder is needed by its users.
//!
//! **A machine is one node.** A machine on a network another provides
//! requires it whole, so a router on another's network goes down with that
//! network's provider, and what it provides with it -- its own networks go
//! on serving their addresses and names, but lose the way beyond: an
//! interruption of everyone on them all the same, said as the one chain.
//!
//! **What a new version requires** is the other relation the order of an
//! update rests on (updateorder §2.1), read from two versions' derived
//! facts ([`requires`]).
//!
//! [decision 0159]: ../../../../../docs/decisions/0159-the-dependency-model-s-engine.md

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_graph::{Builder, Direction, Graph, Relation, Strength};

use super::{Entry, Instances, Project};
use crate::schema::Config;
use crate::schema::firewall::Protocol;
use crate::schema::networks::{Network, Role};
use crate::workload::objectives::Objectives;
use crate::workload::placement::Placement;
use crate::workload::{Context, Declared, Platform};

pub use self::requires::{Fact, Requirement, requires};

mod requires;

/// A node of a project's machine graph: the closed list of what a project
/// is made of, as its files say it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Node {
    /// A machine of the project, by its entry's name: a single machine, a
    /// member of a pair, or a class, whose devices are one entry.
    Machine(String),
    /// A network a machine of the project provides, as it serves it: its
    /// addresses, its names, its clock and its route.
    Network(String),
    /// A service of a machine's own that a network reaches (`speaks`,
    /// `reachable_from`).
    Service {
        /// The machine that runs it.
        machine: String,
        /// The service's name.
        service: String,
    },
    /// A workload of the project, or an entry it keeps its data in, by its
    /// subject as `validate` names it: `workload wiki`, `database cluster
    /// wiki-db` ([`crate::workload::objectives::Resource`]).
    Resource(String),
    /// A link between two sites, by its name.
    Link(String),
    /// A stand-by group.
    Group(Group),
    /// The people of a network at a site: the devices that take an address
    /// from its pool or its `WireGuard` access, and a class's on it -- no
    /// machines of the project, whom a machine serves all the same.
    People {
        /// The network.
        network: String,
        /// The site: the network's provider's, or where a class on it
        /// stands.
        site: String,
    },
    /// The project's Management Plane, on the machine its `plane` names.
    Plane,
    /// The computer `atomos` is run from, which drives the project.
    Driver,
}

impl fmt::Display for Node {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Machine(name) => write!(formatter, "machine {name}"),
            Self::Network(name) => write!(formatter, "network {name}"),
            Self::Service { machine, service } => {
                write!(formatter, "service {service} of {machine}")
            }
            Self::Resource(subject) => formatter.write_str(subject),
            Self::Link(name) => write!(formatter, "link {name}"),
            Self::Group(group) => group.fmt(formatter),
            Self::People { network, site } => {
                write!(formatter, "the people of {network} at {site}")
            }
            Self::Plane => formatter.write_str("the Management Plane"),
            Self::Driver => formatter.write_str("the driving computer"),
        }
    }
}

/// A stand-by group: a node that works while enough of its members do.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Group {
    /// A router pair, by its name: one of its two members serves.
    Pair(String),
    /// A site's cluster, by its site: the quorum of its members' etcd.
    Quorum(String),
    /// The machines a workload's or an entry's copies run on, by its
    /// subject: all but those its copies spare.
    Copies(String),
}

impl fmt::Display for Group {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pair(name) => write!(formatter, "pair {name}"),
            Self::Quorum(site) => write!(formatter, "the cluster of {site}"),
            Self::Copies(subject) => write!(formatter, "the copies of {subject}"),
        }
    }
}

/// The derivation of atomos-config an edge is drawn from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Derivation {
    /// Who runs a network, and whom it hands addresses to: a machine's
    /// `role: provider` on it, its pool, its `WireGuard` access.
    Provider,
    /// What a network's provider tells a machine on it, and lets through
    /// for it (`project::introduce`).
    Introduce,
    /// What a router routes from one network to another (`firewall.routes`).
    Routes,
    /// A router pair's two members (`project::pair`).
    Pair,
    /// A site's cluster (`project::cluster`).
    Cluster,
    /// A link's two ends (`project::links`).
    Links,
    /// A service a network reaches (`services`).
    Services,
    /// Where a workload or an entry stands, and what a workload uses
    /// (`workload::placement`, `workload::objectives`).
    Workloads,
    /// The Management Plane's place and reach (`project::plane`).
    Plane,
    /// What a backup hub pulls (`project::backups`).
    Backups,
    /// What the computer `atomos` is run from observes.
    Driver,
}

impl Derivation {
    /// The word an explanation says it with: the module that derives it,
    /// or, where none does, what it is read from -- a machine's `networks`,
    /// the `driver` of the project.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Provider => "networks",
            Self::Introduce => "introduce",
            Self::Routes => "routes",
            Self::Pair => "pair",
            Self::Cluster => "cluster",
            Self::Links => "links",
            Self::Services => "services",
            Self::Workloads => "workload",
            Self::Plane => "plane",
            Self::Backups => "backups",
            Self::Driver => "driver",
        }
    }
}

/// Why an edge is drawn: the derivation, the field it read, and what it
/// read there.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Why {
    /// The derivation that drew it.
    pub derivation: Derivation,
    /// The field it read, as the files write it.
    pub field: &'static str,
    /// What it read there, in words.
    pub read: String,
}

impl Why {
    /// What `derivation` read in `field`: `read`.
    fn of(derivation: Derivation, field: &'static str, read: impl Into<String>) -> Self {
        Self {
            derivation,
            field,
            read: read.into(),
        }
    }
}

/// As an explanation reads it: `the network, its names (introduce,
/// networks.network)`.
impl fmt::Display for Why {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} ({}, {})",
            self.read,
            self.derivation.word(),
            self.field
        )
    }
}

/// One edge of an interruption's way: `from` *relation* `to`, for `why`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Step {
    /// What depends.
    pub from: Node,
    /// How.
    pub relation: Relation,
    /// On what.
    pub to: Node,
    /// Why the edge is drawn.
    pub why: Why,
}

/// As a line of an explanation reads it.
impl fmt::Display for Step {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} {} {}: {}",
            self.from, self.relation, self.to, self.why
        )
    }
}

/// Whom a machine's failure interrupts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Whom {
    /// Another machine of the project, by its name.
    Machine(String),
    /// The people of a site, by its name: those its networks serve, who
    /// are no machines of the project.
    Site(String),
}

impl fmt::Display for Whom {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Machine(name) => write!(formatter, "machine {name}"),
            Self::Site(name) => write!(formatter, "the people of site {name}"),
        }
    }
}

/// One interruption: whom, and the way the failure took to them -- from
/// what of theirs went down to the failed machine, edge by edge.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Interruption {
    /// Whom.
    pub whom: Whom,
    /// The way, edge by edge: the first edge's start is theirs, the last
    /// edge's end the machine that failed.
    pub way: Vec<Step>,
}

/// As a line of an explanation reads it: whom, then each edge.
impl fmt::Display for Interruption {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.whom)?;
        for (at, step) in self.way.iter().enumerate() {
            write!(formatter, "{} {step}", if at == 0 { ":" } else { ";" })?;
        }
        Ok(())
    }
}

atomos_error::error! {
    /// Why a model cannot be made of a project.
    #[derive(Debug)]
    pub enum Error {
        /// The project's workloads and entries do not place.
        #[error("the project's workloads and entries do not place")]
        Workloads(#[source] crate::error::Error),
        /// The graph refused what the derivations drew.
        #[error("the graph of the project's machines cannot be made")]
        Graph(#[source] Box<atomos_graph::Error<Node>>),
    }
}

/// A project's machine graph, made once and read by every question.
#[derive(Debug, Clone)]
pub struct Model {
    /// The graph.
    graph: Graph<Node, Why>,
    /// The machines of the project, by name.
    machines: BTreeSet<String>,
    /// The machines each node that is no machine's own is of, where its
    /// going down interrupts them: a cluster's quorum its members', a link
    /// its ends'.
    owners: BTreeMap<Node, BTreeSet<String>>,
}

/// The project `project`'s machine graph, its `machines` assembled
/// ([`super::assemble_every`]), in any order.
///
/// # Errors
///
/// [`Error::Workloads`] where the project's workloads and entries do not
/// place, which an assembled project's do; [`Error::Graph`] never for an
/// assembled project: every node an edge names is drawn with it, and every
/// group is declared with the members it needs.
pub fn of(project: &Project, machines: &[&Config]) -> Result<Model, Error> {
    let mut drawing = Drawing::default();
    let providers = drawing.providers(machines);
    drawing.consumers(machines, &providers);
    let people = drawing.people(project, machines, &providers);
    let reached = Reached {
        machines,
        providers: &providers,
        people: &people,
    };
    drawing.services(machines, &reached);
    drawing.links(machines);
    drawing.clusters(machines);
    drawing.resources(project, &reached)?;
    drawing.plane(project, machines);
    drawing.backups(machines);
    let Drawing { builder, owners } = drawing;
    Ok(Model {
        graph: builder.build().map_err(Box::new).map_err(Error::Graph)?,
        machines: machines.iter().map(|config| name(config)).collect(),
        owners,
    })
}

/// A machine's name, as its entry says it.
fn name(config: &Config) -> String {
    config.name.value.to_string()
}

/// The site an entry stands at: its own, or the project's one.
fn site_of<'p>(project: &'p Project, entry: &'p Entry) -> Option<&'p str> {
    entry
        .site
        .as_ref()
        .map(|site| site.value.as_str())
        .or(match project.sites.as_slice() {
            [only] => Some(only.name.value.as_str()),
            _ => None,
        })
}

/// The entry of the machine called `machine`.
fn entry<'p>(project: &'p Project, machine: &str) -> Option<&'p Entry> {
    project
        .machines
        .iter()
        .find(|entry| entry.name.value == *machine)
}

/// Whether `config` provides `network`.
fn provides(config: &Config, network: &str) -> bool {
    config
        .networks
        .iter()
        .any(|attached| attached.name.value == network && attached.role.value == Role::Provider)
}

/// The graph as it is drawn, and whose each node is.
#[derive(Default)]
struct Drawing {
    builder: Builder<Node, Why>,
    owners: BTreeMap<Node, BTreeSet<String>>,
}

impl Drawing {
    /// `from` *relation* `to`, for `why`: both nodes drawn with it.
    fn edge(&mut self, from: Node, relation: Relation, to: Node, why: Why) {
        self.builder
            .node(from.clone())
            .node(to.clone())
            .edge(from, relation, to, why);
    }

    /// `group`, needing `needed` of `members`, each its member for `why`.
    fn group(&mut self, group: Group, needed: usize, members: &[String], why: &Why) {
        let node = Node::Group(group);
        self.builder.group(node.clone(), needed);
        for member in members {
            self.edge(
                node.clone(),
                Relation::HasMember,
                Node::Machine(member.clone()),
                why.clone(),
            );
        }
    }

    /// Each network a machine provides, drawn on it -- on its pair, where
    /// the pair shares it: which needs one of its two members. What each
    /// network runs on, by its name.
    fn providers(&mut self, machines: &[&Config]) -> BTreeMap<String, Node> {
        let mut providers = BTreeMap::new();
        for config in machines {
            self.builder.node(Node::Machine(name(config)));
            for network in &config.networks {
                if network.role.value != Role::Provider {
                    continue;
                }
                let on = network.name.value.clone();
                let runs_on = match config.pair.as_ref().filter(|pair| pair.on(&on).is_some()) {
                    Some(pair) => {
                        let members = [name(config), pair.partner.clone()];
                        let why = Why::of(
                            Derivation::Pair,
                            "machines.instances",
                            format!("the pair's two members, either serving {on}"),
                        );
                        self.group(Group::Pair(pair.name.clone()), 1, &members, &why);
                        Node::Group(Group::Pair(pair.name.clone()))
                    }
                    None => Node::Machine(name(config)),
                };
                self.edge(
                    Node::Network(on.clone()),
                    Relation::RunsOn,
                    runs_on.clone(),
                    Why::of(
                        Derivation::Provider,
                        "networks.role",
                        format!("{} provides {on}", name(config)),
                    ),
                );
                providers.insert(on, runs_on);
            }
        }
        providers
    }

    /// Each machine on a network another provides, requiring it: what its
    /// provider tells it and lets through for it.
    fn consumers(&mut self, machines: &[&Config], providers: &BTreeMap<String, Node>) {
        for config in machines {
            for network in &config.networks {
                let on = &network.name.value;
                if network.role.value == Role::Provider || !providers.contains_key(on) {
                    continue;
                }
                self.edge(
                    Node::Machine(name(config)),
                    Relation::Requires(Strength::Hard),
                    Node::Network(on.clone()),
                    taken(network),
                );
            }
        }
    }

    /// The people of each network whose provider hands addresses out -- by
    /// its pool, or to the devices its `WireGuard` access lets join -- at
    /// the provider's site, requiring the network; and of each network a
    /// class is on, at the provider's site, or at each site a class on it
    /// stands at where no machine of the project provides it. Each
    /// network's people, by its name.
    fn people(
        &mut self,
        project: &Project,
        machines: &[&Config],
        providers: &BTreeMap<String, Node>,
    ) -> BTreeMap<String, Vec<Node>> {
        let mut people = BTreeMap::new();
        for network in &project.networks {
            let on = network.name.value.as_str();
            let pooled = machines.iter().find_map(|config| handed_out(config, on));
            let classes: Vec<&Entry> = machines
                .iter()
                .filter(|config| {
                    config
                        .networks
                        .iter()
                        .any(|attached| attached.name.value == on)
                })
                .filter_map(|config| entry(project, &name(config)))
                .filter(|entry| entry.instances.value == Instances::Many)
                .collect();
            if pooled.is_none() && classes.is_empty() {
                continue;
            }
            let sites: BTreeSet<&str> = match machines.iter().find(|config| provides(config, on)) {
                Some(provider) => entry(project, &name(provider))
                    .and_then(|entry| site_of(project, entry))
                    .into_iter()
                    .collect(),
                None => classes
                    .iter()
                    .filter_map(|entry| site_of(project, entry))
                    .collect(),
            };
            let mut of_the_network = Vec::new();
            for site in sites {
                let node = Node::People {
                    network: on.to_owned(),
                    site: site.to_owned(),
                };
                self.builder.node(node.clone());
                if let (true, Some((field, read))) = (providers.contains_key(on), pooled) {
                    self.edge(
                        node.clone(),
                        Relation::Requires(Strength::Hard),
                        Node::Network(on.to_owned()),
                        Why::of(Derivation::Provider, field, read),
                    );
                }
                of_the_network.push(node);
            }
            people.insert(on.to_owned(), of_the_network);
        }
        people
    }

    /// Each service a network reaches, on its machine, and used by the
    /// people who reach that network ([`Reached::reaching`]) for a port it
    /// speaks.
    fn services(&mut self, machines: &[&Config], reached: &Reached<'_>) {
        for config in machines {
            let spoken = config
                .services
                .iter()
                .filter(|service| !service.speaks.is_empty());
            for service in spoken {
                let node = Node::Service {
                    machine: name(config),
                    service: service.name.value.clone(),
                };
                self.edge(
                    node.clone(),
                    Relation::RunsOn,
                    Node::Machine(name(config)),
                    Why::of(Derivation::Services, "services.name", "the machine runs it"),
                );
                let ports: Vec<(Protocol, u16)> = service
                    .ports()
                    .map(|(port, _)| (port.protocol, port.number))
                    .collect();
                for network in &service.reachable_from {
                    let direct = Why::of(
                        Derivation::Services,
                        "services.reachable_from",
                        format!("{} reaches it", network.value),
                    );
                    for reach in reached.reaching(&network.value, Some(ports.as_slice()), &direct) {
                        self.reached_by(&node, reach);
                    }
                }
            }
        }
    }

    /// `node` used by the people `reach` names, over its link where the
    /// way runs over one.
    fn reached_by(&mut self, node: &Node, reach: Reach) {
        let Reach { people, why, link } = reach;
        self.edge(people.clone(), Relation::Uses, node.clone(), why);
        if let Some((link, network)) = link {
            self.edge(
                people,
                Relation::UplinkedVia,
                Node::Link(link),
                Why::of(
                    Derivation::Links,
                    "links.between",
                    format!("the way to {network}"),
                ),
            );
        }
    }

    /// Each link on its two ends, which it needs both of; each end's the
    /// link's.
    fn links(&mut self, machines: &[&Config]) {
        for config in machines {
            for end in &config.links {
                let link = Node::Link(end.name.clone());
                for machine in [name(config), end.peer.name.clone()] {
                    self.edge(
                        link.clone(),
                        Relation::RunsOn,
                        Node::Machine(machine.clone()),
                        Why::of(
                            Derivation::Links,
                            "links.between",
                            format!("{machine} ends it"),
                        ),
                    );
                    self.owners.entry(link.clone()).or_default().insert(machine);
                }
            }
        }
    }

    /// Each site's cluster: its members, of which its etcd needs a quorum,
    /// and whose the cluster is.
    fn clusters(&mut self, machines: &[&Config]) {
        for config in machines {
            let Some(cluster) = &config.cluster else {
                continue;
            };
            let members: Vec<String> = cluster
                .members
                .iter()
                .map(|member| member.name.clone())
                .collect();
            let quorum = members.len() / 2 + 1;
            let why = Why::of(
                Derivation::Cluster,
                "sites.cluster.machines",
                format!(
                    "a voter of its etcd, which needs {quorum} of {}",
                    members.len()
                ),
            );
            self.group(Group::Quorum(cluster.name.clone()), quorum, &members, &why);
            self.owners
                .entry(Node::Group(Group::Quorum(cluster.name.clone())))
                .or_default()
                .extend(members);
        }
    }

    /// Each workload of the project and each entry it keeps its data in, on
    /// the machines its placement puts it -- one, or a group of those its
    /// copies run on -- what each workload uses and keeps its data in, and
    /// the people who reach a network one of its machines is on
    /// ([`Reached::reaching`]), who use it.
    fn resources(&mut self, project: &Project, reached: &Reached<'_>) -> Result<(), Error> {
        let platform = Platform::of(
            &Context::of_assembled(project, reached.machines),
            &[Declared::by_the_project(project, super::FILE)],
        )
        .map_err(Error::Workloads)?;
        let objectives = Objectives::of(&platform);
        let subject = |place: usize| Node::Resource(objectives.resources[place].subject.clone());
        for &(user, relation, used) in &objectives.depends {
            self.edge(
                subject(user),
                relation,
                subject(used),
                Why::of(
                    Derivation::Workloads,
                    "workloads",
                    "it keeps its data in it, or uses it",
                ),
            );
        }
        let placed = placements(project, &platform);
        for (resource, (standing, copies)) in objectives.resources.iter().zip(placed) {
            let node = Node::Resource(resource.subject.clone());
            self.builder.node(node.clone());
            let Some((machines, field)) = standing else {
                continue;
            };
            self.stands_on(&node, &machines, copies, field);
            if resource.workload.is_none() {
                continue;
            }
            let on: BTreeSet<&str> = reached
                .machines
                .iter()
                .filter(|config| machines.contains(&name(config)))
                .flat_map(|config| &config.networks)
                .map(|network| network.name.value.as_str())
                .collect();
            for network in on {
                let direct = Why::of(
                    Derivation::Workloads,
                    field,
                    format!("it runs on a machine on {network}"),
                );
                for reach in reached.reaching(network, None, &direct) {
                    self.reached_by(&node, reach);
                }
            }
        }
        Ok(())
    }

    /// `resource` on `machines`, one at least, `copies` of it running: on
    /// the one, or on a group that spares as many as its copies allow.
    /// `field` is what its placement follows from.
    ///
    /// The group's count is a failure's, not a drain's: `copies - 1` of its
    /// machines may fail, whichever they are, where the workload's
    /// disruption budget (`workload::disruption::Budget`, the
    /// `PodDisruptionBudget`) bounds how many copies a planned drain may take
    /// down at once -- for three copies on three machines the group needs
    /// one while the budget keeps two. A reader ordering drains reads the
    /// budget, never the group's `needed`.
    fn stands_on(
        &mut self,
        resource: &Node,
        machines: &BTreeSet<String>,
        copies: usize,
        field: &'static str,
    ) {
        let members: Vec<String> = machines.iter().cloned().collect();
        let runs_on = if let [only] = members.as_slice() {
            Node::Machine(only.clone())
        } else {
            // Its copies on as many machines as there are of both, at most
            // one apart, on machines nobody can name: any of them may hold
            // one, so it is down, at the worst, once as many as hold a copy
            // are.
            let spared = copies.clamp(1, members.len()) - 1;
            let needed = members.len() - spared;
            let subject = resource.to_string();
            let why = Why::of(
                Derivation::Workloads,
                field,
                format!("its copies on {} of them, needing {needed}", members.len()),
            );
            self.group(Group::Copies(subject.clone()), needed, &members, &why);
            Node::Group(Group::Copies(subject))
        };
        self.edge(
            resource.clone(),
            Relation::RunsOn,
            runs_on,
            Why::of(Derivation::Workloads, field, "its placement"),
        );
    }

    /// The plane on its machine, observing every machine; and the driving
    /// computer observing every machine. Neither is whose a failure
    /// interrupts: the plane is down only with its own machine, the one
    /// that failed, and observation carries nothing.
    fn plane(&mut self, project: &Project, machines: &[&Config]) {
        if let Some(plane) = &project.plane {
            self.edge(
                Node::Plane,
                Relation::RunsOn,
                Node::Machine(plane.value.clone()),
                Why::of(Derivation::Plane, "plane", "the plane's machine, whole"),
            );
            for config in machines {
                self.edge(
                    Node::Plane,
                    Relation::Observes,
                    Node::Machine(name(config)),
                    Why::of(
                        Derivation::Plane,
                        "plane",
                        "it manages it, and works on through a brief absence",
                    ),
                );
            }
        }
        for config in machines {
            self.edge(
                Node::Driver,
                Relation::Observes,
                Node::Machine(name(config)),
                Why::of(
                    Derivation::Driver,
                    "machines",
                    "it pushes to it, and waits for it",
                ),
            );
        }
    }

    /// Each backup hub wanting the machines it pulls: a pull paused while
    /// one is away, nothing down.
    fn backups(&mut self, machines: &[&Config]) {
        for config in machines {
            let Some(holding) = config
                .backup
                .as_ref()
                .and_then(|backup| backup.holding.as_ref())
            else {
                continue;
            };
            for source in &holding.sources {
                self.edge(
                    Node::Machine(name(config)),
                    Relation::Requires(Strength::Soft),
                    Node::Machine(source.name.clone()),
                    Why::of(
                        Derivation::Backups,
                        "pools.holds",
                        format!("it pulls {}", source.pools.join(", ")),
                    ),
                );
            }
        }
    }
}

/// What a machine takes of the provider of `network`, which it is on: the
/// network, and what the project's assembly told it -- the address it is
/// handed, the names, the clock, the way out, the way to the network's
/// other machines.
fn taken(network: &Network) -> Why {
    let named = network.named_by.as_ref();
    let taken: Vec<&str> = [
        ("the network", true),
        ("its address", !network.written_address()),
        ("its names", named.is_some_and(|by| by.resolver.is_some())),
        ("its clock", named.is_some_and(|by| by.clock.is_some())),
        ("its way out", network.reaches_internet().is_some()),
        (
            "the way to the network's other machines",
            network.kept_apart_by_its_provider,
        ),
    ]
    .into_iter()
    .filter_map(|(what, taken)| taken.then_some(what))
    .collect();
    Why::of(Derivation::Introduce, "networks.network", taken.join(", "))
}

/// How the provider `config` hands addresses out on `network` to people's
/// devices, where it does: the field that says it, and what they take of
/// it.
fn handed_out(config: &Config, network: &str) -> Option<(&'static str, &'static str)> {
    if !provides(config, network) {
        return None;
    }
    let pooled = config
        .networks
        .iter()
        .any(|attached| attached.name.value == network && attached.dhcp.is_some());
    let joined = config
        .wireguard
        .iter()
        .any(|access| access.network.value == network && !access.peers.value.is_empty());
    match (pooled, joined) {
        (true, _) => Some((
            "networks.dhcp",
            "their addresses from its pool, their names, their route and their time",
        )),
        (false, true) => Some((
            "wireguard.peers",
            "their tunnel's addresses, their names, their route and their time",
        )),
        (false, false) => None,
    }
}

/// What the people who use a node are found by: the machines, what each
/// network runs on, and each network's people.
struct Reached<'a> {
    machines: &'a [&'a Config],
    providers: &'a BTreeMap<String, Node>,
    people: &'a BTreeMap<String, Vec<Node>>,
}

/// People who reach something: who, why, and the link -- with the
/// network it leads to -- where the way runs over one.
struct Reach {
    people: Node,
    why: Why,
    link: Option<(String, String)>,
}

impl Reached<'_> {
    /// The people who reach `network` for one of `ports` -- any port where
    /// none are given -- with `direct` the reason for its own: its own
    /// people; those of each network a router on it routes to it for one
    /// of the ports, or for every port (`openings::carried`); and, where
    /// its provider ends a link that sends it, those of every network the
    /// far end sends (`project::links`).
    fn reaching(
        &self,
        network: &str,
        ports: Option<&[(Protocol, u16)]>,
        direct: &Why,
    ) -> Vec<Reach> {
        let of = |network: &str| self.people.get(network).into_iter().flatten();
        let mut reach: Vec<Reach> = of(network)
            .map(|people| Reach {
                people: people.clone(),
                why: direct.clone(),
                link: None,
            })
            .collect();
        for router in self.machines.iter().filter(|config| {
            config
                .networks
                .iter()
                .any(|attached| attached.name.value == network)
        }) {
            let routed = router.firewall.routes.iter().filter(|route| {
                route.to.value == network
                    && route.from.value != network
                    && crate::openings::carried(route).is_none_or(|carried| {
                        ports.is_none_or(|ports| ports.iter().any(|port| carried.contains(port)))
                    })
            });
            for route in routed {
                reach.extend(of(&route.from.value).map(|people| Reach {
                    people: people.clone(),
                    why: Why::of(
                        Derivation::Routes,
                        "firewall.routes",
                        format!("{} routes {} to {network}", name(router), route.from.value),
                    ),
                    link: None,
                }));
            }
        }
        let Some(Node::Machine(router)) = self.providers.get(network) else {
            return reach;
        };
        let ends = self
            .machines
            .iter()
            .filter(|config| name(config) == *router)
            .flat_map(|config| &config.links)
            .filter(|end| end.sends.iter().any(|sent| sent == network));
        for end in ends {
            let far = self
                .machines
                .iter()
                .filter(|config| name(config) == end.peer.name)
                .flat_map(|config| &config.links)
                .filter(|there| there.name == end.name)
                .flat_map(|there| &there.sends);
            for sent in far {
                reach.extend(of(sent).map(|people| Reach {
                    people: people.clone(),
                    why: Why::of(
                        Derivation::Links,
                        "links.between",
                        format!("{} carries {network} to {sent}", end.name),
                    ),
                    link: Some((end.name.clone(), network.to_owned())),
                }));
            }
        }
        reach
    }
}

/// The machines a workload or an entry stands on, one at least, and the
/// field that places it there.
type Standing = (BTreeSet<String>, &'static str);

/// Each resource of `platform`, in the order of its objectives' resources
/// -- the workloads, the database clusters, the key-value stores, the
/// buckets, the volumes -- with the machines it stands on and the field
/// that places it, where it stands on any, and how many copies of it run.
fn placements(project: &Project, platform: &Platform<'_>) -> Vec<(Option<Standing>, usize)> {
    // The members of the cluster a set spread by the scheduler runs on.
    let cluster: Option<BTreeSet<String>> = platform.cluster.as_ref().and_then(|cluster| {
        project
            .sites
            .iter()
            .find(|site| site.name.value == cluster.site.name)
            .and_then(|site| site.cluster.as_ref())
            .map(|block| {
                block
                    .value
                    .machines
                    .iter()
                    .map(|machine| machine.value.clone())
                    .collect()
            })
    });
    let standing = |placement: &Placement| -> Option<Standing> {
        match placement {
            Placement::Spread => cluster
                .clone()
                .map(|members| (members, "sites.cluster.machines")),
            placement => placement.machines().cloned().zip(placement.field()),
        }
        .filter(|(machines, _)| !machines.is_empty())
    };
    let workloads = platform.workloads.iter().map(|running| {
        let copies = running
            .copies
            .least()
            .and_then(|least| usize::try_from(least).ok())
            .unwrap_or(1);
        (standing(&running.declaration.placement), copies)
    });
    // A database cluster, a store or a bucket on machines of its own keeps
    // an instance on each. A volume does not: the workload that mounts it
    // runs once, and where its copies live is roadmap M5.116's
    // (`schema::volumes`); nor does what the scheduler spreads, whose count
    // nothing derives yet. Each of those is one copy, at the worst.
    let entries = platform
        .database_clusters
        .iter()
        .map(|entry| (&entry.placement, true))
        .chain(
            platform
                .key_value_stores
                .iter()
                .map(|entry| (&entry.placement, true)),
        )
        .chain(
            platform
                .buckets
                .iter()
                .map(|entry| (&entry.placement, true)),
        )
        .chain(
            platform
                .volumes
                .iter()
                .map(|entry| (&entry.placement, false)),
        )
        .map(|(placement, on_each)| {
            let held = standing(placement);
            let copies = match (placement, on_each) {
                (Placement::Spread, _) | (_, false) => 1,
                _ => held.as_ref().map_or(1, |(machines, _)| machines.len()),
            };
            (held, copies)
        });
    workloads.chain(entries).collect()
}

impl Model {
    /// The graph, for the questions this module does not ask.
    #[must_use]
    pub fn graph(&self) -> &Graph<Node, Why> {
        &self.graph
    }

    /// Every machine of the project, by name, in order.
    pub fn machines(&self) -> impl Iterator<Item = &str> {
        self.machines.iter().map(String::as_str)
    }

    /// Whom `machine` interrupts when it alone fails, among the machines
    /// `present` -- the others are away, down before it fails -- each with
    /// the way the failure took to them: every other machine present with a
    /// node of its own down that was not down before, and the site of every
    /// network's people who are. Nothing for a machine the project has not.
    #[must_use]
    pub fn interrupted_by(
        &self,
        machine: &str,
        present: &BTreeSet<String>,
    ) -> BTreeSet<Interruption> {
        let Some(failed) = self.graph.node(&Node::Machine(machine.to_owned())) else {
            return BTreeSet::new();
        };
        let structure = self.graph.structure();
        let away: Vec<atomos_graph::Node> = self
            .machines
            .iter()
            .filter(|other| *other != machine && !present.contains(*other))
            .filter_map(|other| self.graph.node(&Node::Machine(other.clone())))
            .collect();
        let before: BTreeSet<atomos_graph::Node> = structure.down(&away).into_iter().collect();
        let mut failing = away;
        failing.push(failed);
        let newly: BTreeSet<atomos_graph::Node> = structure
            .down(&failing)
            .into_iter()
            .filter(|node| !before.contains(node))
            .collect();
        let mut interrupted: BTreeMap<Whom, Vec<Step>> = BTreeMap::new();
        for &down in &newly {
            for whom in self.whose(&self.graph[down], machine, present) {
                if interrupted.contains_key(&whom) {
                    continue;
                }
                let way = self
                    .graph
                    .chain_within(down, failed, Direction::Dependencies, fails, |node| {
                        newly.contains(&node)
                    })
                    .unwrap_or_default()
                    .into_iter()
                    .map(|step| Step {
                        from: step.from.clone(),
                        relation: step.relation,
                        to: step.to.clone(),
                        why: step.reason.clone(),
                    })
                    .collect();
                interrupted.insert(whom, way);
            }
        }
        interrupted
            .into_iter()
            .map(|(whom, way)| Interruption { whom, way })
            .collect()
    }

    /// Whom `node` going down interrupts, when `failed` fails among
    /// `present`: the machine it is, or the machines present it is of, but
    /// `failed`, and its people's site. A service, the plane and a
    /// workload are of nobody here: the first two go down only with their
    /// own machine, the one that failed, and a workload's users are its
    /// people.
    fn whose(&self, node: &Node, failed: &str, present: &BTreeSet<String>) -> Vec<Whom> {
        let machines: Vec<String> = match node {
            Node::Machine(machine) => vec![machine.clone()],
            Node::People { site, .. } => return vec![Whom::Site(site.clone())],
            other => self
                .owners
                .get(other)
                .map_or_default(|machines| machines.iter().cloned().collect()),
        };
        machines
            .into_iter()
            .filter(|machine| machine != failed && present.contains(machine))
            .map(Whom::Machine)
            .collect()
    }
}

/// The relations a failure takes: those that carry one, and a group's
/// membership, past what the group spares.
fn fails(relation: Relation) -> bool {
    relation.carries_failure() || relation == Relation::HasMember
}

#[cfg(test)]
mod tests;

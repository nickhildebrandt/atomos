// SPDX-License-Identifier: Apache-2.0

//! The protection matrix of one machine, per network and flow class (Q-494,
//! roadmap M5.69; research network-isolation §7): for each class of flow
//! through each network the machine runs or stands on, each layer the
//! class requires ([`Class::needs`], §7.1's fixed table), and what that
//! layer is there.
//!
//! A cell is read off the claims the machine's configuration derives, never
//! kept by hand, and is one of:
//!
//! - **present**: the mechanism named, and the one claim -- with its
//!   breaker -- that holds it on the running machine;
//! - **absent by design**, with its reason;
//! - **held by another machine** -- the network's provider, the machine a
//!   flow reaches -- whose own matrix shows it;
//! - **known at run time** only, by the roadmap row that judges it there;
//! - **not built** yet, by the roadmap row that builds it;
//! - **a gap**, opened by a weakening the configuration writes or by the
//!   wiring -- a network served through one socket, whose link's control
//!   plane a switch atomos does not run holds -- and traced to the one
//!   finding that says it (decision 0154): never a cell of its own kind of
//!   message (Q-338, one finding per root cause).
//!
//! What a class requires and the configuration neither builds, weakens,
//! leaves to run time nor to another machine is a contradiction: atomos's
//! own fault, refused by [`of`] as an error, never shown as a cell.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_catalogue::Entry;
use atomos_ingress_definition::attachment::Protection;

use super::Layer;
use crate::expectations::{Breaker, Expectation};
use crate::openings::{self, Counting, Hairpin, Of, Opening};
use crate::schema::Config;
use crate::schema::networks::{Isolation, Network, Role};
use crate::warnings;

/// A class of flow (research network-isolation §7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// C1: a client to another client of the same network, which no
    /// opening allows.
    ClientToClient,
    /// C2: a client to a server of the same network, on what the server
    /// opens there.
    ClientToServer,
    /// C3: an atomos server to another on the same network, by a direct
    /// path the configuration allows.
    ServerToServer,
    /// C4: one network to another, along a declared route.
    Routed,
    /// C5: one network to another, which no route allows.
    Unrouted,
    /// C6: an internal network to the internet.
    Outbound,
    /// C7: the internet to a service it is let reach.
    Inbound,
    /// C8: the internet to anything else.
    Unsolicited,
    /// C9: a client to what its network's provider opens to it.
    ProviderOpening,
    /// C10: a client to anything else of its provider's.
    ProviderClosed,
    /// C11: abuse of the link's control plane -- a rogue DHCP server or
    /// router advertisement, a forged ARP answer, a storm, MAC flooding.
    ControlPlane,
    /// C12: discovery, mDNS and SSDP.
    Discovery,
    /// C13: a `WireGuard` peer to the networks it reaches.
    Tunnel,
    /// C14: a link between two sites: a network it names at one end and
    /// one it names at the other, both ways.
    SiteLink,
}

/// What a class asks of a layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// The layer must act on the class.
    Required,
    /// The layer is absent from the class by design, for this reason.
    AbsentByDesign(&'static str),
}

/// Why the intrusion detection system sees no direct path between two
/// atomos servers.
const DIRECT_PATH_UNSEEN: &str = "a direct path between two atomos servers is one the \
                                  configuration allows for exactly those ends and services, \
                                  through the switch's bridge firewall; no tenant of the \
                                  intrusion detection system sits on it (Q-492)";

/// §7.1's row C1.
const C1: &[(Layer, Need)] = &[
    (Layer::Admission, Need::Required),
    (Layer::Isolation, Need::Required),
    (Layer::Firewall, Need::Required),
    (Layer::Ingress, Need::Required),
    (Layer::Ids, Need::Required),
    (Layer::Decoys, Need::Required),
    (Layer::RateLimit, Need::Required),
];

/// §7.1's row C2.
const C2: &[(Layer, Need)] = &[
    (Layer::Admission, Need::Required),
    (Layer::Isolation, Need::Required),
    (Layer::Firewall, Need::Required),
    (Layer::Ingress, Need::Required),
    (Layer::Ids, Need::Required),
    (Layer::RateLimit, Need::Required),
    (Layer::Host, Need::Required),
];

/// §7.1's row C3.
const C3: &[(Layer, Need)] = &[
    (Layer::Admission, Need::Required),
    (Layer::Isolation, Need::Required),
    (Layer::Firewall, Need::Required),
    (Layer::Ingress, Need::Required),
    (Layer::Ids, Need::AbsentByDesign(DIRECT_PATH_UNSEEN)),
    (Layer::RateLimit, Need::Required),
    (Layer::Host, Need::Required),
];

/// §7.1's row C4.
const C4: &[(Layer, Need)] = &[
    (Layer::Admission, Need::Required),
    (Layer::Firewall, Need::Required),
    (Layer::Ingress, Need::Required),
    (Layer::Ids, Need::Required),
    (Layer::RateLimit, Need::Required),
    (Layer::Host, Need::Required),
];

/// §7.1's row C5.
const C5: &[(Layer, Need)] = &[
    (Layer::Admission, Need::Required),
    (Layer::Firewall, Need::Required),
    (Layer::Ingress, Need::Required),
    (Layer::Ids, Need::Required),
    (Layer::Decoys, Need::Required),
    (Layer::RateLimit, Need::Required),
];

/// §7.1's row C6.
const C6: &[(Layer, Need)] = &[
    (Layer::Admission, Need::Required),
    (Layer::Firewall, Need::Required),
    (Layer::ThreatLists, Need::Required),
    (Layer::Ingress, Need::Required),
    (Layer::Ids, Need::Required),
    (Layer::RateLimit, Need::Required),
];

/// §7.1's row C7.
const C7: &[(Layer, Need)] = &[
    (Layer::Firewall, Need::Required),
    (Layer::ThreatLists, Need::Required),
    (Layer::Ingress, Need::Required),
    (Layer::Ids, Need::Required),
    (Layer::RateLimit, Need::Required),
    (Layer::Host, Need::Required),
];

/// §7.1's row C8.
const C8: &[(Layer, Need)] = &[
    (Layer::Firewall, Need::Required),
    (Layer::ThreatLists, Need::Required),
    (Layer::Ingress, Need::Required),
    (Layer::RateLimit, Need::Required),
];

/// §7.1's row C9.
const C9: &[(Layer, Need)] = &[
    (Layer::Admission, Need::Required),
    (Layer::Firewall, Need::Required),
    (Layer::ThreatLists, Need::Required),
    (Layer::Ingress, Need::Required),
    (Layer::Ids, Need::Required),
    (Layer::RateLimit, Need::Required),
    (Layer::Host, Need::Required),
];

/// §7.1's row C10.
const C10: &[(Layer, Need)] = &[
    (Layer::Admission, Need::Required),
    (Layer::Firewall, Need::Required),
    (Layer::Ingress, Need::Required),
    (Layer::Ids, Need::Required),
    (Layer::RateLimit, Need::Required),
    (Layer::Host, Need::Required),
];

/// §7.1's row C11, with the intrusion detection system the router's
/// watch over its link's servers (roadmap M5.285, amended 2026-12-30).
const C11: &[(Layer, Need)] = &[
    (Layer::Admission, Need::Required),
    (Layer::Isolation, Need::Required),
    (Layer::Firewall, Need::Required),
    (Layer::Ingress, Need::Required),
    (Layer::Ids, Need::Required),
    (Layer::RateLimit, Need::Required),
];

/// §7.1's row C12.
const C12: &[(Layer, Need)] = &[
    (Layer::Isolation, Need::Required),
    (Layer::Firewall, Need::Required),
    (Layer::RateLimit, Need::Required),
];

/// §7.1's row C13.
const C13: &[(Layer, Need)] = &[
    (Layer::Admission, Need::Required),
    (Layer::Isolation, Need::Required),
    (Layer::Firewall, Need::Required),
    (Layer::ThreatLists, Need::Required),
    (Layer::Ingress, Need::Required),
    (Layer::Ids, Need::Required),
    (Layer::RateLimit, Need::Required),
];

/// §7.1's row C14.
const C14: &[(Layer, Need)] = &[
    (Layer::Admission, Need::Required),
    (Layer::Firewall, Need::Required),
    (Layer::ThreatLists, Need::Required),
    (Layer::Ingress, Need::Required),
    (Layer::Ids, Need::Required),
    (Layer::RateLimit, Need::Required),
];

impl Class {
    /// Every class, in §7.1's order.
    pub const ALL: [Self; 14] = [
        Self::ClientToClient,
        Self::ClientToServer,
        Self::ServerToServer,
        Self::Routed,
        Self::Unrouted,
        Self::Outbound,
        Self::Inbound,
        Self::Unsolicited,
        Self::ProviderOpening,
        Self::ProviderClosed,
        Self::ControlPlane,
        Self::Discovery,
        Self::Tunnel,
        Self::SiteLink,
    ];

    /// Its number in §7.1, `C1` to `C14`.
    #[must_use]
    pub const fn number(self) -> &'static str {
        match self {
            Self::ClientToClient => "C1",
            Self::ClientToServer => "C2",
            Self::ServerToServer => "C3",
            Self::Routed => "C4",
            Self::Unrouted => "C5",
            Self::Outbound => "C6",
            Self::Inbound => "C7",
            Self::Unsolicited => "C8",
            Self::ProviderOpening => "C9",
            Self::ProviderClosed => "C10",
            Self::ControlPlane => "C11",
            Self::Discovery => "C12",
            Self::Tunnel => "C13",
            Self::SiteLink => "C14",
        }
    }

    /// The class as a person names it.
    #[must_use]
    pub const fn named(self) -> &'static str {
        match self {
            Self::ClientToClient => "client to client, same network, not allowed",
            Self::ClientToServer => "client to server, same network, allowed",
            Self::ServerToServer => "atomos server to atomos server, same network, direct",
            Self::Routed => "one network to another, allowed by a route",
            Self::Unrouted => "one network to another, not allowed",
            Self::Outbound => "internal network to the internet",
            Self::Inbound => "the internet to an exposed service",
            Self::Unsolicited => "the internet to anything else",
            Self::ProviderOpening => "client to the provider's own openings",
            Self::ProviderClosed => "client to the provider, not opened",
            Self::ControlPlane => {
                "the link's control plane abused: rogue DHCP or RA, ARP forged, storms, MAC \
                 flooding"
            }
            Self::Discovery => "discovery, mDNS and SSDP",
            Self::Tunnel => "WireGuard peers to the networks they reach",
            Self::SiteLink => "a network one site's link names to one the other's names",
        }
    }

    /// The layers the class requires, and the ones absent from it by
    /// design: §7.1's fixed table, row by row, in [`Layer::FLOW`]'s order.
    #[must_use]
    pub const fn needs(self) -> &'static [(Layer, Need)] {
        match self {
            Self::ClientToClient => C1,
            Self::ClientToServer => C2,
            Self::ServerToServer => C3,
            Self::Routed => C4,
            Self::Unrouted => C5,
            Self::Outbound => C6,
            Self::Inbound => C7,
            Self::Unsolicited => C8,
            Self::ProviderOpening => C9,
            Self::ProviderClosed => C10,
            Self::ControlPlane => C11,
            Self::Discovery => C12,
            Self::Tunnel => C13,
            Self::SiteLink => C14,
        }
    }
}

/// What opens a gap, by the finding that says it -- a weakening the
/// configuration writes, or the wiring it cannot describe: the catalogue's
/// entry and the subject it is raised for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Weakening {
    /// The finding's entry.
    pub entry: &'static Entry,
    /// What it is raised for, where the entry raises one for each.
    pub subject: Option<String>,
}

/// One cell of the matrix: what a layer is for one flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cell {
    /// The layer acts, by `mechanism`, held by `claim` -- one claim, with a
    /// breaker -- on the running machine.
    Present {
        /// What acts, as a person names it.
        mechanism: &'static str,
        /// The claim that holds it.
        claim: String,
    },
    /// The layer is absent from the flow by design, for this reason.
    AbsentByDesign(&'static str),
    /// Another machine holds it, in its own matrix: the network's provider,
    /// or the machine a flow reaches.
    HeldBy(String),
    /// Known only at run time: the roadmap row that judges it there.
    AtRunTime(&'static str),
    /// Not built yet: the roadmap row that builds it.
    NotBuilt(&'static str),
    /// Opened by a weakening the configuration writes, or by the wiring:
    /// a network served through one socket, whose link's control plane is
    /// the switch's or access point's beyond it (C11).
    Gap(Weakening),
}

impl Cell {
    /// The cell in a column of the matrix's table: a word, or the row it
    /// waits for.
    #[must_use]
    pub fn short(&self) -> String {
        match self {
            Self::Present { .. } => "held".to_owned(),
            Self::AbsentByDesign(_) => "design".to_owned(),
            Self::HeldBy(_) => "other".to_owned(),
            Self::AtRunTime(row) => format!("run {row}"),
            Self::NotBuilt(row) => (*row).to_owned(),
            Self::Gap(_) => "GAP".to_owned(),
        }
    }

    /// The cell said in full.
    #[must_use]
    pub fn said(&self) -> String {
        match self {
            Self::Present { mechanism, claim } => format!("{mechanism}, held by `{claim}`"),
            Self::AbsentByDesign(why) => format!("absent by design: {why}"),
            Self::HeldBy(whom) => format!("held by {whom}, in its own matrix"),
            Self::AtRunTime(row) => format!("known only at run time, judged there by {row}"),
            Self::NotBuilt(row) => format!("not built yet: roadmap row {row}"),
            Self::Gap(weakening) => match &weakening.subject {
                Some(subject) => format!(
                    "a gap, said by finding `{}` for {subject:?}",
                    weakening.entry.id
                ),
                None => format!("a gap, said by finding `{}`", weakening.entry.id),
            },
        }
    }
}

/// One flow of a class through a network.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Flow {
    /// Its class.
    pub class: Class,
    /// The network it starts on or arrives by: for a link, the link.
    pub network: String,
    /// What it goes toward.
    pub toward: String,
}

impl fmt::Display for Flow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}: {}",
            self.class.number(),
            self.network,
            self.toward
        )
    }
}

/// One row of the matrix: a flow, and the cell of each layer its class
/// asks for, in [`Layer::FLOW`]'s order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The flow.
    pub flow: Flow,
    /// Each layer its class asks for, and what it is.
    pub cells: Vec<(Layer, Cell)>,
}

/// The matrix of one machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Matrix {
    /// Its rows, network by network in the configuration's order, then its
    /// links.
    pub rows: Vec<Row>,
}

atomos_error::error! {
    /// A layer a class requires that nothing the machine derives holds, and no
    /// weakening, run time, other machine or roadmap row accounts for:
    /// atomos's own fault.
    #[error(
        "the protection matrix's cell {flow} / {} is required and nothing holds it: no claim \
         {wanted} is derived, and no weakening, run time, other machine or roadmap row accounts \
         for it -- atomos's own fault (Q-494)",
        layer.abbreviation()
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Contradiction {
        /// The flow.
        pub flow: Flow,
        /// The layer.
        pub layer: Layer,
        /// The claim that should hold it, as its id or its prefix.
        pub wanted: String,
    }
}

/// What one cell came to while it is computed: a cell, or the claim it
/// wanted and the machine does not derive.
enum Found {
    Cell(Cell),
    Missing(String),
}

/// The ids of the claims a machine derives that can be broken -- a cell is
/// held only by a claim shown able to fail (Q-230) -- each under the layer
/// [`Layer::of`] says it holds, the one place that decides it.
#[derive(Default)]
struct Claims<'a> {
    by_layer: BTreeMap<Layer, BTreeSet<&'a str>>,
}

impl<'a> Claims<'a> {
    fn of(expectations: &'a [Expectation]) -> Self {
        let mut by_layer: BTreeMap<Layer, BTreeSet<&'a str>> = BTreeMap::new();
        for claim in expectations
            .iter()
            .filter(|claim| !matches!(claim.breaker, Breaker::Unbreakable(..)))
        {
            if let Some(layer) = Layer::of(&claim.id) {
                by_layer.entry(layer).or_default().insert(claim.id.as_str());
            }
        }
        Self { by_layer }
    }

    /// The claims that hold `layer`, and no other: a cell of a layer is
    /// held by its own layer's claim by construction.
    fn at(&self, layer: Layer) -> Held<'_, 'a> {
        Held {
            ids: self.by_layer.get(&layer),
        }
    }
}

/// The claims of one layer, which alone a cell of it is held by.
struct Held<'s, 'a> {
    ids: Option<&'s BTreeSet<&'a str>>,
}

impl Held<'_, '_> {
    /// The claim `id`, held by `mechanism`: missing where it is no claim of
    /// the layer.
    fn exact(&self, mechanism: &'static str, id: String) -> Found {
        if self.ids.is_some_and(|ids| ids.contains(id.as_str())) {
            Found::Cell(Cell::Present {
                mechanism,
                claim: id,
            })
        } else {
            Found::Missing(id)
        }
    }

    /// The first claim, in the order of their ids, whose id begins with
    /// `prefix` and whose rest `keep` takes.
    fn first(&self, prefix: &str, keep: impl Fn(&str) -> bool) -> Option<String> {
        self.ids?
            .range(prefix..)
            .take_while(|id| id.starts_with(prefix))
            .find(|id| keep(&id[prefix.len()..]))
            .map(|id| (*id).to_owned())
    }

    /// [`Self::first`], held by `mechanism`.
    fn first_held(
        &self,
        mechanism: &'static str,
        prefix: &str,
        keep: impl Fn(&str) -> bool,
    ) -> Found {
        self.first(prefix, keep).map_or_else(
            || Found::Missing(format!("{prefix}...")),
            |claim| Found::Cell(Cell::Present { mechanism, claim }),
        )
    }
}

/// Where a network stands on the machine, which decides its flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// The machine provides it, and its clients are behind it.
    Served,
    /// The machine provides it as a `WireGuard` access of its own.
    Access,
    /// The machine is a client on it, somebody else providing it -- the
    /// internet behind it, or not (Q-330: no network a machine provides has
    /// the internet behind it).
    Joined,
}

fn standing(config: &Config, network: &Network) -> Standing {
    match (network.role.value, config.is_tunnel(network)) {
        (Role::Provider, true) => Standing::Access,
        (Role::Provider, false) => Standing::Served,
        (Role::Consumer, _) => Standing::Joined,
    }
}

/// The machine's protection matrix, its cells read off `claims` -- what
/// its configuration derives ([`crate::expectations::derive`]) -- or the
/// first cell a class requires that nothing accounts for.
///
/// # Errors
///
/// A [`Contradiction`]: a required cell no claim of `claims` holds and
/// nothing else accounts for.
pub fn of(config: &Config, claims: &[Expectation]) -> Result<Matrix, Contradiction> {
    let claims = Claims::of(claims);
    let mut rows = Vec::new();
    for (flow, cells) in computed(config, &claims) {
        let mut held = Vec::new();
        for (layer, found) in cells {
            match found {
                Found::Cell(cell) => held.push((layer, cell)),
                Found::Missing(wanted) => {
                    return Err(Contradiction {
                        flow,
                        layer,
                        wanted,
                    });
                }
            }
        }
        rows.push(Row { flow, cells: held });
    }
    Ok(Matrix { rows })
}

/// The cells the weakening `entry` -- for `subject`, where it raises one
/// for each -- opens on the machine `config` describes, each as `<flow> /
/// <layer>`: what the finding says it opens.
#[must_use]
pub fn opened_by(config: &Config, entry: &Entry, subject: Option<&str>) -> Vec<String> {
    computed(config, &Claims::default())
        .into_iter()
        .flat_map(|(flow, cells)| {
            cells
                .into_iter()
                .filter_map(move |(layer, found)| match found {
                    Found::Cell(Cell::Gap(weakening))
                        if weakening.entry.id == entry.id
                            && weakening.subject.as_deref() == subject =>
                    {
                        Some(format!(
                            "{} {} / {}",
                            flow.class.number(),
                            flow.network,
                            layer.abbreviation()
                        ))
                    }
                    _ => None,
                })
        })
        .collect::<BTreeSet<String>>()
        .into_iter()
        .collect()
}

/// Every flow of the machine with each cell its class asks for.
fn computed(config: &Config, claims: &Claims<'_>) -> Vec<(Flow, Vec<(Layer, Found)>)> {
    flows(config)
        .into_iter()
        .map(|(flow, at)| {
            let cells = flow
                .class
                .needs()
                .iter()
                .map(|(layer, need)| {
                    let found = match need {
                        Need::AbsentByDesign(why) => Found::Cell(Cell::AbsentByDesign(why)),
                        Need::Required => resolved(config, claims, &flow, &at, *layer),
                    };
                    (*layer, found)
                })
                .collect();
            (flow, cells)
        })
        .collect()
}

/// What a flow reaches, where it matters to a cell.
#[derive(Debug, Clone)]
enum At {
    /// Nothing more than its network.
    Network,
    /// Another network, by name.
    Peer(String),
    /// A machine of the project on the same network, by what it opens
    /// there to the network's clients.
    Hairpin(Hairpin),
    /// An opening of this machine's own.
    Opening(Opening),
}

/// The flows of a machine as they are found: each with what it reaches.
struct Flows(Vec<(Flow, At)>);

impl Flows {
    fn push(&mut self, class: Class, network: &str, toward: String, at: At) {
        self.0.push((
            Flow {
                class,
                network: network.to_owned(),
                toward,
            },
            at,
        ));
    }

    /// One flow of `class` toward each of `openings` on `network`, by its
    /// port, `before` it.
    fn toward_openings(&mut self, class: Class, network: &str, openings: &[Opening], before: &str) {
        // One flow a port: an opening made for two reasons is one port to
        // the client.
        let mut seen = BTreeSet::new();
        for opening in openings.iter().filter(|opening| {
            opening.network() == network && seen.insert((opening.protocol(), opening.port()))
        }) {
            self.push(
                class,
                network,
                format!("{before}{}/{}", opening.protocol().word(), opening.port()),
                At::Opening(opening.clone()),
            );
        }
    }
}

/// Every flow of the machine: its networks in the configuration's order,
/// each by its standing, then its links.
fn flows(config: &Config) -> Vec<(Flow, At)> {
    let openings = openings::openings(config);
    let reachable = openings::internet_reachable(config);
    let mut out = Flows(Vec::new());
    for network in &config.networks {
        let name = network.name.value.as_str();
        match standing(config, network) {
            Standing::Served => served(config, network, &openings, &mut out),
            Standing::Access => out.push(
                Class::Tunnel,
                name,
                "the networks its routes reach".to_owned(),
                At::Network,
            ),
            // Where the internet reaches in, what this machine opens there
            // is reached from the internet; elsewhere from the network's
            // other clients. Where the internet is behind it at all,
            // anything else arriving meets this machine's own firewall.
            Standing::Joined => {
                if network.marked_exposed().is_some() {
                    out.toward_openings(Class::Inbound, name, &reachable, "");
                } else {
                    out.toward_openings(Class::ClientToServer, name, &openings, "this machine ");
                }
                if network.is_way_out() {
                    out.push(
                        Class::Unsolicited,
                        name,
                        "anything not opened".to_owned(),
                        At::Network,
                    );
                }
            }
        }
    }
    // A link's flows are the pairs it names, each both ways: nothing else
    // crosses it (realuse-r12-1).
    for link in &config.links {
        for own in &link.sends {
            for theirs in &link.peer.carries {
                out.push(
                    Class::SiteLink,
                    &link.name,
                    format!(
                        "{own} and {}'s {}, both ways",
                        link.peer.name, theirs.network
                    ),
                    At::Network,
                );
            }
        }
    }
    out.0
}

/// The flows through `network`, which the machine serves.
fn served(config: &Config, network: &Network, openings: &[Opening], out: &mut Flows) {
    let name = network.name.value.as_str();
    out.push(
        Class::ClientToClient,
        name,
        "its other clients".to_owned(),
        At::Network,
    );
    if network.isolation_or_default() == Isolation::None {
        out.push(
            Class::ClientToServer,
            name,
            "every machine on it, unfiltered".to_owned(),
            At::Network,
        );
    }
    for hairpin in openings::hairpins(config)
        .into_iter()
        .filter(|hairpin| hairpin.network == name)
    {
        let from = hairpin
            .source
            .as_ref()
            .map_or_else(String::new, |source| format!(" from {source}"));
        out.push(
            Class::ClientToServer,
            name,
            format!(
                "{} {}/{}{from}",
                hairpin.machine,
                hairpin.protocol.word(),
                hairpin.port
            ),
            At::Hairpin(hairpin),
        );
    }
    out.push(
        Class::ServerToServer,
        name,
        "another atomos server on it".to_owned(),
        At::Network,
    );
    for other in config
        .networks
        .iter()
        .filter(|other| other.name.value != name)
    {
        let to = other.name.value.as_str();
        let routed = config
            .firewall
            .routes
            .iter()
            .any(|route| route.from.value == name && route.to.value == to);
        let class = match (routed, other.is_way_out()) {
            (true, true) => Class::Outbound,
            (true, false) => Class::Routed,
            (false, _) => Class::Unrouted,
        };
        out.push(class, name, to.to_owned(), At::Peer(to.to_owned()));
    }
    out.toward_openings(Class::ProviderOpening, name, openings, "");
    out.push(
        Class::ProviderClosed,
        name,
        "the provider's unopened ports".to_owned(),
        At::Network,
    );
    out.push(
        Class::ControlPlane,
        name,
        "its link".to_owned(),
        At::Network,
    );
    out.push(
        Class::Discovery,
        name,
        "its announcers".to_owned(),
        At::Network,
    );
}

/// Whether `vlan` arrives tagged on a socket that `to`, a network Kea
/// serves, arrives untagged on -- whose server's packet socket, were it on
/// the port, would hear the VLAN's frames (measurement 0487). Known of a bound machine
/// alone: unbound, no network has a socket.
fn on_a_served_port(config: &Config, vlan: &str, to: &str) -> bool {
    let attachments = crate::ingress::attachments(config);
    let of = |name: &str| {
        attachments
            .iter()
            .find(|attachment| attachment.interface == name)
    };
    let (Some(from), Some(port)) = (of(vlan), of(to)) else {
        return false;
    };
    from.vlan.is_some()
        && port.vlan.is_none()
        && port.protections.contains(&Protection::Dhcp)
        && from
            .sockets
            .iter()
            .any(|socket| port.sockets.contains(socket))
}

/// The network a flow starts on, as the configuration has it; `None` for a
/// link.
fn network_of<'a>(config: &'a Config, flow: &Flow) -> Option<&'a Network> {
    config
        .networks
        .iter()
        .find(|network| network.name.value == flow.network)
}

/// The weakening `isolation: none` on the flow's network, where it is
/// written.
fn not_isolated(network: Option<&Network>) -> Option<Weakening> {
    network
        .filter(|network| network.isolation_or_default() == Isolation::None)
        .map(|network| Weakening {
            entry: &warnings::CLIENTS_NOT_ISOLATED,
            subject: Some(network.name.value.clone()),
        })
}

/// The gap the wiring opens in a served network's link's control plane
/// (C11): the network is served through one socket -- a card, a bond, a
/// VLAN on one --, and what leads from it to the clients is a switch or an
/// access point atomos does not run, whose ports alone can drop a rogue
/// server's answers or a forged ARP reply (Q-446, D-20261229-2137-4). No
/// configuration derives a bridge yet: where one does (M5.42), its cells
/// are atomos's own switch's -- DHCP snooping (M5.45), its bridge firewall
/// (M5.71) and port admission (M5.72) -- and come with that derivation.
fn at_the_switch() -> Found {
    Found::Cell(Cell::Gap(Weakening {
        entry: &warnings::CONTROL_PLANE_AT_THE_SWITCH,
        subject: None,
    }))
}

/// The weakening of the threat lists: a free feed left out where nothing
/// of the kind the cell needs is left.
fn lists_left_out() -> Found {
    Found::Cell(Cell::Gap(Weakening {
        entry: &warnings::THREAT_FEED_LEFT_OUT,
        subject: None,
    }))
}

/// Why no ingress program acts on a flow's network, where the one rule of
/// where it is attached ([`crate::ingress::rule`]) leaves the network out:
/// none for a network it is attached for. A flow of a link, which is no
/// network of the configuration's, rides on a tunnel.
fn unattached(config: &Config, network: Option<&Network>) -> Option<&'static str> {
    match network.map(|network| crate::ingress::rule(config, network)) {
        None | Some(crate::ingress::Rule::Frameless) => Some(NO_HARDWARE_ADDRESS),
        Some(crate::ingress::Rule::Unguarded) => Some(UNGUARDED),
        Some(
            crate::ingress::Rule::Provided
            | crate::ingress::Rule::Client
            | crate::ingress::Rule::Carried,
        ) => None,
    }
}

/// Why no ingress program acts on any network of `config`: each reason
/// the rule's [`unattached`] gives its networks, once and in their order,
/// where it attaches the program to none of them; none where it attaches it
/// to one, or the machine has no network.
pub(crate) fn unattached_everywhere(config: &Config) -> Option<Vec<&'static str>> {
    let mut reasons: Vec<&'static str> = Vec::new();
    for network in &config.networks {
        let reason = unattached(config, Some(network))?;
        if !reasons.contains(&reason) {
            reasons.push(reason);
        }
    }
    (!reasons.is_empty()).then_some(reasons)
}

/// Why no ingress program acts on a tunnel or a PPPoE session.
const NO_HARDWARE_ADDRESS: &str = "a tunnel or a PPPoE session carries no hardware address; the \
                                   ingress program judges Ethernet's frames, on the card the \
                                   tunnel or session rides on (decision 0086)";

/// Why no ingress program acts on a network of Ethernet's frames it guards
/// nothing on.
const UNGUARDED: &str = "the ingress program runs only where it guards what the ruleset cannot \
                         -- a network this machine provides, one its DHCP client listens on \
                         untagged, a VLAN of a port it runs on -- since attaching it takes a \
                         virtual card's receive offloads (D-20261230-2010-6, decision 0086); here \
                         the ruleset's early chain drops what it would, for every packet";

/// Why no list of addresses acts on a machine that forwards for nobody.
const FORWARDS_FOR_NOBODY: &str = "this machine forwards for nobody: the lists of addresses are \
                                   dropped by where a route crosses (decision 0092), and what \
                                   answers it here is its firewall's cell";

/// Why a provider's own opening is no flow the threat lists judge.
const NOT_A_LIST_S: &str = "the lists judge the names asked of the resolver and the addresses on \
                            the way through; this opening is the provider's own, answered by it";

/// Why a resolver that asks nobody upstream refuses no feed's names.
const RESOLVES_ALONE: &str = "the resolver asks nobody upstream: it answers this machine's \
                              names and the project's alone and refuses every other at once \
                              (Q-268), so no name a feed lists is ever answered";

/// Why the destination host is the firewall's cell itself.
const THIS_MACHINE: &str = "this machine is the destination: its own input chain is the \
                            firewall's cell";

/// Why nothing reflected has no reflector's budget.
const NOTHING_REFLECTED: &str = "nothing is reflected into or out of it, so no reflector's \
                                 budget applies; discovery among its clients is their isolation's";

/// Where a machine's cells are absent by design beyond §7.1's own (its
/// C3 / IDS), and why: what the manual's chapter explains of each.
pub const ABSENT_BY_DESIGN: [(&str, &str); 7] = [
    (
        "the destination host of a flow to this machine itself (C2 on a network it joins, C7, \
         C9, C10)",
        THIS_MACHINE,
    ),
    (
        "the threat lists of a provider's opening other than its resolver (C9)",
        NOT_A_LIST_S,
    ),
    (
        "the threat lists of a resolver that asks nobody upstream (C9)",
        RESOLVES_ALONE,
    ),
    (
        "the threat lists of a machine that forwards for nobody (C6, C7, C8, C13, C14)",
        FORWARDS_FOR_NOBODY,
    ),
    (
        "the ingress program on a tunnel or a PPPoE session",
        NO_HARDWARE_ADDRESS,
    ),
    (
        "the ingress program on a network this machine does not provide, which its DHCP client \
         does not listen on untagged and which is no VLAN of a port the program runs on -- a \
         server's, a cluster member's, a laptop's or a desktop's at a written address, a \
         router's uplink at one",
        UNGUARDED,
    ),
    (
        "the rate limits of discovery where nothing is reflected (C12)",
        NOTHING_REFLECTED,
    ),
];

/// The cell of `layer` for `flow`, which reaches `at`.
fn resolved(config: &Config, claims: &Claims<'_>, flow: &Flow, at: &At, layer: Layer) -> Found {
    // The layer's own claims alone: a cell is held by a claim of its layer.
    let claims = &claims.at(layer);
    let network = network_of(config, flow);
    let name = flow.network.as_str();
    let joined = network.is_some_and(|network| standing(config, network) == Standing::Joined);
    if joined && flow.class == Class::ClientToServer {
        return on_a_joined_network(claims, flow, at, layer);
    }
    // A direct path between two atomos servers passes an atomos switch's
    // bridge, never this machine: every layer of it is the switch's
    // (M5.71), but a device's admission on a port (M5.72) and the
    // destination's own input chain.
    if flow.class == Class::ServerToServer {
        return Found::Cell(match layer {
            Layer::Admission => Cell::NotBuilt("M5.72"),
            Layer::Host => Cell::HeldBy("the destination machine".to_owned()),
            _ => Cell::NotBuilt("M5.71"),
        });
    }
    match layer {
        Layer::Admission => match flow.class {
            Class::Tunnel => claims.exact(
                "the peer's WireGuard key",
                format!("wireguard:keyed/{name}"),
            ),
            Class::SiteLink => claims.exact(
                "the other end's WireGuard key",
                format!("links:keyed/{name}"),
            ),
            Class::ControlPlane => at_the_switch(),
            _ => Found::Cell(Cell::NotBuilt("M5.72")),
        },
        Layer::Isolation => isolation(config, claims, network, name),
        Layer::Firewall => firewall(claims, flow, at, network),
        Layer::ThreatLists => lists(config, claims, flow, at),
        Layer::Ingress => {
            if let Some(why) = unattached(config, network) {
                Found::Cell(Cell::AbsentByDesign(why))
            } else if matches!(flow.class, Class::ControlPlane)
                || matches!(at, At::Opening(opening) if *opening.of() == Of::Dhcp)
            {
                claims
                    .exact(
                        "the ingress program, holding a newcomer's DHCP to its budgets",
                        format!("ingress:dhcp_flood/{name}"),
                    )
                    .or(|| {
                        claims.exact(
                            "the ingress program, dropping before the stack",
                            format!("ingress:attached/{name}"),
                        )
                    })
            } else if let At::Peer(to) = at
                && on_a_served_port(config, name, to)
            {
                // A VLAN on the port another network Kea serves arrives
                // untagged on: the kernel hands the port's packet sockets
                // every frame of the VLAN's before its own interface, which
                // no route nor drop of the stack's stands before, so that
                // network is a link of its own above the port, whose
                // server hears none of them (measurement 0487). A VLAN Kea
                // does not serve is held by the same link, and unclaimed:
                // nothing on it answers to show that what was sent there
                // reached the machine -- not built, never the program's.
                claims
                    .exact(
                        "the port's untagged network's DHCP server, hearing none of the VLAN's \
                         messages",
                        format!("ingress:dhcp_alone/{to}/{name}"),
                    )
                    .or(|| Found::Cell(Cell::NotBuilt("M5.270")))
            } else {
                claims.exact(
                    "the ingress program, dropping before the stack",
                    format!("ingress:attached/{name}"),
                )
            }
        }
        // The router's engine says a server of the link that is not
        // itself, from what its capture reads (M5.285); the claims that
        // hold the cell come with the engine on an image (M5.269).
        Layer::Ids => Found::Cell(Cell::NotBuilt(if flow.class == Class::ControlPlane {
            "M5.285"
        } else {
            "M5.58"
        })),
        Layer::Decoys => Found::Cell(Cell::NotBuilt("M5.128")),
        Layer::RateLimit => rates(claims, flow, at, name),
        Layer::Host => match (flow.class, at) {
            (_, At::Opening(_)) | (Class::ProviderClosed, _) => {
                Found::Cell(Cell::AbsentByDesign(THIS_MACHINE))
            }
            (_, At::Hairpin(hairpin)) => Found::Cell(Cell::HeldBy(hairpin.machine.clone())),
            _ => Found::Cell(Cell::HeldBy(
                "the destination machine, where it is an atomos machine".to_owned(),
            )),
        },
        Layer::Encryption | Layer::DnsValidation | Layer::Nts | Layer::MandatoryAccessControl => {
            Found::Missing(format!("no flow asks for {}", layer.named()))
        }
    }
}

impl Found {
    /// This, or where it is missing, what `other` finds.
    fn or(self, other: impl FnOnce() -> Self) -> Self {
        match self {
            Self::Missing(_) => other(),
            found @ Self::Cell(_) => found,
        }
    }
}

/// A flow on a network the machine joins: its provider's cells, but the
/// firewall's -- the machine's own input chain, answering what it opens --
/// the destination's, which this machine is, and, where the provider keeps
/// its clients apart, what reaches this machine past it.
fn on_a_joined_network(claims: &Held<'_, '_>, flow: &Flow, at: &At, layer: Layer) -> Found {
    let name = flow.network.as_str();
    match (layer, at) {
        (Layer::Firewall, _) => claims.exact(
            "this machine's own input chain, answering what it opens and nothing else",
            format!("firewall:answers/{name}"),
        ),
        (Layer::Host, _) => Found::Cell(Cell::AbsentByDesign(THIS_MACHINE)),
        (Layer::Isolation, At::Opening(opening)) => claims
            .first(
                &format!(
                    "networks:reached_apart/{name}/{}/{}",
                    opening.protocol().word(),
                    opening.port()
                ),
                str::is_empty,
            )
            .map_or_else(
                || Found::Cell(Cell::HeldBy("the network's provider".to_owned())),
                |claim| {
                    Found::Cell(Cell::Present {
                        mechanism: "its provider keeps the clients apart, and this machine is \
                                    reached past it",
                        claim,
                    })
                },
            ),
        _ => Found::Cell(Cell::HeldBy("the network's provider".to_owned())),
    }
}

/// The isolation of the clients of `network`.
fn isolation(
    config: &Config,
    claims: &Held<'_, '_>,
    network: Option<&Network>,
    name: &str,
) -> Found {
    if let Some(weakening) = not_isolated(network) {
        return Found::Cell(Cell::Gap(weakening));
    }
    let wired = network.is_some_and(|network| network.wifi.is_none() && !config.is_tunnel(network));
    if wired {
        // On a wire the clients are apart only where the switch keeps its
        // ports apart, which the wiring says at run time (decision 0154's
        // amendment of 2026-12-22).
        return Found::Cell(Cell::AtRunTime("M5.74"));
    }
    claims.exact(
        "the provider keeps its clients apart: what one sends another passes it",
        format!("networks:isolation/{name}"),
    )
}

/// The firewall's cell of `flow`.
fn firewall(claims: &Held<'_, '_>, flow: &Flow, at: &At, network: Option<&Network>) -> Found {
    let name = flow.network.as_str();
    match (flow.class, at) {
        (Class::ClientToClient, _) => match not_isolated(network) {
            Some(weakening) => Found::Cell(Cell::Gap(weakening)),
            None => claims.exact(
                "the drop between its clients, each attempt counted",
                format!("networks:peers_counted/{name}"),
            ),
        },
        (Class::ClientToServer, At::Hairpin(hairpin)) => claims.exact(
            "the hairpin allowance of the machine's opening",
            hairpin.claim(),
        ),
        (Class::ClientToServer, _) => match not_isolated(network) {
            Some(weakening) => Found::Cell(Cell::Gap(weakening)),
            None => Found::Missing(format!("firewall:hairpin/{name}/...")),
        },
        (Class::ControlPlane, _) => at_the_switch(),
        (Class::Routed | Class::Outbound, At::Peer(to)) => claims.exact(
            "the route, forwarding what it names",
            format!("firewall:routes/{name}->{to}"),
        ),
        (Class::Unrouted, At::Peer(to)) => claims.exact(
            "nothing routed: the forward chain drops it",
            format!("firewall:closed/{name}->{to}"),
        ),
        (Class::Inbound, At::Opening(opening)) => {
            let port = opening.port();
            claims
                .first_held(
                    "the SYN proxy, answering the handshake before the service",
                    &format!("firewall:synproxy/{name}/{port}"),
                    str::is_empty,
                )
                .or(|| match opening.of() {
                    Of::Service(service) => claims.first_held(
                        "the service narrowed to its countries",
                        &format!("firewall:countries/{service}"),
                        str::is_empty,
                    ),
                    _ => Found::Missing("firewall:countries/...".to_owned()),
                })
                .or(|| {
                    claims.exact(
                        "the input chain, answering what is opened and nothing else",
                        format!("firewall:answers/{name}"),
                    )
                })
        }
        // Discovery is multicast on the link, which no route forwards: what
        // the firewall decides of it is what this machine answers there --
        // the reflector's port where it takes part, and nothing else.
        (
            Class::Unsolicited | Class::ProviderOpening | Class::ProviderClosed | Class::Discovery,
            _,
        ) => claims.exact(
            "the input chain, answering what is opened and nothing else",
            format!("firewall:answers/{name}"),
        ),
        (Class::Tunnel | Class::SiteLink, _) => claims.exact(
            "the tunnel's reverse path, its peers' addresses alone",
            format!("firewall:reverse_path/{name}"),
        ),
        _ => Found::Missing(format!("firewall cell of {flow}")),
    }
}

/// The threat lists' cell of `flow`.
fn lists(config: &Config, claims: &Held<'_, '_>, flow: &Flow, at: &At) -> Found {
    if let At::Opening(opening) = at
        && flow.class == Class::ProviderOpening
    {
        if !matches!(
            opening.of(),
            Of::Resolver | Of::ResolverOverTcp | Of::ResolverOverTls
        ) {
            return Found::Cell(Cell::AbsentByDesign(NOT_A_LIST_S));
        }
        if config.forwards_to().is_none() {
            return Found::Cell(Cell::AbsentByDesign(RESOLVES_ALONE));
        }
        if resolver_feeds_left_out(config) {
            return lists_left_out();
        }
        return claims.first_held(
            "the resolver's response policy zones, refusing the feeds' names",
            "dns:threats/",
            |rest| !rest.contains('/') && !matches!(rest, "off" | "retried"),
        );
    }
    if config.firewall.routes.is_empty() {
        return Found::Cell(Cell::AbsentByDesign(FORWARDS_FOR_NOBODY));
    }
    if crate::threats::blocking(config).is_empty() {
        return lists_left_out();
    }
    claims.first_held(
        "the firewall's sets of the feeds' addresses, dropped both ways",
        "firewall:blocked/",
        |rest| !rest.contains('/') && rest != "off",
    )
}

/// Whether the resolver is left without any feed the catalogue would give
/// it: `threats` names none of the kind it takes.
fn resolver_feeds_left_out(config: &Config) -> bool {
    crate::threats::of(config).is_none_or(|protection| protection.feeds.is_empty())
        && !crate::threats::left_out(config).is_empty()
}

/// The rate limits' cell of `flow`, on the network `name`.
fn rates(claims: &Held<'_, '_>, flow: &Flow, at: &At, name: &str) -> Found {
    let ceiling = || {
        claims
            .exact(
                "the network's own ceiling of connections per client",
                format!("firewall:ceiling/{name}/concurrent"),
            )
            .or(|| {
                claims.exact(
                    "the ceiling of connections per client",
                    "firewall:ceiling/concurrent".to_owned(),
                )
            })
    };
    match (flow.class, at) {
        (Class::Routed | Class::Outbound, At::Peer(to)) => claims
            .first_held(
                "the route's rate",
                &format!("firewall:rate/{name}->{to}/"),
                |rest| !rest.contains('/'),
            )
            .or(ceiling),
        (Class::Inbound | Class::ProviderOpening, At::Opening(opening)) => claims.exact(
            // What spends a sender's ceiling, as the opening counts it
            // (attack-r9-1).
            match opening.limit().counting {
                Counting::EveryPacket => "the opening's limit per source, on every packet",
                Counting::CompletedConnection => {
                    "the opening's limit per source, on each connection once its handshake \
                     completed"
                }
                Counting::HandshakeBegunOrAnswered => {
                    "the opening's limit per source, on each handshake begun unanswered or \
                     answered to an answered sender"
                }
                Counting::NewFlow => "the opening's limit per source, on each flow's first packet",
            },
            format!(
                "firewall:limit/{}/{}/{}",
                opening.network(),
                opening.protocol().word(),
                opening.port()
            ),
        ),
        (Class::Discovery, _) => claims
            .first(&format!("reflect:rate/{name}"), str::is_empty)
            .map_or(
                Found::Cell(Cell::AbsentByDesign(NOTHING_REFLECTED)),
                |claim| {
                    Found::Cell(Cell::Present {
                        mechanism: "the reflector's budget",
                        claim,
                    })
                },
            ),
        (Class::ControlPlane, _) => claims
            .first_held(
                "the ingress program's budgets for newcomers and broadcasters",
                &format!("ingress:judged/{name}"),
                str::is_empty,
            )
            .or(|| Found::Cell(Cell::NotBuilt("M5.71"))),
        (Class::Unsolicited, _) => claims.exact(
            "the ceiling of new connections per source",
            "firewall:ceiling/new".to_owned(),
        ),
        _ => ceiling(),
    }
}

impl Matrix {
    /// Every gap, with its flow and layer.
    #[must_use]
    pub fn gaps(&self) -> Vec<(&Flow, Layer, &Weakening)> {
        self.rows
            .iter()
            .flat_map(|row| {
                row.cells
                    .iter()
                    .filter_map(move |(layer, cell)| match cell {
                        Cell::Gap(weakening) => Some((&row.flow, *layer, weakening)),
                        _ => None,
                    })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        At, Breaker, Cell, Claims, Class, Contradiction, Expectation, Flow, Found, Layer,
        Weakening, firewall, resolved,
    };
    use crate::warnings;

    /// A flow of `class` on `lan`.
    fn flow(class: Class) -> Flow {
        Flow {
            class,
            network: "lan".to_owned(),
            toward: "somewhere".to_owned(),
        }
    }

    #[test]
    fn a_layer_no_flow_asks_for_or_a_flow_its_class_cannot_reach_is_missing_never_a_cell() {
        // Technique: equivalence partitioning over a cell asked outside
        // §7.1's table: a layer of the machine as a whole, a firewall's cell
        // of a class with nothing it reaches. Oracle: §7.2 -- what nothing
        // accounts for is a contradiction, never shown as a cell.
        let config = crate::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        let claims = Claims::default();
        for layer in [
            Layer::Encryption,
            Layer::DnsValidation,
            Layer::Nts,
            Layer::MandatoryAccessControl,
        ] {
            assert!(matches!(
                resolved(&config, &claims, &flow(Class::Routed), &At::Network, layer),
                Found::Missing(wanted) if wanted == format!("no flow asks for {}", layer.named())
            ));
        }
        assert!(matches!(
            firewall(&claims.at(Layer::Firewall), &flow(Class::Routed), &At::Network, None),
            Found::Missing(wanted) if wanted == "firewall cell of C4 lan: somewhere"
        ));
    }

    #[test]
    fn a_cell_is_held_by_a_claim_of_its_own_layer_alone() {
        // Technique: error guessing -- a claim of one layer asked for a
        // cell of another. Oracle: the review's ruling 2 (Q-494), the layer
        // a claim holds decided once, by `Layer::of`, and a cell held by
        // its own layer's claim by construction.
        let claim = |id: &str| Expectation {
            id: id.to_owned(),
            level: crate::expectations::Level::Two,
            origin: crate::expectations::Origin::defaulted("networks"),
            check: crate::expectations::Check::CommandOutputContains {
                argv: crate::expectations::Argv::new(["nft"]),
                needle: "x".to_owned(),
            },
            breaker: Breaker::OfItsKind,
        };
        let derived = [
            claim("firewall:answers/lan"),
            claim("firewall:ceiling/concurrent"),
        ];
        let claims = Claims::of(&derived);
        let mechanism = "the input chain";
        // Its own layer's: held.
        assert!(matches!(
            claims
                .at(Layer::Firewall)
                .exact(mechanism, "firewall:answers/lan".to_owned()),
            Found::Cell(Cell::Present { .. })
        ));
        // Another layer's, though the machine derives it: missing.
        for layer in [Layer::Host, Layer::RateLimit, Layer::Isolation] {
            assert!(matches!(
                claims
                    .at(layer)
                    .exact(mechanism, "firewall:answers/lan".to_owned()),
                Found::Missing(_)
            ));
        }
        assert_eq!(claims.at(Layer::Host).first("firewall:", |_| true), None);
        assert_eq!(
            claims.at(Layer::RateLimit).first("firewall:", |_| true),
            Some("firewall:ceiling/concurrent".to_owned())
        );
    }

    #[test]
    fn a_required_cell_whose_claim_the_machine_lacks_is_refused_naming_it() {
        // Technique: error guessing -- the one claim of a cell taken away
        // from what a router derives, and a C2 cell asked of a network that
        // keeps its clients apart without a server's opening. Oracle: §7.2,
        // a required cell nothing accounts for is atomos's own fault.
        let project = "name: home\ndomain: home.arpa\nsites:\n  - name: berlin\n    \
                       timezone: Europe/Berlin\n    people: 4\nnetworks:\n  - name: lan\n    \
                       range: 10.0.1.0/24\n    vlan: 11\nmachines:\n  - name: gw\n    \
                       instances: one\n";
        let router = "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: \
                      passphrase\n";
        let config = crate::recommended::machine(project, "gw", router).expect("it reads");
        let claims: Vec<_> = crate::expectations::derive(&config)
            .into_iter()
            .filter(|claim| claim.id != "networks:peers_counted/lan")
            .collect();
        let refused = super::of(&config, &claims).expect_err("refused");
        assert_eq!(refused.flow.class, Class::ClientToClient);
        assert_eq!(refused.layer, Layer::Firewall);
        assert_eq!(refused.wanted, "networks:peers_counted/lan");
        let claims = Claims::default();
        let network = config.networks.first();
        assert!(matches!(
            firewall(&claims.at(Layer::Firewall), &flow(Class::ClientToServer), &At::Network, network),
            Found::Missing(wanted) if wanted == "firewall:hairpin/lan/..."
        ));
    }

    #[test]
    fn each_cell_is_said_short_in_its_column_and_in_full_under_its_flow() {
        // Technique: equivalence partitioning over the kinds of cell, each
        // once, a gap with a subject and without. Oracle: research
        // network-isolation §7.2's kinds and the column's words.
        let gap = |subject: Option<&str>| {
            Cell::Gap(Weakening {
                entry: &warnings::CLIENTS_NOT_ISOLATED,
                subject: subject.map(str::to_owned),
            })
        };
        let said = [
            (
                Cell::Present {
                    mechanism: "the drop",
                    claim: "networks:peers_counted/lan".to_owned(),
                },
                "held",
                "the drop, held by `networks:peers_counted/lan`",
            ),
            (
                Cell::AbsentByDesign("why"),
                "design",
                "absent by design: why",
            ),
            (
                Cell::HeldBy("its provider".to_owned()),
                "other",
                "held by its provider, in its own matrix",
            ),
            (
                Cell::AtRunTime("M5.74"),
                "run M5.74",
                "known only at run time, judged there by M5.74",
            ),
            (
                Cell::NotBuilt("M5.58"),
                "M5.58",
                "not built yet: roadmap row M5.58",
            ),
            (
                gap(Some("lan")),
                "GAP",
                "a gap, said by finding `clients-not-isolated` for \"lan\"",
            ),
            (
                gap(None),
                "GAP",
                "a gap, said by finding `clients-not-isolated`",
            ),
        ];
        for (cell, short, full) in said {
            assert_eq!(cell.short(), short);
            assert_eq!(cell.said(), full);
        }
    }

    #[test]
    fn a_contradiction_names_its_cell_and_the_claim_it_wanted() {
        // Technique: one representative. Oracle: §7.2's error, "atomos's
        // own fault", said with the cell.
        let said = atomos_error::said(&Contradiction {
            flow: flow(Class::ClientToClient),
            layer: Layer::Isolation,
            wanted: "networks:isolation/lan".to_owned(),
        });
        assert_eq!(
            said,
            "the protection matrix's cell C1 lan: somewhere / ISO is required and nothing holds \
             it: no claim networks:isolation/lan is derived, and no weakening, run time, other \
             machine or roadmap row accounts for it -- atomos's own fault (Q-494)"
        );
    }

    #[test]
    fn a_cell_found_is_kept_and_a_missing_one_takes_the_next_way() {
        // Technique: state transition of `Found::or` over its two states.
        // Oracle: its contract.
        let kept = Found::Cell(Cell::NotBuilt("M5.58")).or(|| Found::Missing("x".to_owned()));
        assert!(matches!(kept, Found::Cell(Cell::NotBuilt("M5.58"))));
        let next = Found::Missing("x".to_owned()).or(|| Found::Cell(Cell::NotBuilt("M5.72")));
        assert!(matches!(next, Found::Cell(Cell::NotBuilt("M5.72"))));
    }
}

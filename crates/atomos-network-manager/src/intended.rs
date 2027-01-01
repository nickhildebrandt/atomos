// SPDX-License-Identifier: Apache-2.0

//! The intended state, a pure function of the plan, the persons' profiles
//! and the facts the machine learnt (research atomos-network-manager,
//! section 4.6: I = f(P, U, F, E)): which links there are to be, which of
//! them up and in which bond or bridge, which addresses on each, and which
//! routes and rules. No input, no output, no clock: what the kernel has is
//! the reconciler's business, not this function's.
//!
//! **Layer U** ([`crate::profile::layer`]) adds the cards a person may join
//! with, on a machine where persons sit: each card the kernel has that the
//! plan does not declare, up, so that its carrier is seen. It adds nothing
//! to a link the plan declares and changes nothing the plan's links,
//! addresses, routes and rules are: the plan's part of the intended state
//! is the same whatever the layer holds, by construction. What a joined
//! network's lease and a `WireGuard` client bring -- addresses, routes --
//! come with their engines (46-dhcpengine) and the writer of `WireGuard`'s
//! keys (roadmap M21.10).
//!
//! Enforcement (layer E) is not here, and the function's signature says so
//! rather than taking it empty: it is no kernel object the reconciler
//! writes -- `atomos-firewall` writes it, ordered by the transactions'
//! barriers ([`crate::transaction`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use atomos_ip_address::{Family, Prefix};
use atomos_netlink::route::{BridgePort, Congestion, InetSetting, VlanMembership};
use atomos_network_plan::{
    Addressing, CongestionControl, Country, InterfaceName, LinkKind, Network, OrderedPlan, Plan,
    Port, PortFlag, Vlans, WayOut, held_metric,
};

use crate::hosting::reply::{Neighbour, NeighbourKey};
use crate::kernel::MAIN;
use crate::profile::layer::Layer;
use crate::wifi::rfkill;

/// What the machine learnt of itself and its networks (layer F): what the
/// intended state reads -- the leases, and whether the machine runs in a
/// container -- and what the model only publishes, the leases its own DHCP
/// servers gave.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Facts {
    /// The lease each learnt network holds, by the network's name.
    pub leases: BTreeMap<InterfaceName, Lease>,
    /// The leases the machine's DHCP servers gave, by their network and
    /// address.
    pub served: BTreeMap<(InterfaceName, Ipv4Addr), Served>,
    /// Whether the machine runs in a container, where a wired card is the
    /// end of a virtual wire pair (`veth`) the container's host made.
    pub contained: bool,
    /// The learnt networks whose lease is not known since the service
    /// started ([`awaited`]): what was kept across the restart, if anything
    /// was, held none, and its engine has not told it yet -- neither a lease
    /// nor that there is none. What the kernel holds of such a network's
    /// last lease is kept until it is known ([`Intended::held`]).
    pub awaited: BTreeSet<InterfaceName>,
    /// On a machine where persons sit, each card the kernel has that the
    /// plan does not declare -- a device a driver made, or, in a container,
    /// the end of a virtual wire pair -- whether it is wireless and whether
    /// it has a carrier: read at every look at the kernel.
    pub cards: BTreeMap<InterfaceName, Card>,
    /// The neighbours each link's engine heard of by LLDP, by the link and
    /// their key: what the model only publishes, and no restart keeps --
    /// an engine started again tells them anew.
    pub neighbours: BTreeMap<(InterfaceName, NeighbourKey), Neighbour>,
}

/// A card the plan does not declare, as the kernel says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Card {
    /// Whether a wireless driver made it.
    pub wireless: bool,
    /// Whether it has a carrier (`IFF_LOWER_UP`, the one carrier
    /// `atomos-netlink` reads): a cable plugged in, or a radio associated
    /// with a network.
    pub carrier: bool,
    /// The address its maker gave it (`IFLA_PERM_ADDRESS`), where the
    /// kernel says one: what the card is known by while it is joined
    /// (decision 0338).
    pub permanent: Option<[u8; 6]>,
}

/// A lease a learnt network's engine holds (RFC 2131), as the intended
/// state reads it: what `atomos_dhcp`'s policy took of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    /// The address it gives the machine, and its network's prefix length.
    pub local: Prefix,
    /// The router of its default route, of the address's family.
    pub router: Option<IpAddr>,
    /// Its other routes (option 121, RFC 3442), in the order it named them.
    pub routes: Vec<LeaseRoute>,
}

/// A route a lease names but the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseRoute {
    /// Where to.
    pub destination: Prefix,
    /// The router it goes through; none where the destination is on the
    /// link.
    pub gateway: Option<IpAddr>,
}

/// The first table a learnt network without a place among several ways out
/// keeps its lease's routes in, the next network the next: after every
/// way out's (`ROUTE_TABLES`, 1,000, and a place's priority, a byte).
pub const LEARNT_TABLES: u32 = 2_000;

/// The rule that asks a learnt network's own table, the next network the
/// next: after `main` (32,766), so that a route the plan wrote or the kernel
/// made for a subnet is asked first, and before every way out's place
/// (`RULE_NEIGHBOURS`, 33,000), so that a lease's route to a network is
/// asked before another link's default. A machine learns on fewer than two
/// hundred networks, which keeps the rules below the places'.
///
/// Rules are asked in order and the first table with a route answers, so
/// a lease's route asked early would carry what a narrower route of a table
/// asked later is for -- a split tunnel's subnet in its way out's place
/// (`TunnelVision`, CVE-2024-3661). No rule's place keeps the longest prefix
/// across tables; [`intended`] refuses such a lease's route instead.
pub const RULE_LEARNT: u32 = 32_800;

/// The kernel's own rule that asks `main`.
const RULE_MAIN: u32 = 32_766;

/// A lease a DHCP server of the machine gave a client, as Kea's lease
/// reader read it (research section 4.4): published for the agents that
/// follow the clients, never read by the intended state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    /// The client's hardware address.
    pub hardware: Hardware,
    /// The name the client gave, checked against RFC 1123 by the reader.
    pub hostname: Option<String>,
    /// When it ends, in seconds since 1970.
    pub expires: u64,
}

/// An Ethernet hardware address (EUI-48).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hardware(pub [u8; 6]);

impl fmt::Display for Hardware {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [one, two, three, four, five, six] = self.0;
        write!(
            formatter,
            "{one:02x}:{two:02x}:{three:02x}:{four:02x}:{five:02x}:{six:02x}"
        )
    }
}

impl FromStr for Hardware {
    type Err = Unhardware;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0u8; 6];
        let mut parts = word.split(':');
        for byte in &mut bytes {
            let part = parts.next().ok_or_else(|| Unhardware(word.to_owned()))?;
            // `from_str_radix` takes a sign as well: "+1" is no two digits.
            if part.len() != 2 || !part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(Unhardware(word.to_owned()));
            }
            *byte = u8::from_str_radix(part, 16).map_err(|_| Unhardware(word.to_owned()))?;
        }
        if parts.next().is_some() {
            return Err(Unhardware(word.to_owned()));
        }
        Ok(Self(bytes))
    }
}

atomos_error::error! {
    /// A word that is no hardware address: six bytes, each two hexadecimal
    /// digits, joined by colons.
    #[error("{0:?} is no hardware address of six bytes, each two hexadecimal digits, joined by colons")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unhardware(pub String);
}

/// The intended state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Intended {
    /// Every link to be, each after the links it is on or in.
    pub links: Vec<IntendedLink>,
    /// The addresses, each on its link.
    pub addresses: Vec<IntendedAddress>,
    /// The routes.
    pub routes: Vec<IntendedRoute>,
    /// The rules.
    pub rules: Vec<IntendedRule>,
    /// Whether a wired card may be the end of a virtual wire pair: on a
    /// machine that runs in a container, and there alone.
    pub contained: bool,
    /// What a learnt network's last lease made in the kernel, kept until the
    /// lease is known again (roadmap M21.6): after a restart, the first pass
    /// that converges would otherwise take away the address and the routes
    /// of a lease the network's engine still holds, before the engine has
    /// told it.
    pub held: Vec<Held>,
    /// The settings of each link's IPv4 configuration ([`settings`]).
    pub settings: Vec<IntendedSetting>,
    /// The offloads of each link ([`offloads`]).
    pub offloads: Vec<IntendedOffload>,
    /// The country whose regulatory domain the radios obey; none where the
    /// plan names none, and the kernel keeps its world domain.
    pub country: Option<Country>,
    /// The soft block of every radio of each kind a person asked for
    /// (layer U): none of a kind no one asked about, whose radios are left
    /// as the kernel has them.
    pub radios: Vec<IntendedRadio>,
    /// Each bridge's filtering by VLAN ([`bridges`]).
    pub filtering: Vec<IntendedFiltering>,
    /// Each bridge's port's flags ([`bridges`]).
    pub ports: Vec<IntendedPort>,
    /// The VLANs of each port of a bridge that filters by them, and of each
    /// such bridge itself ([`bridges`]).
    pub vlans: Vec<IntendedVlans>,
}

/// A bridge's filtering of its ports' frames by VLAN, to be on or off.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct IntendedFiltering {
    /// The bridge.
    pub bridge: InterfaceName,
    /// Whether it is to filter by VLAN.
    pub vlan_filtering: bool,
    /// Whether it is to learn the source of a link-local frame.
    pub link_local_learning: bool,
}

/// The flags of a bridge's port to be: those on, every other off.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct IntendedPort {
    /// The port.
    pub link: InterfaceName,
    /// The bridge it is a port of.
    pub bridge: InterfaceName,
    /// The flags to be on.
    pub on: BTreeSet<PortFlag>,
    /// The most multicast groups it joins, nought for no bound.
    pub multicast_groups_most: u32,
}

impl IntendedPort {
    /// Its flags, as the kernel says a port's: every one of them.
    #[must_use]
    pub fn flags(&self) -> BridgePort {
        let on = |flag: PortFlag| Some(self.on.contains(&flag));
        BridgePort {
            learning: on(PortFlag::Learning),
            unicast_flood: on(PortFlag::UnicastFlood),
            multicast_flood: on(PortFlag::MulticastFlood),
            broadcast_flood: on(PortFlag::BroadcastFlood),
            isolated: on(PortFlag::Isolated),
            locked: on(PortFlag::Locked),
            mab: on(PortFlag::Mab),
            neighbour_suppression: on(PortFlag::NeighbourSuppression),
            multicast_groups_most: Some(self.multicast_groups_most),
            fast_leave: on(PortFlag::FastLeave),
        }
    }
}

/// The VLANs of a bridge's port, or of the bridge itself, to be: those
/// alone, each as said.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct IntendedVlans {
    /// The port, or the bridge.
    pub link: InterfaceName,
    /// The bridge: the link itself for the bridge's own VLANs.
    pub bridge: InterfaceName,
    /// Its VLANs.
    pub vlans: Vlans,
}

impl IntendedVlans {
    /// Whether they are the bridge's own.
    #[must_use]
    pub fn own(&self) -> bool {
        self.link == self.bridge
    }

    /// Its VLANs, as the kernel says a port's: the untagged one its port
    /// VLAN, leaving it untagged; each tagged one neither.
    #[must_use]
    pub fn table(&self) -> BTreeMap<u16, VlanMembership> {
        self.vlans
            .untagged
            .map(|id| {
                (
                    id.number(),
                    VlanMembership {
                        pvid: true,
                        untagged: true,
                    },
                )
            })
            .into_iter()
            .chain(
                self.vlans
                    .tagged
                    .iter()
                    .map(|id| (id.number(), VlanMembership::default())),
            )
            .collect()
    }
}

/// A setting of a link's IPv4 configuration to be: the kernel's
/// `net.ipv4.conf.<link>.<setting>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct IntendedSetting {
    /// The link.
    pub link: InterfaceName,
    /// The setting.
    pub setting: InetSetting,
    /// Its value.
    pub value: u32,
}

/// An offload the reconciler writes: a feature of a link's (`NETIF_F_*`),
/// by the name ethtool gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Offload {
    /// Received datagrams kept as a list of their own skbs when coalesced
    /// (`rx-gro-list`): the firewall counts the list once (measurement
    /// 0372).
    GroList,
    /// Forwarded UDP datagrams coalesced (`rx-udp-gro-forwarding`): the
    /// firewall counts the coalesced datagram once (measurement 0372).
    UdpGroForwarding,
    /// A received frame's VLAN tag taken off by the card
    /// (`rx-vlan-hw-parse`): hidden from the XDP ingress program, which
    /// reads it in the frame (decision 0086).
    VlanTagParsing,
}

impl Offload {
    /// The word ethtool and the kernel's `ETH_SS_FEATURES` name it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::GroList => "rx-gro-list",
            Self::UdpGroForwarding => "rx-udp-gro-forwarding",
            Self::VlanTagParsing => "rx-vlan-hw-parse",
        }
    }
}

impl fmt::Display for Offload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// An offload of a link's to be on or off.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct IntendedOffload {
    /// The link.
    pub link: InterfaceName,
    /// The offload.
    pub offload: Offload,
    /// Whether it is to be on.
    pub on: bool,
}

/// The soft block of every radio of a kind to be (rfkill).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct IntendedRadio {
    /// The kind.
    pub kind: rfkill::Kind,
    /// Whether its radios are to be blocked by software.
    pub blocked: bool,
    /// For a block of every kind, the kinds it leaves alone: those a word
    /// of their own is said for -- airplane mode, and Wi-Fi let go within
    /// it. A block of every kind with other kinds apart is another intent.
    pub apart: Vec<rfkill::Kind>,
}

/// What a learnt network whose lease is not yet known keeps of its last
/// lease: atomos's addresses on its link, atomos's routes by its link in
/// its table, and atomos's rules that ask the table -- never pruned while
/// the lease is awaited, never made either.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The network's link.
    pub link: InterfaceName,
    /// The table its lease's routes are in.
    pub table: u32,
}

/// A link to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntendedLink {
    /// Its name.
    pub name: InterfaceName,
    /// What it is.
    pub kind: LinkKind,
    /// The bond or bridge it is in.
    pub master: Option<InterfaceName>,
    /// Whether it is to be up; none where its `IFF_UP` is another
    /// writer's: a `WireGuard` link's is the writer of its key and peers
    /// (roadmap M21.10), which brings it up once it holds them -- a tunnel
    /// up without them is protected by nothing it was meant to have.
    pub up: Option<bool>,
    /// Whether it carries a network the machine serves -- one it is the
    /// authority of ([`Addressing::Fixed`]) --, as the network's link or a
    /// link beneath it: a card of it that is not there is a fault of the
    /// hardware the machine's clients feel (Q-517).
    pub served: bool,
}

impl IntendedLink {
    /// The link it is on: a VLAN device's or a macvlan link's parent.
    #[must_use]
    pub fn parent(&self) -> Option<&InterfaceName> {
        match &self.kind {
            LinkKind::Vlan { parent, .. } | LinkKind::Macvlan { parent, .. } => Some(parent),
            _ => None,
        }
    }
}

/// An address to be.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct IntendedAddress {
    /// The link it is on.
    pub link: InterfaceName,
    /// The address.
    pub local: Prefix,
}

/// A route to be.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct IntendedRoute {
    /// Where to.
    pub destination: Prefix,
    /// The router it goes through.
    pub gateway: Option<IpAddr>,
    /// The link it leaves by.
    pub link: InterfaceName,
    /// Its table.
    pub table: u32,
    /// Its metric.
    pub metric: u32,
    /// The TCP congestion control it names: on a way out's default route
    /// the one the plan names for the way out, none on
    /// every other, nor on any of a contained machine ([`intended`]).
    pub congestion: Option<Congestion>,
}

/// A rule to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct IntendedRule {
    /// Its family.
    pub family: Family,
    /// When it is asked.
    pub priority: u32,
    /// The table it asks.
    pub table: u32,
    /// The mark a packet must carry.
    pub mark: Option<u32>,
    /// The longest prefix it passes over.
    pub suppress_prefix_length: Option<u8>,
}

/// The intended state of `plan`, given the persons' profiles `profiles`
/// and what the machine learnt: its links in the plan's order, the order
/// they are made in, which only an [`OrderedPlan`] holds, and after them
/// the cards a person may join.
///
/// ```compile_fail
/// use atomos_network_manager::intended::{Facts, intended};
/// use atomos_network_manager::profile::layer::Layer;
/// use atomos_network_plan::Plan;
/// // A plan never put in order is no plan to make links of: a member
/// // declared before its bond would be put in a bond not yet made.
/// let _ = intended(&Plan::default(), &Layer::default(), &Facts::default());
/// ```
///
/// A route a lease names is left out where it overlaps a route of another
/// table -- the plan's, another lease's -- that a rule asks as late or
/// later: wider, it would carry the other's narrower subnet; the same, it
/// would take the other's place; narrower, it would carve a piece out of
/// it. Each is how a rogue server on one network takes what a split
/// tunnel's way out or another network is for (`TunnelVision`,
/// CVE-2024-3661; decision 0137), and none is a server's to decide.
#[must_use]
pub fn intended(plan: &OrderedPlan, profiles: &Layer, facts: &Facts) -> Intended {
    let mut links = links(plan);
    links.extend(joinable(plan, profiles, facts));
    let (filtering, ports, vlans) = bridges(plan);
    let mut intended = Intended {
        filtering,
        ports,
        vlans,
        settings: settings(plan, &links),
        offloads: offloads(plan, &links),
        country: plan.country,
        radios: radios(profiles),
        links,
        contained: facts.contained,
        held: held(plan, facts),
        addresses: plan
            .addresses
            .iter()
            .map(|address| IntendedAddress {
                link: address.link.clone(),
                local: address.local,
            })
            .collect(),
        routes: plan
            .routes
            .iter()
            .map(|route| IntendedRoute {
                destination: route.destination.network(),
                gateway: route.gateway,
                link: route.link.clone(),
                table: route.table,
                metric: route.held_metric(),
                congestion: way_out_on(plan, &route.link)
                    .filter(|_| route.destination.length() == 0)
                    .and_then(congestion_of),
            })
            .collect(),
        rules: plan
            .rules
            .iter()
            .map(|rule| IntendedRule {
                family: rule.family,
                priority: rule.priority,
                table: rule.table,
                mark: rule.mark,
                suppress_prefix_length: rule.suppress_prefix_length,
            })
            .collect(),
    };
    let learnt: Vec<Learnt> = plan
        .networks
        .iter()
        .filter(|network| network.addressing == Addressing::Learnt)
        .enumerate()
        .filter_map(|(index, network)| {
            let lease = facts.leases.get(&network.name)?;
            intended.addresses.push(IntendedAddress {
                link: network.link.clone(),
                local: lease.local,
            });
            Some(learnt(network, lease, index))
        })
        .collect();
    // Every table and the rules that ask it known first: a lease's route is
    // weighed against the plan's routes and every other lease's at once,
    // whichever network was learnt first.
    let rules: Vec<IntendedRule> = intended
        .rules
        .iter()
        .copied()
        .chain(learnt.iter().filter_map(|learnt| learnt.rule))
        .collect();
    let others: Vec<&IntendedRoute> = intended
        .routes
        .iter()
        .chain(learnt.iter().flat_map(|learnt| &learnt.routes))
        .chain(learnt.iter().flat_map(|learnt| &learnt.named))
        .collect();
    let mut taken = Vec::new();
    for learnt in &learnt {
        let mut routes = learnt.routes.clone();
        routes.extend(
            learnt
                .named
                .iter()
                .filter(|route| !outranks(route, &others, &rules))
                .cloned(),
        );
        if routes.is_empty() {
            continue;
        }
        intended.rules.extend(learnt.rule);
        taken.extend(routes);
    }
    intended.routes.extend(taken);
    if facts.contained {
        kernel_s_default(&mut intended.routes);
    }
    intended
}

/// What the kernel holds of each learnt network's last lease that stays
/// until its engine tells the lease: of a network awaited, and not leased
/// yet.
fn held(plan: &Plan, facts: &Facts) -> Vec<Held> {
    learnt_networks(plan)
        .filter(|(network, _)| {
            facts.awaited.contains(&network.name) && !facts.leases.contains_key(&network.name)
        })
        .map(|(network, table)| Held {
            link: network.link.clone(),
            table,
        })
        .collect()
}

/// `routes` naming no congestion control, as a contained machine's do: it
/// runs its host's kernel, not its image's, so that the image's kernel
/// carrying the plan's congestion control says nothing of it, and a
/// container cannot have it loaded -- the kernel loads it for a writer of
/// the first user namespace alone, and refuses a route that names one it
/// has not loaded, the default with it. They keep the kernel's default.
fn kernel_s_default(routes: &mut [IntendedRoute]) {
    for route in routes {
        route.congestion = None;
    }
}

/// Whether a way out of `plan` is on the link `link`: its default route is
/// a route to the internet.
fn way_out_on(plan: &Plan, link: &InterfaceName) -> Option<WayOut> {
    plan.networks
        .iter()
        .filter(|network| network.link == *link)
        .find_map(|network| network.way_out)
}

/// The congestion control `way_out`'s default routes name, as the route
/// names it to the kernel: the plan's, which the build names as a fact of
/// the image -- its kernel carries the module, which the kernel loads as
/// the route is written ([`CongestionControl::module`]) --, never a list
/// read of the kernel, which names only what is loaded. None where the
/// plan names none: the kernel's default.
#[must_use]
fn congestion_of(way_out: WayOut) -> Option<Congestion> {
    way_out.congestion.map(|control| match control {
        CongestionControl::Bbr => Congestion::BBR,
    })
}

/// What a learnt network's lease asks: the routes the plan makes of it --
/// the default and the route to its router --, the routes the lease names,
/// and the rule that asks its table where it has a table of its own.
struct Learnt {
    routes: Vec<IntendedRoute>,
    named: Vec<IntendedRoute>,
    rule: Option<IntendedRule>,
}

/// Whether `route`, one a lease names, would carry what a route of another
/// table is for: the two overlap -- either wider, or the same --, and the
/// other's table is asked as late as `route`'s or later, so that `route`
/// answers first. A default is never such a route: a place's neighbours'
/// rule passes over it, and a narrower route is what a default leaves to
/// others. `main`, asked before every learnt table, is never outranked.
fn outranks(route: &IntendedRoute, others: &[&IntendedRoute], rules: &[IntendedRule]) -> bool {
    let Some(asked) = asked_at(route, rules) else {
        return false;
    };
    others.iter().any(|other| {
        other.table != route.table
            && other.destination.length() > 0
            && overlap(route.destination, other.destination)
            && asked_at(other, rules).is_some_and(|other_asked| other_asked >= asked)
    })
}

/// When `route` is first asked for a packet no firewall marked: the
/// earliest rule of its family that asks its table and does not pass over
/// a prefix as short as its own -- the kernel's for `main`. None where no
/// rule asks it.
fn asked_at(route: &IntendedRoute, rules: &[IntendedRule]) -> Option<u32> {
    let family = route.destination.family();
    let length = route.destination.length();
    rules
        .iter()
        .filter(|rule| {
            rule.table == route.table
                && rule.family == family
                && rule.mark.is_none()
                && rule
                    .suppress_prefix_length
                    .is_none_or(|suppressed| length > suppressed)
        })
        .map(|rule| rule.priority)
        .chain((route.table == MAIN).then_some(RULE_MAIN))
        .min()
}

/// Whether two prefixes share an address: of one family, one holds the
/// other's network.
fn overlap(one: Prefix, other: Prefix) -> bool {
    one.contains(other.address()) || other.contains(one.address())
}

/// The learnt networks of `plan` whose lease `facts` -- what a start took
/// up, if anything -- do not hold: what the service awaits from their
/// engines when it starts ([`Facts::awaited`]).
#[must_use]
pub fn awaited(plan: &Plan, facts: &Facts) -> BTreeSet<InterfaceName> {
    learnt_networks(plan)
        .filter(|(network, _)| !facts.leases.contains_key(&network.name))
        .map(|(network, _)| network.name.clone())
        .collect()
}

/// The table each learnt network of `plan` keeps its lease's routes in, by
/// the network's name: its way out's place's, or one of its own counted
/// from [`LEARNT_TABLES`] in the plan's order of learnt networks.
#[must_use]
pub fn learnt_tables(plan: &Plan) -> Vec<(InterfaceName, u32)> {
    learnt_networks(plan)
        .map(|(network, table)| (network.name.clone(), table))
        .collect()
}

/// Each learnt network of `plan`, in its order, with its table.
fn learnt_networks(plan: &Plan) -> impl Iterator<Item = (&Network, u32)> {
    plan.networks
        .iter()
        .filter(|network| network.addressing == Addressing::Learnt)
        .enumerate()
        .map(|(index, network)| (network, learnt_table(network, index)))
}

/// The table of `network`, `index` among the plan's learnt networks.
fn learnt_table(network: &Network, index: usize) -> u32 {
    // Fewer than two hundred learnt networks, as `RULE_LEARNT` says.
    let index = u32::try_from(index).unwrap_or(u32::MAX);
    network
        .way_out
        .and_then(|way_out| way_out.place)
        .map_or(LEARNT_TABLES.saturating_add(index), |place| place.table)
}

/// A learnt network's lease, `index` among the plan's learnt networks: its
/// routes in a table of the link's own -- never `main`,
/// where a route of a rogue server's would precede a full tunnel's rule
/// (`TunnelVision`, CVE-2024-3661; decision 0137): a way out's place's
/// table, whose rules ask it already, or a table of the network's own,
/// asked by a rule after `main`. The default route only where the plan
/// makes the network a way out, and a route to a router off the lease's
/// own network on the link first, as a router is reached. What routes a
/// lease may name -- none wider than a /8, none beyond the private ranges
/// where the network is no way out -- is `atomos_dhcp`'s policy's; which
/// of them stand beside the other tables' routes, [`intended`]'s. Its
/// default names the way out's congestion control.
fn learnt(network: &Network, lease: &Lease, index: usize) -> Learnt {
    let family = lease.local.family();
    let place = network.way_out.and_then(|way_out| way_out.place);
    let table = learnt_table(network, index);
    // Fewer than two hundred learnt networks, as `RULE_LEARNT` says.
    let index = u32::try_from(index).unwrap_or(u32::MAX);
    let metric = held_metric(family, place.map_or(0, |place| place.metric));
    let route = |destination: Prefix, gateway: Option<IpAddr>| IntendedRoute {
        destination: destination.network(),
        gateway,
        link: network.link.clone(),
        table,
        metric,
        congestion: None,
    };
    let mut routes = Vec::new();
    if let (Some(way_out), Some(router)) = (network.way_out, lease.router) {
        if !lease.local.contains(router) {
            routes.push(route(Prefix::host(router), None));
        }
        routes.push(IntendedRoute {
            congestion: congestion_of(way_out),
            ..route(Prefix::every(family), Some(router))
        });
    }
    // One route to a destination: two in one table at one metric are one
    // route to the kernel, which each would replace with itself on every
    // pass. The first stands -- the route to the router before any the
    // lease names there.
    let mut named: Vec<IntendedRoute> = Vec::new();
    for leased in &lease.routes {
        let wanted = route(leased.destination, leased.gateway);
        if !routes
            .iter()
            .chain(&named)
            .any(|taken| taken.destination == wanted.destination)
        {
            named.push(wanted);
        }
    }
    Learnt {
        routes,
        named,
        rule: place.is_none().then_some(IntendedRule {
            family,
            priority: RULE_LEARNT.saturating_add(index),
            table,
            mark: None,
            suppress_prefix_length: None,
        }),
    }
}

/// The settings of the IPv4 configuration of each link of `links`, the
/// links of `plan` and the cards a person may join: every setting the
/// reconciler writes per link ([`InetSetting::ALL`]), on every link, each
/// value derived from what the plan says of the link -- the one writer of
/// per-link values (research atomos-network-manager, section 4.5); the
/// global ones stay in `/etc/sysctl.d`.
///
/// - `proxy_arp` on the wire a `WireGuard` tunnel is beside (Q-017,
///   Q-132): its clients reach the tunnel's peers as neighbours. Off on
///   every other link.
/// - `ignore_routes_with_linkdown` on the link of one of several ways out
///   (Q-272): one whose cable is out is passed over for the next, and taken
///   again once its cable is back. Off on every other link.
/// - `promote_secondaries` on: a subnet's next IPv4 address takes the
///   primary's place when it goes -- a lease renewed at another address,
///   a plan's address taken away -- rather than every address of the
///   subnet going with it.
/// - Redirects neither taken nor sent, secure or not (CIS Debian 13 3.3.x;
///   the hardening module's reasons): the kernel takes one where the link
///   *or* `all` says so, on a machine that does not forward, and sends one
///   so on every machine, so `all` alone is not enough.
/// - The kernel's reverse-path filter off: the firewall filters reverse
///   paths, once, strictly on every link and loosely on a tunnel; the
///   kernel's takes the higher of the link's value and `all`'s (strict 1,
///   loose 2), so a link's own 1 or 2 filters whatever `all` says.
/// - `proxy_arp_pvlan` off: no private VLAN is declared.
#[must_use]
pub fn settings(plan: &Plan, links: &[IntendedLink]) -> Vec<IntendedSetting> {
    let beside: BTreeSet<&InterfaceName> = plan
        .links
        .iter()
        .filter_map(|link| match &link.kind {
            LinkKind::Wireguard { beside, .. } => beside.as_ref(),
            _ => None,
        })
        .collect();
    let aside: BTreeSet<&InterfaceName> = plan
        .networks
        .iter()
        .filter(|network| {
            network
                .way_out
                .is_some_and(|way_out| way_out.place.is_some())
        })
        .map(|network| &network.link)
        .collect();
    let (beside, aside) = (&beside, &aside);
    links
        .iter()
        .flat_map(|link| {
            let on = |set: &BTreeSet<&InterfaceName>| u32::from(set.contains(&link.name));
            InetSetting::ALL.into_iter().map(move |setting| {
                let value = match setting {
                    InetSetting::ProxyArp => on(beside),
                    InetSetting::IgnoreRoutesWithLinkdown => on(aside),
                    InetSetting::PromoteSecondaries => 1,
                    InetSetting::ProxyArpPvlan
                    | InetSetting::AcceptRedirects
                    | InetSetting::SecureRedirects
                    | InetSetting::SendRedirects
                    | InetSetting::RpFilter => 0,
                };
                IntendedSetting {
                    link: link.name.clone(),
                    setting,
                    value,
                }
            })
        })
        .collect()
}

/// The offloads of each link of `links` by its class (research
/// atomos-network-manager, section 4.5: "per class, read back and
/// claimed"; roadmap M5.26, M5.27):
///
/// - On every link, `rx-gro-list` and `rx-udp-gro-forwarding` off: the
///   firewall counts a coalesced datagram once, which dilutes a rate that
///   counts packets and the ceilings per sender (measurement 0372; Q-340,
///   Q-341). The second stays off until the owner answers where it may be
///   on (udpbundling, D-20261224-1434-22).
/// - On every wired card of the plan -- a network's port, a bond's card, a
///   bridge's port --, the VLAN tag left in the frame (`rx-vlan-hw-parse`
///   off): the XDP ingress program reads it there, attached to the card
///   (decision 0086). A card a person may join is no plan's port.
///
/// No class has rings, channels or a receive hash of its own yet: those
/// are M5.27's choices, measured on the router's hardware.
#[must_use]
pub fn offloads(plan: &Plan, links: &[IntendedLink]) -> Vec<IntendedOffload> {
    let off = |link: &IntendedLink, offload: Offload| IntendedOffload {
        link: link.name.clone(),
        offload,
        on: false,
    };
    links
        .iter()
        .flat_map(|link| {
            let port = matches!(link.kind, LinkKind::Ethernet { .. })
                && plan.links.iter().any(|declared| declared.name == link.name);
            [Offload::GroList, Offload::UdpGroForwarding]
                .into_iter()
                .chain(port.then_some(Offload::VlanTagParsing))
                .map(move |offload| off(link, offload))
        })
        .collect()
}

/// Each bridge of the plan as it is to be (research atomos-network-manager,
/// sections 4.5 and 4.9, T3): its filtering by VLAN as declared; where it
/// filters, its own VLANs and each port's -- a port the plan sets nothing
/// of carrying none, so that it carries nothing --; and each port's flags,
/// a port the plan sets nothing of keeping those it joined with
/// ([`Port::joined`]). The plan's links alone: a card a person joins is
/// no bridge's port.
#[must_use]
pub fn bridges(
    plan: &Plan,
) -> (
    Vec<IntendedFiltering>,
    Vec<IntendedPort>,
    Vec<IntendedVlans>,
) {
    let mut filtering = Vec::new();
    let mut ports = Vec::new();
    let mut tables = Vec::new();
    for bridge in &plan.links {
        let LinkKind::Bridge {
            vlan_filtering,
            link_local_learning,
            vlans,
            ports: set,
        } = &bridge.kind
        else {
            continue;
        };
        filtering.push(IntendedFiltering {
            bridge: bridge.name.clone(),
            vlan_filtering: *vlan_filtering,
            link_local_learning: *link_local_learning,
        });
        if *vlan_filtering {
            tables.push(IntendedVlans {
                link: bridge.name.clone(),
                bridge: bridge.name.clone(),
                vlans: vlans.clone(),
            });
        }
        for member in plan
            .links
            .iter()
            .filter(|link| link.master.as_ref() == Some(&bridge.name))
        {
            let port = set
                .iter()
                .find(|port| port.link == member.name)
                .cloned()
                .unwrap_or_else(|| Port::joined(member.name.clone()));
            if *vlan_filtering {
                tables.push(IntendedVlans {
                    link: port.link.clone(),
                    bridge: bridge.name.clone(),
                    vlans: port.vlans,
                });
            }
            ports.push(IntendedPort {
                link: port.link,
                bridge: bridge.name.clone(),
                on: port.on,
                multicast_groups_most: port.multicast_groups_most,
            });
        }
    }
    (filtering, ports, tables)
}

/// The soft blocks of the radios the layers ask for, one per kind a word
/// is said for; a block of every kind leaves the others apart.
fn radios(profiles: &Layer) -> Vec<IntendedRadio> {
    let asked = profiles.radios();
    let apart: Vec<rfkill::Kind> = asked
        .keys()
        .copied()
        .filter(|kind| *kind != rfkill::Kind::All)
        .collect();
    asked
        .iter()
        .map(|(kind, blocked)| IntendedRadio {
            kind: *kind,
            blocked: *blocked,
            apart: if *kind == rfkill::Kind::All {
                apart.clone()
            } else {
                Vec::new()
            },
        })
        .collect()
}

/// The cards a person may join with: on a machine where persons sit, each
/// card of `facts` the plan does not declare, up -- so that its carrier is
/// seen, as NetworkManager brings up each device it manages; with IPv6 off
/// on every machine and no address of its own, a card up sends nothing --,
/// of the kind the kernel says it is -- never the kind of what is joined
/// on it --; none elsewhere.
fn joinable(plan: &Plan, profiles: &Layer, facts: &Facts) -> Vec<IntendedLink> {
    if !profiles.seated() {
        return Vec::new();
    }
    facts
        .cards
        .iter()
        .filter(|(card, _)| plan.links.iter().all(|declared| declared.name != **card))
        .map(|(name, found)| IntendedLink {
            name: name.clone(),
            kind: {
                // Known by the address its maker gave it; one the kernel
                // says none of holds it unset, all noughts, as the kernel
                // keeps it (`perm_addr`), which no card's link answers to.
                let card = atomos_network_plan::Card::PermanentAddress(
                    found.permanent.unwrap_or_default().into(),
                );
                if found.wireless {
                    LinkKind::Wireless { card }
                } else {
                    LinkKind::Ethernet { card }
                }
            },
            master: None,
            up: Some(true),
            served: false,
        })
        .collect()
}

/// The links of `links` that carry a network of `plan`'s the machine
/// serves: each served network's link, and every link beneath it -- the
/// link a VLAN device or a macvlan link is on, a bond's or a bridge's
/// members --, by name.
fn served(plan: &Plan, links: &[IntendedLink]) -> BTreeSet<InterfaceName> {
    let mut served = BTreeSet::new();
    let mut next: Vec<&InterfaceName> = plan
        .networks
        .iter()
        .filter(|network| network.addressing == Addressing::Fixed)
        .map(|network| &network.link)
        .collect();
    while let Some(name) = next.pop() {
        if !served.insert(name.clone()) {
            continue;
        }
        for link in links {
            if link.name == *name {
                next.extend(link.parent());
            }
            if link.master.as_ref() == Some(name) {
                next.push(&link.name);
            }
        }
    }
    served
}

/// The plan's links, in the plan's order: the order they are made in, each
/// after the links it is on or in ([`Plan::ordered`]).
fn links(plan: &OrderedPlan) -> Vec<IntendedLink> {
    let mut links: Vec<IntendedLink> = plan
        .links
        .iter()
        .map(|link| IntendedLink {
            name: link.name.clone(),
            kind: link.kind.clone(),
            master: link.master.clone(),
            up: (!matches!(link.kind, LinkKind::Wireguard { .. })).then_some(true),
            served: false,
        })
        .collect();
    let served = served(plan, &links);
    for link in &mut links {
        link.served = served.contains(&link.name);
    }
    links
}

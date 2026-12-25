// SPDX-License-Identifier: Apache-2.0

//! The reconciler: the kernel driven towards the intended state, one pass
//! at a time, by the only writer of every link-scoped object (research
//! atomos-network-manager, sections 4.5, 4.9 and 4.13).
//!
//! A pass is level-triggered: it reads the kernel whole, compares what it
//! has with what is intended ([`compare`], a pure function), writes the
//! difference in the fixed order of the phases, and reads again, until
//! nothing is left to write or nothing more can be. What an announcement
//! said is never applied as a change: it only starts the next pass.
//!
//! The order within a round is the research's: what is withdrawn first,
//! then links made administratively down (T2), their membership (T3),
//! their addresses (T4), up (T5), and their routes and rules (T6). A write
//! that fails blocks every later write about the same link for the rest of
//! the pass -- above all its `IFF_UP`: a link whose membership or address
//! could not be written is never brought up on the strength of a plan the
//! kernel refused.
//!
//! Four rules no pass breaks:
//!
//! - **A declared link is never deleted or made again** (O1): one the
//!   kernel has under its name, of another kind, is a conflict, said and
//!   left as it is.
//! - **What is not atomos's is never touched** (O6): a route, rule or
//!   address is taken away only where it carries [`PROTOCOL`], and a link
//!   the plan does not declare is only read.
//! - **Nothing is pruned before the first full pass** (Cilium's startup
//!   hazard): after a restart the reconciler adopts what the kernel has,
//!   and takes away what it made and no longer intends only once every
//!   intended object is there.
//! - **A link the hardware brings is waited for, never made.**
//!
//! A write that takes something away and is answered that it is not there
//! (`ESRCH`, `ENOENT`, `ENODEV`, `EADDRNOTAVAIL`) is done -- but the kernel
//! is read again before the pass ends, and one still there after it was
//! answered so is a refusal: the kernel lists what its delete cannot find.

use std::collections::BTreeSet;
use std::fmt;

use atomos_netlink::route::{
    KernelAddress, KernelKind, KernelLink, KernelRoute, KernelRule, Observed, ObservedRule,
};
use atomos_network_plan::{Family, InterfaceName, LinkKind};

use crate::intended::{Intended, IntendedLink, IntendedRoute, IntendedRule};
use crate::kernel::{Action, Kernel, Made, PROTOCOL, Subject, UNICAST};
use crate::netlink::Error;

/// The phases a round's writes are ordered by: what goes, in the order
/// the research's T7 takes it away -- routes and rules, then `IFF_UP`, then
/// addresses --, and then what comes, tightened first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    /// Routes and rules taken away.
    Unroute,
    /// Links brought down: one that is to be down, one that is to join a
    /// master, one whose master is not there.
    Down,
    /// Addresses taken away.
    Unaddress,
    /// T2: links made, administratively down.
    Create,
    /// T3: membership of bonds and bridges, and what a link keeps of its
    /// addresses when one goes.
    Protect,
    /// T4: addresses.
    Address,
    /// T5: `IFF_UP`.
    Up,
    /// T6: routes and rules.
    Route,
}

/// Something the reconciler cannot make as it is intended, and leaves as
/// it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Conflict {
    /// A declared link the kernel has as another kind, or on another
    /// parent.
    Kind {
        /// The link.
        name: String,
        /// What the kernel has under its name.
        found: KernelKind,
    },
    /// A route the kernel has under the key of one intended, made by
    /// another.
    Route(KernelRoute),
    /// A rule the kernel has under the key of one intended, made by
    /// another.
    Rule(KernelRule),
    /// An IPv6 address intended on a link that holds it at another prefix
    /// length, added by another: the kernel holds an IPv6 address on a
    /// link once, whatever its length.
    Address(KernelAddress),
    /// An address intended that duplicate address detection found another
    /// node holding (RFC 4862, section 5.4.5): the kernel keeps it on the
    /// link and never uses it.
    Duplicate(KernelAddress),
}

impl fmt::Display for Conflict {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kind { name, found } => write!(
                formatter,
                "the link {name} is declared, and the kernel has a link of that name of another \
                 kind or on another link ({found:?}); it is left as it is, never made again"
            ),
            Self::Route(route) => write!(
                formatter,
                "the route to {} in table {} of metric {} is intended, and another made one \
                 under the same key (protocol {}); it is left as it is",
                route.destination, route.table, route.metric, route.protocol
            ),
            Self::Rule(rule) => write!(
                formatter,
                "the {} rule of priority {} is intended, and another made one like it \
                 (protocol {}); it is left as it is",
                rule.family, rule.priority, rule.protocol
            ),
            Self::Address(address) => write!(
                formatter,
                "the address {} is intended at another length on the link of index {}, which \
                 holds it as another added it (protocol {}); it is left as it is",
                address.local.address(),
                address.link,
                address.protocol
            ),
            Self::Duplicate(address) => write!(
                formatter,
                "the address {} on the link of index {} is held by another node of its network \
                 too, as duplicate address detection found, and is not used; it is left as it is",
                address.local, address.link
            ),
        }
    }
}

/// A card the plan declares that the hardware has not brought.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing {
    /// Its name.
    pub name: InterfaceName,
    /// Whether it carries a network the machine serves.
    pub served: bool,
}

/// What one comparison found to write, in the order to write it, what it
/// cannot make, and what it waits for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Comparison {
    /// The writes.
    pub actions: Vec<Action>,
    /// The conflicts.
    pub conflicts: Vec<Conflict>,
    /// What is intended and cannot be written yet, in words: a link on or
    /// in one the kernel does not have as intended, and what is on such a
    /// link.
    pub waiting: Vec<String>,
    /// What is intended and is not there to be written, in words: what is
    /// on a card the hardware has not brought, and a route by a session's
    /// link, which its engine makes (research section 4.13, O2: the plan
    /// is held whole without them).
    pub absent: Vec<String>,
    /// The cards the hardware has not brought.
    pub missing: Vec<Missing>,
    /// How the kernel holds each link of the plan, in the plan's order.
    pub holdings: Vec<Holding>,
}

impl Comparison {
    /// Whether the kernel has everything intended that is there to have.
    #[must_use]
    pub fn settled(&self) -> bool {
        self.actions.is_empty() && self.conflicts.is_empty() && self.waiting.is_empty()
    }
}

/// What a link of the plan is, as the kernel would say it; `contained`,
/// whether a wired card may be the end of a virtual wire pair.
fn same_kind(
    intended: &IntendedLink,
    found: &KernelLink,
    observed: &Observed,
    contained: bool,
) -> bool {
    let parent_is = |name: &InterfaceName| {
        found
            .parent
            .and_then(|index| observed.indexed(index))
            .map(|link| link.name.as_str())
            == Some(name.word())
    };
    match (&intended.kind, &found.kind) {
        // A wired card is a driver's device -- or, in a container, the end
        // of the virtual wire pair its host made for one. Outside one a
        // `veth` is no card: a container's own wire under a card's name.
        (LinkKind::Ethernet | LinkKind::Wireless, KernelKind::Device)
        | (LinkKind::Dummy, KernelKind::Dummy)
        | (LinkKind::Wireguard { .. }, KernelKind::Wireguard) => true,
        (LinkKind::Bond { mode }, KernelKind::Bond { mode: found }) => {
            found.is_none_or(|found| found == *mode)
        }
        (
            LinkKind::Bridge { vlan_filtering },
            KernelKind::Bridge {
                vlan_filtering: found,
            },
        ) => found.is_none_or(|found| found == *vlan_filtering),
        (LinkKind::Vlan { parent, id }, KernelKind::Vlan { id: found }) => {
            *found == id.number() && parent_is(parent)
        }
        (LinkKind::Macvlan { parent, mode }, KernelKind::Macvlan { mode: found }) => {
            found.is_none_or(|found| found == *mode) && parent_is(parent)
        }
        (LinkKind::Ethernet, KernelKind::Veth) => contained,
        _ => false,
    }
}

/// How the kernel holds a link of the plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holding {
    /// A card the hardware has not brought.
    Missing,
    /// A link to be made, not made yet.
    Absent,
    /// Another link under its name.
    Conflict,
    /// There and of its kind, and still to be written towards the plan:
    /// not in its master, or not up or down as intended.
    Settling,
    /// As declared.
    Held,
}

/// The link a write is about.
fn subject(link: &KernelLink) -> Subject {
    Subject {
        index: link.index,
        name: link.name.clone(),
    }
}

/// One comparison, being made.
struct Round<'a> {
    observed: &'a Observed,
    prune: bool,
    contained: bool,
    /// The links the kernel has as intended, by name: what the later
    /// phases may write about.
    usable: BTreeSet<&'a str>,
    /// The links of the plan the hardware has not brought, and those on
    /// them, by name.
    gone: BTreeSet<String>,
    planned: Vec<(Phase, Action)>,
    conflicts: Vec<Conflict>,
    waiting: Vec<String>,
    absent: Vec<String>,
    missing: Vec<Missing>,
    holdings: Vec<Holding>,
}

impl<'a> Round<'a> {
    /// `action` planned in `phase`, once.
    fn plan(&mut self, phase: Phase, action: Action) {
        if !self.planned.iter().any(|(_, planned)| *planned == action) {
            self.planned.push((phase, action));
        }
    }

    /// Where something on `link` that the kernel does not have as intended
    /// is said: absent, where the link is not there to have; waiting,
    /// where it is.
    fn unready(&mut self, link: &InterfaceName, words: String) {
        if self.gone.contains(link.word()) {
            self.absent.push(words);
        } else {
            self.waiting.push(words);
        }
    }

    /// The link of this name, where the kernel has it as intended.
    fn usable(&self, name: &InterfaceName) -> Option<&'a KernelLink> {
        self.observed
            .link(name.word())
            .filter(|link| self.usable.contains(link.name.as_str()))
    }

    /// One link: made where the kernel does not have it, put in its master,
    /// and brought up or down.
    fn link(&mut self, link: &IntendedLink) {
        let Some(found) = self.observed.link(link.name.word()) else {
            self.holdings.push(match link.kind {
                LinkKind::Ethernet | LinkKind::Wireless => Holding::Missing,
                _ => Holding::Absent,
            });
            self.made(link);
            return;
        };
        if !same_kind(link, found, self.observed, self.contained) {
            self.holdings.push(Holding::Conflict);
            self.conflicts.push(Conflict::Kind {
                name: found.name.clone(),
                found: found.kind.clone(),
            });
            return;
        }
        let before = self.planned.len();
        self.usable.insert(found.name.as_str());
        // Removing a subnet's primary IPv4 address promotes the next in its
        // place rather than taking every one of the subnet with it: a lease
        // renewed at another address, a plan's address taken away, keeps
        // the others (`promote_secondaries`, set here, on every link of the
        // plan, and on no file of systemd's).
        if found.promote_secondaries == Some(false) {
            self.plan(Phase::Protect, Action::Promote(subject(found)));
        }
        let master = link
            .master
            .as_ref()
            .map(|master| (master, self.usable(master)));
        // Whether the link is where it is to be -- in its master, or in
        // none -- and whether it is to join one now.
        let (placed, joining) = match master {
            Some((master, None)) => {
                self.waiting
                    .push(format!("{} for its master {master}", link.name));
                (false, false)
            }
            Some((_, Some(master))) if found.master != Some(master.index) => {
                self.plan(
                    Phase::Protect,
                    Action::Enslave {
                        link: subject(found),
                        master: Some(subject(master)),
                    },
                );
                (true, true)
            }
            None if found.master.is_some() => {
                self.plan(
                    Phase::Protect,
                    Action::Enslave {
                        link: subject(found),
                        master: None,
                    },
                );
                (true, false)
            }
            Some((_, Some(_))) | None => (true, false),
        };
        // A member is up only in its master: one whose master is not there
        // waits down, and one that joins a master joins it down -- a bond
        // opens its card itself, and refuses one that is up (research
        // section 4.9, T3). A link whose `IFF_UP` is another writer's is
        // left as it is.
        let up = if placed && !joining {
            link.up
        } else {
            Some(false)
        };
        if let Some(up) = up.filter(|up| *up != found.up) {
            self.plan(
                if up { Phase::Up } else { Phase::Down },
                Action::SetUp {
                    link: subject(found),
                    up,
                },
            );
        }
        // As declared where nothing of it is still to be written.
        self.holdings
            .push(if placed && self.planned.len() == before {
                Holding::Held
            } else {
                Holding::Settling
            });
    }

    /// A link the kernel does not have: made, down, but for a card, which
    /// the hardware brings, and a link whose parent is not there as
    /// intended yet, which waits.
    fn made(&mut self, link: &IntendedLink) {
        let made = match &link.kind {
            LinkKind::Ethernet | LinkKind::Wireless => {
                self.gone.insert(link.name.to_string());
                self.missing.push(Missing {
                    name: link.name.clone(),
                    served: link.served,
                });
                return;
            }
            LinkKind::Bond { mode } => Made::Bond { mode: *mode },
            LinkKind::Vlan { parent, id } => {
                let Some(parent) = self.parent(link, parent) else {
                    return;
                };
                Made::Vlan {
                    parent,
                    id: id.number(),
                }
            }
            LinkKind::Bridge { vlan_filtering } => Made::Bridge {
                vlan_filtering: *vlan_filtering,
            },
            LinkKind::Dummy => Made::Dummy,
            LinkKind::Macvlan { parent, mode } => {
                let Some(parent) = self.parent(link, parent) else {
                    return;
                };
                Made::Macvlan {
                    parent,
                    mode: *mode,
                }
            }
            LinkKind::Wireguard { .. } => Made::Wireguard,
        };
        self.plan(
            Phase::Create,
            Action::Create {
                name: link.name.to_string(),
                made,
            },
        );
    }

    /// The index of the link `link` is on, where the kernel has it as
    /// intended; where not, `link` waits for it.
    fn parent(&mut self, link: &IntendedLink, parent: &InterfaceName) -> Option<u32> {
        let found = self.usable(parent).map(|parent| parent.index);
        if found.is_none() {
            if self.gone.contains(parent.word()) {
                self.gone.insert(link.name.to_string());
            }
            self.unready(
                parent,
                format!("{} for the link {parent} it is on", link.name),
            );
        }
        found
    }

    /// The addresses to add on the links the kernel has as intended, and,
    /// when pruning, those of atomos's own to take away. An address the
    /// kernel holds already, whoever added it, is the one intended; an IPv6
    /// address it holds at another length is atomos's to replace, and
    /// another's to leave.
    fn addresses(&mut self, intended: &Intended) {
        for address in &intended.addresses {
            let Some(link) = self.usable(&address.link) else {
                self.unready(
                    &address.link,
                    format!(
                        "the address {} for its link {}",
                        address.local, address.link
                    ),
                );
                continue;
            };
            let on_link = |found: &&KernelAddress| found.link == link.index;
            let mut held = self.observed.addresses.iter().filter(on_link);
            if let Some(found) = held.clone().find(|found| found.local == address.local) {
                if found.failed {
                    self.conflicts.push(Conflict::Duplicate(*found));
                }
                continue;
            }
            let other = held.find(|found| {
                found.local.family() == Family::Ipv6
                    && found.local.address() == address.local.address()
            });
            match other {
                Some(other) if other.protocol != PROTOCOL => {
                    self.conflicts.push(Conflict::Address(*other));
                    continue;
                }
                Some(other) => self.plan(
                    Phase::Unaddress,
                    Action::DeleteAddress {
                        link: subject(link),
                        local: other.local,
                    },
                ),
                None => {}
            }
            self.plan(
                Phase::Address,
                Action::AddAddress {
                    link: subject(link),
                    local: address.local,
                },
            );
        }
        if !self.prune {
            return;
        }
        for found in &self.observed.addresses {
            let Some(link) = self.observed.indexed(found.link) else {
                continue;
            };
            let intended_here = intended
                .addresses
                .iter()
                .any(|address| address.link.word() == link.name && address.local == found.local);
            // A learnt network's last lease, kept until it is known.
            let held = intended
                .held
                .iter()
                .any(|held| held.link.word() == link.name);
            if found.protocol == PROTOCOL && !intended_here && !held {
                self.plan(
                    Phase::Unaddress,
                    Action::DeleteAddress {
                        link: subject(link),
                        local: found.local,
                    },
                );
            }
        }
    }

    /// The routes to add; those of atomos's own to take away -- one under
    /// the key of an intended route that differs from it at once, any other
    /// when pruning; and those another made under an intended route's key.
    fn routes(&mut self, intended: &Intended) {
        let mut kept: Vec<KernelRoute> = Vec::new();
        let mut deferred: Vec<&IntendedRoute> = Vec::new();
        for route in &intended.routes {
            let Some(declared) = intended.links.iter().find(|link| link.name == route.link) else {
                // A session's link, which its engine makes.
                self.absent.push(format!(
                    "the route to {} for the session link {}",
                    route.destination, route.link
                ));
                deferred.push(route);
                continue;
            };
            let found = self.usable(&route.link);
            // A route by a link whose `IFF_UP` is another writer's -- a
            // `WireGuard` link, brought up by the writer of its keys and
            // peers (M21.10) -- waits for that writer, and is no wait of
            // this reconciler's.
            if declared.up.is_none() && !found.is_some_and(|link| link.up) {
                deferred.push(route);
                continue;
            }
            // One by a link that is not up yet waits: the kernel would
            // refuse it (`ENETDOWN`).
            let Some(link) = found.filter(|link| link.up) else {
                self.unready(
                    &route.link,
                    format!(
                        "the route to {} for its link {}",
                        route.destination, route.link
                    ),
                );
                continue;
            };
            if let Some(found) = self
                .observed
                .routes
                .iter()
                .find(|found| is_route(found, route, link))
            {
                kept.push(*found);
                continue;
            }
            let held = self
                .observed
                .routes
                .iter()
                .find(|found| same_key(found, route));
            if let Some(other) = held.filter(|found| found.protocol != PROTOCOL) {
                self.conflicts.push(Conflict::Route(*other));
                continue;
            }
            let wanted = KernelRoute {
                table: route.table,
                destination: route.destination,
                gateway: route.gateway,
                link: Some(link.index),
                metric: route.metric,
                protocol: PROTOCOL,
                kind: UNICAST,
            };
            // One of atomos's own under the key, by another router or link
            // or of another type, is replaced in one write: the table holds
            // the old route or the new at every moment.
            if let Some(old) = held {
                kept.push(*old);
                self.plan(Phase::Route, Action::ReplaceRoute(wanted, subject(link)));
                continue;
            }
            self.plan(Phase::Route, Action::AddRoute(wanted, subject(link)));
        }
        for found in &self.observed.routes {
            if found.protocol != PROTOCOL || kept.contains(found) {
                continue;
            }
            // A route of atomos's under the key of one that waits for
            // another writer is left for when it is there.
            if deferred.iter().any(|route| same_key(found, route)) {
                continue;
            }
            if self.prune && !self.held_route(found, intended) {
                self.plan(Phase::Unroute, Action::DeleteRoute(*found));
            }
        }
    }

    /// Whether `found` is a route of a learnt network's last lease, kept
    /// until the lease is known: in its table, by its link.
    fn held_route(&self, found: &KernelRoute, intended: &Intended) -> bool {
        let link = found
            .link
            .and_then(|index| self.observed.indexed(index))
            .map(|link| link.name.as_str());
        intended
            .held
            .iter()
            .any(|held| held.table == found.table && link == Some(held.link.word()))
    }

    /// The rules to add, those of atomos's own to take away when pruning,
    /// and those another made like an intended one.
    fn rules(&mut self, intended: &Intended) {
        let observed = self.observed;
        for rule in &intended.rules {
            match marked(observed).find(|found| is_rule(found, rule)) {
                Some(found) if found.protocol == PROTOCOL => {}
                Some(found) => self.conflicts.push(Conflict::Rule(*found)),
                None => self.plan(
                    Phase::Route,
                    Action::AddRule(KernelRule {
                        family: rule.family,
                        priority: rule.priority,
                        table: rule.table,
                        mark: rule.mark,
                        suppress_prefix_length: rule.suppress_prefix_length,
                        protocol: PROTOCOL,
                    }),
                ),
            }
        }
        if self.prune {
            for found in marked(observed) {
                // A rule that asks a learnt network's table is kept with
                // the routes of its last lease.
                let held = intended.held.iter().any(|held| held.table == found.table);
                if found.protocol == PROTOCOL
                    && !held
                    && !intended.rules.iter().any(|rule| is_rule(found, rule))
                {
                    self.plan(Phase::Unroute, Action::DeleteRule(*found));
                }
            }
        }
    }
}

/// Whether a route the kernel has is under an intended route's key: the
/// kernel holds one route of a table, destination and metric.
fn same_key(found: &KernelRoute, route: &IntendedRoute) -> bool {
    found.table == route.table
        && found.destination == route.destination
        && found.metric == route.metric
}

/// Whether a route the kernel has is the one intended.
fn is_route(found: &KernelRoute, route: &IntendedRoute, link: &KernelLink) -> bool {
    same_key(found, route)
        && found.gateway == route.gateway
        && found.link == Some(link.index)
        && found.kind == UNICAST
}

/// The rules the kernel holds of the kind the Network Manager writes: those
/// that ask a table by a whole mark at most. A rule that selects by more,
/// or does other than ask a table, is none the Network Manager makes, takes
/// away or is in conflict with; the kernel holds it beside one of atomos's
/// at the same priority.
fn marked(observed: &Observed) -> impl Iterator<Item = &KernelRule> {
    observed.rules.iter().filter_map(|rule| match rule {
        ObservedRule::Marked(rule) => Some(rule),
        ObservedRule::Wider(_) => None,
    })
}

/// Whether a rule the kernel has is the one intended.
fn is_rule(found: &KernelRule, rule: &IntendedRule) -> bool {
    found.family == rule.family
        && found.priority == rule.priority
        && found.table == rule.table
        && found.mark == rule.mark
        && found.suppress_prefix_length == rule.suppress_prefix_length
}

/// The writes that bring what the kernel has towards what is intended, in
/// the order of their phases; what cannot be brought there; and what waits.
/// `prune` says whether what atomos made and no longer intends is taken
/// away.
#[must_use]
pub fn compare(intended: &Intended, observed: &Observed, prune: bool) -> Comparison {
    let mut round = Round {
        observed,
        prune,
        contained: intended.contained,
        usable: BTreeSet::new(),
        gone: BTreeSet::new(),
        planned: Vec::new(),
        conflicts: Vec::new(),
        waiting: Vec::new(),
        absent: Vec::new(),
        missing: Vec::new(),
        holdings: Vec::new(),
    };
    // Each link after the links it is on or in: a member's master, a VLAN
    // device's parent, is known usable or not when the member is compared.
    for link in &intended.links {
        round.link(link);
    }
    round.addresses(intended);
    round.routes(intended);
    round.rules(intended);
    // A stable sort: within a phase, the order the links were compared in.
    round.planned.sort_by_key(|(phase, _)| *phase);
    Comparison {
        actions: round
            .planned
            .into_iter()
            .map(|(_, action)| action)
            .collect(),
        conflicts: round.conflicts,
        waiting: round.waiting,
        absent: round.absent,
        missing: round.missing,
        holdings: round.holdings,
    }
}

/// How many rounds one pass makes at most. A plan converges in as many
/// rounds as its deepest stack of links is high, plus one to add routes
/// on links brought up and one to prune -- six for a VLAN on a bond of
/// cards; more is a kernel that takes writes and does not hold them.
const ROUNDS: usize = 16;

/// What one pass did.
#[derive(Debug, Default)]
pub struct Pass {
    /// The writes the kernel took, in order.
    pub applied: Vec<Action>,
    /// The writes it refused, each with why.
    pub failed: Vec<(Action, Error)>,
    /// What cannot be made as intended, at the pass's last look.
    pub conflicts: Vec<Conflict>,
    /// What waits, at the pass's last look.
    pub waiting: Vec<String>,
    /// What is not there to be written, at the pass's last look.
    pub absent: Vec<String>,
    /// The cards the hardware has not brought, at the pass's last look.
    pub missing: Vec<Missing>,
    /// Whether the kernel has everything intended that is there to have:
    /// nothing left to write, nothing refused, nothing in conflict, nothing
    /// waiting.
    pub converged: bool,
    /// What the kernel had at the pass's last look.
    pub observed: Observed,
}

/// The reconciler's state between passes.
#[derive(Debug, Default)]
pub struct Reconciler {
    /// Whether a pass has converged since the start: only then is what
    /// atomos made and no longer intends taken away.
    adopted: bool,
}

impl Reconciler {
    /// A reconciler that has made no pass: it adopts what the kernel has.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a pass has converged since the start.
    #[must_use]
    pub fn adopted(&self) -> bool {
        self.adopted
    }

    /// One pass: rounds of reading, comparing and writing, until a round
    /// has nothing to write or writes nothing.
    ///
    /// # Errors
    ///
    /// Where the kernel could not be read.
    pub fn pass(&mut self, kernel: &mut dyn Kernel, intended: &Intended) -> Result<Pass, Error> {
        let mut pass = Pass::default();
        let mut blocked: BTreeSet<String> = BTreeSet::new();
        // The writes taking something away the kernel answered were done
        // already: each is looked for again.
        let mut gone: Vec<Action> = Vec::new();
        for _ in 0..ROUNDS {
            let observed = kernel.observe()?;
            let comparison = compare(intended, &observed, self.adopted);
            pass.observed = observed;
            let settled = comparison.settled();
            pass.conflicts = comparison.conflicts;
            pass.waiting = comparison.waiting;
            pass.absent = comparison.absent;
            pass.missing = comparison.missing;
            let mut wrote = false;
            let mut left = false;
            for action in comparison.actions {
                // A write the kernel refused is not asked again in the same
                // pass, nor any other about its link.
                let refused = pass.failed.iter().any(|(failed, _)| *failed == action);
                if refused || action.subject().is_some_and(|name| blocked.contains(name)) {
                    left = true;
                    continue;
                }
                match kernel.apply(&action) {
                    Ok(()) => {
                        wrote = true;
                        pass.applied.push(action);
                    }
                    // What was to go and is gone already -- taken with its
                    // link, or by the kernel between the read and the write
                    // -- is as good as taken away, once a look again finds
                    // it gone: one the kernel lists still, after it answered
                    // it is not there, is refused.
                    Err(error)
                        if action.takes_away() && error.gone() && !gone.contains(&action) =>
                    {
                        wrote = true;
                        gone.push(action);
                    }
                    Err(error) => {
                        left = true;
                        blocked.extend(action.subject().map(str::to_owned));
                        pass.failed.push((action, error));
                    }
                }
            }
            if wrote {
                continue;
            }
            pass.converged = !left && pass.failed.is_empty() && settled;
            // Once everything intended is there, what atomos made and no
            // longer intends may go: a further round, pruning.
            if pass.converged && !self.adopted {
                self.adopted = true;
                continue;
            }
            return Ok(pass);
        }
        // A kernel that takes every write and never holds what it took: the
        // pass is given up unconverged, and the next one looks again.
        pass.converged = false;
        Ok(pass)
    }
}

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
//! then links made administratively down (T2), what protects them and
//! their membership (T3) -- each link's IPv4 settings and offloads, the
//! regulatory domain and the radios' soft blocks, a bridge's filtering by
//! VLAN, and once a port is a bridge's member its flags and its VLANs and
//! the bridge's own --, their addresses (T4),
//! up (T5), and their routes and rules (T6). A write that fails blocks
//! every later write about the same link for the rest of the pass -- above
//! all its `IFF_UP`: a link whose settings, membership or address could not
//! be written is never brought up on the strength of a plan the kernel
//! refused.
//!
//! Beside the links, every kind of object is compared by one walk (the
//! module `objects`): addresses, routes, rules, settings, offloads, the
//! regulatory domain, the radios, and a bridge's filtering, ports and
//! VLANs, each kind saying only how it is found and written.
//!
//! Five rules no pass breaks:
//!
//! - **What the kernel held as planned is never written back** (the
//!   owner's decisions D-20261223-0423-2 and D-20261223-0659-5,
//!   [`crate::departure`]): once an object is held, a difference another
//!   made is a departure, said and left as it is until the service starts
//!   again -- written again only as another object, a new intent or a new
//!   kernel object; and what the kernel takes from a link set down, its
//!   routes and IPv6 addresses, once the kernel announced the down and a
//!   pass finds the link up again ([`Reconciler::heard`]), but for what
//!   had departed before the down.
//! - **A declared link is never deleted or made again** (O1): one the
//!   kernel has under its name, of another kind, is a conflict -- a
//!   departure where the link was held --, said and left as it is.
//! - **What is not atomos's is never touched** (O6): a route, rule or
//!   address is taken away only where it carries
//!   [`PROTOCOL`](crate::kernel::PROTOCOL), and a link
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

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_ip_address::Family;
use atomos_netlink::route::{
    Congestion, KernelAddress, KernelKind, KernelLink, KernelRoute, KernelRule, Observed,
};
use atomos_network_plan::{Card, Country, InterfaceName, LinkKind};

use crate::departure::{
    Departed, Departure, Ended, Ending, Held, Incarnation, Planned, Record, Waiting,
};
use crate::intended::{Intended, IntendedLink, IntendedRoute, Offload};
use crate::kernel::{Action, Addressed, Devices, Kernel, Made, Subject, Worded};
use crate::netlink::Error;
use crate::wifi::rfkill;
use objects::{Look, Object, Place, Pruned};

mod objects;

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
    /// T3, first: what is set before a link carries frames -- its IPv4
    /// settings and its offloads, a bond's cards' before the bond takes
    /// them -- and before a radio is up, the regulatory domain and the
    /// radios' soft blocks.
    Configure,
    /// T3, then: the membership of bonds and bridges.
    Protect,
    /// T3, last: what exists only on a member -- a bridge's port's flags
    /// and VLANs, and the bridge's own VLANs -- before it is up.
    Port,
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

/// A conflict in words, without the addresses it names ([`Worded`]).
impl fmt::Display for Conflict {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.worded(formatter, false)
    }
}

/// A conflict in words: with the addresses it names where whole, which
/// the journal says in fields otherwise ([`Conflict::addressed`]).
impl Worded for Conflict {
    fn worded(
        &self,
        formatter: &mut fmt::Formatter<'_>,
        addressed: bool,
    ) -> Result<(), fmt::Error> {
        match self {
            Self::Route(route) if !addressed => write!(
                formatter,
                "a route in table {} of metric {} is intended, and another made one under the \
                 same key (protocol {}); it is left as it is",
                route.table, route.metric, route.protocol
            ),
            Self::Address(address) if !addressed => write!(
                formatter,
                "an address is intended at another length on the link of index {}, which holds \
                 it as another added it (protocol {}); it is left as it is",
                address.link, address.protocol
            ),
            Self::Duplicate(address) if !addressed => write!(
                formatter,
                "an address on the link of index {} is held by another node of its network too, \
                 as duplicate address detection found, and is not used; it is left as it is",
                address.link
            ),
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

impl Conflict {
    /// The addresses the conflict names, which the journal says in fields
    /// of their own: an address's, or a route's destination and router.
    #[must_use]
    pub const fn addressed(&self) -> Addressed {
        match self {
            Self::Address(address) | Self::Duplicate(address) => Addressed {
                local: Some(address.local),
                destination: None,
                gateway: None,
            },
            Self::Route(route) => Addressed {
                local: None,
                destination: Some(route.destination),
                gateway: route.gateway,
            },
            Self::Kind { .. } | Self::Rule(_) => Addressed {
                local: None,
                destination: None,
                gateway: None,
            },
        }
    }
}

/// What the kernel cannot hold as the plan has it, and is not written
/// for: said once, keeping nothing from being ready.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// An offload a link's driver cannot change, or keeps as it is though
    /// asked: written no more, never in a loop.
    Offload {
        /// The link.
        link: String,
        /// The offload.
        offload: Offload,
        /// Whether it is to be on.
        on: bool,
        /// Whether the driver says it can change it -- and kept it all the
        /// same.
        changeable: bool,
    },
    /// The regulatory domain the service asked for, which the kernel does
    /// not hold: its regulatory core takes a country in its own time, and
    /// one its database lacks, never.
    Country {
        /// What was asked.
        asked: Country,
        /// What the kernel holds.
        holds: String,
    },
    /// The radios of a kind -- every radio, for [`rfkill::Kind::All`] --
    /// whose soft block stays apart from what was asked of their switches:
    /// a driver that refused it. Asked no more.
    Radios {
        /// The kind.
        kind: rfkill::Kind,
        /// Whether they are to be blocked.
        blocked: bool,
    },
    /// No country the plan names, on a machine with the kernel's wireless
    /// core: the kernel's regulatory domain is left as it is.
    Uncountried {
        /// What the kernel holds.
        holds: String,
    },
    /// A TCP congestion control the kernel refused on a route -- it has
    /// not loaded the module and could not load it -- told apart from any
    /// other refusal by its errno (`EINVAL`) and by the same route then
    /// taken without it: every route that names it is written with the
    /// kernel's default for the rest of the run, so that a way out keeps
    /// its default route (REQ-NET-811).
    Congestion {
        /// The congestion control.
        control: Congestion,
        /// What the kernel said as it refused it.
        why: String,
    },
}

impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let switched = |on: bool| if on { "on" } else { "off" };
        match self {
            Self::Offload {
                link,
                offload,
                on,
                changeable: false,
            } => write!(
                formatter,
                "the driver of {link} cannot turn the offload {offload} {}, and it is left {}",
                switched(*on),
                switched(!*on)
            ),
            Self::Offload {
                link,
                offload,
                on,
                changeable: true,
            } => write!(
                formatter,
                "the driver of {link} keeps the offload {offload} {} though it was asked to turn \
                 it {}: it is not asked again",
                switched(!*on),
                switched(*on)
            ),
            Self::Country { asked, holds } => write!(
                formatter,
                "the kernel was asked for the regulatory domain of {asked}, and holds {holds} \
                 so far: it is not asked again while the plan names it"
            ),
            Self::Radios { kind, blocked } => {
                let radios = if *kind == rfkill::Kind::All {
                    "every radio".to_owned()
                } else {
                    format!("the {kind} radios")
                };
                write!(
                    formatter,
                    "the soft block of {radios} stays {} though it was asked {}: it is not asked \
                     again",
                    switched(!*blocked),
                    switched(*blocked)
                )
            }
            Self::Uncountried { holds } => write!(
                formatter,
                "the plan names no country: the kernel's regulatory domain, {holds}, is left as \
                 it is (00 is the world's, the most restrictive)"
            ),
            Self::Congestion { control, why } => write!(
                formatter,
                "the kernel refuses the congestion control {control} on a route ({why}): the \
                 routes that name it are written with the kernel's default instead"
            ),
        }
    }
}

/// A card the plan declares that the kernel has no link of by its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing {
    /// Its name.
    pub name: InterfaceName,
    /// Whether it carries a network the machine serves.
    pub served: bool,
    /// Its identity, which the hardware's enumeration judges it by
    /// ([`crate::enumeration::judged`]).
    pub card: Card,
    /// The name of the kernel's link that has its permanent address, where
    /// one has: the card, not yet named as the plan names it.
    pub renamed: Option<String>,
}

/// What one comparison found to write, in the order to write it, what it
/// cannot make, and what it waits for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Comparison {
    /// The writes.
    pub actions: Vec<Action>,
    /// The conflicts.
    pub conflicts: Vec<Conflict>,
    /// What is intended and cannot be written yet: a link on or in one the
    /// kernel does not have as intended, and what is on such a link.
    pub waiting: Vec<Waiting>,
    /// What waits for a link another changed -- or for a link that waits
    /// for one --, with the departed link it rests on: no wait of the
    /// reconciler's, but its departure's.
    pub taken: Vec<(InterfaceName, Waiting)>,
    /// What the kernel held as planned and another changed since: never
    /// written.
    pub departed: Vec<Departed>,
    /// What the kernel holds as planned, and on which kernel object.
    pub holds: Vec<(Planned, Incarnation)>,
    /// What is intended and is not there to be written, in words: what is
    /// on a card the hardware has not brought, and a route by a session's
    /// link, which its engine makes (research section 4.13, O2: the plan
    /// is held whole without them).
    pub absent: Vec<String>,
    /// The cards the hardware has not brought.
    pub missing: Vec<Missing>,
    /// How the kernel holds each link of the plan, in the plan's order.
    pub holdings: Vec<Holding>,
    /// What the kernel cannot hold as planned, and is not written for.
    pub findings: Vec<Finding>,
    /// The objects of a kind the kernel may take in without holding whose
    /// writes are among the actions: each asked once while it is intended
    /// ([`Asked`]).
    pub asked: Vec<Planned>,
}

/// The objects of the plan the reconciler asked of the kernel in this run
/// of the service, of the kinds the kernel may take in without holding --
/// the regulatory domain, which its regulatory core takes in its own time,
/// and a kind of radio's soft block, which a driver may refuse though it
/// took the write: each asked once while it is intended, then said as a
/// finding where the kernel does not hold it. An intent that changes is
/// another object, and asked again; one the plan no longer holds is
/// forgotten.
pub type Asked = BTreeSet<Planned>;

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
        // `veth` is no card: a container's own wire under a card's name. A
        // wireless card is a wireless driver's. A bridge's filtering by
        // VLAN is set on it, never a reason to make it again
        // ([`objects::Filtering`]).
        (LinkKind::Ethernet { .. }, KernelKind::Device)
        | (LinkKind::Wireless { .. }, KernelKind::Wireless)
        | (LinkKind::Dummy, KernelKind::Dummy)
        | (LinkKind::Wireguard { .. }, KernelKind::Wireguard)
        | (LinkKind::Bridge { .. }, KernelKind::Bridge { .. }) => true,
        (LinkKind::Bond { mode }, KernelKind::Bond { mode: found }) => {
            found.is_none_or(|found| found == *mode)
        }
        (LinkKind::Vlan { parent, id }, KernelKind::Vlan { id: found }) => {
            *found == id.number() && parent_is(parent)
        }
        (LinkKind::Macvlan { parent, mode }, KernelKind::Macvlan { mode: found }) => {
            found.is_none_or(|found| found == *mode) && parent_is(parent)
        }
        (LinkKind::Ethernet { .. }, KernelKind::Veth) => contained,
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
    /// Held as declared once, and changed since by another -- or taken
    /// away -- in this run of the service: left as it is.
    Departed,
}

/// The link a write is about.
fn subject(link: &KernelLink) -> Subject {
    Subject {
        index: link.index,
        name: link.name.clone(),
    }
}

/// The object a write is to make as planned, the kernel object it is on
/// now, and the link it rests on.
struct Target {
    planned: Planned,
    incarnation: Incarnation,
    on: Option<InterfaceName>,
}

/// One comparison, being made.
struct Round<'a> {
    observed: &'a Observed,
    devices: &'a Devices,
    prune: bool,
    contained: bool,
    /// What the kernel has held as planned in this run of the service.
    held: &'a Held,
    /// What the reconciler asked of the kernel in this run, once each.
    asked: &'a Asked,
    /// What this comparison asks once.
    asking: Vec<Planned>,
    /// The links the kernel has as intended, by name: what the later
    /// phases may write about.
    usable: BTreeSet<&'a str>,
    /// The links of the plan the hardware has not brought, and those on
    /// them, by name.
    gone: BTreeSet<String>,
    planned: Vec<(Phase, Action)>,
    conflicts: Vec<Conflict>,
    waiting: Vec<Waiting>,
    absent: Vec<String>,
    missing: Vec<Missing>,
    holdings: Vec<Holding>,
    departed: Vec<Departed>,
    holds: Vec<(Planned, Incarnation)>,
    findings: Vec<Finding>,
    /// The routes that wait for another writer -- a session's engine, the
    /// writer of a `WireGuard` link's keys --: what is under their keys is
    /// left for when it is there.
    deferred: Vec<IntendedRoute>,
}

impl<'a> Round<'a> {
    /// `action` planned in `phase`, once.
    fn plan(&mut self, phase: Phase, action: Action) {
        if !self.planned.iter().any(|(_, planned)| *planned == action) {
            self.planned.push((phase, action));
        }
    }

    /// Whether the kernel held `target`'s object as planned on the kernel
    /// object it is on now: then what differs, `departure`, is another's
    /// change, recorded as departed in place of a write.
    fn departs(&mut self, target: &Target, departure: Departure) -> bool {
        let Some(held) = self
            .held
            .get(&target.planned)
            .filter(|held| held.holds(target.incarnation))
        else {
            return false;
        };
        self.departed.push(Departed {
            planned: target.planned.clone(),
            incarnation: *held,
            on: target.on.clone(),
            departure,
        });
        true
    }

    /// `conflict`, where `target`'s object was not held as planned before;
    /// where it was, a departure: `departure`, as another made it.
    fn conflict(&mut self, conflict: Conflict, target: &Target, departure: Departure) {
        if !self.departs(target, departure) {
            self.conflicts.push(conflict);
        }
    }

    /// Every object of the kind `K` of `intended`: held where the kernel has
    /// it as planned, a conflict or a departure where it has another's, a
    /// departure or written over where it differs, a departure or made where
    /// it has nothing -- a departure wherever the kernel held it as planned
    /// before on the kernel object it is on now. The kernel's objects found
    /// of atomos's own, which pruning keeps.
    fn walk<K: Object>(&mut self, intended: &Intended) -> Vec<K::Found> {
        let mut kept = Vec::new();
        for wanted in K::wanted(intended) {
            let link = match K::place(self, intended, wanted) {
                Place::On(link) => Some(link),
                Place::Nowhere => None,
                Place::Passed => continue,
            };
            let target = Target {
                planned: K::planned(wanted),
                incarnation: Incarnation {
                    link: link.map(|link| link.index),
                    parent: None,
                    master: link.and_then(K::master),
                },
                on: K::on(wanted).cloned(),
            };
            match K::look(self, wanted, link) {
                Look::Exact(found) => {
                    kept.extend(found);
                    self.holds.push((target.planned, target.incarnation));
                }
                Look::Duplicate(conflict) => self.conflicts.push(conflict),
                Look::Conflict(conflict, departure) => self.conflict(conflict, &target, departure),
                Look::Differs {
                    departure,
                    writes,
                    found,
                } => {
                    kept.extend(found);
                    if !self.departs(&target, departure) {
                        if K::ONCE {
                            self.asking.push(target.planned.clone());
                        }
                        for (phase, action) in writes {
                            self.plan(phase, action);
                        }
                    }
                }
                Look::Absent => {
                    if !self.departs(&target, Departure::Gone)
                        && let Some((phase, action)) = K::made(wanted, link)
                    {
                        self.plan(phase, action);
                    }
                }
                // Where the kernel held it, another's change; else what the
                // kernel cannot hold.
                Look::Finding(finding, departure) => {
                    if !self.departs(&target, departure) {
                        self.findings.push(finding);
                    }
                }
                Look::Vacant => {}
            }
        }
        kept
    }

    /// When pruning, every object of the kind `K` of atomos's own that the
    /// walk did not keep, and its kind does not spare, taken away.
    fn prune<K: Pruned>(&mut self, intended: &Intended, kept: &[K::Found]) {
        if !self.prune {
            return;
        }
        let taken: Vec<(Phase, Action)> = K::own(self.observed)
            .into_iter()
            .filter(|found| !kept.contains(found) && !K::spared(self, intended, found))
            .filter_map(|found| K::taken(self, found))
            .collect();
        for (phase, action) in taken {
            self.plan(phase, action);
        }
    }

    /// Where `planned`, on `link`, which the kernel does not have as
    /// intended, is said: absent, where the link is not there to have --
    /// in the journal's words, which name no address
    /// ([`crate::kernel::Addressed`]) --; waiting, where it is.
    fn unready(&mut self, link: &InterfaceName, planned: Planned, words: String) {
        let waiting = Waiting {
            on: link.clone(),
            planned,
            words,
        };
        if self.gone.contains(link.word()) {
            self.absent.push(waiting.to_string());
        } else {
            self.waiting.push(waiting);
        }
    }

    /// The link of this name, where the kernel has it as intended.
    fn usable(&self, name: &InterfaceName) -> Option<&'a KernelLink> {
        self.observed
            .link(name.word())
            .filter(|link| self.usable.contains(link.name.as_str()))
    }

    /// One link: made where the kernel does not have it, put in its master,
    /// and brought up or down -- or, where the kernel held it as declared
    /// and another changed it since, its departure recorded.
    fn link(&mut self, link: &IntendedLink) {
        let planned = Planned::of_link(link);
        let on = link.master.clone().or_else(|| link.parent().cloned());
        let master = link
            .master
            .as_ref()
            .map(|master| (master, self.usable(master)));
        // The master it is to be in, where the kernel has it: a bond made
        // anew is another, and its members are written into it.
        let in_master = master.and_then(|(_, found)| found).map(|found| found.index);
        let Some(found) = self.observed.link(link.name.word()) else {
            let holding = self.made(link, planned, on, in_master);
            self.holdings.push(holding);
            return;
        };
        if !same_kind(link, found, self.observed, self.contained) {
            // One held as declared and made again by another, of another
            // kind or on another link, is another's change of it.
            let parent = link
                .parent()
                .and_then(|parent| self.usable(parent))
                .map(|parent| parent.index);
            let gone = Target {
                planned,
                incarnation: Incarnation {
                    link: None,
                    parent,
                    master: in_master,
                },
                on,
            };
            if self.departs(&gone, Departure::Remade(found.kind.clone())) {
                self.holdings.push(Holding::Departed);
            } else {
                self.holdings.push(Holding::Conflict);
                self.conflicts.push(Conflict::Kind {
                    name: found.name.clone(),
                    found: found.kind.clone(),
                });
            }
            return;
        }
        let target = Target {
            planned,
            incarnation: Incarnation {
                link: Some(found.index),
                parent: found.parent,
                master: in_master,
            },
            on,
        };
        let (before, departed) = (self.planned.len(), self.departed.len());
        self.usable.insert(found.name.as_str());
        // Whether the link is where it is to be -- in its master, or in
        // none -- and whether it is to join one now.
        let (placed, joining) = self.placed(link, found, &target, master);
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
            let until = link.master.clone().filter(|_| !up && !placed);
            if !self.departs(&target, Departure::State { up, until }) {
                self.plan(
                    if up { Phase::Up } else { Phase::Down },
                    Action::SetUp {
                        link: subject(found),
                        up,
                    },
                );
            }
        }
        // As declared where nothing of it is still to be written; departed
        // where what is not is another's change.
        let holding = if self.departed.len() > departed {
            Holding::Departed
        } else if placed && self.planned.len() == before {
            self.holds.push((target.planned, target.incarnation));
            Holding::Held
        } else {
            Holding::Settling
        };
        self.holdings.push(holding);
    }

    /// Whether `link`, which the kernel has as `found`, is where it is to
    /// be -- in its `master`, where the kernel has that, or in none -- and
    /// whether it is to join one now: its membership written, or, where the
    /// kernel held it as declared, another's change of it recorded.
    fn placed(
        &mut self,
        link: &IntendedLink,
        found: &KernelLink,
        target: &Target,
        master: Option<(&InterfaceName, Option<&KernelLink>)>,
    ) -> (bool, bool) {
        let member = |index: Option<u32>| {
            index
                .and_then(|index| self.observed.indexed(index))
                .map(|master| master.name.clone())
        };
        let in_master = member(found.master);
        match master {
            Some((master, None)) => {
                self.waiting.push(Waiting {
                    on: master.clone(),
                    planned: target.planned.clone(),
                    words: format!("{} for its master {master}", link.name),
                });
                (false, false)
            }
            // One another took out of its master is left where it is, and
            // as it is: it joins nothing, so it is brought down for nothing.
            Some((_, Some(master))) if found.master != Some(master.index) => {
                let departure = Departure::Membership {
                    wanted: Some(master.name.clone()),
                    found: in_master,
                };
                if self.departs(target, departure) {
                    (true, false)
                } else {
                    self.plan(
                        Phase::Protect,
                        Action::Enslave {
                            link: subject(found),
                            master: Some(subject(master)),
                        },
                    );
                    (true, true)
                }
            }
            None if found.master.is_some() => {
                let departure = Departure::Membership {
                    wanted: None,
                    found: in_master,
                };
                if !self.departs(target, departure) {
                    self.plan(
                        Phase::Protect,
                        Action::Enslave {
                            link: subject(found),
                            master: None,
                        },
                    );
                }
                (true, false)
            }
            Some((_, Some(_))) | None => (true, false),
        }
    }

    /// A link the kernel does not have: made, down, but for a card, which
    /// the hardware brings, a link whose parent is not there as intended
    /// yet, which waits, and one the kernel held as declared before, which
    /// another took away. How the kernel holds it.
    fn made(
        &mut self,
        link: &IntendedLink,
        planned: Planned,
        on: Option<InterfaceName>,
        master: Option<u32>,
    ) -> Holding {
        let made = match &link.kind {
            LinkKind::Ethernet { card } | LinkKind::Wireless { card } => {
                self.gone.insert(link.name.to_string());
                let renamed = match card {
                    Card::PermanentAddress(address) => self
                        .observed
                        .links
                        .iter()
                        .find(|found| {
                            matches!(found.kind, KernelKind::Device | KernelKind::Wireless)
                                && found.permanent_address.as_deref()
                                    == Some(address.octets().as_slice())
                        })
                        .map(|found| found.name.clone()),
                    Card::Path(_) => None,
                };
                self.missing.push(Missing {
                    name: link.name.clone(),
                    served: link.served,
                    card: card.clone(),
                    renamed,
                });
                return Holding::Missing;
            }
            LinkKind::Bond { mode } => Made::Bond { mode: *mode },
            LinkKind::Vlan { parent, id } => {
                let Some(parent) = self.parent(link, parent) else {
                    return Holding::Absent;
                };
                Made::Vlan {
                    parent,
                    id: id.number(),
                }
            }
            LinkKind::Bridge {
                vlan_filtering,
                link_local_learning,
                ..
            } => Made::Bridge {
                vlan_filtering: *vlan_filtering,
                link_local_learning: *link_local_learning,
            },
            LinkKind::Dummy => Made::Dummy,
            LinkKind::Macvlan { parent, mode } => {
                let Some(parent) = self.parent(link, parent) else {
                    return Holding::Absent;
                };
                Made::Macvlan {
                    parent,
                    mode: *mode,
                }
            }
            LinkKind::Wireguard { .. } => Made::Wireguard,
        };
        let parent = match made {
            Made::Vlan { parent, .. } | Made::Macvlan { parent, .. } => Some(parent),
            Made::Bond { .. } | Made::Bridge { .. } | Made::Dummy | Made::Wireguard => None,
        };
        let target = Target {
            planned,
            incarnation: Incarnation {
                link: None,
                parent,
                master,
            },
            on,
        };
        if self.departs(&target, Departure::Gone) {
            return Holding::Departed;
        }
        self.plan(
            Phase::Create,
            Action::Create {
                name: link.name.to_string(),
                made,
            },
        );
        Holding::Absent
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
                Planned::of_link(link),
                format!("{} for the link {parent} it is on", link.name),
            );
        }
        found
    }
}

/// The writes that bring what the kernel has -- `observed`, and `devices`
/// beside it -- towards what is intended, in the order of their phases;
/// what cannot be brought there; what waits; what another changed of what
/// the kernel `held` as planned, which is never written; and what the
/// kernel cannot hold as planned. `prune` says whether what atomos made and
/// no longer intends is taken away; what was `asked` once is not asked
/// again.
#[must_use]
pub fn compare(
    intended: &Intended,
    observed: &Observed,
    devices: &Devices,
    prune: bool,
    (held, asked): (&Held, &Asked),
) -> Comparison {
    let mut round = Round {
        observed,
        devices,
        prune,
        contained: intended.contained,
        held,
        asked,
        asking: Vec::new(),
        usable: BTreeSet::new(),
        gone: BTreeSet::new(),
        planned: Vec::new(),
        conflicts: Vec::new(),
        waiting: Vec::new(),
        absent: Vec::new(),
        missing: Vec::new(),
        holdings: Vec::new(),
        departed: Vec::new(),
        holds: Vec::new(),
        findings: Vec::new(),
        deferred: Vec::new(),
    };
    // Each link after the links it is on or in: a member's master, a VLAN
    // device's parent, is known usable or not when the member is compared.
    for link in &intended.links {
        round.link(link);
    }
    let addresses = round.walk::<objects::Addresses>(intended);
    round.prune::<objects::Addresses>(intended, &addresses);
    let routes = round.walk::<objects::Routes>(intended);
    round.prune::<objects::Routes>(intended, &routes);
    let rules = round.walk::<objects::Rules>(intended);
    round.prune::<objects::Rules>(intended, &rules);
    round.walk::<objects::Settings>(intended);
    round.walk::<objects::Offloads>(intended);
    round.walk::<objects::Filtering>(intended);
    round.walk::<objects::Ports>(intended);
    round.walk::<objects::Tables>(intended);
    round.walk::<objects::Regulatory>(intended);
    round.walk::<objects::Radios>(intended);
    // The kernel's own regulatory domain, where the plan names no country:
    // said, never written.
    if intended.country.is_none()
        && !intended.contained
        && let Some(regulatory) = &devices.regulatory
    {
        round.findings.push(Finding::Uncountried {
            holds: regulatory.country.clone(),
        });
    }
    // A stable sort: within a phase, the order the links were compared in.
    round.planned.sort_by_key(|(phase, _)| *phase);
    let (waiting, taken) = taken(round.waiting, &round.departed);
    Comparison {
        actions: round
            .planned
            .into_iter()
            .map(|(_, action)| action)
            .collect(),
        conflicts: round.conflicts,
        waiting,
        taken,
        departed: round.departed,
        holds: round.holds,
        absent: round.absent,
        missing: round.missing,
        holdings: round.holdings,
        findings: round.findings,
        asked: round.asking,
    }
}

/// `waiting` parted into what waits for the reconciler and what waits for a
/// link of `departed` -- or for a link that waits for one, as a VLAN device
/// waits for a bond taken away --, each with the departed link it rests on.
fn taken(
    mut waiting: Vec<Waiting>,
    departed: &[Departed],
) -> (Vec<Waiting>, Vec<(InterfaceName, Waiting)>) {
    let mut resting: BTreeMap<InterfaceName, InterfaceName> = departed
        .iter()
        .filter_map(|departed| match &departed.planned {
            Planned::Link { name, .. } => Some((name.clone(), name.clone())),
            Planned::Address(_)
            | Planned::Route(_)
            | Planned::Rule(_)
            | Planned::Setting(_)
            | Planned::Offload(_)
            | Planned::Country(_)
            | Planned::Radio(_)
            | Planned::Filtering(_)
            | Planned::Port(_)
            | Planned::Vlans(_) => None,
        })
        .collect();
    let mut taken = Vec::new();
    loop {
        let mut now = Vec::new();
        let mut rest = Vec::new();
        for waits in waiting {
            match resting.get(&waits.on) {
                Some(root) => now.push((root.clone(), waits)),
                None => rest.push(waits),
            }
        }
        waiting = rest;
        if now.is_empty() {
            return (waiting, taken);
        }
        for (root, waits) in now {
            if let Some(name) = waits.planned.link() {
                resting.insert(name.clone(), root.clone());
            }
            taken.push((root, waits));
        }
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
    pub waiting: Vec<Waiting>,
    /// What is not there to be written, at the pass's last look.
    pub absent: Vec<String>,
    /// The cards the hardware has not brought, at the pass's last look.
    pub missing: Vec<Missing>,
    /// Every departure from the plan by another's hand, at the pass's last
    /// look.
    pub departures: Vec<Record>,
    /// The departures that began in this pass.
    pub begun: Vec<Record>,
    /// The departures that ended in this pass, and how.
    pub ended: Vec<Ended>,
    /// Whether the kernel has everything intended that is there to have:
    /// nothing left to write, nothing refused, nothing in conflict, nothing
    /// waiting -- but for what another changed.
    pub converged: bool,
    /// What the kernel cannot hold as planned, at the pass's last look.
    pub findings: Vec<Finding>,
    /// What the kernel had at the pass's last look.
    pub observed: Observed,
    /// What it had of the devices beside, at the pass's last look.
    pub devices: Devices,
}

/// The reconciler's state between passes.
#[derive(Debug, Default)]
pub struct Reconciler {
    /// Whether a pass has converged since the start: only then is what
    /// atomos made and no longer intends taken away.
    adopted: bool,
    /// What the kernel has held as planned since the start, and on which
    /// kernel object: what is never written again there.
    held: Held,
    /// What it asked of the kernel once, while each is intended.
    asked: Asked,
    /// The departures from the plan by another's hand, at the last pass's
    /// last look.
    departures: Vec<Record>,
    /// The indices of the links the kernel announced administratively
    /// down, until a pass finds each up again or gone.
    down: BTreeSet<u32>,
    /// The congestion controls the kernel refused on a route, each with
    /// what it said ([`Finding::Congestion`]): named on no route again in
    /// this run.
    uncontrolled: BTreeMap<Congestion, String>,
}

impl Reconciler {
    /// A reconciler that has made no pass: it adopts what the kernel has,
    /// and writes the whole plan.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a pass has converged since the start.
    #[must_use]
    pub fn adopted(&self) -> bool {
        self.adopted
    }

    /// What the kernel has held as planned since the start, and on which
    /// kernel object.
    #[must_use]
    pub fn held(&self) -> &Held {
        &self.held
    }

    /// What it asked of the kernel once in this run, of the kinds the
    /// kernel may take in without holding, while each is intended.
    #[must_use]
    pub fn asked(&self) -> &Asked {
        &self.asked
    }

    /// The departures from the plan by another's hand, at the last pass's
    /// last look.
    #[must_use]
    pub fn departures(&self) -> &[Record] {
        &self.departures
    }

    /// The links the kernel announced administratively down, by index
    /// (an `RTM_NEWLINK` without `IFF_UP`): once a pass finds one up again,
    /// what the kernel took with its down is written again, however short
    /// the down was -- a down and an up heard before the same pass alike.
    pub fn heard(&mut self, downs: impl IntoIterator<Item = u32>) {
        self.down.extend(downs);
    }

    /// One pass: rounds of reading, comparing and writing, until a round
    /// has nothing to write or writes nothing; then what the kernel holds
    /// as planned recorded, and what another changed of it said as
    /// departures.
    ///
    /// # Errors
    ///
    /// Where the kernel could not be read: nothing is recorded.
    pub fn pass(&mut self, kernel: &mut dyn Kernel, intended: &Intended) -> Result<Pass, Error> {
        let mut pass = Pass::default();
        let mut blocked: BTreeSet<String> = BTreeSet::new();
        // The writes taking something away the kernel answered were done
        // already: each is looked for again.
        let mut gone: Vec<Action> = Vec::new();
        // What departed is judged at the pass's first look alone: what the
        // pass's own writes changed after it -- the routes the kernel takes
        // with a link's last address the pass took away -- is the pass's to
        // write again, never another's.
        let mut held = Held::new();
        for round in 0..ROUNDS {
            let observed = kernel.observe()?;
            let devices = kernel.devices(&observed)?;
            if round == 0 {
                self.risen(&observed);
                held.clone_from(&self.held);
            }
            let wanted = controlled(intended, &self.uncontrolled);
            let mut comparison = compare(
                &wanted,
                &observed,
                &devices,
                self.adopted,
                (&held, &self.asked),
            );
            // Recorded as asked before it is written: what the kernel
            // refuses or keeps is not asked again.
            self.asked.extend(std::mem::take(&mut comparison.asked));
            if round == 0 {
                held.retain(|planned, _| {
                    comparison
                        .departed
                        .iter()
                        .any(|departed| departed.planned == *planned)
                });
            }
            pass.observed = observed;
            pass.devices = devices;
            let settled = comparison.settled();
            let mut wrote = false;
            let mut left = false;
            for action in std::mem::take(&mut comparison.actions) {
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
                        // A congestion control the kernel cannot load: the
                        // same route taken without it tells it apart.
                        if let Some((control, without)) =
                            action.uncontrolled().filter(|_| error.invalid())
                            && kernel.apply(&without).is_ok()
                        {
                            wrote = true;
                            self.uncontrolled
                                .entry(control)
                                .or_insert_with(|| atomos_error::said(&error));
                            pass.applied.push(without);
                            continue;
                        }
                        left = true;
                        blocked.extend(action.subject().map(str::to_owned));
                        // A bridge that does not filter as planned carries
                        // its ports' frames by no VLAN: none of its ports
                        // holds its protection, and none is written on or
                        // brought up in the pass (research section 4.9, T3
                        // before T5).
                        if let Action::Filter { bridge, .. } = &action {
                            blocked.extend(
                                intended
                                    .ports
                                    .iter()
                                    .filter(|port| port.bridge.word() == bridge.name)
                                    .map(|port| port.link.word().to_owned()),
                            );
                        }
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
            self.recorded(&wanted, comparison, &mut pass);
            return Ok(pass);
        }
        // A kernel that takes every write and never holds what it took: the
        // pass is given up unconverged, and the next one looks again.
        pass.converged = false;
        let wanted = controlled(intended, &self.uncontrolled);
        let comparison = compare(
            &wanted,
            &pass.observed,
            &pass.devices,
            self.adopted,
            (&held, &self.asked),
        );
        self.recorded(&wanted, comparison, &mut pass);
        Ok(pass)
    }

    /// The records of what the kernel takes from a link set down -- the
    /// routes by it and its IPv6 addresses -- forgotten for each link the
    /// kernel announced down and `observed` finds up again, however soon
    /// after: they are the plan's to write again, as on a link made anew.
    /// What another changed is the link's state, which is up again; what
    /// went with it is the kernel's doing, and was never another's to keep
    /// away. What had departed before the down -- of a departure that is
    /// not the link's own -- stays a departure.
    fn risen(&mut self, observed: &Observed) {
        let risen: BTreeSet<u32> = observed
            .links
            .iter()
            .filter(|link| link.up && self.down.contains(&link.index))
            .map(|link| link.index)
            .collect();
        // Heard down and still down: kept until it is up or gone.
        self.down
            .retain(|index| observed.indexed(*index).is_some_and(|link| !link.up));
        let own = |departure: &Record| {
            matches!(departure.root.0, Planned::Link { .. })
                && departure
                    .root
                    .1
                    .link
                    .is_some_and(|link| risen.contains(&link))
        };
        let before: BTreeSet<Planned> = self
            .departures
            .iter()
            .filter(|departure| !own(departure))
            .flat_map(|departure| &departure.departed)
            .map(|departed| departed.planned.clone())
            .collect();
        self.held.retain(|planned, incarnation| {
            let flushed = match planned {
                Planned::Route(_) => true,
                Planned::Address(address) => address.local.family() == Family::Ipv6,
                Planned::Link { .. }
                | Planned::Rule(_)
                | Planned::Setting(_)
                | Planned::Offload(_)
                | Planned::Country(_)
                | Planned::Radio(_)
                | Planned::Filtering(_)
                | Planned::Port(_)
                | Planned::Vlans(_) => false,
            };
            !(flushed
                && incarnation.link.is_some_and(|link| risen.contains(&link))
                && !before.contains(planned))
        });
    }

    /// What the pass's last look found: what the kernel holds as planned
    /// recorded, what the plan no longer holds forgotten, and what another
    /// changed gathered into departures, each by the object it began at --
    /// one already open keeps what departs with it --, those begun and
    /// those ended named.
    fn recorded(&mut self, intended: &Intended, last: Comparison, pass: &mut Pass) {
        for (planned, incarnation) in &last.holds {
            self.held.insert(planned.clone(), *incarnation);
        }
        let every = Planned::every(intended);
        self.held.retain(|planned, _| every.contains(planned));
        self.asked.retain(|planned| every.contains(planned));
        let previous = std::mem::take(&mut self.departures);
        let mut departures: Vec<Record> = Vec::new();
        for departed in last.departed {
            let root = root_of(&departed, &previous, &departures);
            match departures
                .iter_mut()
                .find(|departure| departure.root == root)
            {
                Some(departure) => departure.departed.push(departed),
                None => departures.push(Record {
                    root,
                    departed: vec![departed],
                    taken: Vec::new(),
                }),
            }
        }
        // What waits for a departed link waits with its departure -- but
        // one that was a departure of its own stays one, open as it was:
        // its object still differs, now behind another's change.
        let (carried, mut taken): (Vec<_>, Vec<_>) = last
            .taken
            .into_iter()
            .partition(|(_, waits)| previous.iter().any(|before| before.root.0 == waits.planned));
        // Each departed link is of one departure: the first that holds it
        // takes what waits for it.
        for departure in &mut departures {
            let (its, rest): (Vec<_>, Vec<_>) = taken
                .into_iter()
                .partition(|(link, _)| departure.includes_link(link, None));
            departure
                .taken
                .extend(its.into_iter().map(|(_, waits)| waits));
            taken = rest;
        }
        let open: Vec<Record> = previous
            .iter()
            .filter(|before| {
                carried
                    .iter()
                    .any(|(_, waits)| before.root.0 == waits.planned)
            })
            .filter(|before| {
                !departures
                    .iter()
                    .any(|departure| departure.root == before.root)
            })
            .cloned()
            .collect();
        departures.extend(open);
        pass.begun = departures
            .iter()
            .filter(|departure| !previous.iter().any(|before| before.root == departure.root))
            .cloned()
            .collect();
        pass.ended = previous
            .into_iter()
            .filter(|before| {
                !departures
                    .iter()
                    .any(|departure| departure.root == before.root)
            })
            .map(|departure| {
                let (planned, incarnation) = &departure.root;
                let ending = if !every.contains(planned) {
                    Ending::Unplanned
                } else if last.holds.contains(&(planned.clone(), *incarnation)) {
                    Ending::Matched
                } else {
                    Ending::Gone
                };
                Ended { departure, ending }
            })
            .collect();
        pass.conflicts = last.conflicts;
        pass.waiting = last.waiting;
        pass.absent = last.absent;
        pass.missing = last.missing;
        pass.findings = last.findings;
        pass.findings.extend(
            self.uncontrolled
                .iter()
                .map(|(control, why)| Finding::Congestion {
                    control: *control,
                    why: why.clone(),
                }),
        );
        pass.departures.clone_from(&departures);
        self.departures = departures;
    }
}

/// `intended` as the kernel can hold it: each route that names a congestion
/// control of `uncontrolled` -- one the kernel refused in this run -- with
/// the kernel's default instead.
fn controlled<'a>(
    intended: &'a Intended,
    uncontrolled: &BTreeMap<Congestion, String>,
) -> Cow<'a, Intended> {
    let refused = |route: &IntendedRoute| {
        route
            .congestion
            .is_some_and(|control| uncontrolled.contains_key(&control))
    };
    if !intended.routes.iter().any(refused) {
        return Cow::Borrowed(intended);
    }
    let mut controlled = intended.clone();
    for route in &mut controlled.routes {
        if refused(route) {
            route.congestion = None;
        }
    }
    Cow::Owned(controlled)
}

/// The departure `departed` is of, by the object it began at: the one it
/// was of before, or that it waited with before; one that begins in this
/// pass at what it rests on -- its link, its master, the link it is on, or
/// for a route an address of its link, whose last the kernel takes its
/// routes with --; or its own (Q-338). What another changes later of
/// something already departed is a departure of its own, said as it begins.
fn root_of(
    departed: &Departed,
    previous: &[Record],
    departures: &[Record],
) -> (Planned, Incarnation) {
    let open = previous.iter().find(|before| {
        before.contains(&departed.planned, departed.incarnation)
            || before
                .taken
                .iter()
                .any(|waits| waits.planned == departed.planned)
    });
    let begun = || {
        // An address's or a route's link is the one it was held on; a
        // link's master or parent goes by its name.
        let index = match departed.planned {
            Planned::Address(_)
            | Planned::Route(_)
            | Planned::Setting(_)
            | Planned::Offload(_)
            | Planned::Filtering(_)
            | Planned::Port(_)
            | Planned::Vlans(_) => departed.incarnation.link,
            Planned::Link { .. } | Planned::Rule(_) | Planned::Country(_) | Planned::Radio(_) => {
                None
            }
        };
        departures
            .iter()
            .filter(|departure| !previous.iter().any(|before| before.root == departure.root))
            .find(|departure| {
                let on_link = departed
                    .on
                    .as_ref()
                    .is_some_and(|on| departure.includes_link(on, index));
                let with_address = matches!(departed.planned, Planned::Route(_))
                    && matches!(departure.root.0, Planned::Address(_))
                    && departure.root.1.link == index;
                on_link || with_address
            })
    };
    open.or_else(begun).map_or_else(
        || (departed.planned.clone(), departed.incarnation),
        |departure| departure.root.clone(),
    )
}

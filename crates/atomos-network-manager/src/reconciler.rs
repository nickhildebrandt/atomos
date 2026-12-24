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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_ip_address::Family;
use atomos_netlink::route::{
    KernelAddress, KernelKind, KernelLink, KernelRoute, KernelRule, Observed, ObservedRule, UNICAST,
};
use atomos_network_plan::{Card, InterfaceName, LinkKind};

use crate::departure::{Departed, Departure, Ended, Ending, Held, Incarnation, Planned, Waiting};
use crate::intended::{Intended, IntendedLink, IntendedRoute, IntendedRule};
use crate::kernel::{Action, Controlled, Kernel, Made, PROTOCOL, Subject};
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
        // `veth` is no card: a container's own wire under a card's name. A
        // wireless card is a wireless driver's.
        (LinkKind::Ethernet { .. }, KernelKind::Device)
        | (LinkKind::Wireless { .. }, KernelKind::Wireless)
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
    prune: bool,
    contained: bool,
    /// What the kernel has held as planned in this run of the service.
    held: &'a Held,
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
}

impl<'a> Round<'a> {
    /// `action` planned in `phase`, once.
    fn plan(&mut self, phase: Phase, action: Action) {
        if !self.planned.iter().any(|(_, planned)| *planned == action) {
            self.planned.push((phase, action));
        }
    }

    /// Whether the kernel held `target`'s object as planned on the kernel
    /// object it is on now: then what differs, `wanted` and `found`, is
    /// another's change, recorded as departed in place of a write.
    fn departs(&mut self, target: &Target, wanted: &str, found: String) -> bool {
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
            wanted: wanted.to_owned(),
            found,
        });
        true
    }

    /// `conflict`, where `target`'s object was not held as planned before;
    /// where it was, a departure, the object `found` as another made it.
    fn conflict(&mut self, conflict: Conflict, target: &Target, found: String) {
        if !self.departs(target, "there", found) {
            self.conflicts.push(conflict);
        }
    }

    /// Where `planned`, on `link`, which the kernel does not have as
    /// intended, is said: absent, where the link is not there to have;
    /// waiting, where it is.
    fn unready(&mut self, link: &InterfaceName, planned: Planned, words: String) {
        if self.gone.contains(link.word()) {
            self.absent.push(words);
        } else {
            self.waiting.push(Waiting {
                on: link.clone(),
                planned,
                words,
            });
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
            let made = format!("made again as another ({:?})", found.kind);
            if self.departs(&gone, "there", made) {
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
        // Removing a subnet's primary IPv4 address promotes the next in its
        // place rather than taking every one of the subnet with it: a lease
        // renewed at another address, a plan's address taken away, keeps
        // the others (`promote_secondaries`, set here, on every link of the
        // plan, and on no file of systemd's).
        if found.promote_secondaries == Some(false)
            && !self.departs(
                &target,
                "told to promote a subnet's next IPv4 address when its primary goes",
                "told not to".to_owned(),
            )
        {
            self.plan(Phase::Protect, Action::Promote(subject(found)));
        }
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
            let (wanted, was) = match (up, link.master.as_ref()) {
                (true, _) => ("up".to_owned(), "down"),
                (false, Some(master)) if !placed => {
                    (format!("down until its master {master} is there"), "up")
                }
                (false, _) => ("down".to_owned(), "up"),
            };
            if !self.departs(&target, &wanted, was.to_owned()) {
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
                .map_or_else(
                    || "in no master".to_owned(),
                    |master| format!("a member of {}", master.name),
                )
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
                if self.departs(target, &member(Some(master.index)), in_master) {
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
                if !self.departs(target, "in no master", in_master) {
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
            LinkKind::Bridge { vlan_filtering } => Made::Bridge {
                vlan_filtering: *vlan_filtering,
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
        if self.departs(&target, "there", "gone".to_owned()) {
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

    /// The addresses to add on the links the kernel has as intended, and,
    /// when pruning, those of atomos's own to take away. An address the
    /// kernel holds already, whoever added it, is the one intended; an IPv6
    /// address it holds at another length is atomos's to replace, and
    /// another's to leave.
    fn addresses(&mut self, intended: &Intended) {
        // What another made of a held address -- atomos's own at another
        // length -- is its departure, left as it is, never pruned.
        let mut departed: Vec<KernelAddress> = Vec::new();
        for address in &intended.addresses {
            let planned = Planned::Address(address.clone());
            let Some(link) = self.usable(&address.link) else {
                self.unready(
                    &address.link,
                    planned,
                    format!(
                        "the address {} for its link {}",
                        address.local, address.link
                    ),
                );
                continue;
            };
            let target = Target {
                planned,
                incarnation: Incarnation {
                    link: Some(link.index),
                    parent: None,
                    master: None,
                },
                on: Some(address.link.clone()),
            };
            let on_link = |found: &&KernelAddress| found.link == link.index;
            let mut held = self.observed.addresses.iter().filter(on_link);
            if let Some(found) = held.clone().find(|found| found.local == address.local) {
                if found.failed {
                    self.conflicts.push(Conflict::Duplicate(*found));
                } else {
                    self.holds.push((target.planned, target.incarnation));
                }
                continue;
            }
            let other = held.find(|found| {
                found.local.family() == Family::Ipv6
                    && found.local.address() == address.local.address()
            });
            match other {
                Some(other) if other.protocol != PROTOCOL => {
                    self.conflict(
                        Conflict::Address(*other),
                        &target,
                        format!(
                            "held at the length {} as another added it (protocol {})",
                            other.local.length(),
                            other.protocol
                        ),
                    );
                    continue;
                }
                Some(other) => {
                    let found = format!("held at the length {}", other.local.length());
                    if self.departs(&target, "there", found) {
                        departed.push(*other);
                        continue;
                    }
                    self.plan(
                        Phase::Unaddress,
                        Action::DeleteAddress {
                            link: subject(link),
                            local: other.local,
                        },
                    );
                }
                None if self.departs(&target, "there", "gone".to_owned()) => continue,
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
            if found.protocol == PROTOCOL && !intended_here && !held && !departed.contains(found) {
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
            let planned = Planned::Route(route.clone());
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
                    planned,
                    format!(
                        "the route to {} for its link {}",
                        route.destination, route.link
                    ),
                );
                continue;
            };
            let target = Target {
                planned,
                incarnation: Incarnation {
                    link: Some(link.index),
                    parent: None,
                    master: None,
                },
                on: Some(route.link.clone()),
            };
            if let Some(found) = self
                .observed
                .routes
                .iter()
                .find(|found| is_route(found, route, link))
            {
                kept.push(*found);
                self.holds.push((target.planned, target.incarnation));
                continue;
            }
            let held = self
                .observed
                .routes
                .iter()
                .find(|found| same_key(found, route));
            if let Some(other) = held.filter(|found| found.protocol != PROTOCOL) {
                let found = format!("made by another (protocol {})", other.protocol);
                self.conflict(Conflict::Route(*other), &target, found);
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
                congestion: route.congestion,
            };
            // One of atomos's own under the key, by another router or link
            // or of another type, is replaced in one write: the table holds
            // the old route or the new at every moment.
            if let Some(old) = held {
                kept.push(*old);
                if !self.departs(&target, "there", route_words(old, route, self.observed)) {
                    self.plan(Phase::Route, Action::ReplaceRoute(wanted, subject(link)));
                }
                continue;
            }
            if !self.departs(&target, "there", "gone".to_owned()) {
                self.plan(Phase::Route, Action::AddRoute(wanted, subject(link)));
            }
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
            let target = Target {
                planned: Planned::Rule(*rule),
                incarnation: Incarnation::default(),
                on: None,
            };
            match marked(observed).find(|found| is_rule(found, rule)) {
                Some(found) if found.protocol == PROTOCOL => {
                    self.holds.push((target.planned, target.incarnation));
                }
                Some(found) => {
                    let words = format!("made by another (protocol {})", found.protocol);
                    self.conflict(Conflict::Rule(*found), &target, words);
                }
                None if self.departs(&target, "there", "gone".to_owned()) => {}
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

/// A route the kernel has under a planned route's key, in words; its
/// congestion control said where either names one.
fn route_words(route: &KernelRoute, planned: &IntendedRoute, observed: &Observed) -> String {
    let by = route
        .link
        .and_then(|link| observed.indexed(link))
        .map_or_else(|| "no link".to_owned(), |link| link.name.clone());
    let through = route
        .gateway
        .map_or_else(|| "no router".to_owned(), |gateway| gateway.to_string());
    let controlled = if route.congestion.is_none() && planned.congestion.is_some() {
        " with the kernel's congestion control".to_owned()
    } else {
        Controlled(route.congestion).to_string()
    };
    format!(
        "replaced by one through {through} by {by} of type {}{controlled}",
        route.kind
    )
}

/// Whether a route the kernel has is under an intended route's key: the
/// kernel holds one route of a table, destination and metric.
fn same_key(found: &KernelRoute, route: &IntendedRoute) -> bool {
    found.table == route.table
        && found.destination == route.destination
        && found.metric == route.metric
}

/// Whether a route the kernel has is the one intended: its congestion
/// control too, which a route of atomos's replaced in place takes.
fn is_route(found: &KernelRoute, route: &IntendedRoute, link: &KernelLink) -> bool {
    same_key(found, route)
        && found.gateway == route.gateway
        && found.link == Some(link.index)
        && found.kind == UNICAST
        && found.congestion == route.congestion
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
/// the order of their phases; what cannot be brought there; what waits;
/// and what another changed of what the kernel `held` as planned, which is
/// never written. `prune` says whether what atomos made and no longer
/// intends is taken away.
#[must_use]
pub fn compare(intended: &Intended, observed: &Observed, prune: bool, held: &Held) -> Comparison {
    let mut round = Round {
        observed,
        prune,
        contained: intended.contained,
        held,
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
            Planned::Address(_) | Planned::Route(_) | Planned::Rule(_) => None,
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
    pub departures: Vec<Departure>,
    /// The departures that began in this pass.
    pub begun: Vec<Departure>,
    /// The departures that ended in this pass, and how.
    pub ended: Vec<Ended>,
    /// Whether the kernel has everything intended that is there to have:
    /// nothing left to write, nothing refused, nothing in conflict, nothing
    /// waiting -- but for what another changed.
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
    /// What the kernel has held as planned since the start, and on which
    /// kernel object: what is never written again there.
    held: Held,
    /// The departures from the plan by another's hand, at the last pass's
    /// last look.
    departures: Vec<Departure>,
    /// The indices of the links the kernel announced administratively
    /// down, until a pass finds each up again or gone.
    down: BTreeSet<u32>,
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

    /// The departures from the plan by another's hand, at the last pass's
    /// last look.
    #[must_use]
    pub fn departures(&self) -> &[Departure] {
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
            if round == 0 {
                self.risen(&observed);
                held.clone_from(&self.held);
            }
            let mut comparison = compare(intended, &observed, self.adopted, &held);
            if round == 0 {
                held.retain(|planned, _| {
                    comparison
                        .departed
                        .iter()
                        .any(|departed| departed.planned == *planned)
                });
            }
            pass.observed = observed;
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
            self.recorded(intended, comparison, &mut pass);
            return Ok(pass);
        }
        // A kernel that takes every write and never holds what it took: the
        // pass is given up unconverged, and the next one looks again.
        pass.converged = false;
        let comparison = compare(intended, &pass.observed, self.adopted, &held);
        self.recorded(intended, comparison, &mut pass);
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
        let own = |departure: &Departure| {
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
                Planned::Link { .. } | Planned::Rule(_) => false,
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
        let previous = std::mem::take(&mut self.departures);
        let mut departures: Vec<Departure> = Vec::new();
        for departed in last.departed {
            let root = root_of(&departed, &previous, &departures);
            match departures
                .iter_mut()
                .find(|departure| departure.root == root)
            {
                Some(departure) => departure.departed.push(departed),
                None => departures.push(Departure {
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
        let open: Vec<Departure> = previous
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
        pass.departures.clone_from(&departures);
        self.departures = departures;
    }
}

/// The departure `departed` is of, by the object it began at: the one it
/// was of before, or that it waited with before; one that begins in this
/// pass at what it rests on -- its link, its master, the link it is on, or
/// for a route an address of its link, whose last the kernel takes its
/// routes with --; or its own (Q-338). What another changes later of
/// something already departed is a departure of its own, said as it begins.
fn root_of(
    departed: &Departed,
    previous: &[Departure],
    departures: &[Departure],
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
            Planned::Address(_) | Planned::Route(_) => departed.incarnation.link,
            Planned::Link { .. } | Planned::Rule(_) => None,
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

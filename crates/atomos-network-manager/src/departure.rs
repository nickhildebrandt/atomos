// SPDX-License-Identifier: Apache-2.0

//! What another changed of what the kernel held as planned: a departure
//! from the plan, said once and never written back (the owner's decisions
//! D-20261223-0423-2 and D-20261223-0659-5).
//!
//! **Written until held, then only said.** Each object of the plan -- a
//! link, an address, a route, a rule ([`Planned`]) -- is written until the
//! kernel holds it as planned; the reconciler then records the kernel
//! object it is held on ([`Incarnation`]). From then on, in this run of the
//! service and on that kernel object, a difference is another's change: a
//! [`Departed`] object, said at `warning` as it begins and at `notice` as
//! it ends, and never written. A change to the network by hand needs an
//! administrator's rights and is therefore allowed; it lasts until the
//! service or the machine starts again, which writes the whole plan.
//!
//! An object is written again only where it is another object: a new
//! intent -- a lease renewed at another router is another route -- or a
//! new kernel object, a card plugged in again or a link the kernel made
//! anew, which has another index. What a departure changes nothing of
//! stays the reconciler's to write: a route of a new lease, a link made
//! anew.
//!
//! **What a link's down takes is the kernel's doing.** A link set down
//! takes its routes and its IPv6 addresses with it in the kernel. Once the
//! kernel announced the down and a pass finds the link up again -- however
//! soon, a down and an up before the same pass alike --, those are written
//! again, as on a link made anew: another changed the link's state, which
//! is as planned again, never what went with it. What had departed before
//! the down stays a departure (the coordinator's ruling of 2026-12-24).
//!
//! **One departure per root cause** (Q-338). A link set down takes its
//! routes with it in the kernel; a bond taken away takes the VLAN on it,
//! and its members leave it. That is one [`Departure`], of the object the
//! change began at, naming what departs with it and what waits for it,
//! not one per object -- and it stays one while anything of it still
//! differs.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_network_plan::InterfaceName;

use crate::intended::{Intended, IntendedAddress, IntendedLink, IntendedRoute, IntendedRule};
use crate::kernel::Controlled;

/// An object of the plan the reconciler writes, each by all of it that is
/// written, so that an intent that changes is another object: a link by
/// its name, the master it is to be in and whether it is to be up; an
/// address, a route and a rule whole.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Planned {
    /// A link.
    Link {
        /// Its name.
        name: InterfaceName,
        /// The bond or bridge it is to be in.
        master: Option<InterfaceName>,
        /// Whether it is to be up; none where that is another writer's.
        up: Option<bool>,
    },
    /// An address on a link.
    Address(IntendedAddress),
    /// A route.
    Route(IntendedRoute),
    /// A rule.
    Rule(IntendedRule),
}

impl fmt::Display for Planned {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Link { name, .. } => write!(formatter, "the link {name}"),
            Self::Address(address) => write!(
                formatter,
                "the address {} on {}",
                address.local, address.link
            ),
            Self::Route(route) => {
                let through = route
                    .gateway
                    .map_or_else(String::new, |gateway| format!(" through {gateway}"));
                write!(
                    formatter,
                    "the route to {} in table {} of metric {} by {}{through}{}",
                    route.destination,
                    route.table,
                    route.metric,
                    route.link,
                    Controlled(route.congestion)
                )
            }
            Self::Rule(rule) => write!(
                formatter,
                "the {} rule of priority {}",
                rule.family, rule.priority
            ),
        }
    }
}

/// The kernel objects a planned object is held on: the index of its link
/// -- a link's own, an address's or a route's link's -- and, for a link,
/// the indices of the link it is on and of the master it is to be in. A
/// card plugged in again, a link the kernel made anew, is another: written
/// as planned, and so is a member into a master made anew.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Incarnation {
    /// The index of its link, where one is there: none for a rule, and for
    /// a link gone.
    pub link: Option<u32>,
    /// The index of the link a link is on: a VLAN device's or a macvlan
    /// link's parent.
    pub parent: Option<u32>,
    /// The index of the bond or bridge a link is to be in, where the kernel
    /// has it.
    pub master: Option<u32>,
}

impl Incarnation {
    /// Whether an object held on `self` is still on the kernel objects it is
    /// found on `now`: the same link, and the same master where one is
    /// there -- or, where no link of it is there now (a rule, a link gone),
    /// the same parent.
    #[must_use]
    pub fn holds(self, now: Self) -> bool {
        match now.link {
            Some(index) => {
                self.link == Some(index)
                    && now.master.is_none_or(|master| self.master == Some(master))
            }
            None => self.parent == now.parent,
        }
    }
}

/// An object the kernel held as planned that another has changed since:
/// how it is to be, and how the kernel has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Departed {
    /// The object.
    pub planned: Planned,
    /// The kernel object it was held on.
    pub incarnation: Incarnation,
    /// The link it rests on: an address's or a route's link, a link's
    /// master or the link it is on; none for a rule or a link on nothing.
    pub on: Option<InterfaceName>,
    /// How it is to be, in words.
    pub wanted: String,
    /// How the kernel has it, in words.
    pub found: String,
}

impl fmt::Display for Departed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} is to be {}, and is {}",
            self.planned, self.wanted, self.found
        )
    }
}

/// Something of the plan that waits for a link to be there as intended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    /// The link it waits for.
    pub on: InterfaceName,
    /// What waits.
    pub planned: Planned,
    /// What waits, in words.
    pub words: String,
}

impl fmt::Display for Waiting {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.words)
    }
}

/// A departure from the plan by another's hand: the object it began at,
/// each object of it that differs from the plan now, and what waits for a
/// link of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Departure {
    /// The object it began at, and the kernel object that was held on:
    /// what tells one departure from another.
    pub root: (Planned, Incarnation),
    /// Each object of it that differs from the plan now.
    pub departed: Vec<Departed>,
    /// What waits for a link of it.
    pub taken: Vec<Waiting>,
}

impl Departure {
    /// Whether `planned`, held on `incarnation`, is of it.
    #[must_use]
    pub fn contains(&self, planned: &Planned, incarnation: Incarnation) -> bool {
        (self.root.0 == *planned && self.root.1 == incarnation)
            || self
                .departed
                .iter()
                .any(|departed| departed.planned == *planned && departed.incarnation == incarnation)
    }

    /// Whether the link `link` is of it, its root or one of its objects --
    /// held on the link of index `index`, where that is known.
    #[must_use]
    pub fn includes_link(&self, link: &InterfaceName, index: Option<u32>) -> bool {
        let on =
            |incarnation: Incarnation| index.is_none_or(|index| incarnation.link == Some(index));
        (self.root.0.link() == Some(link) && on(self.root.1))
            || self
                .departed
                .iter()
                .any(|departed| departed.planned.link() == Some(link) && on(departed.incarnation))
    }
}

impl fmt::Display for Departure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let departed: Vec<String> = self.departed.iter().map(ToString::to_string).collect();
        let taken: Vec<String> = self.taken.iter().map(ToString::to_string).collect();
        let waiting = if taken.is_empty() {
            String::new()
        } else {
            format!("; waiting with it: {}", taken.join(", "))
        };
        write!(
            formatter,
            "{} departs from the plan by another's hand, and is left as it is until the \
             service starts again: {}{waiting}",
            self.root.0,
            departed.join("; ")
        )
    }
}

/// How a departure ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The kernel holds all of it as planned again, by another's hand.
    Matched,
    /// The plan no longer holds the object it began at: a lease lost.
    Unplanned,
    /// The kernel object it began at is gone, or made anew -- a card
    /// unplugged, a link the kernel made again --, and what takes its place
    /// is written as planned.
    Gone,
}

impl fmt::Display for Ending {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Matched => "the kernel holds it as planned again",
            Self::Unplanned => "the plan no longer holds it",
            Self::Gone => {
                "the kernel object it was held on is gone, and what takes its place is written \
                 as planned"
            }
        })
    }
}

/// A departure that ended, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    /// The departure.
    pub departure: Departure,
    /// How it ended.
    pub ending: Ending,
}

impl fmt::Display for Ended {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} no longer departs from the plan: {}",
            self.departure.root.0, self.ending
        )
    }
}

/// What the kernel has held as planned in this run of the service: each
/// object, and the kernel object it was held on.
pub type Held = BTreeMap<Planned, Incarnation>;

impl Planned {
    /// The link `link` is to be.
    #[must_use]
    pub fn of_link(link: &IntendedLink) -> Self {
        Self::Link {
            name: link.name.clone(),
            master: link.master.clone(),
            up: link.up,
        }
    }

    /// The link's name, for a link.
    #[must_use]
    pub fn link(&self) -> Option<&InterfaceName> {
        match self {
            Self::Link { name, .. } => Some(name),
            Self::Address(_) | Self::Route(_) | Self::Rule(_) => None,
        }
    }

    /// Every object of `intended`.
    #[must_use]
    pub fn every(intended: &Intended) -> BTreeSet<Self> {
        let links = intended.links.iter().map(Self::of_link);
        let addresses = intended.addresses.iter().cloned().map(Self::Address);
        let routes = intended.routes.iter().cloned().map(Self::Route);
        let rules = intended.rules.iter().copied().map(Self::Rule);
        links.chain(addresses).chain(routes).chain(rules).collect()
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What another changed of what the kernel held as planned: a departure
//! from the plan, said once and never written back (the owner's decisions
//! D-20261223-0423-2 and D-20261223-0659-5).
//!
//! **Written until held, then only said.** Each object of the plan -- a
//! link, an address, a route, a rule, a link's IPv4 setting and offload,
//! the regulatory domain, a kind of radio's soft block, a bridge's
//! filtering by VLAN, a bridge's port's flags and VLANs ([`Planned`]) -- is
//! written until the kernel holds it as planned; the reconciler then
//! records the kernel object it is held on ([`Incarnation`]). From then on,
//! in this run of the service and on that kernel object, a difference is
//! another's change: a [`Departed`] object, said at `warning` as it begins
//! and at `notice` as it ends, and never written. How it differs is one of
//! a closed set ([`Departure`]), each said in one way. A change to the
//! network by hand needs an administrator's rights and is therefore
//! allowed; it lasts until the service or the machine starts again, which
//! writes the whole plan.
//!
//! **One type of deviation** (CONTRIBUTING §11e): what the reconciler
//! records is how the network's objects differ, not the machine's
//! deviation. Each departed object is made the one
//! [`atomos_status::Deviation`] by [`Departed::deviation`] alone, so that
//! whatever reports the machine's state maps nothing a second time.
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
//! and its members leave it. That is one departure's [`Record`], of the object the
//! change began at, naming what departs with it and what waits for it,
//! not one per object -- and it stays one while anything of it still
//! differs.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use atomos_catalogue::Severity;
use atomos_netlink::route::{Congestion, KernelKind, VlanMembership};
use atomos_network_plan::{Country, InterfaceName, Vlans};
use atomos_status::{Deviation, Subject, SubjectKind, Timestamp, Value};

use crate::intended::{
    Intended, IntendedAddress, IntendedFiltering, IntendedLink, IntendedOffload, IntendedPort,
    IntendedRadio, IntendedRoute, IntendedRule, IntendedSetting, IntendedVlans,
};
use crate::kernel::{Addressed, Controlled, Worded, in_words};
use crate::wifi::rfkill;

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
    /// A setting of a link's IPv4 configuration.
    Setting(IntendedSetting),
    /// An offload of a link's.
    Offload(IntendedOffload),
    /// The regulatory domain, by its country.
    Country(Country),
    /// The soft block of every radio of a kind.
    Radio(IntendedRadio),
    /// A bridge's filtering by VLAN.
    Filtering(IntendedFiltering),
    /// A bridge's port's flags.
    Port(IntendedPort),
    /// The VLANs of a bridge's port, or of the bridge itself.
    Vlans(IntendedVlans),
}

/// An object of the plan in words, without the addresses it names
/// ([`Worded`]).
impl fmt::Display for Planned {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.worded(formatter, false)
    }
}

/// An object of the plan in words: an address or a route with the
/// addresses it names where whole, which the journal says in fields
/// otherwise ([`Addressed`]).
impl Worded for Planned {
    fn worded(
        &self,
        formatter: &mut fmt::Formatter<'_>,
        addressed: bool,
    ) -> Result<(), fmt::Error> {
        match self {
            Self::Link { name, .. } => write!(formatter, "the link {name}"),
            Self::Address(address) if !addressed => {
                write!(formatter, "an address on {}", address.link)
            }
            Self::Route(route) if !addressed => write!(
                formatter,
                "a route in table {} of metric {} by {}{}",
                route.table,
                route.metric,
                route.link,
                Controlled(route.congestion)
            ),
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
            Self::Setting(setting) => write!(
                formatter,
                "the IPv4 setting {} of {}",
                setting.setting, setting.link
            ),
            Self::Offload(offload) => write!(
                formatter,
                "the offload {} of {}",
                offload.offload, offload.link
            ),
            Self::Country(_) => formatter.write_str("the regulatory domain"),
            Self::Radio(radio) if radio.kind == rfkill::Kind::All => {
                formatter.write_str("the soft block of every radio")?;
                for (place, kind) in radio.apart.iter().enumerate() {
                    let word = match place {
                        0 => " but the",
                        _ if place + 1 == radio.apart.len() => " and the",
                        _ => ", the",
                    };
                    write!(formatter, "{word} {kind}")?;
                }
                if radio.apart.is_empty() {
                    Ok(())
                } else {
                    formatter.write_str(" radios")
                }
            }
            Self::Radio(radio) => write!(formatter, "the soft block of the {} radios", radio.kind),
            Self::Filtering(filtering) => write!(
                formatter,
                "the VLAN filtering and link-local learning of the bridge {}",
                filtering.bridge
            ),
            Self::Port(port) => write!(
                formatter,
                "the flags of the port {} of the bridge {}",
                port.link, port.bridge
            ),
            Self::Vlans(vlans) if vlans.own() => {
                write!(formatter, "the own VLANs of the bridge {}", vlans.bridge)
            }
            Self::Vlans(vlans) => write!(
                formatter,
                "the VLANs of the port {} of the bridge {}",
                vlans.link, vlans.bridge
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
    /// The link it rests on: an address's, a route's, a setting's or an
    /// offload's link, a link's master or the link it is on; none for a
    /// rule, the regulatory domain, a radio, or a link on nothing.
    pub on: Option<InterfaceName>,
    /// How the kernel has it apart from the plan.
    pub departure: Departure,
}

impl Departed {
    /// The machine's deviation it is (CONTRIBUTING §11e: one type of
    /// deviation), seen `since` then: of the network, named as the object is
    /// said -- its kind and its link, never its addresses, which tell where
    /// a machine that learnt them is (REQ-OBSERVE-394) --, what it is to be
    /// and what it is in words, without a router's address. The address
    /// stays in no field of it: a deviation has none a person's data is
    /// kept apart in, and `atomos status` and the fleet's metric, its
    /// consumers, need none; so two objects of one kind departed on one link
    /// -- two addresses on `uplink` -- are said by one subject. A change by
    /// hand is allowed (D-20261223-0659-5), and what it changes is one
    /// machine's network: something at stake for one machine's people,
    /// medium (Q-338). Where the project said it is not known here: no
    /// origin.
    #[must_use]
    pub fn deviation(&self, since: Timestamp) -> Deviation {
        Deviation {
            subject: Subject {
                kind: SubjectKind::Network,
                name: self.planned.to_string(),
            },
            wanted: Some(Value::Name(self.departure.wanted())),
            is: self.departure.is().map(Value::Name),
            since,
            origin: None,
            severity: Severity::Medium,
        }
    }
}

impl fmt::Display for Departed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.worded(formatter, false)
    }
}

impl Worded for Departed {
    fn worded(
        &self,
        formatter: &mut fmt::Formatter<'_>,
        addressed: bool,
    ) -> Result<(), fmt::Error> {
        write!(
            formatter,
            "{} {}",
            in_words(&self.planned, addressed),
            in_words(&self.departure, addressed)
        )
    }
}

/// How the kernel has an object of the plan apart from it: each way it
/// can, said in one sentence -- how the object is to be, and how it is. It
/// is what differs, not the machine's deviation, which
/// [`Departed::deviation`] makes of it (the glossary's `departure`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Departure {
    /// To be there, and gone.
    Gone,
    /// A link to be there, and made again by another as another kind, or on
    /// another link: what the kernel has under its name.
    Remade(KernelKind),
    /// To be there, and another's under its key in its place: the protocol
    /// of who made it.
    Foreign {
        /// The protocol number the kernel says it was made by.
        protocol: u8,
    },
    /// An IPv6 address to be there, and held at another length as another
    /// added it.
    ForeignLength {
        /// The length it is held at.
        length: u8,
        /// The protocol number the kernel says it was added by.
        protocol: u8,
    },
    /// An IPv6 address to be there, and atomos's own held at another
    /// length.
    Length(u8),
    /// A route to be there, and atomos's own under its key replaced by
    /// another through another router, link, of another type or naming
    /// another congestion control.
    Replaced {
        /// The router it goes through.
        gateway: Option<IpAddr>,
        /// The link it leaves by, by name; none for none.
        link: Option<String>,
        /// Its type (`RTN_*`).
        kind: u8,
        /// The congestion control it names; none for the kernel's.
        congestion: Option<Congestion>,
        /// Whether the route to be there names one: then one naming none
        /// is said to have the kernel's.
        controlled: bool,
    },
    /// A link to be up or down, and the other.
    State {
        /// Whether it is to be up.
        up: bool,
        /// The master it is down until, where it is down only until its
        /// master is there.
        until: Option<InterfaceName>,
    },
    /// A link to be in one master or in none, and in another or in none.
    Membership {
        /// The master it is to be in.
        wanted: Option<String>,
        /// The master it is in.
        found: Option<String>,
    },
    /// A setting of a link's IPv4 configuration to have one value, and
    /// having another.
    Setting {
        /// The value it is to have.
        wanted: u32,
        /// The value it has.
        found: u32,
    },
    /// An offload, a soft block, to be on or off, and the other.
    Switched {
        /// Whether it is to be on.
        on: bool,
    },
    /// The regulatory domain to be a country's, and another's.
    Country {
        /// The country it is to be.
        wanted: Country,
        /// What the kernel says it is: a country, `00` for the world's, or
        /// its words for an intersection or none.
        found: String,
    },
    /// A bridge's options or its port's flags to be as planned, and some of
    /// them otherwise: each that differs, by `ip link`'s or `bridge link`'s
    /// word, as it is to be and as it is.
    Flags(Vec<(&'static str, String, String)>),
    /// A port's -- or a bridge's own -- VLANs to be these, and others: as
    /// the kernel has them.
    Vlans {
        /// The VLANs it is to be a member of.
        wanted: Vlans,
        /// The VLANs it is a member of, by id.
        found: BTreeMap<u16, VlanMembership>,
    },
}

impl Departure {
    /// How the object is to be, in words.
    #[must_use]
    pub fn wanted(&self) -> String {
        match self {
            Self::Gone
            | Self::Remade(_)
            | Self::Foreign { .. }
            | Self::ForeignLength { .. }
            | Self::Length(_)
            | Self::Replaced { .. } => "there".to_owned(),
            Self::State { up: true, .. } => "up".to_owned(),
            Self::State {
                up: false,
                until: Some(master),
            } => format!("down until its master {master} is there"),
            Self::State {
                up: false,
                until: None,
            } => "down".to_owned(),
            Self::Membership { wanted, .. } => in_master(wanted.as_deref()),
            Self::Setting { wanted, .. } => wanted.to_string(),
            Self::Switched { on } => switched(*on).to_owned(),
            Self::Country { wanted, .. } => format!("{wanted}'s"),
            Self::Flags(flags) => flags
                .iter()
                .map(|(word, wanted, _)| format!("{word} {wanted}"))
                .collect::<Vec<_>>()
                .join(", "),
            Self::Vlans { wanted, .. } => wanted.to_string(),
        }
    }

    /// How the kernel has it, in words, naming no address -- a router that
    /// replaced a route is "a router" --; none where it is gone.
    #[must_use]
    pub fn is(&self) -> Option<String> {
        self.is_said(false)
    }

    /// How the kernel has it, in words, with the router of a route that
    /// replaced it where `addressed`, or without it, as the journal's text
    /// says it; none where it is gone.
    fn is_said(&self, addressed: bool) -> Option<String> {
        Some(match self {
            Self::Gone => return None,
            Self::Remade(kind) => format!("made again as another ({kind:?})"),
            Self::Foreign { protocol } => format!("made by another (protocol {protocol})"),
            Self::ForeignLength { length, protocol } => {
                format!("held at the length {length} as another added it (protocol {protocol})")
            }
            Self::Length(length) => format!("held at the length {length}"),
            Self::Replaced {
                gateway,
                link,
                kind,
                congestion,
                controlled,
            } => {
                let through = match gateway {
                    None => "no router".to_owned(),
                    Some(_) if !addressed => "a router".to_owned(),
                    Some(gateway) => gateway.to_string(),
                };
                let by = link.as_deref().unwrap_or("no link");
                let congestion = if congestion.is_none() && *controlled {
                    " with the kernel's congestion control".to_owned()
                } else {
                    Controlled(*congestion).to_string()
                };
                format!("replaced by one through {through} by {by} of type {kind}{congestion}")
            }
            Self::State { up, .. } => if *up { "down" } else { "up" }.to_owned(),
            Self::Membership { found, .. } => in_master(found.as_deref()),
            Self::Setting { found, .. } => found.to_string(),
            Self::Switched { on } => switched(!*on).to_owned(),
            Self::Country { found, .. } => found.clone(),
            Self::Flags(flags) => flags
                .iter()
                .map(|(word, _, found)| format!("{word} {found}"))
                .collect::<Vec<_>>()
                .join(", "),
            Self::Vlans { found, .. } => table(found),
        })
    }
}

/// A link's VLANs as the kernel has them, in words: each as the plan
/// would say it -- untagged as its port VLAN, or tagged -- and any other
/// membership by what it is.
fn table(found: &BTreeMap<u16, VlanMembership>) -> String {
    if found.is_empty() {
        return "no VLAN".to_owned();
    }
    found
        .iter()
        .map(
            |(id, membership)| match (membership.pvid, membership.untagged) {
                (true, true) => format!("{id} untagged"),
                (false, false) => format!("{id} tagged"),
                (true, false) => format!("{id} its port VLAN, leaving it tagged"),
                (false, true) => format!("{id} leaving it untagged, not its port VLAN"),
            },
        )
        .collect::<Vec<_>>()
        .join(", ")
}

/// A link in `master`, or in none, in words.
fn in_master(master: Option<&str>) -> String {
    master.map_or_else(
        || "in no master".to_owned(),
        |master| format!("a member of {master}"),
    )
}

/// On or off, in words.
const fn switched(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

impl fmt::Display for Departure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.worded(formatter, false)
    }
}

impl Worded for Departure {
    fn worded(
        &self,
        formatter: &mut fmt::Formatter<'_>,
        addressed: bool,
    ) -> Result<(), fmt::Error> {
        let is = self.is_said(addressed);
        write!(
            formatter,
            "is to be {}, and is {}",
            self.wanted(),
            is.as_deref().unwrap_or("gone")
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
        self.worded(formatter, false)
    }
}

/// What waits in words: an address or a route by the link it waits for
/// alone where not whole, everything else -- named by the plan's names --
/// by its words.
impl Worded for Waiting {
    fn worded(
        &self,
        formatter: &mut fmt::Formatter<'_>,
        addressed: bool,
    ) -> Result<(), fmt::Error> {
        match &self.planned {
            Planned::Address(_) if !addressed => {
                write!(formatter, "an address for its link {}", self.on)
            }
            Planned::Route(_) if !addressed => {
                write!(formatter, "a route for its link {}", self.on)
            }
            _ => formatter.write_str(&self.words),
        }
    }
}

/// A departure from the plan by another's hand: the object it began at,
/// each object of it that differs from the plan now, and what waits for a
/// link of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The object it began at, and the kernel object that was held on:
    /// what tells one departure from another.
    pub root: (Planned, Incarnation),
    /// Each object of it that differs from the plan now.
    pub departed: Vec<Departed>,
    /// What waits for a link of it.
    pub taken: Vec<Waiting>,
}

impl Record {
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

impl fmt::Display for Record {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.worded(formatter, false)
    }
}

impl Worded for Record {
    fn worded(
        &self,
        formatter: &mut fmt::Formatter<'_>,
        addressed: bool,
    ) -> Result<(), fmt::Error> {
        let departed: Vec<String> = self
            .departed
            .iter()
            .map(|one| in_words(one, addressed))
            .collect();
        let taken: Vec<String> = self
            .taken
            .iter()
            .map(|one| in_words(one, addressed))
            .collect();
        let waiting = if taken.is_empty() {
            String::new()
        } else {
            format!("; waiting with it: {}", taken.join(", "))
        };
        write!(
            formatter,
            "{} departs from the plan by another's hand, and is left as it is until the \
             service starts again: {}{waiting}",
            in_words(&self.root.0, addressed),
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
    pub departure: Record,
    /// How it ended.
    pub ending: Ending,
}

impl fmt::Display for Ended {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.worded(formatter, false)
    }
}

impl Worded for Ended {
    fn worded(
        &self,
        formatter: &mut fmt::Formatter<'_>,
        addressed: bool,
    ) -> Result<(), fmt::Error> {
        write!(
            formatter,
            "{} no longer departs from the plan: {}",
            in_words(&self.departure.root.0, addressed),
            self.ending
        )
    }
}

/// What the kernel has held as planned in this run of the service: each
/// object, and the kernel object it was held on.
pub type Held = BTreeMap<Planned, Incarnation>;

impl Planned {
    /// The addresses the object names, which the journal says in fields of
    /// their own: an address's, or a route's destination and router.
    #[must_use]
    pub const fn addressed(&self) -> Addressed {
        match self {
            Self::Address(address) => Addressed {
                local: Some(address.local),
                destination: None,
                gateway: None,
            },
            Self::Route(route) => Addressed {
                local: None,
                destination: Some(route.destination),
                gateway: route.gateway,
            },
            _ => Addressed {
                local: None,
                destination: None,
                gateway: None,
            },
        }
    }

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
            Self::Address(_)
            | Self::Route(_)
            | Self::Rule(_)
            | Self::Setting(_)
            | Self::Offload(_)
            | Self::Country(_)
            | Self::Radio(_)
            | Self::Filtering(_)
            | Self::Port(_)
            | Self::Vlans(_) => None,
        }
    }

    /// Every object of `intended`.
    #[must_use]
    pub fn every(intended: &Intended) -> BTreeSet<Self> {
        let links = intended.links.iter().map(Self::of_link);
        let addresses = intended.addresses.iter().cloned().map(Self::Address);
        let routes = intended.routes.iter().cloned().map(Self::Route);
        let rules = intended.rules.iter().copied().map(Self::Rule);
        let settings = intended.settings.iter().cloned().map(Self::Setting);
        let offloads = intended.offloads.iter().cloned().map(Self::Offload);
        let country = intended.country.map(Self::Country);
        let radios = intended.radios.iter().cloned().map(Self::Radio);
        let filtering = intended.filtering.iter().cloned().map(Self::Filtering);
        let ports = intended.ports.iter().cloned().map(Self::Port);
        let vlans = intended.vlans.iter().cloned().map(Self::Vlans);
        links
            .chain(addresses)
            .chain(routes)
            .chain(rules)
            .chain(settings)
            .chain(offloads)
            .chain(country)
            .chain(radios)
            .chain(filtering)
            .chain(ports)
            .chain(vlans)
            .collect()
    }
}

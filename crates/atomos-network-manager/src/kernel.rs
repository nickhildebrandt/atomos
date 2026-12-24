// SPDX-License-Identifier: Apache-2.0

//! What the kernel has (research atomos-network-manager, section 4.6,
//! layer K), the writes the reconciler makes to it, and the one interface
//! both go through: [`Kernel`]. The netlink layer is the kernel's
//! ([`crate::netlink::Rtnetlink`]); a test hands the reconciler a kernel of
//! its own, deterministic, with the same interface.
//!
//! **Ownership is the kernel's to say.** A route, a rule and an address the
//! reconciler made carry atomos's own protocol number, [`PROTOCOL`], in the
//! field the kernel keeps for who made it (`rtm_protocol`, `FRA_PROTOCOL`,
//! `IFA_PROTO`), so that what the reconciler may take away is told from the
//! kernel's answer and never from a list of its own: one it did not make --
//! the kernel's prefix routes, a CNI's, an administrator's -- is never
//! touched (research section 4.13, O6).

use std::fmt;
use std::net::IpAddr;

use atomos_network_plan::{BondMode, Family, MacvlanMode, Prefix};

/// The protocol number atomos's routes, rules and addresses carry: 167,
/// which neither the kernel's `rtnetlink.h` nor iproute2's `rt_protos`
/// assigns to anyone.
pub const PROTOCOL: u8 = 167;

/// The main routing table.
pub const MAIN: u32 = 254;

/// The type of a route that forwards (`RTN_UNICAST`): the one type the
/// reconciler makes.
pub const UNICAST: u8 = 1;

/// What the kernel has, at one moment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Observed {
    /// Every link.
    pub links: Vec<KernelLink>,
    /// Every address, of both families.
    pub addresses: Vec<KernelAddress>,
    /// Every route of every table, of both families.
    pub routes: Vec<KernelRoute>,
    /// Every routing rule, of both families.
    pub rules: Vec<KernelRule>,
}

impl Observed {
    /// The link of this name.
    #[must_use]
    pub fn link(&self, name: &str) -> Option<&KernelLink> {
        self.links.iter().find(|link| link.name == name)
    }

    /// The link of this index.
    #[must_use]
    pub fn indexed(&self, index: u32) -> Option<&KernelLink> {
        self.links.iter().find(|link| link.index == index)
    }
}

/// A link, as the kernel says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelLink {
    /// Its index, which stays the link's as long as it is there.
    pub index: u32,
    /// Its name.
    pub name: String,
    /// What it is.
    pub kind: KernelKind,
    /// The index of the bond or bridge it is a member of.
    pub master: Option<u32>,
    /// The index of the link it is on, for a VLAN device or a macvlan link.
    pub parent: Option<u32>,
    /// Whether it is administratively up (`IFF_UP`).
    pub up: bool,
    /// Whether it has a carrier (`IFLA_CARRIER`): a cable plugged in and a
    /// partner at its other end, an access point associated; none where
    /// the kernel says nothing of it.
    pub carrier: Option<bool>,
    /// Whether removing its primary IPv4 address of a subnet promotes the
    /// next of the subnet in its place (`promote_secondaries`), rather than
    /// taking every secondary with it; none where the link has no IPv4
    /// configuration.
    pub promote_secondaries: Option<bool>,
}

/// What a link is, as the kernel says it: its `IFLA_INFO_KIND` and what of
/// its `IFLA_INFO_DATA` the reconciler compares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelKind {
    /// No kind: a device a driver made, a card.
    Device,
    /// The loopback link (`IFF_LOOPBACK`): no card, and nobody's to join.
    Loopback,
    /// A card a wireless driver made: the radio of a wireless network,
    /// which cfg80211 says by the device's type (`DEVTYPE=wlan` in its
    /// uevent) and route netlink does not.
    Wireless,
    /// One end of a virtual wire pair (`veth`): the card a container or a
    /// network namespace has.
    Veth,
    /// A bond, and its mode where the kernel said it.
    Bond {
        /// Its mode.
        mode: Option<BondMode>,
    },
    /// A VLAN device, and its id.
    Vlan {
        /// Its id.
        id: u16,
    },
    /// A bridge, and whether its ports filter by VLAN where the kernel
    /// said it.
    Bridge {
        /// Whether it filters by VLAN.
        vlan_filtering: Option<bool>,
    },
    /// A dummy link.
    Dummy,
    /// A macvlan link, and its mode where the kernel said it.
    Macvlan {
        /// Its mode.
        mode: Option<MacvlanMode>,
    },
    /// A `WireGuard` link.
    Wireguard,
    /// Any other kind, by the word the kernel names it with.
    Other(String),
}

/// An address on a link, as the kernel says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelAddress {
    /// The link it is on.
    pub link: u32,
    /// The address, and its prefix length.
    pub local: Prefix,
    /// Who made it (`IFA_PROTO`): [`PROTOCOL`] for the reconciler's, 0
    /// where nobody said.
    pub protocol: u8,
    /// Whether duplicate address detection found another node holding it
    /// (`IFA_F_DADFAILED`, RFC 4862, section 5.4.5): the kernel keeps it on
    /// the link and never uses it.
    pub failed: bool,
}

/// A route, as the kernel says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelRoute {
    /// Its table.
    pub table: u32,
    /// Where to.
    pub destination: Prefix,
    /// The router it goes through.
    pub gateway: Option<IpAddr>,
    /// The link it leaves by.
    pub link: Option<u32>,
    /// Its metric (`RTA_PRIORITY`).
    pub metric: u32,
    /// Who made it (`rtm_protocol`).
    pub protocol: u8,
    /// Its type (`rtm_type`): [`UNICAST`] for one that forwards, another
    /// for a blackhole, an unreachable or a local route. The kernel takes a
    /// route away only when asked with its type.
    pub kind: u8,
}

/// A routing rule, as the kernel says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelRule {
    /// Its family.
    pub family: Family,
    /// When it is asked.
    pub priority: u32,
    /// The table it asks.
    pub table: u32,
    /// The mark a packet must carry, where it asks for one.
    pub mark: Option<u32>,
    /// The longest prefix it passes over, where it passes over one.
    pub suppress_prefix_length: Option<u8>,
    /// Who made it (`FRA_PROTOCOL`).
    pub protocol: u8,
}

/// A link the reconciler makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Made {
    /// A bond.
    Bond {
        /// How its members share the traffic.
        mode: BondMode,
    },
    /// A VLAN device on the link of this index.
    Vlan {
        /// The link it is on.
        parent: u32,
        /// Its id.
        id: u16,
    },
    /// A bridge.
    Bridge {
        /// Whether its ports filter by VLAN.
        vlan_filtering: bool,
    },
    /// A dummy link.
    Dummy,
    /// A macvlan link on the link of this index.
    Macvlan {
        /// The link it is on.
        parent: u32,
        /// How it shares its parent.
        mode: MacvlanMode,
    },
    /// A `WireGuard` link, made with no key and no peer: it stays down until
    /// its writer configures it.
    Wireguard,
}

/// A link a write is about: its index, and its name for the journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    /// Its index.
    pub index: u32,
    /// Its name.
    pub name: String,
}

/// One write to the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// A link made, administratively down (phase T2).
    Create {
        /// Its name.
        name: String,
        /// What it is.
        made: Made,
    },
    /// A link made a member of a bond or a bridge (phase T3), or taken out
    /// of one (`master` none).
    Enslave {
        /// The member.
        link: Subject,
        /// Its master, or none.
        master: Option<Subject>,
    },
    /// An address added (phase T4).
    AddAddress {
        /// The link.
        link: Subject,
        /// The address.
        local: Prefix,
    },
    /// A link told to promote the next IPv4 address of a subnet when the
    /// primary goes (phase T3).
    Promote(Subject),
    /// A link set administratively up or down (phase T5).
    SetUp {
        /// The link.
        link: Subject,
        /// Up, or down.
        up: bool,
    },
    /// A route added (phase T6).
    AddRoute(KernelRoute, Subject),
    /// A route of the reconciler's own replaced in one write by one under the
    /// same key (phase T6): the kernel holds one or the other at every
    /// moment, never neither (`NLM_F_REPLACE`).
    ReplaceRoute(KernelRoute, Subject),
    /// A rule added (phase T6).
    AddRule(KernelRule),
    /// A route of the reconciler's own taken away.
    DeleteRoute(KernelRoute),
    /// A rule of the reconciler's own taken away.
    DeleteRule(KernelRule),
    /// An address of the reconciler's own taken away.
    DeleteAddress {
        /// The link.
        link: Subject,
        /// The address.
        local: Prefix,
    },
}

impl Action {
    /// Whether the write takes something away.
    #[must_use]
    pub fn takes_away(&self) -> bool {
        matches!(
            self,
            Self::DeleteRoute(_) | Self::DeleteRule(_) | Self::DeleteAddress { .. }
        )
    }

    /// The link the write is about, by name: what a failure of it blocks.
    #[must_use]
    pub fn subject(&self) -> Option<&str> {
        match self {
            Self::Create { name, .. } => Some(name),
            Self::Enslave { link, .. }
            | Self::AddAddress { link, .. }
            | Self::Promote(link)
            | Self::SetUp { link, .. }
            | Self::AddRoute(_, link)
            | Self::ReplaceRoute(_, link)
            | Self::DeleteAddress { link, .. } => Some(&link.name),
            Self::AddRule(_) | Self::DeleteRoute(_) | Self::DeleteRule(_) => None,
        }
    }
}

impl fmt::Display for Made {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bond { .. } => formatter.write_str("bond"),
            Self::Vlan { id, .. } => write!(formatter, "VLAN device of id {id}"),
            Self::Bridge { .. } => formatter.write_str("bridge"),
            Self::Dummy => formatter.write_str("dummy link"),
            Self::Macvlan { .. } => formatter.write_str("macvlan link"),
            Self::Wireguard => formatter.write_str("WireGuard link"),
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Create { name, made } => write!(formatter, "making the {made} {name}"),
            Self::Enslave {
                link,
                master: Some(master),
            } => write!(
                formatter,
                "making {} a member of {}",
                link.name, master.name
            ),
            Self::Enslave { link, master: None } => {
                write!(formatter, "taking {} out of its master", link.name)
            }
            Self::AddAddress { link, local } => {
                write!(formatter, "adding the address {local} to {}", link.name)
            }
            Self::Promote(link) => write!(
                formatter,
                "telling {} to promote a secondary address in place of its primary",
                link.name
            ),
            Self::SetUp { link, up } => write!(
                formatter,
                "setting {} {}",
                link.name,
                if *up { "up" } else { "down" }
            ),
            Self::AddRoute(route, link) => write!(
                formatter,
                "adding the route to {} in table {} by {}",
                route.destination, route.table, link.name
            ),
            Self::ReplaceRoute(route, link) => write!(
                formatter,
                "replacing the route to {} in table {} by {}",
                route.destination, route.table, link.name
            ),
            Self::AddRule(rule) => {
                write!(formatter, "adding the rule of priority {}", rule.priority)
            }
            Self::DeleteRoute(route) => write!(
                formatter,
                "taking away the route to {} in table {}",
                route.destination, route.table
            ),
            Self::DeleteRule(rule) => write!(
                formatter,
                "taking away the rule of priority {}",
                rule.priority
            ),
            Self::DeleteAddress { link, local } => {
                write!(
                    formatter,
                    "taking the address {local} away from {}",
                    link.name
                )
            }
        }
    }
}

/// The kernel, read and written.
pub trait Kernel {
    /// What it has now: every link, address, route and rule, read whole.
    ///
    /// # Errors
    ///
    /// Where it could not be read.
    fn observe(&mut self) -> Result<Observed, crate::netlink::Error>;

    /// One write.
    ///
    /// # Errors
    ///
    /// Where the kernel refused it.
    fn apply(&mut self, action: &Action) -> Result<(), crate::netlink::Error>;
}

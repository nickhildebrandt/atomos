// SPDX-License-Identifier: Apache-2.0

//! The writes the reconciler makes to the kernel (research
//! atomos-network-manager, section 4.6, layer K), and the one interface it
//! reads and writes the kernel through: [`Kernel`]. What the kernel has is
//! said in atomos-netlink's objects ([`atomos_netlink::route`], decision
//! 0312), the one reading of the route family. The netlink layer is the kernel's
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

use std::collections::BTreeMap;
use std::fmt;
use std::os::fd::BorrowedFd;

use atomos_ip_address::Prefix;
use atomos_netlink::ethtool::Features;
use atomos_netlink::route::{Congestion, InetSetting, KernelRoute, KernelRule, Observed};
use atomos_network_plan::{BondMode, Country, MacvlanMode};
use atomos_syscall::event::PollFlags;

use crate::intended::Offload;
use crate::wifi::rfkill::{self, Radios};

/// The protocol number atomos's routes, rules and addresses carry: 167,
/// which neither the kernel's `rtnetlink.h` nor iproute2's `rt_protos`
/// assigns to anyone.
pub const PROTOCOL: u8 = 167;

/// The main routing table.
pub const MAIN: u32 = 254;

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
    /// A setting of a link's IPv4 configuration written (phase T3).
    Configure {
        /// The link.
        link: Subject,
        /// The setting.
        setting: InetSetting,
        /// Its value.
        value: u32,
    },
    /// An offload of a link's turned on or off (phase T3).
    Offload {
        /// The link.
        link: Subject,
        /// The offload.
        offload: Offload,
        /// On, or off.
        on: bool,
    },
    /// The regulatory domain asked to be a country's (phase T3): the
    /// kernel's regulatory core takes it in its own time.
    Country(Country),
    /// Every radio of a kind blocked by software, or let go (phase T3).
    Radios {
        /// The kind.
        kind: rfkill::Kind,
        /// Blocked, or let go.
        blocked: bool,
    },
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
            | Self::Configure { link, .. }
            | Self::Offload { link, .. }
            | Self::SetUp { link, .. }
            | Self::AddRoute(_, link)
            | Self::ReplaceRoute(_, link)
            | Self::DeleteAddress { link, .. } => Some(&link.name),
            Self::AddRule(_)
            | Self::DeleteRoute(_)
            | Self::DeleteRule(_)
            | Self::Country(_)
            | Self::Radios { .. } => None,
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

/// The congestion control a route names, in the words said of it: said
/// where it names one, so that the journal says what a write changes or a
/// departure holds; nothing where it names none.
pub(crate) struct Controlled(pub(crate) Option<Congestion>);

impl fmt::Display for Controlled {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(congestion) => write!(formatter, " with the congestion control {congestion}"),
            None => Ok(()),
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
            Self::Configure {
                link,
                setting,
                value,
            } => write!(
                formatter,
                "setting the IPv4 setting {setting} of {} to {value}",
                link.name
            ),
            Self::Offload { link, offload, on } => write!(
                formatter,
                "turning the offload {offload} of {} {}",
                link.name,
                if *on { "on" } else { "off" }
            ),
            Self::Country(country) => write!(
                formatter,
                "asking the kernel for the regulatory domain of {country}"
            ),
            Self::Radios { kind, blocked } => write!(
                formatter,
                "{} every {kind} radio",
                if *blocked { "blocking" } else { "letting go" }
            ),
            Self::SetUp { link, up } => write!(
                formatter,
                "setting {} {}",
                link.name,
                if *up { "up" } else { "down" }
            ),
            Self::AddRoute(route, link) => write!(
                formatter,
                "adding the route to {} in table {} by {}{}",
                route.destination,
                route.table,
                link.name,
                Controlled(route.congestion)
            ),
            Self::ReplaceRoute(route, link) => write!(
                formatter,
                "replacing the route to {} in table {} by {}{}",
                route.destination,
                route.table,
                link.name,
                Controlled(route.congestion)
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

/// What the kernel has of the machine's devices beside the route family's
/// objects: each link's offloads, the regulatory domain, and the radios'
/// switches.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Devices {
    /// The features of each link ethtool says them of, by the link's index.
    pub features: BTreeMap<u32, Features>,
    /// The regulatory domain, where the machine has the kernel's wireless
    /// core (cfg80211, whose generic family nl80211 is); none where it has
    /// not, and no radio to tell.
    pub regulatory: Option<Regulatory>,
    /// The radios' switches, as their events told them.
    pub radios: Radios,
}

/// The kernel's regulatory domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Regulatory {
    /// Its country, as the kernel says it: two letters, `00` for the
    /// world's, or the kernel's words for an intersection (`98`) or none
    /// (`99`).
    pub country: String,
}

/// The kernel, read and written.
pub trait Kernel {
    /// What it has now: every link, address, route and rule, read whole.
    ///
    /// # Errors
    ///
    /// Where it could not be read.
    fn observe(&mut self) -> Result<Observed, crate::netlink::Error>;

    /// What it has now of the devices of the links of `observed`: their
    /// offloads, the regulatory domain, the radios' switches. A link whose
    /// features cannot be read -- gone since `observed` was read -- is
    /// left out.
    ///
    /// # Errors
    ///
    /// Where what it has could not be read.
    fn devices(&mut self, observed: &Observed) -> Result<Devices, crate::netlink::Error>;

    /// What tells of a change of the devices beside the route family's
    /// announcements -- ethtool's, the regulatory core's, the radios'
    /// switches' --, to be waited on with them: each with the events it is
    /// waited for.
    fn watched(&self) -> Vec<(BorrowedFd<'_>, PollFlags)>;

    /// What those announced since the last call taken in, so that they are
    /// waited on again: whether there was any.
    ///
    /// # Errors
    ///
    /// Where they could not be read.
    fn heard(&mut self) -> Result<bool, crate::netlink::Error>;

    /// One write.
    ///
    /// # Errors
    ///
    /// Where the kernel refused it.
    fn apply(&mut self, action: &Action) -> Result<(), crate::netlink::Error>;
}

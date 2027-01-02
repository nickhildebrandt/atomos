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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::os::fd::BorrowedFd;

use atomos_ip_address::Prefix;
use atomos_netlink::ethtool::Features;
use atomos_netlink::route::{
    BridgePort, Congestion, InetSetting, KernelRoute, KernelRule, Observed, VlanMembership,
};
use atomos_network_plan::{BondMode, Country, MacvlanMode, PortFlag};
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
    /// A bridge, its ports members of no VLAN as they join it (its default
    /// port VLAN none): a port carries what its VLANs, written before it
    /// is up, say, and nothing before.
    Bridge {
        /// Whether its ports filter by VLAN.
        vlan_filtering: bool,
        /// Whether it learns the source of a link-local frame.
        link_local_learning: bool,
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
    /// A bridge's options set: whether it filters its ports' frames by
    /// VLAN, and whether it learns the source of a link-local frame (phase
    /// T3, before its ports are up).
    Filter {
        /// The bridge.
        bridge: Subject,
        /// Whether it filters by VLAN.
        vlan_filtering: bool,
        /// Whether it learns link-local sources.
        link_local_learning: bool,
    },
    /// Flags of a bridge's port written, each it says, once the port is the
    /// bridge's member and before it is up (phase T3). It has no word for a
    /// port's spanning-tree state, which is mstpd's alone (decision 0085).
    Flag {
        /// The port.
        link: Subject,
        /// The flags written.
        flags: BridgePort,
    },
    /// VLANs of a bridge's port -- or of the bridge itself, its `own` --
    /// each made a member as it says, once the port is the bridge's member
    /// and before it is up (phase T3).
    Vlans {
        /// The port, or the bridge.
        link: Subject,
        /// The VLANs, by id, each with how it is to be a member.
        vlans: BTreeMap<u16, VlanMembership>,
        /// Whether they are the bridge's own.
        own: bool,
    },
    /// VLANs a bridge's port -- or the bridge itself, its `own` -- is taken
    /// out of (phase T3, before the VLANs it is to be a member of).
    Unvlan {
        /// The port, or the bridge.
        link: Subject,
        /// The VLANs, by id.
        vids: BTreeSet<u16>,
        /// Whether they are the bridge's own.
        own: bool,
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

/// The addresses a write names, which the journal has in fields of their
/// own, written as personal, and never in its text: an address learnt on
/// another's network, and its router, tell where the machine and its
/// person are (the coordinator's ruling on coretech-r148's finding 1,
/// 2027-01-01). A write's text ([`Worded`]) says none of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Addressed {
    /// The machine's own address it adds or takes away.
    pub local: Option<Prefix>,
    /// Where the route it writes goes to.
    pub destination: Option<Prefix>,
    /// The router the route it writes goes through.
    pub gateway: Option<IpAddr>,
}

/// A write, or an object of the plan, in words -- two ways, so that no text
/// names an address by chance (coretech's review S1, 2027-01-01). Its
/// `Display`, which the journal's text and every other text are written
/// in, names none: each address it is about is said in a field of its own
/// ([`Addressed`]), written as personal. [`Worded::whole`] says it with its
/// addresses: what tells one write or one object from another, kept by the
/// reconciler and read by the tests, and written to no journal.
pub trait Worded {
    /// `self` in words: with its addresses where `addressed`, without
    /// them where not.
    ///
    /// # Errors
    ///
    /// Where `formatter` refuses what is written.
    fn worded(&self, formatter: &mut fmt::Formatter<'_>, addressed: bool)
    -> Result<(), fmt::Error>;

    /// `self` in words with its addresses: never a journal's text.
    #[must_use]
    fn whole(&self) -> Whole<'_, Self>
    where
        Self: Sized,
    {
        Whole(self)
    }
}

/// A [`Worded`] in words with its addresses ([`Worded::whole`]).
#[derive(Debug)]
pub struct Whole<'a, T>(&'a T);

impl<T: Worded> fmt::Display for Whole<'_, T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.worded(formatter, true)
    }
}

/// `one` in words: with its addresses where `addressed` ([`Worded`]).
pub(crate) fn in_words<T: Worded + fmt::Display>(one: &T, addressed: bool) -> String {
    if addressed {
        one.whole().to_string()
    } else {
        one.to_string()
    }
}

impl Action {
    /// The addresses the write names: an address's, or a route's
    /// destination and router; none for a write of anything else.
    #[must_use]
    pub const fn addressed(&self) -> Addressed {
        match self {
            Self::AddAddress { local, .. } | Self::DeleteAddress { local, .. } => Addressed {
                local: Some(*local),
                destination: None,
                gateway: None,
            },
            Self::AddRoute(route, _) | Self::ReplaceRoute(route, _) | Self::DeleteRoute(route) => {
                Addressed {
                    local: None,
                    destination: Some(route.destination),
                    gateway: route.gateway,
                }
            }
            Self::Create { .. }
            | Self::Enslave { .. }
            | Self::Configure { .. }
            | Self::Offload { .. }
            | Self::Filter { .. }
            | Self::Flag { .. }
            | Self::Vlans { .. }
            | Self::Unvlan { .. }
            | Self::Country(_)
            | Self::Radios { .. }
            | Self::SetUp { .. }
            | Self::AddRule(_)
            | Self::DeleteRule(_) => Addressed {
                local: None,
                destination: None,
                gateway: None,
            },
        }
    }

    /// The phase of a transaction the write is of, in its word (research
    /// section 4.9): `create` (T2), `protect` (T3), `address` (T4), `up`
    /// (T5) and `route` (T6) as a link comes, `down` and `withdraw` as what
    /// is on it goes -- the value of a journal entry's `ATOMOS_PHASE`.
    #[must_use]
    pub const fn phase(&self) -> &'static str {
        match self {
            Self::Create { .. } => "create",
            Self::Enslave { .. }
            | Self::Configure { .. }
            | Self::Offload { .. }
            | Self::Filter { .. }
            | Self::Flag { .. }
            | Self::Vlans { .. }
            | Self::Unvlan { .. }
            | Self::Country(_)
            | Self::Radios { .. } => "protect",
            Self::AddAddress { .. } => "address",
            Self::SetUp { up: true, .. } => "up",
            Self::SetUp { up: false, .. } => "down",
            Self::AddRoute(..) | Self::ReplaceRoute(..) | Self::AddRule(_) => "route",
            Self::DeleteRoute(_) | Self::DeleteRule(_) | Self::DeleteAddress { .. } => "withdraw",
        }
    }

    /// Whether the write takes something away.
    #[must_use]
    pub fn takes_away(&self) -> bool {
        matches!(
            self,
            Self::DeleteRoute(_) | Self::DeleteRule(_) | Self::DeleteAddress { .. }
        )
    }

    /// The route `self` writes, written with the kernel's default
    /// congestion control instead of the one it names, and that one; none
    /// for a write of anything else, or of a route that names none.
    #[must_use]
    pub fn uncontrolled(&self) -> Option<(Congestion, Self)> {
        let without = |route: &KernelRoute| KernelRoute {
            congestion: None,
            ..*route
        };
        match self {
            Self::AddRoute(route, link) => route
                .congestion
                .map(|control| (control, Self::AddRoute(without(route), link.clone()))),
            Self::ReplaceRoute(route, link) => route
                .congestion
                .map(|control| (control, Self::ReplaceRoute(without(route), link.clone()))),
            _ => None,
        }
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
            | Self::Filter { bridge: link, .. }
            | Self::Flag { link, .. }
            | Self::Vlans { link, .. }
            | Self::Unvlan { link, .. }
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

/// A write in words, without the addresses it names ([`Worded`]).
impl fmt::Display for Action {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.worded(formatter, false)
    }
}

/// A write in words: with the addresses it names where whole, each said in
/// a field of its own otherwise ([`Addressed`]).
impl Worded for Action {
    #[expect(
        clippy::too_many_lines,
        reason = "the words of every write the reconciler makes, one arm a kind of write, in one place"
    )]
    fn worded(
        &self,
        formatter: &mut fmt::Formatter<'_>,
        addressed: bool,
    ) -> Result<(), fmt::Error> {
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
            Self::AddAddress { link, .. } if !addressed => {
                write!(formatter, "adding an address to {}", link.name)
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
            Self::Filter {
                bridge,
                vlan_filtering,
                link_local_learning,
            } => write!(
                formatter,
                "setting the bridge {}'s VLAN filtering {} and its link-local learning {}",
                bridge.name,
                if *vlan_filtering { "on" } else { "off" },
                if *link_local_learning { "on" } else { "off" }
            ),
            Self::Flag { link, flags } => {
                let said: Vec<String> = flagged(flags)
                    .into_iter()
                    .map(|(word, value)| format!("{word} {value}"))
                    .collect();
                write!(
                    formatter,
                    "setting the port {}'s flags {}",
                    link.name,
                    said.join(", ")
                )
            }
            Self::Vlans { link, vlans, own } => {
                let said: Vec<String> = vlans
                    .iter()
                    .map(|(vid, membership)| format!("{vid}{}", member_words(*membership)))
                    .collect();
                let whose = whose(link, *own);
                write!(
                    formatter,
                    "making {whose} a member of the VLAN {}",
                    said.join(", ")
                )
            }
            Self::Unvlan { link, vids, own } => {
                let vids: Vec<String> = vids.iter().map(ToString::to_string).collect();
                let whose = whose(link, *own);
                write!(
                    formatter,
                    "taking {whose} out of the VLAN {}",
                    vids.join(", ")
                )
            }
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
            Self::AddRoute(route, link) if !addressed => write!(
                formatter,
                "adding a route in table {} by {}{}",
                route.table,
                link.name,
                Controlled(route.congestion)
            ),
            Self::ReplaceRoute(route, link) if !addressed => write!(
                formatter,
                "replacing a route in table {} by {}{}",
                route.table,
                link.name,
                Controlled(route.congestion)
            ),
            Self::DeleteRoute(route) if !addressed => {
                write!(formatter, "taking away a route in table {}", route.table)
            }
            Self::DeleteAddress { link, .. } if !addressed => {
                write!(formatter, "taking an address away from {}", link.name)
            }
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

/// The flags `flags` says, each by `bridge link`'s word with its value:
/// `on` or `off`, and the most multicast groups as a number.
#[must_use]
pub fn flagged(flags: &BridgePort) -> Vec<(&'static str, String)> {
    let switched = |on: bool| if on { "on" } else { "off" }.to_owned();
    [
        (PortFlag::Learning, flags.learning),
        (PortFlag::UnicastFlood, flags.unicast_flood),
        (PortFlag::MulticastFlood, flags.multicast_flood),
        (PortFlag::BroadcastFlood, flags.broadcast_flood),
        (PortFlag::Isolated, flags.isolated),
        (PortFlag::Locked, flags.locked),
        (PortFlag::Mab, flags.mab),
        (PortFlag::NeighbourSuppression, flags.neighbour_suppression),
        (PortFlag::FastLeave, flags.fast_leave),
    ]
    .into_iter()
    .filter_map(|(flag, value)| Some((flag.word(), switched(value?))))
    .chain(
        flags
            .multicast_groups_most
            .map(|most| ("mcast_max_groups", most.to_string())),
    )
    .collect()
}

/// A bridge's port, or the bridge itself where `own`, in words.
fn whose(link: &Subject, own: bool) -> String {
    if own {
        format!("the bridge {}", link.name)
    } else {
        format!("the port {}", link.name)
    }
}

/// How a link is a member of a VLAN, in words: as its port VLAN or not,
/// leaving it tagged or not.
fn member_words(membership: VlanMembership) -> &'static str {
    match (membership.pvid, membership.untagged) {
        (true, true) => " untagged, its port VLAN",
        (true, false) => ", its port VLAN, leaving it tagged",
        (false, true) => " untagged, not its port VLAN",
        (false, false) => " tagged",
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

// SPDX-License-Identifier: Apache-2.0

//! The route family (rtnetlink(7)), typed: the links, addresses, routes,
//! rules and neighbours the kernel has, as it says them in a dump or an
//! announcement -- the one reading of `netlink-packet-route`'s messages
//! that the Network Manager compares with its plan and every other reader
//! of the kernel's network shows (decision 0312).
//!
//! What is read of each object is what a reader of atomos asks of it
//! today; a reader that needs more widens the object here, never beside it.
//! Every object the kernel says is read, none passed over for what a reader
//! does with it: a routing rule that selects by more than a whole mark, or
//! does other than ask a table, is said as such ([`ObservedRule::Wider`]),
//! and which rules are the Network Manager's to compare is its reconciler's
//! choice. A bond's or a macvlan link's mode is said in the plan's words,
//! so that a mode the plan has no word for reads as unsaid.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use atomos_ip_address::{Family, Prefix};
use atomos_network_plan::{BondMode, MacvlanMode};
use netlink_packet_route::address::{
    AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage, AddressScope,
};
use netlink_packet_route::link::{
    AfSpecBridge, AfSpecInet, AfSpecUnspec, BridgeBooleanOptionFlags, BridgeBooleanOptions,
    BridgeFlag, BridgeVlanInfo, BridgeVlanInfoFlags, InetDevConf, InfoBond, InfoBridge,
    InfoBridgePort, InfoData, InfoKind, InfoMacVlan, InfoPortData, InfoPortKind, InfoVlan,
    InfoVxlan, LinkAttribute, LinkExtentMask, LinkFlags, LinkInfo, LinkLayerType, LinkMessage,
    LinkXdp, MacVlanMode, State,
};
use netlink_packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState,
};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteFlags, RouteMessage, RouteMetric, RouteProtocol, RouteScope,
    RouteType, RouteVia,
};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

use crate::attributes::Malformed;

pub use self::asked::{every_address, link_indexed, link_named};

mod asked;

/// The multicast group the kernel announces every change of a link to
/// (`RTMGRP_LINK`, the bit of `RTNLGRP_LINK`): a socket bound to it hears
/// a link made, removed, brought up or down, and each state the link watch
/// writes.
pub const LINK_ANNOUNCEMENTS: u32 = 1;

/// The multicast groups the kernel announces every change of a route to,
/// of IPv4 and of IPv6 (`RTMGRP_IPV4_ROUTE` and `RTMGRP_IPV6_ROUTE`, the
/// bits of `RTNLGRP_IPV4_ROUTE`, 7, and `RTNLGRP_IPV6_ROUTE`, 11): a socket
/// bound to them hears each route made and taken away, in every table.
pub const ROUTE_ANNOUNCEMENTS: u32 = (1 << (7 - 1)) | (1 << (11 - 1));

/// The type of a route that forwards (`RTN_UNICAST`, a
/// [`KernelRoute::kind`]): a way somewhere, as against the kernel's local
/// and broadcast routes of an address, a blackhole, an unreachable one.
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
    pub rules: Vec<ObservedRule>,
    /// The VLANs of every bridge's port, and of each bridge itself, that is
    /// a member of any: what the bridge family's dump says
    /// ([`bridge_vlans`], [`port_vlans`]), each link once -- the dump says
    /// a port twice whose driver answers it as well (its own
    /// `ndo_bridge_getlink`), and its reader keeps the VLANs the bridge's
    /// message says. A port that is a member of none is not said.
    pub vlans: Vec<PortVlans>,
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

    /// The VLANs the link of this index is a member of, as a bridge's port
    /// or as a bridge itself: none where the dump said it of none.
    #[must_use]
    pub fn vlans_of(&self, index: u32) -> BTreeMap<u16, VlanMembership> {
        self.vlans
            .iter()
            .find(|port| port.index == index)
            .map_or_else(BTreeMap::new, |port| port.vlans.clone())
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
    /// Whether its carrier is on (`IFF_LOWER_UP`): the driver's word that
    /// its physical layer is up -- a cable plugged in with a partner at its
    /// other end, an access point associated. The kernel sets the flag only
    /// for a running link with its carrier (`dev_get_flags`), which is what
    /// every reader asks. The attribute `IFLA_CARRIER` is not read: it says
    /// the carrier of a link that is down too, which nothing may act on,
    /// and one link has one carrier.
    pub carrier: bool,
    /// Its operational state (`IFLA_OPERSTATE`, RFC 2863's `ifOperStatus`),
    /// as the kernel's link watch last wrote it; unknown where the kernel
    /// said none.
    pub state: State,
    /// Whether it carries multicast to a network (`IFF_MULTICAST`): never
    /// a loopback (`IFF_LOOPBACK`), which reaches only this machine.
    pub multicast: bool,
    /// What it reaches: a medium shared by the hosts on it, or the one far
    /// end of a link of two ends (`IFF_POINTOPOINT`).
    pub medium: Medium,
    /// The settings of its IPv4 configuration that atomos writes per link
    /// ([`InetSetting`]), as `IFLA_INET_CONF` says them; none where the
    /// link has no IPv4 configuration.
    pub inet: Option<InetConfiguration>,
    /// Its flags as a bridge's port, where it is one.
    pub port: Option<BridgePort>,
    /// The hardware address it came with (`IFLA_PERM_ADDRESS`), which a
    /// bond or a name udev gives later leaves as it was; none for a link
    /// the kernel made, which has no hardware.
    pub permanent_address: Option<Vec<u8>>,
    /// What its frames are, as the kernel types its link layer.
    pub framing: Framing,
    /// The id of the XDP program it runs natively -- by its driver,
    /// `IFLA_XDP_DRV_PROG_ID` within `IFLA_XDP` -- or, where none does,
    /// generically, `IFLA_XDP_SKB_PROG_ID`: the two modes atomos's ingress
    /// loader attaches in. The kernel gives each mode's id whether its
    /// program runs alone or beside another (`rtnl_xdp_fill`); an offloaded
    /// one is none of these.
    pub xdp: Option<u32>,
}

/// What a link's frames are, as the kernel types its link layer
/// (`ifi_type`, `ARPHRD_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// Ethernet's (`ARPHRD_ETHER`): a card's, a bridge's, a VLAN device's.
    Ethernet,
    /// A PPP session's (`ARPHRD_PPP`): the link a session over a line or
    /// over Ethernet (PPPoE) is carried on.
    Ppp,
    /// Any other: the loopback's, a tunnel's, a `WireGuard` link's.
    Other,
}

/// What a link reaches ([`KernelLink::medium`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Medium {
    /// A medium the hosts on it share: a wire, a radio, a bridge -- every
    /// link the kernel does not say has two ends.
    Shared,
    /// A link of two ends (`IFF_POINTOPOINT`): a tunnel's, a PPP session's,
    /// whose one far end is all it reaches -- no network of hosts beside
    /// the machine on it.
    PointToPoint,
}

/// A setting of a link's IPv4 configuration that atomos writes per link
/// (`IPV4_DEVCONF_*` of `linux/ip.h`, the kernel's
/// `/proc/sys/net/ipv4/conf/<link>/<name>`): each one the kernel reads of
/// the link itself -- alone, or beside `all` --, so that a value for every
/// link is a value written on each. Ordered as the kernel numbers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InetSetting {
    /// Whether the link answers ARP for addresses it routes elsewhere
    /// (`proxy_arp`; on where the link or `all` says so).
    ProxyArp,
    /// Whether an ICMP redirect is taken (`accept_redirects`; on a machine
    /// that does not forward, where the link or `all` says so).
    AcceptRedirects,
    /// Whether a redirect from a router of the machine's own is taken
    /// (`secure_redirects`; where the link or `all` says so).
    SecureRedirects,
    /// Whether ICMP redirects are sent (`send_redirects`; where the link
    /// or `all` says so).
    SendRedirects,
    /// The kernel's reverse-path filter (`rp_filter`; the higher of the
    /// link's value and `all`'s: off 0, strict 1, loose 2).
    RpFilter,
    /// Whether removing a subnet's primary IPv4 address promotes the next of
    /// the subnet in its place rather than taking every secondary with it
    /// (`promote_secondaries`; where the link or `all` says so).
    PromoteSecondaries,
    /// Whether the link answers ARP for addresses on itself, between the
    /// ports of a private VLAN (`proxy_arp_pvlan`; the link's alone).
    ProxyArpPvlan,
    /// Whether a route by the link is passed over while its carrier is
    /// down (`ignore_routes_with_linkdown`; where the link or `all` says
    /// so).
    IgnoreRoutesWithLinkdown,
}

impl InetSetting {
    /// Every setting, in the kernel's order.
    pub const ALL: [Self; 8] = [
        Self::ProxyArp,
        Self::AcceptRedirects,
        Self::SecureRedirects,
        Self::SendRedirects,
        Self::RpFilter,
        Self::PromoteSecondaries,
        Self::ProxyArpPvlan,
        Self::IgnoreRoutesWithLinkdown,
    ];

    /// The number `IFLA_INET_CONF` holds it under (`IPV4_DEVCONF_*`).
    #[must_use]
    pub const fn number(self) -> u16 {
        match self {
            Self::ProxyArp => 3,
            Self::AcceptRedirects => 4,
            Self::SecureRedirects => 5,
            Self::SendRedirects => 6,
            Self::RpFilter => 8,
            Self::PromoteSecondaries => 20,
            Self::ProxyArpPvlan => 25,
            Self::IgnoreRoutesWithLinkdown => 29,
        }
    }

    /// The word the kernel's sysctl names it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::ProxyArp => "proxy_arp",
            Self::AcceptRedirects => "accept_redirects",
            Self::SecureRedirects => "secure_redirects",
            Self::SendRedirects => "send_redirects",
            Self::RpFilter => "rp_filter",
            Self::PromoteSecondaries => "promote_secondaries",
            Self::ProxyArpPvlan => "proxy_arp_pvlan",
            Self::IgnoreRoutesWithLinkdown => "ignore_routes_with_linkdown",
        }
    }

    /// Its value in `conf`, as the kernel holds it: a word it never makes
    /// negative.
    fn of(self, conf: &InetDevConf) -> u32 {
        let value = match self {
            Self::ProxyArp => conf.proxy_arp,
            Self::AcceptRedirects => conf.accept_redirects,
            Self::SecureRedirects => conf.secure_redirects,
            Self::SendRedirects => conf.send_redirects,
            Self::RpFilter => conf.rp_filter,
            Self::PromoteSecondaries => conf.promote_secondaries,
            Self::ProxyArpPvlan => conf.proxy_arp_pvlan,
            Self::IgnoreRoutesWithLinkdown => conf.ignore_routes_with_linkdown,
        };
        value.cast_unsigned()
    }
}

impl std::fmt::Display for InetSetting {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A link's IPv4 configuration: each setting atomos writes per link, with
/// its value.
pub type InetConfiguration = BTreeMap<InetSetting, u32>;

/// A bridge port's flags (`IFLA_BRPORT_*`), as the kernel says them of a
/// link that is a port of a bridge: each where the kernel said it. The
/// port's spanning-tree state is mstpd's alone to write, and not read
/// here (research §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BridgePort {
    /// Whether it learns the addresses it hears (`IFLA_BRPORT_LEARNING`).
    pub learning: Option<bool>,
    /// Whether frames to an unknown unicast address flood to it
    /// (`IFLA_BRPORT_UNICAST_FLOOD`).
    pub unicast_flood: Option<bool>,
    /// Whether multicast frames flood to it (`IFLA_BRPORT_MCAST_FLOOD`).
    pub multicast_flood: Option<bool>,
    /// Whether broadcast frames flood to it (`IFLA_BRPORT_BCAST_FLOOD`).
    pub broadcast_flood: Option<bool>,
    /// Whether it is isolated: it reaches only ports that are not
    /// (`IFLA_BRPORT_ISOLATED`).
    pub isolated: Option<bool>,
    /// Whether it is locked: a source address is let in only where an
    /// entry the bridge did not learn says it (`IFLA_BRPORT_LOCKED`).
    pub locked: Option<bool>,
    /// Whether a locked port learns a source as locked for its
    /// authenticator to decide (`IFLA_BRPORT_MAB`).
    pub mab: Option<bool>,
    /// Whether the bridge answers neighbour solicitations and ARP for it
    /// (`IFLA_BRPORT_NEIGH_SUPPRESS`).
    pub neighbour_suppression: Option<bool>,
    /// The most multicast groups it joins, nought for no bound
    /// (`IFLA_BRPORT_MCAST_MAX_GROUPS`).
    pub multicast_groups_most: Option<u32>,
    /// Whether a group is left at once when its one host behind the port
    /// leaves it, with no query asked first (`IFLA_BRPORT_FAST_LEAVE`;
    /// decision 0085: only where one host is seen behind the port).
    pub fast_leave: Option<bool>,
}

impl BridgePort {
    /// What `infos` say of a port of a bridge.
    fn of(infos: &[InfoBridgePort]) -> Self {
        let mut port = Self::default();
        for info in infos {
            match info {
                InfoBridgePort::Learning(on) => port.learning = Some(*on),
                InfoBridgePort::UnicastFlood(on) => port.unicast_flood = Some(*on),
                InfoBridgePort::MulticastFlood(on) => port.multicast_flood = Some(*on),
                InfoBridgePort::BroadcastFlood(on) => port.broadcast_flood = Some(*on),
                InfoBridgePort::Isolated(on) => port.isolated = Some(*on),
                InfoBridgePort::Locked(on) => port.locked = Some(*on),
                InfoBridgePort::Mab(on) => port.mab = Some(*on),
                InfoBridgePort::NeighSupress(on) => port.neighbour_suppression = Some(*on),
                InfoBridgePort::MulticastMaxGroups(most) => {
                    port.multicast_groups_most = Some(*most);
                }
                InfoBridgePort::FastLeave(on) => port.fast_leave = Some(*on),
                _ => {}
            }
        }
        port
    }

    /// The flags it says, as the kernel takes them.
    fn infos(&self) -> Vec<InfoBridgePort> {
        let flags = [
            self.learning.map(InfoBridgePort::Learning),
            self.unicast_flood.map(InfoBridgePort::UnicastFlood),
            self.multicast_flood.map(InfoBridgePort::MulticastFlood),
            self.broadcast_flood.map(InfoBridgePort::BroadcastFlood),
            self.isolated.map(InfoBridgePort::Isolated),
            self.locked.map(InfoBridgePort::Locked),
            self.mab.map(InfoBridgePort::Mab),
            self.neighbour_suppression.map(InfoBridgePort::NeighSupress),
            self.multicast_groups_most
                .map(InfoBridgePort::MulticastMaxGroups),
            self.fast_leave.map(InfoBridgePort::FastLeave),
        ];
        flags.into_iter().flatten().collect()
    }
}

/// The request that makes the bridge of index `index` filter its ports'
/// frames by VLAN, or not (`vlan_filtering`), and learns the source of a
/// link-local frame, or not (`link_local_learning`), leaving the rest as it
/// is: `RTM_NEWLINK` of an existing link with its kind and
/// [`bridge_options`], as `ip link set ... type bridge vlan_filtering ...
/// no_linklocal_learn ...` asks it -- `RTM_SETLINK` does not read a link's
/// information. Sent without `NLM_F_CREATE`.
#[must_use]
pub fn set_bridge(
    index: u32,
    vlan_filtering: bool,
    link_local_learning: bool,
) -> RouteNetlinkMessage {
    let mut message = LinkMessage::default();
    message.header.index = index;
    message.attributes.push(LinkAttribute::LinkInfo(vec![
        LinkInfo::Kind(InfoKind::Bridge),
        LinkInfo::Data(InfoData::Bridge(bridge_options(
            vlan_filtering,
            link_local_learning,
        ))),
    ]));
    RouteNetlinkMessage::NewLink(message)
}

/// A bridge's options the reconciler writes, as its data says them:
/// `IFLA_BR_VLAN_FILTERING`, and `IFLA_BR_MULTI_BOOLOPT` with
/// `BR_BOOLOPT_NO_LL_LEARN` alone in its mask -- every other boolean option
/// left as it is.
#[must_use]
pub fn bridge_options(vlan_filtering: bool, link_local_learning: bool) -> Vec<InfoBridge> {
    let no_learning = BridgeBooleanOptionFlags::NoLinkLocalLearn;
    vec![
        InfoBridge::VlanFiltering(vlan_filtering),
        InfoBridge::MultiBoolOpt(BridgeBooleanOptions {
            value: if link_local_learning {
                BridgeBooleanOptionFlags::empty()
            } else {
                no_learning
            },
            mask: no_learning,
        }),
    ]
}

/// The request that sets the flags `port` says of the bridge port of
/// index `index`, leaving the rest as they are: `RTM_NEWLINK` of an
/// existing link with its port's data (`IFLA_INFO_SLAVE_DATA`), as `ip
/// link set ... type bridge_slave` asks it -- `RTM_SETLINK` does not read
/// a link's information. Sent without `NLM_F_CREATE`.
#[must_use]
pub fn set_bridge_port(index: u32, port: &BridgePort) -> RouteNetlinkMessage {
    let mut message = LinkMessage::default();
    message.header.index = index;
    message.attributes.push(LinkAttribute::LinkInfo(vec![
        LinkInfo::PortKind(InfoPortKind::Bridge),
        LinkInfo::PortData(InfoPortData::BridgePort(port.infos())),
    ]));
    RouteNetlinkMessage::NewLink(message)
}

/// `IFLA_INET_CONF`, within `IFLA_AF_SPEC`'s `AF_INET`.
const INET_CONFIGURATION: u16 = 1;

/// The request that sets `settings` of the IPv4 configuration of the link
/// of index `index`, each to its value, leaving the rest as they are:
/// `RTM_SETLINK` with `IFLA_AF_SPEC`, `AF_INET`, `IFLA_INET_CONF` nested,
/// one attribute a setting by its number -- a value of nought said as any
/// other (`inet_set_link_af`). The kernel takes all of them or none
/// (`inet_validate_link_af` reads each before one is set).
///
/// # Errors
///
/// [`Overlong`](crate::attributes::Overlong) for more settings than an
/// attribute can hold, which the eight there are never make.
pub fn set_inet(
    index: u32,
    settings: &[(InetSetting, u32)],
) -> Result<RouteNetlinkMessage, crate::attributes::Overlong> {
    let mut writer = crate::attributes::Writer::new();
    for (setting, value) in settings {
        writer.u32(setting.number(), *value);
    }
    let nested = writer.bytes()?;
    let mut message = LinkMessage::default();
    message.header.index = index;
    message
        .attributes
        .push(LinkAttribute::AfSpecUnspec(vec![AfSpecUnspec::Inet(vec![
            AfSpecInet::Other(netlink_packet_core::DefaultNla::new(
                INET_CONFIGURATION | crate::attributes::NESTED,
                nested,
            )),
        ])]));
    Ok(RouteNetlinkMessage::SetLink(message))
}

/// How a port is a member of a VLAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VlanMembership {
    /// Whether the VLAN is the port's own: untagged frames it receives are
    /// of it (`BRIDGE_VLAN_INFO_PVID`).
    pub pvid: bool,
    /// Whether frames of the VLAN leave the port untagged
    /// (`BRIDGE_VLAN_INFO_UNTAGGED`).
    pub untagged: bool,
}

/// The VLANs of a bridge's port, or of the bridge itself, as the kernel
/// says them in the bridge family's dump ([`bridge_vlans`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortVlans {
    /// The link's index.
    pub index: u32,
    /// Each VLAN it is a member of, by id.
    pub vlans: BTreeMap<u16, VlanMembership>,
}

/// The request for every bridge port's VLANs, and the bridges' own: a
/// dump of the bridge family (`AF_BRIDGE`) asking the VLANs in ranges
/// (`RTEXT_FILTER_BRVLAN_COMPRESSED`), as `bridge vlan show` asks it.
/// Linux 6.12 answers the membership whole this way; its VLAN dump
/// (`RTM_GETVLAN`) adds the per-VLAN options -- spanning-tree state,
/// multicast -- which no reader of atomos asks yet, and which
/// `netlink-packet-route` 0.34 does not read.
#[must_use]
pub fn bridge_vlans() -> RouteNetlinkMessage {
    let mut message = LinkMessage::default();
    message.header.interface_family = AddressFamily::Bridge;
    message.attributes.push(LinkAttribute::ExtMask(vec![
        LinkExtentMask::BrvlanCompressed,
    ]));
    RouteNetlinkMessage::GetLink(message)
}

/// The VLANs `message` -- of the bridge family's dump -- says of its link;
/// none for a message of another family. A range (`RANGE_BEGIN` to
/// `RANGE_END`) is each of its VLANs.
///
/// # Errors
///
/// [`Malformed`] for a range that does not close, closes before it
/// opens, opens again before it closes or runs backwards: a port's VLANs
/// are read whole or refused, never read as fewer (decision 0121).
pub fn port_vlans(message: &LinkMessage) -> Result<Option<PortVlans>, Malformed> {
    if message.header.interface_family != AddressFamily::Bridge {
        return Ok(None);
    }
    let mut vlans = BTreeMap::new();
    let mut open: Option<(u16, VlanMembership)> = None;
    for attribute in &message.attributes {
        let LinkAttribute::AfSpecBridge(specs) = attribute else {
            continue;
        };
        for spec in specs {
            let AfSpecBridge::VlanInfo(info) = spec else {
                continue;
            };
            let membership = VlanMembership {
                pvid: info.flags.contains(BridgeVlanInfoFlags::Pvid),
                untagged: info.flags.contains(BridgeVlanInfoFlags::Untagged),
            };
            if info.flags.contains(BridgeVlanInfoFlags::RangeBegin) {
                if open.is_some() {
                    return Err(Malformed);
                }
                open = Some((info.vid, membership));
            } else if info.flags.contains(BridgeVlanInfoFlags::RangeEnd) {
                let (first, membership) = open.take().ok_or(Malformed)?;
                if first > info.vid {
                    return Err(Malformed);
                }
                vlans.extend((first..=info.vid).map(|vid| (vid, membership)));
            } else {
                if open.is_some() {
                    return Err(Malformed);
                }
                vlans.insert(info.vid, membership);
            }
        }
    }
    if open.is_some() {
        return Err(Malformed);
    }
    Ok(Some(PortVlans {
        index: message.header.index,
        vlans,
    }))
}

/// The request that makes the link of index `index` -- a bridge's port, or
/// the bridge itself, where `own` -- a member of each VLAN of `vlans` as it
/// says (`RTM_SETLINK` of the bridge family with one
/// `IFLA_BRIDGE_VLAN_INFO` a VLAN, as `bridge vlan add` asks each); a
/// member already is made one as said. The kernel takes them in order, and
/// one it refuses leaves those before it taken (`br_afspec`).
#[must_use]
pub fn add_vlans(
    index: u32,
    vlans: &BTreeMap<u16, VlanMembership>,
    own: bool,
) -> RouteNetlinkMessage {
    let infos = vlans.iter().map(|(vid, membership)| {
        let mut flags = BridgeVlanInfoFlags::empty();
        flags.set(BridgeVlanInfoFlags::Pvid, membership.pvid);
        flags.set(BridgeVlanInfoFlags::Untagged, membership.untagged);
        (*vid, flags)
    });
    RouteNetlinkMessage::SetLink(vlan_message(index, infos, own))
}

/// The request that takes the link of index `index` out of each VLAN of
/// `vids` (`RTM_DELLINK` of the bridge family, one `IFLA_BRIDGE_VLAN_INFO`
/// a VLAN, as `bridge vlan del` asks each).
#[must_use]
pub fn remove_vlans(index: u32, vids: &BTreeSet<u16>, own: bool) -> RouteNetlinkMessage {
    let infos = vids.iter().map(|vid| (*vid, BridgeVlanInfoFlags::empty()));
    RouteNetlinkMessage::DelLink(vlan_message(index, infos, own))
}

/// The request that makes the link `name`, a VXLAN device of network
/// identifier `identifier` whose UDP socket the kernel holds at `port` on
/// the loopback, and brings it up (`RTM_NEWLINK` with its kind and data:
/// `IFLA_VXLAN_ID`, `IFLA_VXLAN_PORT`, `IFLA_VXLAN_LOCAL`), as `ip link add
/// <name> up type vxlan id <identifier> dstport <port> local 127.0.0.1`
/// asks it. Sent with `NLM_F_CREATE` and `NLM_F_EXCL`.
#[must_use]
pub fn add_vxlan(name: &str, identifier: u32, port: u16) -> RouteNetlinkMessage {
    let mut message = LinkMessage::default();
    message.header.flags = LinkFlags::Up;
    message.header.change_mask = LinkFlags::Up;
    message
        .attributes
        .push(LinkAttribute::IfName(name.to_owned()));
    message.attributes.push(LinkAttribute::LinkInfo(vec![
        LinkInfo::Kind(InfoKind::Vxlan),
        LinkInfo::Data(InfoData::Vxlan(vec![
            InfoVxlan::Id(identifier),
            InfoVxlan::Port(port),
            InfoVxlan::Local(Ipv4Addr::LOCALHOST),
        ])),
    ]));
    RouteNetlinkMessage::NewLink(message)
}

/// The request that takes the link `name` away (`RTM_DELLINK` by its
/// name, `IFLA_IFNAME`), as `ip link del <name>` asks it.
#[must_use]
pub fn remove_link(name: &str) -> RouteNetlinkMessage {
    let mut message = LinkMessage::default();
    message
        .attributes
        .push(LinkAttribute::IfName(name.to_owned()));
    RouteNetlinkMessage::DelLink(message)
}

/// A link message of the bridge family about VLANs of a link, each with
/// its flags: to the bridge's own VLANs where `own` (`BRIDGE_FLAGS_SELF`),
/// else the port's, which its bridge keeps (`BRIDGE_FLAGS_MASTER`, the
/// kernel's default).
fn vlan_message(
    index: u32,
    infos: impl Iterator<Item = (u16, BridgeVlanInfoFlags)>,
    own: bool,
) -> LinkMessage {
    let mut message = LinkMessage::default();
    message.header.interface_family = AddressFamily::Bridge;
    message.header.index = index;
    let mut specs = Vec::new();
    if own {
        specs.push(AfSpecBridge::Flags(BridgeFlag::LowerDev));
    }
    specs.extend(infos.map(|(vid, flags)| AfSpecBridge::VlanInfo(BridgeVlanInfo { flags, vid })));
    message.attributes.push(LinkAttribute::AfSpecBridge(specs));
    message
}

impl KernelLink {
    /// Whether a frame sent out of it now leaves it: the one rule of
    /// atomos for whether a link can send (`Documentation/networking/
    /// operstates.rst`). It is up and its carrier is on, and either its
    /// operational state is up, or the state is unknown on a link whose
    /// kind never states its operation ([`KernelKind::states_its_operation`]):
    /// the kernel documents an unknown state as one to use, "as setting
    /// operational state has not been implemented in every driver".
    ///
    /// An unknown state on a kind that does state its operation is no such
    /// thing: it is the moment before the kernel's link watch first wrote
    /// the state -- a wire's end is made with its carrier on and only then
    /// has it taken away -- and until the link watch has run, the link has
    /// no queue its frames leave by: a frame sent is dropped, counted as
    /// the link's, and its send succeeds. `IFF_RUNNING` reads that unknown
    /// state as running (`netif_oper_up`), which is why it is never asked.
    #[must_use]
    pub fn transmits(&self) -> bool {
        self.up
            && self.carrier
            && match self.state {
                State::Up => true,
                State::Unknown => !self.kind.states_its_operation(),
                _ => false,
            }
    }

    /// Whether it is coming up: up and its carrier on, but its operational
    /// state not yet written for that carrier -- down, its lower layer
    /// down, or unknown on a kind that states its operation. The kernel's
    /// link watch writes it after the carrier came on -- at once for an
    /// urgent event, else paced to about once a second
    /// (`linkwatch_fire_event`), later where the routing lock is busy -- and
    /// announces the link to `RTMGRP_LINK` once it has: then it transmits,
    /// or stays dormant or under test, as its driver says.
    #[must_use]
    pub fn coming_up(&self) -> bool {
        self.up
            && self.carrier
            && !self.transmits()
            && matches!(
                self.state,
                State::Unknown | State::Down | State::LowerLayerDown
            )
    }

    /// Whether it is a tunnel: a link whose packets another protocol
    /// carries to a far end ([`TUNNELS`], a `WireGuard` link among them) --
    /// what it reaches is wherever that end routes, never a network beside
    /// the machine -- or a link of two ends (`IFF_POINTOPOINT`: an IP
    /// tunnel, a PPP session), whose far end is all it reaches. The kinds
    /// of [`TUNNELS`] that carry Ethernet's frames -- `gretap`, `vxlan`,
    /// `geneve`, a `tun` driver's tap -- set no such flag, and are tunnels
    /// by their kind.
    #[must_use]
    pub fn is_tunnel(&self) -> bool {
        self.medium == Medium::PointToPoint
            || match &self.kind {
                KernelKind::Wireguard => true,
                KernelKind::Other(kind) => TUNNELS.contains(&kind.as_str()),
                _ => false,
            }
    }
}

/// The kinds of link (`IFLA_INFO_KIND`) whose packets another protocol
/// carries to a far end, by the names the kernel gives them: IP in IP
/// (`ipip`, `sit`, `ip6tnl`), GRE and its Ethernet form (`gre`, `gretap`,
/// `ip6gre`, `ip6gretap`, `erspan`, `ip6erspan`), `IPsec`'s (`vti`, `vti6`,
/// `xfrm`), UDP's (`vxlan`, `geneve`, `bareudp`, `gtp`, `amt`), the
/// kernel's `OpenVPN` (`ovpn`) and the `tun` driver's, a VPN program's link. A
/// `WireGuard` link is said as its own kind ([`KernelKind::Wireguard`]).
pub const TUNNELS: [&str; 19] = [
    "ipip",
    "sit",
    "ip6tnl",
    "gre",
    "gretap",
    "ip6gre",
    "ip6gretap",
    "erspan",
    "ip6erspan",
    "vti",
    "vti6",
    "xfrm",
    "vxlan",
    "geneve",
    "bareudp",
    "gtp",
    "amt",
    "ovpn",
    "tun",
];

/// The kernel's table of the machine's own and broadcast addresses
/// (`RT_TABLE_LOCAL`), the loopback's `127.0.0.0/8` among them: it holds
/// no route to a network beside the machine.
pub const LOCAL_TABLE: u32 = 255;

/// What a link is, as the kernel says it: its `IFLA_INFO_KIND` and what of
/// its `IFLA_INFO_DATA` the Network Manager compares with its plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelKind {
    /// No kind: a device a driver made, a card.
    Device,
    /// The loopback link (`IFF_LOOPBACK`): no card, and nobody's to join.
    Loopback,
    /// A card a wireless driver made: the radio of a wireless network,
    /// which cfg80211 says by the device's type (`DEVTYPE=wlan` in its
    /// uevent) and route netlink does not -- the Network Manager's reader
    /// of the devices says it.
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
        /// Whether it learns the source of a link-local frame
        /// (`01:80:c2:00:00:0X`): `BR_BOOLOPT_NO_LL_LEARN` off.
        link_local_learning: Option<bool>,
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

impl KernelKind {
    /// Whether its driver states its operation: sets its carrier, so that
    /// the kernel's link watch writes its operational state, and an unknown
    /// state is only the moment before it first did. A wire's end follows
    /// its peer, a bond its members, a bridge its ports, and a VLAN device
    /// and a macvlan link the link they are on. A dummy link and a
    /// `WireGuard` link never set a carrier: their state stays unknown for
    /// as long as they are there, and the kernel documents such a state as
    /// one to use (`operstates.rst` on `IF_OPER_UNKNOWN`: "Interface must
    /// be considered for user data as setting operational state has not
    /// been implemented in every driver"). A device a driver made, wired
    /// or wireless, the loopback, and a kind atomos does not name, are taken
    /// at that documented word. Each
    /// kind named is held to a real link by
    /// atomos-testkit's `tests/card.rs`: a VLAN device and a macvlan link
    /// made over a card whose carrier was on before them come up too.
    #[must_use]
    pub fn states_its_operation(&self) -> bool {
        match self {
            Self::Veth
            | Self::Bond { .. }
            | Self::Vlan { .. }
            | Self::Bridge { .. }
            | Self::Macvlan { .. } => true,
            Self::Device
            | Self::Loopback
            | Self::Wireless
            | Self::Dummy
            | Self::Wireguard
            | Self::Other(_) => false,
        }
    }
}

/// An address on a link, as the kernel says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelAddress {
    /// The link it is on.
    pub link: u32,
    /// The address, and its prefix length.
    pub local: Prefix,
    /// Who made it (`IFA_PROTO`): 167 for the Network Manager's (decision
    /// 0121), 0 where nobody said.
    pub protocol: u8,
    /// Whether duplicate address detection found another node holding it
    /// (`IFA_F_DADFAILED`, RFC 4862, section 5.4.5): the kernel keeps it on
    /// the link and never uses it.
    pub failed: bool,
    /// Whether its scope is the world's (`RT_SCOPE_UNIVERSE`), not the
    /// link's or the machine's own.
    pub global: bool,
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
    /// Its type (`rtm_type`): `RTN_UNICAST` (1) for one that forwards,
    /// another for a blackhole, an unreachable or a local route. The kernel
    /// takes a route away only when asked with its type.
    pub kind: u8,
    /// The TCP congestion control it names (`RTAX_CC_ALGO` in
    /// `RTA_METRICS`); none where it names none, and the kernel's default
    /// is a connection's.
    pub congestion: Option<Congestion>,
}

/// The longest name of a TCP congestion control: `TCP_CA_NAME_MAX`, 16,
/// with the zero that ends it.
pub const LONGEST_CONGESTION_NAME: usize = 15;

/// A TCP congestion control a route names, by the name the kernel
/// registered it under: 1 to [`LONGEST_CONGESTION_NAME`] bytes, as a route
/// the kernel holds may name any the kernel has.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Congestion {
    name: [u8; LONGEST_CONGESTION_NAME],
    length: u8,
}

impl Congestion {
    /// BBR (Cardwell et al., "BBR: Congestion-Based Congestion Control",
    /// ACM Queue 14(5), 2016; `tcp_bbr`, Linux 4.9, paced by the stack
    /// itself since 4.13): it models the path's bottleneck rate and round
    /// trip rather than reading a lost packet as congestion.
    pub const BBR: Self = Self {
        name: *b"bbr\0\0\0\0\0\0\0\0\0\0\0\0",
        length: 3,
    };

    /// The congestion control named `name`; none where the kernel could
    /// register no such name -- an empty one, or one longer than
    /// [`LONGEST_CONGESTION_NAME`] bytes.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        let bytes = name.as_bytes();
        let length = u8::try_from(bytes.len())
            .ok()
            .filter(|length| (1..=LONGEST_CONGESTION_NAME).contains(&usize::from(*length)))?;
        let mut held = [0; LONGEST_CONGESTION_NAME];
        held.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(Self { name: held, length })
    }

    /// Its name's bytes, as the kernel is told them.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.name
            .get(..usize::from(self.length))
            .unwrap_or(&self.name)
    }
}

impl std::fmt::Display for Congestion {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.bytes().escape_ascii())
    }
}

impl std::fmt::Debug for Congestion {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Congestion({self})")
    }
}

/// A routing rule the kernel holds (`fib_rule_hdr` and its `FRA_*`
/// attributes): every one of an IP family is one of these two, none left
/// out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedRule {
    /// A rule that asks a table and selects packets by a whole firewall
    /// mark at most -- the kind the Network Manager writes --, read with
    /// every selector and parameter it has.
    Marked(KernelRule),
    /// A rule that selects by more than a whole mark -- an address, an
    /// interface, a port, a protocol, a type of service, a user, a tunnel,
    /// part of a mark, an inverted match -- or does other than ask a table
    /// (a jump, a blackhole, an unreachable or prohibited destination):
    /// said with what every rule has, its further selectors not read yet.
    Wider(WiderRule),
}

/// A routing rule that selects by more than a whole mark, or does other
/// than ask a table ([`ObservedRule::Wider`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WiderRule {
    /// Its family.
    pub family: Family,
    /// When it is asked.
    pub priority: u32,
    /// Who made it (`FRA_PROTOCOL`).
    pub protocol: u8,
}

/// A routing rule that asks a table, selecting by a whole mark at most
/// ([`ObservedRule::Marked`]): the kind the Network Manager writes.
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

/// A neighbour -- an IP address's entry in a link's ARP or NDP cache
/// (RFC 826, RFC 4861) --, as the kernel says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelNeighbour {
    /// The link it is reached on.
    pub link: u32,
    /// Its IP address.
    pub address: IpAddr,
    /// Its link-layer address, where the kernel has one for it: none for
    /// an entry still being resolved, or failed.
    pub link_layer: Option<Vec<u8>>,
    /// Its state (`NUD_*`): resolving, reachable, stale, failed,
    /// permanent.
    pub state: NeighbourState,
}

/// What the messages of the four dumps -- links, addresses, routes and
/// rules -- say, together: what the kernel has. A message of another kind
/// -- a neighbour, an object taken away -- says nothing of it.
pub fn observed<'a>(messages: impl Iterator<Item = &'a RouteNetlinkMessage>) -> Observed {
    let mut observed = Observed::default();
    for message in messages {
        match message {
            RouteNetlinkMessage::NewLink(message) => observed.links.extend(link(message)),
            RouteNetlinkMessage::NewAddress(message) => {
                observed.addresses.extend(address(message));
            }
            RouteNetlinkMessage::NewRoute(message) => observed.routes.extend(route(message)),
            RouteNetlinkMessage::NewRule(message) => observed.rules.extend(rule(message)),
            _ => {}
        }
    }
    observed
}

/// The family of an address family's number, where it is an IP family.
fn family(family: AddressFamily) -> Option<Family> {
    match family {
        AddressFamily::Inet => Some(Family::Ipv4),
        AddressFamily::Inet6 => Some(Family::Ipv6),
        _ => None,
    }
}

/// The link a message of the route family says: a link's own message
/// (`RTM_NEWLINK`, of a dump, an answer or an announcement) read as
/// [`link`] reads it; none for a message of anything else.
#[must_use]
pub fn link_in(message: &RouteNetlinkMessage) -> Option<KernelLink> {
    match message {
        RouteNetlinkMessage::NewLink(said) => link(said),
        _ => None,
    }
}

/// A link: every link the kernel has, named. A message of the bridge
/// family is none: it says a port's VLANs ([`port_vlans`]), and nothing of
/// the link's kind, which a link's own message says.
#[must_use]
pub fn link(message: &LinkMessage) -> Option<KernelLink> {
    if message.header.interface_family == AddressFamily::Bridge {
        return None;
    }
    let mut name = None;
    let mut master = None;
    let mut parent = None;
    let mut kind = KernelKind::Device;
    let mut inet = None;
    let mut state = State::Unknown;
    let mut port = None;
    let mut permanent_address = None;
    let mut xdp = None;
    for attribute in &message.attributes {
        match attribute {
            LinkAttribute::IfName(found) => name = Some(found.clone()),
            LinkAttribute::OperState(found) => state = *found,
            LinkAttribute::Xdp(found) => xdp = attached(found).or(xdp),
            LinkAttribute::Controller(index) => master = Some(*index),
            LinkAttribute::Link(index) => parent = Some(*index),
            LinkAttribute::LinkInfo(infos) => {
                kind = kind_of(infos);
                port = port_of(infos);
            }
            LinkAttribute::AfSpecUnspec(families) => {
                inet = configuration(families).or(inet);
            }
            LinkAttribute::PermAddress(found) => permanent_address = Some(found.clone()),
            _ => {}
        }
    }
    if message.header.flags.contains(LinkFlags::Loopback) {
        kind = KernelKind::Loopback;
    }
    Some(KernelLink {
        index: message.header.index,
        name: name?,
        kind,
        master: master.filter(|index| *index != 0),
        parent: parent.filter(|index| *index != 0 && *index != message.header.index),
        up: message.header.flags.contains(LinkFlags::Up),
        carrier: message.header.flags.contains(LinkFlags::LowerUp),
        state,
        multicast: message.header.flags.contains(LinkFlags::Multicast)
            && !message.header.flags.contains(LinkFlags::Loopback),
        medium: if message.header.flags.contains(LinkFlags::Pointopoint) {
            Medium::PointToPoint
        } else {
            Medium::Shared
        },
        inet,
        port,
        permanent_address,
        framing: match message.header.link_layer_type {
            LinkLayerType::Ether => Framing::Ethernet,
            LinkLayerType::Ppp => Framing::Ppp,
            _ => Framing::Other,
        },
        xdp,
    })
}

/// The id of the program an `IFLA_XDP` says runs natively, or else
/// generically ([`KernelLink::xdp`]).
fn attached(xdp: &[LinkXdp]) -> Option<u32> {
    let (mut native, mut generic) = (None, None);
    for said in xdp {
        match said {
            LinkXdp::DrvProgId(id) => native = native.or(Some(*id)),
            LinkXdp::SkbProgId(id) => generic = generic.or(Some(*id)),
            _ => {}
        }
    }
    native.or(generic)
}

/// A link's flags as a bridge's port, from its `IFLA_LINKINFO`, where its
/// master is a bridge (`IFLA_INFO_SLAVE_KIND` `bridge`).
fn port_of(infos: &[LinkInfo]) -> Option<BridgePort> {
    let bridged = infos
        .iter()
        .any(|info| matches!(info, LinkInfo::PortKind(InfoPortKind::Bridge)));
    let data = infos.iter().find_map(|info| match info {
        LinkInfo::PortData(InfoPortData::BridgePort(data)) => Some(data),
        _ => None,
    });
    bridged.then(|| data.map_or_else(BridgePort::default, |data| BridgePort::of(data)))
}

/// A link's IPv4 configuration (`IFLA_INET_CONF`), the settings atomos
/// writes per link of it, where the link has one.
fn configuration(families: &[AfSpecUnspec]) -> Option<InetConfiguration> {
    families.iter().find_map(|family| match family {
        AfSpecUnspec::Inet(inet) => inet.iter().find_map(|found| match found {
            AfSpecInet::DevConf(conf) => Some(
                InetSetting::ALL
                    .into_iter()
                    .map(|setting| (setting, setting.of(conf)))
                    .collect(),
            ),
            _ => None,
        }),
        _ => None,
    })
}

/// A link's kind, from its `IFLA_LINKINFO`.
fn kind_of(infos: &[LinkInfo]) -> KernelKind {
    let mut kind = None;
    let mut data = None;
    for info in infos {
        match info {
            LinkInfo::Kind(found) => kind = Some(found),
            LinkInfo::Data(found) => data = Some(found),
            _ => {}
        }
    }
    match (kind, data) {
        (None, _) => KernelKind::Device,
        (Some(InfoKind::Bond), data) => KernelKind::Bond {
            mode: match data {
                Some(InfoData::Bond(bond)) => bond.iter().find_map(|info| match info {
                    InfoBond::Mode(mode) => bond_mode(*mode),
                    _ => None,
                }),
                _ => None,
            },
        },
        (Some(InfoKind::Vlan), data) => KernelKind::Vlan {
            id: match data {
                Some(InfoData::Vlan(vlan)) => vlan
                    .iter()
                    .find_map(|info| match info {
                        InfoVlan::Id(id) => Some(*id),
                        _ => None,
                    })
                    .unwrap_or_default(),
                _ => 0,
            },
        },
        (Some(InfoKind::Bridge), data) => {
            let bridge = match data {
                Some(InfoData::Bridge(bridge)) => bridge.as_slice(),
                _ => &[],
            };
            KernelKind::Bridge {
                vlan_filtering: bridge.iter().find_map(|info| match info {
                    InfoBridge::VlanFiltering(filtering) => Some(*filtering),
                    _ => None,
                }),
                link_local_learning: bridge.iter().find_map(|info| match info {
                    InfoBridge::MultiBoolOpt(options)
                        if options
                            .mask
                            .contains(BridgeBooleanOptionFlags::NoLinkLocalLearn) =>
                    {
                        Some(
                            !options
                                .value
                                .contains(BridgeBooleanOptionFlags::NoLinkLocalLearn),
                        )
                    }
                    _ => None,
                }),
            }
        }
        (Some(InfoKind::Dummy), _) => KernelKind::Dummy,
        (Some(InfoKind::MacVlan), data) => KernelKind::Macvlan {
            mode: match data {
                Some(InfoData::MacVlan(macvlan)) => macvlan.iter().find_map(|info| match info {
                    InfoMacVlan::Mode(mode) => macvlan_mode(*mode),
                    _ => None,
                }),
                _ => None,
            },
        },
        (Some(InfoKind::Wireguard), _) => KernelKind::Wireguard,
        (Some(InfoKind::Veth), _) => KernelKind::Veth,
        (Some(other), _) => KernelKind::Other(other.to_string()),
    }
}

/// A bond's mode, in the plan's words: none for one the plan has no word
/// for.
fn bond_mode(mode: netlink_packet_route::link::BondMode) -> Option<BondMode> {
    use netlink_packet_route::link::BondMode as Kernel;
    match mode {
        Kernel::Ieee8023Ad => Some(BondMode::Lacp),
        Kernel::ActiveBackup => Some(BondMode::ActiveBackup),
        Kernel::BalanceRr => Some(BondMode::BalanceRr),
        Kernel::BalanceXor => Some(BondMode::BalanceXor),
        Kernel::BalanceTlb => Some(BondMode::BalanceTlb),
        Kernel::BalanceAlb => Some(BondMode::BalanceAlb),
        _ => None,
    }
}

/// A macvlan link's mode, in the plan's words: none for one the plan has
/// no word for.
fn macvlan_mode(mode: MacVlanMode) -> Option<MacvlanMode> {
    match mode {
        MacVlanMode::Private => Some(MacvlanMode::Private),
        MacVlanMode::Vepa => Some(MacvlanMode::Vepa),
        MacVlanMode::Bridge => Some(MacvlanMode::Bridge),
        MacVlanMode::Passthrough => Some(MacvlanMode::Passthru),
        _ => None,
    }
}

/// An address of either family: none of another family, or that says no
/// address.
#[must_use]
pub fn address(message: &AddressMessage) -> Option<KernelAddress> {
    family(message.header.family)?;
    let mut address = None;
    let mut local = None;
    let mut protocol = 0;
    // The header's eight bits of flags, which `IFA_FLAGS` says whole where
    // the kernel sends it.
    let mut failed = message.header.flags.contains(AddressHeaderFlags::Dadfailed);
    for attribute in &message.attributes {
        match attribute {
            AddressAttribute::Address(found) => address = Some(*found),
            AddressAttribute::Local(found) => local = Some(*found),
            AddressAttribute::Protocol(found) => protocol = u8::from(*found),
            AddressAttribute::Flags(flags) => failed = flags.contains(AddressFlags::Dadfailed),
            _ => {}
        }
    }
    // `IFA_LOCAL` is the machine's own end where the link has another
    // (`IFA_ADDRESS` the peer's); IPv6 says `IFA_ADDRESS` alone.
    let own = local.or(address)?;
    Some(KernelAddress {
        link: message.header.index,
        local: Prefix::new(own, message.header.prefix_len).ok()?,
        protocol,
        failed,
        global: message.header.scope == AddressScope::Universe,
    })
}

/// An address a route attribute holds, where it is one of an IP family.
fn route_address(address: &RouteAddress) -> Option<IpAddr> {
    match address {
        RouteAddress::Inet(address) => Some(IpAddr::V4(*address)),
        RouteAddress::Inet6(address) => Some(IpAddr::V6(*address)),
        _ => None,
    }
}

/// The router a route's `RTA_VIA` names, where it is of an IP family.
fn via_address(via: &RouteVia) -> Option<IpAddr> {
    match via {
        RouteVia::Inet(address) => Some(IpAddr::V4(*address)),
        RouteVia::Inet6(address) => Some(IpAddr::V6(*address)),
        _ => None,
    }
}

/// A route of either family, of every type: the kernel's local and
/// broadcast routes, a blackhole, hold their key as a unicast route does,
/// and one under an intended route's key is a conflict, not a refusal.
#[must_use]
pub fn route(message: &RouteMessage) -> Option<KernelRoute> {
    let family = family(message.header.address_family)?;
    let mut destination = None;
    let mut gateway = None;
    let mut link = None;
    let mut metric = 0;
    let mut table = u32::from(message.header.table);
    let mut congestion = None;
    for attribute in &message.attributes {
        match attribute {
            RouteAttribute::Destination(found) => destination = route_address(found),
            RouteAttribute::Gateway(found) => gateway = route_address(found),
            // A router of the other family (`RTA_VIA`, RFC 5549's IPv4
            // through an IPv6 neighbour): a router all the same.
            RouteAttribute::Via(found) => gateway = via_address(found),
            RouteAttribute::Oif(index) => link = Some(*index),
            RouteAttribute::Priority(found) => metric = *found,
            RouteAttribute::Table(found) => table = *found,
            RouteAttribute::Metrics(metrics) => {
                congestion = metrics.iter().find_map(|metric| match metric {
                    RouteMetric::CcAlgo(name) => Congestion::named(name),
                    _ => None,
                });
            }
            _ => {}
        }
    }
    // A default route says no destination: every address of the family.
    let destination = match destination {
        Some(address) => Prefix::new(address, message.header.destination_prefix_length).ok()?,
        None => Prefix::every(family),
    };
    Some(KernelRoute {
        table,
        destination,
        gateway,
        link,
        metric,
        protocol: u8::from(message.header.protocol),
        kind: u8::from(message.header.kind),
        congestion,
    })
}

/// `route` written as the kernel is asked to make it, and announces it
/// made -- the one writer of what [`route`] reads: of its type and its
/// maker's protocol, through its router, or on its link alone where it has
/// none. A table past the header's byte is said by its attribute alone.
#[must_use]
pub fn route_message(route: &KernelRoute) -> RouteMessage {
    let mut message = RouteMessage::default();
    message.header.address_family = address_family(route.destination.family());
    message.header.destination_prefix_length = route.destination.length();
    message.header.table = header_table(route.table);
    message.header.protocol = RouteProtocol::from(route.protocol);
    message.header.scope = if route.gateway.is_some() {
        RouteScope::Universe
    } else {
        RouteScope::Link
    };
    message.header.kind = RouteType::from(route.kind);
    if route.destination.length() > 0 {
        message
            .attributes
            .push(RouteAttribute::Destination(written_address(
                route.destination.address(),
            )));
    }
    // A router of the route's own family by `RTA_GATEWAY`, one of the
    // other by `RTA_VIA`, as the kernel says each.
    match route.gateway {
        Some(gateway) if Family::of(gateway) == route.destination.family() => message
            .attributes
            .push(RouteAttribute::Gateway(written_address(gateway))),
        Some(IpAddr::V4(gateway)) => message
            .attributes
            .push(RouteAttribute::Via(RouteVia::Inet(gateway))),
        Some(IpAddr::V6(gateway)) => message
            .attributes
            .push(RouteAttribute::Via(RouteVia::Inet6(gateway))),
        None => {}
    }
    if let Some(link) = route.link {
        message.attributes.push(RouteAttribute::Oif(link));
    }
    message
        .attributes
        .push(RouteAttribute::Priority(route.metric));
    message.attributes.push(RouteAttribute::Table(route.table));
    // The congestion control by its name, which the kernel looks up -- and
    // loads, where it is a module, for a writer that holds `CAP_NET_ADMIN`
    // in the machine's first user namespace -- and refuses, with the route
    // whole, where it has none of the name. Its bytes as they are: every
    // name is one the kernel said or a constant, so none is lost.
    if let Some(congestion) = route.congestion {
        message
            .attributes
            .push(RouteAttribute::Metrics(vec![RouteMetric::CcAlgo(
                String::from_utf8_lossy(congestion.bytes()).into_owned(),
            )]));
    }
    message
}

/// A question to the kernel's routing: where a packet to `destination`
/// goes, sent by the machine or arriving on a link -- asked of the rules
/// and the tables as the packet itself would be, never of a table chosen
/// by the asker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lookup {
    /// The address the packet is for.
    pub destination: IpAddr,
    /// For a packet that arrives to be forwarded: the link it arrives on
    /// (`RTA_IIF`, its index) and its source (`RTA_SRC`); none for one the
    /// machine sends itself.
    pub arriving: Option<(u32, IpAddr)>,
    /// The firewall's mark the packet carries (`RTA_MARK`), which a rule
    /// may ask by.
    pub mark: Option<u32>,
}

/// `lookup` as the kernel is asked it (`RTM_GETROUTE` without
/// `NLM_F_DUMP`): answered by the route that matched (`RTM_F_FIB_MATCH`),
/// read by [`route`] -- its table, its prefix, its router, the link it
/// leaves by, its metric and its type -- rather than the host route the
/// kernel would make of it, which says no table. The table is the one the
/// route was found in only where the question asks for it
/// (`RTM_F_LOOKUP_TABLE`): without it, Linux names `main` whichever table
/// answered (`inet_rtm_getroute`, measured on 6.12). Where no route matches,
/// or a rule or a route of type `unreachable` ends the lookup, the kernel
/// answers with the error alone (`ENETUNREACH`).
#[must_use]
pub fn lookup_message(lookup: &Lookup) -> RouteMessage {
    let family = Family::of(lookup.destination);
    let whole = Prefix::host(lookup.destination).length();
    let mut message = RouteMessage::default();
    message.header.address_family = address_family(family);
    message.header.destination_prefix_length = whole;
    message.header.flags = RouteFlags::FibMatch | RouteFlags::LookupTable;
    message
        .attributes
        .push(RouteAttribute::Destination(written_address(
            lookup.destination,
        )));
    if let Some((link, source)) = lookup.arriving {
        message.header.source_prefix_length = Prefix::host(source).length();
        message.attributes.push(RouteAttribute::Iif(link));
        message
            .attributes
            .push(RouteAttribute::Source(written_address(source)));
    }
    if let Some(mark) = lookup.mark {
        message.attributes.push(RouteAttribute::Mark(mark));
    }
    message
}

/// `rule` written as the kernel is asked to make it -- the one writer of
/// what [`rule`] reads as [`ObservedRule::Marked`]: a rule that asks its
/// table, by its whole mark where it has one, of its maker's protocol.
#[must_use]
pub fn rule_message(rule: &KernelRule) -> RuleMessage {
    let mut message = RuleMessage::default();
    message.header.family = address_family(rule.family);
    message.header.table = header_table(rule.table);
    message.header.action = RuleAction::ToTable;
    message
        .attributes
        .push(RuleAttribute::Priority(rule.priority));
    message.attributes.push(RuleAttribute::Table(rule.table));
    if let Some(mark) = rule.mark {
        message.attributes.push(RuleAttribute::FwMark(mark));
        message.attributes.push(RuleAttribute::FwMask(u32::MAX));
    }
    if let Some(length) = rule.suppress_prefix_length {
        message
            .attributes
            .push(RuleAttribute::SuppressPrefixLen(u32::from(length)));
    }
    message
        .attributes
        .push(RuleAttribute::Protocol(RouteProtocol::from(rule.protocol)));
    message
}

/// The number netlink gives an IP family (`AF_INET`, `AF_INET6`): the
/// inverse of what a message read is mapped by.
#[must_use]
pub fn address_family(family: Family) -> AddressFamily {
    match family {
        Family::Ipv4 => AddressFamily::Inet,
        Family::Ipv6 => AddressFamily::Inet6,
    }
}

/// The table a header holds where the table is larger than a byte: the
/// table then said by its attribute alone (`RT_TABLE_UNSPEC`).
fn header_table(table: u32) -> u8 {
    u8::try_from(table).unwrap_or(0)
}

/// An address as a route attribute holds it.
fn written_address(address: IpAddr) -> RouteAddress {
    match address {
        IpAddr::V4(address) => RouteAddress::Inet(address),
        IpAddr::V6(address) => RouteAddress::Inet6(address),
    }
}

/// A routing rule of either IP family, every one: read with its selectors
/// where it asks a table by its whole mark at most, not inverted
/// ([`ObservedRule::Marked`]); said to select by more where it selects by
/// addresses, links, ports, a type of service, an inverted or partial mark,
/// passes routes over by their link's group, says an attribute this reader
/// does not know, or does other than ask a table ([`ObservedRule::Wider`]).
/// None only of a family that is no IP family.
#[must_use]
pub fn rule(message: &RuleMessage) -> Option<ObservedRule> {
    let family = family(message.header.family)?;
    let mut priority = 0;
    let mut protocol = 0;
    for attribute in &message.attributes {
        match attribute {
            RuleAttribute::Priority(found) => priority = *found,
            RuleAttribute::Protocol(found) => protocol = u8::from(*found),
            _ => {}
        }
    }
    let selects_more = message.header.action != RuleAction::ToTable
        || message.header.flags.contains(RuleFlags::Invert)
        || message.header.src_len != 0
        || message.header.dst_len != 0
        || message.header.tos != 0
        || message.attributes.iter().any(|attribute| {
            matches!(
                attribute,
                RuleAttribute::Source(_)
                    | RuleAttribute::Destination(_)
                    | RuleAttribute::Iifname(_)
                    | RuleAttribute::Oifname(_)
                    | RuleAttribute::Goto(_)
                    | RuleAttribute::UidRange(_)
                    | RuleAttribute::IpProtocol(_)
                    | RuleAttribute::SourcePortRange(_)
                    | RuleAttribute::DestinationPortRange(_)
                    | RuleAttribute::Realm(_)
                    | RuleAttribute::TunId(_)
                    | RuleAttribute::L3MDev(true)
                    // Routes passed over by their link's group, which the
                    // kernel says only where the rule has one.
                    | RuleAttribute::SuppressIfGroup(_)
                    // An attribute this reader does not know -- a selector
                    // a newer kernel added (`FRA_DSCP`, `FRA_FLOWLABEL`) --
                    // and says only where the rule has it: a rule read
                    // without it would read as one it is not.
                    | RuleAttribute::Other(_)
            ) || matches!(attribute, RuleAttribute::FwMask(mask) if *mask != u32::MAX)
        });
    if selects_more {
        return Some(ObservedRule::Wider(WiderRule {
            family,
            priority,
            protocol,
        }));
    }
    let mut table = u32::from(message.header.table);
    let mut mark = None;
    let mut masked = false;
    let mut suppress_prefix_length = None;
    for attribute in &message.attributes {
        match attribute {
            RuleAttribute::Table(found) => table = *found,
            RuleAttribute::FwMark(found) => mark = Some(*found),
            // The kernel says the mask of every rule that selects by a
            // mark, and the mark only where it is not nought
            // (`fib_nl_fill_rule`): a whole mask alone selects mark 0.
            RuleAttribute::FwMask(_) => masked = true,
            // The kernel says -1, every bit set, for a rule that passes
            // over nothing.
            RuleAttribute::SuppressPrefixLen(found) => {
                suppress_prefix_length = u8::try_from(*found).ok();
            }
            _ => {}
        }
    }
    Some(ObservedRule::Marked(KernelRule {
        family,
        priority,
        table,
        mark: mark.or(masked.then_some(0)),
        suppress_prefix_length,
        protocol,
    }))
}

/// A neighbour of either IP family: none of another family -- a bridge's
/// forwarding entry -- or that says no IP address.
#[must_use]
pub fn neighbour(message: &NeighbourMessage) -> Option<KernelNeighbour> {
    family(message.header.family)?;
    let mut address = None;
    let mut link_layer = None;
    for attribute in &message.attributes {
        match attribute {
            NeighbourAttribute::Destination(NeighbourAddress::Inet(found)) => {
                address = Some(IpAddr::V4(*found));
            }
            NeighbourAttribute::Destination(NeighbourAddress::Inet6(found)) => {
                address = Some(IpAddr::V6(*found));
            }
            NeighbourAttribute::LinkLayerAddress(found) => link_layer = Some(found.clone()),
            _ => {}
        }
    }
    Some(KernelNeighbour {
        link: message.header.ifindex,
        address: address?,
        link_layer,
        state: message.header.state,
    })
}

#[cfg(test)]
mod tests;
